// Package device manages the pool of mobile endpoints that agents drive: MuMu
// emulators and USB/wireless Android devices through adb, and LAN iOS devices that
// reach ARTEX through the recording proxy. The pool probes what each device can do,
// hands a device to exactly one worker run at a time (lease), and exposes the
// device operations as agent tools.
package device

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

type Kind string      // android | ios
type Transport string // usb | tcp | emulator | proxy
type Source string    // mumu | adb | ios
type State string     // online | offline

const (
	KindAndroid Kind = "android"
	KindIOS     Kind = "ios"

	TransportUSB      Transport = "usb"
	TransportTCP      Transport = "tcp"
	TransportEmulator Transport = "emulator"
	TransportProxy    Transport = "proxy"

	SourceMuMu Source = "mumu"
	SourceADB  Source = "adb"
	SourceIOS  Source = "ios"

	StateOnline  State = "online"
	StateOffline State = "offline"

	// Holder kinds: a run-scoped lease (an agent run) or a single tool call.
	HolderRun  = "run"
	HolderCall = "call"
)

// Capabilities are what a device was last proven to support. They are re-observed by
// Probe; nothing here is assumed from the model name alone except the two static tags
// (mitm/storekit for iOS, real_attestation for physical devices).
type Capabilities struct {
	ADB             bool `json:"adb"`
	SuRoot          bool `json:"su_root"`
	Frida           bool `json:"frida"`
	SystemCA        bool `json:"system_ca"`
	Proxy           bool `json:"proxy"`
	QuicBlocked     bool `json:"quic_blocked"`
	UIAutomator     bool `json:"uiautomator"`
	MITM            bool `json:"mitm"`
	StoreKitIOS     bool `json:"storekit_ios"`
	RealAttestation bool `json:"real_attestation"`
	Jailbreak       bool `json:"jailbreak"`
}

// capabilityNames is the closed set a lease may require (require: [...]) and the
// order Tags() emits them in.
var capabilityNames = []string{
	"adb", "su_root", "frida", "system_ca", "proxy", "quic_blocked", "uiautomator",
	"mitm", "storekit_ios", "real_attestation", "jailbreak",
}

// Has reports the named capability; unknown names are false.
func (c Capabilities) Has(name string) bool {
	switch name {
	case "adb":
		return c.ADB
	case "su_root":
		return c.SuRoot
	case "frida":
		return c.Frida
	case "system_ca":
		return c.SystemCA
	case "proxy":
		return c.Proxy
	case "quic_blocked":
		return c.QuicBlocked
	case "uiautomator":
		return c.UIAutomator
	case "mitm":
		return c.MITM
	case "storekit_ios":
		return c.StoreKitIOS
	case "real_attestation":
		return c.RealAttestation
	case "jailbreak":
		return c.Jailbreak
	}
	return false
}

// Tags lists the capability names that are currently true.
func (c Capabilities) Tags() []string {
	var out []string
	for _, n := range capabilityNames {
		if c.Has(n) {
			out = append(out, n)
		}
	}
	return out
}

// LeaseInfo says who holds a device. It is in-memory only: a restart drops every lease.
type LeaseInfo struct {
	TaskID   string    `json:"task_id"`
	TaskName string    `json:"task_name"`
	IntentID int64     `json:"intent_id"`
	Kind     string    `json:"kind"`
	Since    time.Time `json:"since"`
}

// Device is one pooled endpoint. Values returned by the pool are copies; the pool's
// own record is guarded by its mutex.
type Device struct {
	ID           string    `json:"id"` // equals serial for android, "ios-<host>" for ios
	Kind         Kind      `json:"kind"`
	Serial       string    `json:"serial"`
	Name         string    `json:"name"`
	Note         string    `json:"note,omitempty"`
	Model        string    `json:"model"`
	Brand        string    `json:"brand"`
	Manufacturer string    `json:"manufacturer"`
	Transport    Transport `json:"transport"`
	Source       Source    `json:"source"`
	State        State     `json:"state"`
	Emulator     bool      `json:"emulator"`

	AndroidVersion string `json:"android_version"`
	SDK            int    `json:"sdk"`
	ABI            string `json:"abi"`
	Host           string `json:"host"`
	Port           int    `json:"port"`
	// BootID is the kernel's boot id (/proc/sys/kernel/random/boot_id) read at the
	// last online scan: one running device answers it the same on every adb
	// transport, so records sharing it are one machine registered twice.
	BootID string `json:"boot_id,omitempty"`

	Capabilities Capabilities `json:"capabilities"`

	// ProxyAddr is the ARTEX LAN proxy address ("host:port") the device should use;
	// empty when the recording proxy does not listen on a LAN interface.
	ProxyAddr    string `json:"proxy_addr"`
	FridaPort    int    `json:"frida_port"`
	FridaVersion string `json:"frida_version"`

	Lease *LeaseInfo `json:"lease"`
	// holder and releasedAt are in-memory only: the live lease, and when the device
	// was last given back (least-recently-used picking).
	holder     *Lease
	releasedAt time.Time
	LastSeen   time.Time `json:"last_seen"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`

	// rootMode is how a root shell is obtained: "adb" (the adb shell already runs as
	// root), "su" (through `su -c`), or "" (no root). Observed by Probe/Scan.
	rootMode string
}

// Check is one named outcome of Probe or Init.
type Check struct {
	Name   string `json:"name"`
	Status string `json:"status"` // ok | fail | skip
	Detail string `json:"detail"`
}

// Settings are host-side options persisted with the registry.
type Settings struct {
	ADBPath         string `json:"adb_path"`          // "" = auto-detect (PATH, then MuMu's bundled adb)
	FridaServerPath string `json:"frida_server_path"` // host frida-server binary, or a directory holding frida-server[-*]-android-<arch>
	PythonPath      string `json:"python_path"`       // interpreter with the `frida` module
	MuMuScan        bool   `json:"mumu_scan"`         // try adb connect on MuMu's instance ports during Scan
}

func defaultSettings() Settings {
	return Settings{PythonPath: "python3", MuMuScan: true}
}

// AdbStatus, FridaStatus and ProxyInfo are the host-side facts the page shows next
// to the device list.
type AdbStatus struct {
	Path      string `json:"path"`
	Available bool   `json:"available"`
	Error     string `json:"error"`
}

type FridaStatus struct {
	PythonAvailable bool   `json:"python_available"`
	ModuleAvailable bool   `json:"module_available"`
	Error           string `json:"error"`
}

// ProxyInfo is the recording proxy as a mobile device sees it. It is read live so a
// proxy started after the pool (or rebound) is reported correctly.
type ProxyInfo struct {
	Configured      bool     `json:"configured"`
	ListenAddr      string   `json:"listen_addr"`
	ProxyAddr       string   `json:"proxy_addr"` // first LAN address, "host:port"
	LANAddresses    []string `json:"lan_addresses"`
	CAPortalURL     string   `json:"ca_portal_url"`
	AndroidCertHash string   `json:"android_system_cert_hash"`
	CAPEM           []byte   `json:"-"`
}

// IOSRegistration is the body of POST /api/devices/ios.
type IOSRegistration struct {
	Name      string `json:"name"`
	Host      string `json:"host"`
	Port      int    `json:"port"`
	Jailbreak bool   `json:"jailbroken"`
	FridaPort int    `json:"frida_port"`
	Note      string `json:"note"`
}

// Holder identifies the lease owner.
type Holder struct {
	TaskID   string
	TaskName string
	IntentID int64
	Kind     string
}

func (h Holder) info() LeaseInfo {
	kind := h.Kind
	if kind == "" {
		kind = HolderCall
	}
	return LeaseInfo{TaskID: h.TaskID, TaskName: h.TaskName, IntentID: h.IntentID, Kind: kind, Since: time.Now()}
}

// normalizeRequire validates the capability names a lease requires and drops duplicates.
func normalizeRequire(require []string) ([]string, error) {
	known := map[string]bool{}
	for _, n := range capabilityNames {
		known[n] = true
	}
	seen := map[string]bool{}
	var out []string
	for _, raw := range require {
		n := strings.ToLower(strings.TrimSpace(raw))
		if n == "" {
			continue
		}
		if !known[n] {
			return nil, fmt.Errorf("unknown capability %q (expected one of %s)", raw, strings.Join(capabilityNames, ", "))
		}
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	return out, nil
}

// summary is the one-line device description used in tool output and prompt blocks.
func (d Device) summary() string {
	parts := []string{}
	if d.Name != "" && d.Name != d.ID {
		parts = append(parts, d.Name)
	}
	if d.Model != "" {
		parts = append(parts, d.Model)
	}
	// The source label is dropped when the name or model already says it.
	if d.Source == SourceIOS {
		parts = append(parts, "iOS")
	} else if d.Source == SourceMuMu && !strings.Contains(strings.ToLower(d.Name+" "+d.Model), "mumu") {
		parts = append(parts, "MuMu")
	}
	if d.AndroidVersion != "" {
		parts = append(parts, "Android "+d.AndroidVersion)
	}
	if d.ABI != "" {
		parts = append(parts, d.ABI)
	}
	if d.Emulator {
		parts = append(parts, "模拟器")
	}
	tags := d.Capabilities.Tags()
	if len(tags) > 0 {
		parts = append(parts, "["+strings.Join(tags, " ")+"]")
	}
	return d.ID + " (" + strings.Join(parts, " · ") + ")"
}

// sortedIDs returns device ids in a stable order: online first, then by id.
func sortedIDs(devs map[string]*Device) []string {
	ids := make([]string, 0, len(devs))
	for id := range devs {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool {
		a, b := devs[ids[i]], devs[ids[j]]
		if (a.State == StateOnline) != (b.State == StateOnline) {
			return a.State == StateOnline
		}
		return a.ID < b.ID
	})
	return ids
}

// clipText bounds tool output; longer text is cut with an ellipsis marker.
func clipText(s string, max int) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	if max > 20 {
		max -= 20
	}
	return s[:max] + "…[output truncated]"
}
