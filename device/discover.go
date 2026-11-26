package device

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// ScanResult reports what one Scan saw and changed.
type ScanResult struct {
	Devices []Device `json:"devices"`
	Added   []string `json:"added"`
	Changed []string `json:"changed"`
	Errors  []string `json:"errors"`
}

var getpropRe = regexp.MustCompile(`(?m)^\[(.+?)\]: \[(.*)\]\r?$`)

// parseGetprop parses the `[key]: [value]` listing of `adb shell getprop`.
func parseGetprop(out string) map[string]string {
	props := map[string]string{}
	for _, m := range getpropRe.FindAllStringSubmatch(out, -1) {
		props[m[1]] = m[2]
	}
	return props
}

// isMuMu recognises MuMu emulators by their loopback adb port or build properties.
func isMuMu(serial string, props map[string]string) bool {
	if _, ok := mumuInstance(serial); ok {
		return true
	}
	for _, k := range []string{"ro.product.model", "ro.product.brand", "ro.product.manufacturer", "ro.product.name", "ro.product.board", "ro.hardware"} {
		v := strings.ToLower(props[k])
		if strings.Contains(v, "mumu") || strings.Contains(v, "nemu") || strings.Contains(v, "netease") {
			return true
		}
	}
	return false
}

// isEmulator decides whether a device is a virtual device rather than hardware.
func isEmulator(serial string, props map[string]string) bool {
	if props["ro.kernel.qemu"] == "1" || strings.HasPrefix(serial, "emulator-") {
		return true
	}
	if strings.Contains(strings.ToLower(props["ro.build.characteristics"]), "emulator") {
		return true
	}
	hw := strings.ToLower(props["ro.hardware"])
	for _, h := range []string{"goldfish", "ranchu", "vbox86", "nemu"} {
		if strings.Contains(hw, h) {
			return true
		}
	}
	return isMuMu(serial, props)
}

// defaultName is the label a device gets until the user renames it.
func defaultName(serial, model string, src Source, props map[string]string) string {
	if src == SourceMuMu {
		if idx, ok := mumuInstance(serial); ok {
			return "MuMu-" + strconv.Itoa(idx)
		}
		return "MuMu"
	}
	if m := strings.TrimSpace(model); m != "" {
		return m
	}
	return serial
}

// Scan lists adb devices, tries MuMu's instance ports, refreshes their properties and
// optionally their capabilities. Devices adb no longer reports become offline; nothing
// is deleted.
func (p *Pool) Scan(ctx context.Context, probe bool) (ScanResult, error) {
	var res ScanResult
	if st := p.ADBStatus(); !st.Available {
		return res, fmt.Errorf("%s", st.Error)
	}
	p.mu.Lock()
	if p.scanning {
		p.mu.Unlock()
		return res, errors.New("扫描正在进行")
	}
	p.scanning = true
	mumuScan := p.reg.Settings.MuMuScan
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		p.scanning = false
		p.mu.Unlock()
	}()

	out, err := p.adb(ctx, connectTimeout*2, "devices", "-l")
	if err != nil {
		return res, fmt.Errorf("adb devices 失败: %w", err)
	}
	entries := parseDevicesList(out)

	if mumuScan {
		seen := map[string]bool{}
		for _, e := range entries {
			seen[e.Serial] = true
		}
		connected := false
		for _, port := range mumuPorts() {
			serial := "127.0.0.1:" + strconv.Itoa(port)
			if seen[serial] {
				continue
			}
			cout, cerr := p.adb(ctx, connectTimeout, "connect", serial)
			if cerr == nil && parseConnect(cout) {
				connected = true
				seen[serial] = true
				entries = append(entries, adbEntry{Serial: serial, State: "device"})
			}
		}
		if connected {
			if out2, err := p.adb(ctx, connectTimeout*2, "devices", "-l"); err == nil {
				entries = parseDevicesList(out2)
			}
		}
	}

	now := p.now()
	seenIDs := map[string]bool{}
	for _, e := range entries {
		state := adbState(e.State)
		props := map[string]string{}
		if state == StateOnline {
			pout, perr := p.Shell(ctx, e.Serial, "getprop")
			if perr != nil {
				res.Errors = append(res.Errors, fmt.Sprintf("%s: 读取属性失败: %v", e.Serial, perr))
			} else {
				props = parseGetprop(pout)
			}
		} else {
			res.Errors = append(res.Errors, fmt.Sprintf("%s: %s（在设备上确认 USB 调试授权）", e.Serial, e.State))
		}
		id, added, changed := p.recordAndroid(now, e, state, props)
		seenIDs[id] = true
		if added {
			res.Added = append(res.Added, id)
		}
		if changed {
			res.Changed = append(res.Changed, id)
		}
	}

	p.mu.Lock()
	for id, d := range p.reg.Devices {
		if d.Kind == KindAndroid && !seenIDs[id] && d.State == StateOnline {
			d.State = StateOffline
			d.UpdatedAt = now
			res.Changed = append(res.Changed, id)
		}
	}
	err = p.saveLocked()
	p.mu.Unlock()
	if err != nil {
		return res, err
	}

	if probe {
		for _, id := range append(append([]string{}, res.Added...), res.Changed...) {
			if d, ok := p.Get(id); ok && d.Kind == KindAndroid && d.State == StateOnline {
				if _, _, perr := p.Probe(ctx, id); perr != nil {
					res.Errors = append(res.Errors, fmt.Sprintf("%s: 探测失败: %v", id, perr))
				}
			}
		}
	}
	res.Devices = p.List()
	return res, nil
}

// recordAndroid merges one `adb devices -l` row into the registry and reports whether
// the record was added or changed state.
func (p *Pool) recordAndroid(now time.Time, e adbEntry, state State, props map[string]string) (id string, added, changed bool) {
	transport, host, port := classifyTransport(e.Serial)
	src := SourceADB
	if isMuMu(e.Serial, props) {
		src = SourceMuMu
	}
	sdk, _ := strconv.Atoi(props["ro.build.version.sdk"])
	p.mu.Lock()
	defer p.mu.Unlock()
	d := p.reg.Devices[e.Serial]
	if d == nil {
		d = &Device{
			ID:        e.Serial,
			Kind:      KindAndroid,
			Serial:    e.Serial,
			Name:      defaultName(e.Serial, props["ro.product.model"], src, props),
			CreatedAt: now,
		}
		p.reg.Devices[e.Serial] = d
		added = true
	}
	if !added && d.State != state {
		changed = true
	}
	d.Transport = transport
	d.Host = host
	d.Port = port
	d.Source = src
	d.State = state
	d.Emulator = isEmulator(e.Serial, props)
	d.Model = props["ro.product.model"]
	d.Brand = props["ro.product.brand"]
	d.Manufacturer = props["ro.product.manufacturer"]
	d.AndroidVersion = props["ro.build.version.release"]
	d.SDK = sdk
	d.ABI = props["ro.product.cpu.abi"]
	d.Capabilities.ADB = state == StateOnline
	d.Capabilities.RealAttestation = !d.Emulator
	if d.Name == "" {
		d.Name = defaultName(e.Serial, d.Model, src, props)
	}
	if state == StateOnline {
		d.LastSeen = now
	}
	d.UpdatedAt = now
	return d.ID, added, changed
}
