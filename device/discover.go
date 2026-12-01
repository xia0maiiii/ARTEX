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
	Removed []string `json:"removed"` // duplicate registrations of a device seen under another transport
	Errors  []string `json:"errors"`
}

// bootIDScript prints the kernel's boot id: the same running device answers it
// identically on every adb transport, and no other device (a clone included) does.
const bootIDScript = "cat /proc/sys/kernel/random/boot_id"

// scanEntry is one adb row with what the device answered this scan.
type scanEntry struct {
	row    adbEntry
	state  State
	props  map[string]string
	bootID string // "" when the device did not answer or is not online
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
// optionally their capabilities. A device adb lists over several transports is
// recorded once and its other registrations are merged into that record; devices
// adb no longer reports become offline and are otherwise kept.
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
	online := make([]scanEntry, 0, len(entries))
	seenIDs := map[string]bool{}
	primaries := map[string]string{} // boot_id -> id of the transport recorded this scan
	aliases := map[string]string{}   // id -> boot_id of a listed transport that was not recorded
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
			online = append(online, scanEntry{row: e, state: state, props: props, bootID: p.bootID(ctx, e.Serial)})
			continue
		}
		res.Errors = append(res.Errors, fmt.Sprintf("%s: %s（在设备上确认 USB 调试授权）", e.Serial, e.State))
		id, added, changed := p.recordAndroid(now, e, state, props, "")
		seenIDs[id] = true
		if added {
			res.Added = append(res.Added, id)
		}
		if changed {
			res.Changed = append(res.Changed, id)
		}
	}
	kept, suppressed := keepTransports(online)
	for _, s := range suppressed {
		aliases[s.row.Serial] = s.bootID
	}
	for _, s := range kept {
		id, added, changed := p.recordAndroid(now, s.row, s.state, s.props, s.bootID)
		seenIDs[id] = true
		if s.bootID != "" {
			primaries[s.bootID] = id
		}
		if added {
			res.Added = append(res.Added, id)
		}
		if changed {
			res.Changed = append(res.Changed, id)
		}
	}

	p.mu.Lock()
	for _, id := range sortedIDs(p.reg.Devices) {
		d := p.reg.Devices[id]
		if d.Kind != KindAndroid || seenIDs[id] {
			continue
		}
		if bootID, ok := aliases[id]; ok {
			d.BootID = bootID
		}
		// A record sharing the boot id of a device recorded above is the same
		// machine under another transport: one record, one lease. A leased one
		// waits for its release — its lease shows on the kept record too, so the
		// machine cannot be handed out a second time meanwhile — and is merged
		// on a later scan.
		if primary, ok := primaries[d.BootID]; ok && d.BootID != "" {
			if keep := p.reg.Devices[primary]; keep != nil && d.holder != nil {
				keep.holder, keep.Lease = d.holder, d.Lease
			}
			if d.holder == nil {
				mergeLabels(p.reg.Devices[primary], d)
				delete(p.reg.Devices, id)
				res.Removed = append(res.Removed, id)
				continue
			}
		}
		if d.State == StateOnline {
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

// bootID reads the kernel's boot id of an online device; "" when it does not answer.
func (p *Pool) bootID(ctx context.Context, serial string) string {
	out, err := p.Shell(ctx, serial, bootIDScript)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(out)
}

// keepTransports splits the online rows into the ones to record and the ones that
// are a second transport of a device among them. Rows sharing a boot_id are the same
// running machine: MuMu on macOS is listed as emulator-5554 next to its loopback
// port, and a phone with wireless debugging on appears over USB and TCP. A MuMu
// keeps its loopback port, which maps to the instance and does not drift like the
// console number; anything else keeps USB, then the emulator console, then TCP;
// ties go to the smaller serial. A row without a boot_id is always kept.
func keepTransports(online []scanEntry) (kept, suppressed []scanEntry) {
	groups := map[string][]scanEntry{}
	for _, s := range online {
		if s.bootID != "" {
			groups[s.bootID] = append(groups[s.bootID], s)
		}
	}
	drop := map[string]bool{}
	for _, group := range groups {
		if len(group) < 2 {
			continue
		}
		winner := pickTransport(group)
		for _, s := range group {
			if s.row.Serial != winner.row.Serial {
				drop[s.row.Serial] = true
			}
		}
	}
	for _, s := range online {
		if drop[s.row.Serial] {
			suppressed = append(suppressed, s)
		} else {
			kept = append(kept, s)
		}
	}
	return kept, suppressed
}

// pickTransport is the row of one machine's group to keep.
func pickTransport(group []scanEntry) scanEntry {
	mumu := false
	for _, s := range group {
		mumu = mumu || isMuMu(s.row.Serial, s.props)
	}
	best := group[0]
	for _, s := range group[1:] {
		if br, sr := transportRank(best, mumu), transportRank(s, mumu); sr < br || (sr == br && s.row.Serial < best.row.Serial) {
			best = s
		}
	}
	return best
}

// transportRank orders the transports of one machine; lower is better.
func transportRank(s scanEntry, mumu bool) int {
	tr, _, _ := classifyTransport(s.row.Serial)
	if _, port := mumuInstance(s.row.Serial); mumu && port {
		return 0
	}
	if mumu {
		switch tr {
		case TransportTCP:
			return 1
		case TransportEmulator:
			return 2
		case TransportUSB:
			return 3
		}
		return 4
	}
	switch tr {
	case TransportUSB:
		return 0
	case TransportEmulator:
		return 1
	case TransportTCP:
		return 2
	}
	return 3
}

// mergeLabels carries what the user wrote about a duplicate over to the record
// that stays: its name when that one is still the default, and its note.
func mergeLabels(keep, dup *Device) {
	if isDefaultName(keep) && !isDefaultName(dup) {
		keep.Name = dup.Name
	}
	if keep.Note == "" {
		keep.Note = dup.Note
	}
}

func isDefaultName(d *Device) bool {
	return d.Name == "" || d.Name == defaultName(d.Serial, d.Model, d.Source, nil)
}

// recordAndroid merges one `adb devices -l` row into the registry and reports whether
// the record was added or changed state.
func (p *Pool) recordAndroid(now time.Time, e adbEntry, state State, props map[string]string, bootID string) (id string, added, changed bool) {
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
	if bootID != "" {
		d.BootID = bootID
	}
	if state == StateOnline {
		d.LastSeen = now
	}
	d.UpdatedAt = now
	return d.ID, added, changed
}
