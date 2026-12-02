package device

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	actool "github.com/Autumn-27/norma/tool"
)

// TestZZRealDevice drives the agent tools against whatever adb devices are attached.
// Opt in with ARTEX_REAL_DEVICE=1; it is not part of the normal suite. With several
// devices attached, ARTEX_REAL_SERIAL=<serial> picks the one to drive.
func TestZZRealDevice(t *testing.T) {
	if os.Getenv("ARTEX_REAL_DEVICE") == "" {
		t.Skip("set ARTEX_REAL_DEVICE=1 to drive an attached device")
	}
	outDir := os.Getenv("ARTEX_REAL_OUT")
	if outDir == "" {
		outDir = t.TempDir()
	}
	p, err := Open(Options{
		Dir:   filepath.Join(outDir, "pool"),
		Proxy: func() ProxyInfo { return ProxyInfo{} },
		Log:   func(format string, args ...any) { t.Logf("[pool] "+format, args...) },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	t.Logf("adb: %+v", p.ADBStatus())
	res, err := p.Scan(context.Background(), true)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	t.Logf("scan: added=%v changed=%v errors=%v", res.Added, res.Changed, res.Errors)
	for _, d := range res.Devices {
		t.Logf("device: %+v", d)
	}
	// With several devices attached, only the one named by ARTEX_REAL_SERIAL is used.
	want := os.Getenv("ARTEX_REAL_SERIAL")
	var target string
	for _, d := range res.Devices {
		if d.Kind == KindAndroid && d.State == StateOnline && (want == "" || d.Serial == want) {
			target = d.ID
			break
		}
	}
	if target == "" {
		t.Fatal("no online android device")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	scope := p.NewScope(Holder{TaskID: "real", TaskName: "real-device-check", Kind: HolderRun})
	ctx = WithScope(ctx, scope)
	defer scope.Close()
	workDir := filepath.Join(outDir, "work")
	_ = os.MkdirAll(workDir, 0o755)

	call := func(name, input string) string {
		t.Helper()
		tool := toolByName(t, p, name)
		res, err := tool.Call(ctx, json.RawMessage(input), &actool.ToolContext{WorkingDir: workDir})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		text := res.Flatten()
		if res.IsError {
			t.Fatalf("%s failed: %s", name, text)
		}
		return text
	}

	t.Log("== device_acquire ==")
	acq := call("device_acquire", `{"serial":"`+target+`"}`)
	t.Log(acq)

	t.Log("== forward ==")
	dev, _ := scope.Lease().Device()
	if port, err := p.Forward(ctx, dev.Serial, 27042); err != nil {
		t.Fatalf("forward: %v", err)
	} else {
		t.Logf("forward %s → 127.0.0.1:%d", dev.Serial, port)
	}

	t.Log("== device_ui_dump ==")
	dump := call("device_ui_dump", `{"interactive_only":true}`)
	var dumpRes struct {
		Count int      `json:"count"`
		Total int      `json:"total"`
		File  string   `json:"file"`
		Nodes []UINode `json:"nodes"`
	}
	if err := json.Unmarshal([]byte(dump), &dumpRes); err != nil {
		t.Fatalf("ui dump result: %v\n%s", err, dump)
	}
	t.Logf("ui dump: count=%d total=%d file=%s", dumpRes.Count, dumpRes.Total, dumpRes.File)
	for i, n := range dumpRes.Nodes {
		if i >= 40 {
			break
		}
		t.Logf("  node[%d] text=%q id=%q desc=%q class=%s center=%v clickable=%v", n.I, n.Text, idEntry(n.ResourceID), n.Desc, shortClass(n.Class), n.Center, n.Clickable)
	}

	// Tap the launcher icon whose label the user named in ARTEX_REAL_TAP (default: 设置 / Settings).
	label := os.Getenv("ARTEX_REAL_TAP")
	if label == "" {
		label = "设置"
	}
	// The launcher is where the icon is: bring it to the front, whatever the device
	// shows now, so the lookup cannot land on a longer label that contains the text.
	t.Log(call("device_input", `{"key":"HOME"}`))
	time.Sleep(1500 * time.Millisecond)
	t.Logf("== device_tap by text %q ==", label)
	input, _ := json.Marshal(map[string]any{"text": label, "index": 0})
	tap := call("device_tap", string(input))
	t.Log(tap)
	var tapRes struct {
		Matched *struct {
			Text string `json:"text"`
			Desc string `json:"desc"`
		} `json:"matched"`
	}
	_ = json.Unmarshal([]byte(tap), &tapRes)
	// Launcher icons often carry their label as a description rather than as text.
	if tapRes.Matched == nil || tapRes.Matched.Text != label && tapRes.Matched.Desc != label {
		t.Fatalf("tap matched %+v, want the label %q", tapRes.Matched, label)
	}
	time.Sleep(1500 * time.Millisecond)
	after := call("device_ui_dump", `{"interactive_only":true,"filter":""}`)
	var afterRes struct {
		Count int      `json:"count"`
		Nodes []UINode `json:"nodes"`
	}
	_ = json.Unmarshal([]byte(after), &afterRes)
	t.Logf("ui after tap: count=%d", afterRes.Count)
	for i, n := range afterRes.Nodes {
		if i >= 25 {
			break
		}
		t.Logf("  node[%d] text=%q id=%q center=%v clickable=%v", n.I, n.Text, idEntry(n.ResourceID), n.Center, n.Clickable)
	}
	t.Log("== device_screenshot ==")
	shot := call("device_screenshot", `{"filename":"after-tap.png"}`)
	t.Log(shot)
	t.Log("== device_input HOME ==")
	t.Log(call("device_input", `{"key":"HOME"}`))
	time.Sleep(800 * time.Millisecond)
	t.Log(call("device_screenshot", `{"filename":"after-home.png"}`))

	t.Log("== device_pull_db ==")
	pkg := os.Getenv("ARTEX_REAL_PKG")
	if pkg == "" {
		pkg = "com.android.settings"
	}
	pull := call("device_pull_db", fmt.Sprintf(`{"package":%q,"kinds":["sqlite","prefs"],"max_files":6,"max_mb":16}`, pkg))
	t.Log(pull)

	t.Log("== device_release ==")
	t.Log(call("device_release", `{}`))
	if d, _ := p.Get(target); d.Lease != nil {
		t.Fatal("lease survived device_release")
	}
}

// TestZZRealMuMuBootIDDedup drives a real MuMu that adb lists over two transports
// and checks the pool keeps one record for it: on a fresh registry, and on a registry
// from before the dedup that still holds both registrations. Opt in with
// ARTEX_REAL_DEVICE=1 like TestZZRealDevice; ARTEX_REAL_MUMU_SERIALS overrides the
// two loopback serials (default 127.0.0.1:16384,127.0.0.1:5555). When adb lists only
// one of them and the other port listens, the test connects it to reproduce the
// scenario and disconnects it again when it ends.
func TestZZRealMuMuBootIDDedup(t *testing.T) {
	if os.Getenv("ARTEX_REAL_DEVICE") == "" {
		t.Skip("set ARTEX_REAL_DEVICE=1 to drive a running MuMu")
	}
	serials := []string{"127.0.0.1:16384", "127.0.0.1:5555"}
	if v := strings.TrimSpace(os.Getenv("ARTEX_REAL_MUMU_SERIALS")); v != "" {
		serials = strings.Split(v, ",")
	}
	outDir := os.Getenv("ARTEX_REAL_OUT")
	if outDir == "" {
		outDir = t.TempDir()
	}
	open := func(dir string) *Pool {
		t.Helper()
		p, err := Open(Options{
			Dir:   filepath.Join(outDir, dir),
			Proxy: func() ProxyInfo { return ProxyInfo{} },
			Log:   func(format string, args ...any) { t.Logf("[pool] "+format, args...) },
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(p.Close)
		return p
	}

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	fresh := open("dedup-fresh")
	t.Logf("adb: %+v", fresh.ADBStatus())
	listed := func() []string {
		t.Helper()
		out, err := fresh.adb(ctx, connectTimeout*2, "devices", "-l")
		if err != nil {
			t.Fatalf("adb devices: %v", err)
		}
		var serials []string
		for _, e := range parseDevicesList(out) {
			serials = append(serials, e.Serial)
		}
		return serials
	}

	// Reproduce the two transports: a candidate adb does not list is connected when
	// its port listens; what the test connected is disconnected again at the end.
	var restore []string
	for _, s := range serials {
		if slices.Contains(listed(), s) {
			continue
		}
		host, port, _ := splitSerial(s)
		conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), time.Second)
		if err != nil {
			continue // nothing listens there: not this transport
		}
		_ = conn.Close()
		out, err := fresh.adb(ctx, connectTimeout, "connect", s)
		if err != nil || !parseConnect(out) {
			t.Logf("adb connect %s: %v %s", s, err, strings.TrimSpace(out))
			continue
		}
		t.Logf("connected %s to reproduce the two-transport scenario", s)
		restore = append(restore, s)
	}
	if len(restore) > 0 {
		t.Cleanup(func() {
			dctx, dcancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer dcancel()
			for _, s := range restore {
				out, err := fresh.adb(dctx, connectTimeout, "disconnect", s)
				t.Logf("restore: adb disconnect %s: %v %s", s, err, strings.TrimSpace(out))
			}
		})
	}

	// The scenario needs at least two listed transports of one running machine.
	var dual []string
	for _, s := range serials {
		if slices.Contains(listed(), s) {
			dual = append(dual, s)
		}
	}
	if len(dual) < 2 {
		t.Skipf("adb lists %d of %v; the two-transport scenario needs both", len(dual), serials)
	}
	bootIDs := map[string]string{}
	for _, s := range dual {
		bootIDs[s] = fresh.bootID(ctx, s)
	}
	shared := bootIDs[dual[0]]
	for s, id := range bootIDs {
		if id == "" || id != shared {
			t.Skipf("boot_id of %s = %q, %v: not one machine over two transports", s, id, bootIDs)
		}
	}
	t.Logf("MuMu listed as %v, boot_id %s on every transport", dual, shared)
	// The record that stays is the MuMu instance port (transportRank); the other
	// registration is the duplicate.
	kept := dual[0]
	for _, s := range dual[1:] {
		if _, mumu := mumuInstance(s); mumu {
			kept = s
		}
	}
	var dup string
	for _, s := range dual {
		if s != kept {
			dup = s
		}
	}
	sameMachine := func(devs []Device) []Device {
		var out []Device
		for _, d := range devs {
			if d.BootID == shared {
				out = append(out, d)
			}
		}
		return out
	}

	// 1. A fresh registry records the machine once.
	res, err := fresh.Scan(ctx, true)
	if err != nil {
		t.Fatalf("fresh scan: %v", err)
	}
	t.Logf("fresh scan: added=%v changed=%v removed=%v errors=%v", res.Added, res.Changed, res.Removed, res.Errors)
	records := sameMachine(res.Devices)
	if len(records) != 1 {
		t.Fatalf("fresh scan recorded the machine %d times: %+v", len(records), records)
	}
	if d := records[0]; d.Source != SourceMuMu || !slices.Contains(dual, d.ID) {
		t.Fatalf("kept record = %+v, want a MuMu transport of %v", d, dual)
	}
	for _, s := range dual {
		if s != records[0].ID {
			if _, ok := fresh.Get(s); ok {
				t.Fatalf("the transport %s was registered next to %s", s, records[0].ID)
			}
		}
	}
	if len(res.Removed) != 0 {
		t.Fatalf("a fresh registry removed %v", res.Removed)
	}
	t.Logf("fresh registry: one record %s (name=%q boot_id=%s)", records[0].ID, records[0].Name, records[0].BootID)

	// 2. A registry from before the dedup: both registrations without a boot_id, the
	// duplicate carrying the user's note.
	const note = "legacy-mumu-note"
	legacy := open("dedup-legacy")
	now := time.Now()
	legacyRecord := func(id string) *Device {
		host, port, _ := splitSerial(id)
		return &Device{
			ID: id, Kind: KindAndroid, Serial: id, Name: defaultName(id, "", SourceMuMu, nil),
			Transport: TransportTCP, Source: SourceMuMu, State: StateOnline, Emulator: true,
			Host: host, Port: port, LastSeen: now, CreatedAt: now, UpdatedAt: now,
		}
	}
	reg := registryFile{Version: registryVersion, Settings: defaultSettings(), Devices: map[string]*Device{}}
	reg.Devices[kept] = legacyRecord(kept)
	reg.Devices[dup] = legacyRecord(dup)
	reg.Devices[dup].Note = note
	data, err := json.Marshal(reg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(legacy.RegistryPath()), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(legacy.RegistryPath(), data, 0o600); err != nil {
		t.Fatal(err)
	}
	// A restart on that file: the pool loads it as any older registry.
	legacy.mu.Lock()
	err = legacy.loadRegistry()
	legacy.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	res, err = legacy.Scan(ctx, false)
	if err != nil {
		t.Fatalf("legacy scan: %v", err)
	}
	t.Logf("legacy scan: added=%v changed=%v removed=%v errors=%v", res.Added, res.Changed, res.Removed, res.Errors)
	if !slices.Equal(res.Removed, []string{dup}) {
		t.Fatalf("legacy scan removed %v, want the duplicate %s", res.Removed, dup)
	}
	records = sameMachine(res.Devices)
	if len(records) != 1 {
		t.Fatalf("legacy scan left the machine recorded %d times: %+v", len(records), records)
	}
	if d := records[0]; d.ID != kept || d.Source != SourceMuMu || d.BootID != shared || d.Note != note {
		t.Fatalf("merged record = %+v, want %s with boot_id %s and note %q", d, kept, shared, note)
	}
	if _, ok := legacy.Get(dup); ok {
		t.Fatalf("the duplicate registration %s survived the merge", dup)
	}
	t.Logf("legacy registry: merged %s into %s, note %q kept", dup, kept, records[0].Note)
}

func shortClass(c string) string {
	if i := strings.LastIndexByte(c, '.'); i >= 0 {
		return c[i+1:]
	}
	return c
}
