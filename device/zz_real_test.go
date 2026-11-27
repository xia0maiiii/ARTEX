package device

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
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

func shortClass(c string) string {
	if i := strings.LastIndexByte(c, '.'); i >= 0 {
		return c[i+1:]
	}
	return c
}
