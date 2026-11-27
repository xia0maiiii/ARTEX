package device

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	actool "github.com/Autumn-27/norma/tool"
)

// TestZZRealFrida drives frida_session against a running frida-server. Opt in with
// ARTEX_REAL_DEVICE=1 and ARTEX_REAL_FRIDA=<package>; with several devices attached,
// ARTEX_REAL_SERIAL=<serial> picks the one to drive.
func TestZZRealFrida(t *testing.T) {
	if os.Getenv("ARTEX_REAL_DEVICE") == "" {
		t.Skip("set ARTEX_REAL_DEVICE=1 to drive an attached device")
	}
	pkg := os.Getenv("ARTEX_REAL_FRIDA")
	if pkg == "" {
		t.Skip("set ARTEX_REAL_FRIDA=<package>")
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
	if _, err := p.Scan(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	// With several devices attached, only the one named by ARTEX_REAL_SERIAL is used.
	want := os.Getenv("ARTEX_REAL_SERIAL")
	var dev Device
	for _, d := range p.List() {
		if d.Kind == KindAndroid && d.State == StateOnline && (want == "" || d.Serial == want) {
			dev = d
			break
		}
	}
	if dev.ID == "" {
		t.Fatal("no online android device")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	scope := p.NewScope(Holder{TaskID: "real", TaskName: "real-frida-check", Kind: HolderRun})
	ctx = WithScope(ctx, scope)
	defer scope.Close()

	tool := toolByName(t, p, "frida_session")
	// step runs one frida_session call and returns the parsed "result" plus the error flag.
	step := func(action string, fields map[string]any) (result any, isErr bool) {
		t.Helper()
		in := map[string]any{"action": action, "serial": dev.ID, "package": pkg}
		for k, v := range fields {
			in[k] = v
		}
		raw, _ := json.Marshal(in)
		res, err := tool.Call(ctx, raw, &actool.ToolContext{WorkingDir: outDir})
		if err != nil {
			t.Fatalf("%s: %v", action, err)
		}
		text := strings.ReplaceAll(res.Flatten(), "\n", " ")
		t.Logf("%s %s =>%s %s", action, string(raw), map[bool]string{true: " [TOOL ERROR]", false: ""}[res.IsError], clipText(text, 1600))
		var out struct {
			Result any `json:"result"`
		}
		_ = json.Unmarshal([]byte(strings.TrimSpace(text)), &out)
		return out.Result, res.IsError
	}
	call := func(export string, args ...any) (any, bool) {
		return step("call", map[string]any{"export": export, "args": args})
	}

	step("attach", map[string]any{"spawn": true})
	time.Sleep(2500 * time.Millisecond)
	call("ping")
	call("activities")
	call("classLoaders", 10)
	call("findLoader", "android.app.Activity")
	call("findLoader", pkg+".Nonexistent")
	call("resolve", "android.app.Activity", "boot")
	call("resolve", "p000.android.app.Activity", "")
	call("resolve", pkg+".Settings$DashboardActivity", "app")
	call("call", "java.lang.System", "getProperty", []any{"os.arch"}, nil)
	call("call", "java.lang.System", "getProperty", []any{"ro.build.version.sdk"}, nil)
	call("call", "android.os.SystemClock", "uptimeMillis", []any{}, nil)
	call("call", "android.os.SystemClock", "uptimeMillis", []any{}, map[string]any{"main": true})
	call("call", "android.app.ActivityThread", "currentPackageName", []any{}, nil)
	call("call", "android.os.Build$VERSION", "SDK_INT", nil, nil) // a field, not a method
	call("call", "java.lang.System", "nope", []any{}, nil)        // missing method
	call("service", "notification")
	call("service", "layout_inflater")
	bundle, _ := call("newInstance", "android.os.Bundle", []any{}, nil)
	handle := any(nil)
	if m, ok := bundle.(map[string]any); ok {
		handle = m["handle"]
	}
	call("sniff", "sku|offer|price|package|settings")
	call("call", "android.os.Bundle", "putString", []any{"sku", "tier.promo.1month_trial"}, map[string]any{"instance": handle})
	call("call", "android.os.Bundle", "getString", []any{"sku"}, map[string]any{"instance": handle})
	call("call", "android.os.Bundle", "putInt", []any{"offer_id", 7}, map[string]any{"instance": handle})
	time.Sleep(300 * time.Millisecond)
	if keys := sniffedKeys(call); !slices.Contains(keys, "sku") {
		t.Fatalf("Bundle access made through the agent was not sniffed: %v", keys)
	}
	// App-originated read: Settings handles its own launch extras, keys the agent
	// never touches, through Bundle.
	if out, err := p.Shell(ctx, dev.Serial, "am start -n "+pkg+"/.Settings --es :settings:show_fragment "+pkg+".DisplaySettings --es :settings:show_fragment_title t"); err != nil {
		t.Fatalf("am start: %v %s", err, out)
	}
	time.Sleep(1500 * time.Millisecond)
	keys := sniffedKeys(call)
	if !slices.ContainsFunc(keys, func(k string) bool { return strings.HasPrefix(k, ":settings:") }) {
		t.Fatalf("app-originated Bundle access was not sniffed: %v", keys)
	}
	step("messages", map[string]any{"since": 0})
	call("sniffOff")
	step("detach", nil)
}

// sniffedKeys drains sniffed() page by page and returns the key of every record.
func sniffedKeys(call func(export string, args ...any) (any, bool)) []string {
	keys := []string{}
	since := 0
	for page := 0; page < 100; page++ {
		result, _ := call("sniffed", since)
		records, _ := result.([]any)
		if len(records) == 0 {
			break
		}
		for _, rec := range records {
			m, _ := rec.(map[string]any)
			if key, _ := m["key"].(string); key != "" {
				keys = append(keys, key)
			}
			if t, ok := m["t"].(float64); ok {
				since = int(t)
			}
		}
	}
	return keys
}
