package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/device"
)

// routeADB is a minimal scripted adb for the device routes: one rooted MuMu
// emulator and a PNG screenshot.
type routeADB struct {
	out func(args []string) ([]byte, error)
}

const (
	routeMuMu   = "127.0.0.1:16384"
	routePNGHex = "\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x04\x38\x00\x00\x09\x60\x08\x06\x00\x00\x00"
)

func (a *routeADB) Run(_ context.Context, args ...string) (string, error) {
	switch {
	case args[0] == "devices":
		return "List of devices attached\n" + routeMuMu + "\tdevice product:p model:MuMu_v12 device:d transport_id:1\n", nil
	case args[0] == "connect":
		return "", &deviceExitError{}
	case args[0] == "-s" && args[2] == "shell":
		switch args[3] {
		case "getprop":
			return "[ro.product.model]: [MuMu_v12]\n[ro.build.version.release]: [12]\n[ro.build.version.sdk]: [31]\n[ro.product.cpu.abi]: [arm64-v8a]\n[ro.kernel.qemu]: [1]\n", nil
		case "id":
			return "uid=2000(shell) gid=2000(shell)", nil
		case "su -c id":
			return "uid=0(root) gid=0(root)", nil
		case "test -x /system/bin/uiautomator && echo yes":
			return "yes", nil
		case "settings get global http_proxy":
			return ":0", nil
		case "rm -f /sdcard/route-shot.png":
			return "", nil
		}
	}
	return "", &deviceExitError{}
}

func (a *routeADB) Output(_ context.Context, args ...string) ([]byte, error) {
	if len(args) > 3 && args[2] == "exec-out" && args[3] == "screencap" {
		return []byte(routePNGHex), nil
	}
	return nil, &deviceExitError{}
}

type deviceExitError struct{}

func (*deviceExitError) Error() string { return "exit status 1" }

func openRoutePool(t *testing.T) (*device.Pool, *Server) {
	t.Helper()
	pool, err := device.Open(device.Options{
		Dir:      t.TempDir(),
		Runner:   &routeADB{},
		LookPath: func(string) (string, error) { return "", errors.New("adb not on PATH") },
		Glob:     func(string) ([]string, error) { return nil, nil },
		Log:      func(string, ...any) {},
	})
	if err != nil {
		t.Fatalf("open device pool: %v", err)
	}
	t.Cleanup(pool.Close)
	s := &Server{jwtKey: []byte("test-signing-key"), m: &Manager{devices: pool, tasks: map[string]*Task{}}}
	return pool, s
}

func TestDeviceRoutes(t *testing.T) {
	pool, s := openRoutePool(t)
	handler := s.Handler()
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	do := func(method, path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}

	if w := func() *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "/api/devices", nil)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}(); w.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated list: %d", w.Code)
	}

	var snap struct {
		ADB      device.AdbStatus `json:"adb"`
		Settings device.Settings  `json:"settings"`
		Devices  []device.Device  `json:"devices"`
	}
	w := do("GET", "/api/devices", "")
	if err := json.Unmarshal(w.Body.Bytes(), &snap); err != nil || w.Code != http.StatusOK || !snap.ADB.Available || len(snap.Devices) != 0 {
		t.Fatalf("list: %d %s err=%v", w.Code, w.Body.String(), err)
	}
	if w := do("PUT", "/api/devices/settings", `{"frida_server_path":"/nonexistent/frida-server"}`); w.Code != http.StatusBadRequest {
		t.Fatalf("bad frida path: %d %s", w.Code, w.Body.String())
	}
	w = do("PUT", "/api/devices/settings", `{"mumu_scan":false,"adb_path":""}`)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"mumu_scan":false`) {
		t.Fatalf("settings: %d %s", w.Code, w.Body.String())
	}

	w = do("POST", "/api/devices/ios", `{"host":"10.0.0.5","name":"iPhone"}`)
	var ios struct {
		Device device.Device `json:"device"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &ios); err != nil || w.Code != http.StatusOK || ios.Device.ID != "ios-10.0.0.5" || ios.Device.Kind != "ios" {
		t.Fatalf("register ios: %d %s err=%v", w.Code, w.Body.String(), err)
	}
	w = do("PATCH", "/api/devices/ios-10.0.0.5", `{"note":" Primary "}`)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"note":"Primary"`) {
		t.Fatalf("patch ios: %d %s", w.Code, w.Body.String())
	}
	w = do("PATCH", "/api/devices/ios-10.0.0.5", `{"note":""}`)
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), `"note":"Primary"`) {
		t.Fatalf("clear note: %d %s", w.Code, w.Body.String())
	}
	if w = do("GET", "/api/devices/missing", ""); w.Code != http.StatusNotFound {
		t.Fatalf("unknown device: %d", w.Code)
	}
	if w = do("POST", "/api/devices/ios", `{"host":"nope"}`); w.Code != http.StatusBadRequest {
		t.Fatalf("invalid ios host: %d", w.Code)
	}

	w = do("POST", "/api/devices/scan", `{"probe":true}`)
	var scan struct {
		Added   []string        `json:"added"`
		Devices []device.Device `json:"devices"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &scan); err != nil || w.Code != http.StatusOK || !slices.Equal(scan.Added, []string{routeMuMu}) || len(scan.Devices) != 2 {
		t.Fatalf("scan: %d %s err=%v", w.Code, w.Body.String(), err)
	}

	w = do("POST", "/api/devices/"+routeMuMu+"/probe", "")
	var probe struct {
		Device device.Device  `json:"device"`
		Checks []device.Check `json:"checks"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &probe); err != nil || w.Code != http.StatusOK || !probe.Device.Capabilities.SuRoot || !probe.Device.Capabilities.UIAutomator {
		t.Fatalf("probe: %d %s err=%v", w.Code, w.Body.String(), err)
	}
	if w = do("POST", "/api/devices/nope/probe", ""); w.Code != http.StatusNotFound {
		t.Fatalf("probe unknown: %d %s", w.Code, w.Body.String())
	}

	if w = do("POST", "/api/devices/"+routeMuMu+"/init", `{"steps":["reboot"]}`); w.Code != http.StatusBadRequest {
		t.Fatalf("init unknown step: %d %s", w.Code, w.Body.String())
	}
	w = do("POST", "/api/devices/"+routeMuMu+"/init", `{"steps":["proxy"]}`)
	var init struct {
		Steps []device.Check `json:"steps"`
	}
	// No recording proxy is configured in this server: the step reports that.
	if err := json.Unmarshal(w.Body.Bytes(), &init); err != nil || w.Code != http.StatusOK || len(init.Steps) != 1 || init.Steps[0].Status != "fail" || init.Steps[0].Name != "proxy" {
		t.Fatalf("init proxy: %d %s err=%v", w.Code, w.Body.String(), err)
	}

	if w = do("POST", "/api/devices/"+routeMuMu+"/release", ""); w.Code != http.StatusOK {
		t.Fatalf("release: %d %s", w.Code, w.Body.String())
	}

	if _, err := pool.Acquire(routeMuMu, nil, device.Holder{TaskID: "1", TaskName: "busy", Kind: device.HolderRun}); err != nil {
		t.Fatal(err)
	}
	w = do("POST", "/api/devices/"+routeMuMu+"/release", "")
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), `"lease":{`) {
		t.Fatalf("force release: %d %s", w.Code, w.Body.String())
	}

	// The page refreshes this on every click: it must not leave a file behind.
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	w = do("GET", "/api/devices/"+routeMuMu+"/screenshot", "")
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "image/png" || !strings.HasPrefix(w.Body.String(), "\x89PNG\r\n\x1a\n") || !strings.Contains(w.Body.String(), "IHDR") {
		t.Fatalf("screenshot: %d %s", w.Code, w.Body.String())
	}
	if entries, _ := os.ReadDir(tmp); len(entries) != 0 {
		t.Fatalf("the screenshot route left %v in the temp dir", entries)
	}
	if w = do("GET", "/api/devices/ios-10.0.0.5/screenshot", ""); w.Code != http.StatusConflict {
		t.Fatalf("ios screenshot: %d %s", w.Code, w.Body.String())
	}

	w = do("DELETE", "/api/devices/"+routeMuMu, "")
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"deleted":1`) {
		t.Fatalf("forget: %d %s", w.Code, w.Body.String())
	}
	if w = do("DELETE", "/api/devices/"+routeMuMu, ""); w.Code != http.StatusNotFound {
		t.Fatalf("forget twice: %d", w.Code)
	}
	if w = do("DELETE", "/api/devices/ios-10.0.0.5", ""); w.Code != http.StatusOK || len(pool.List()) != 0 {
		t.Fatalf("forget ios: %d %s", w.Code, w.Body.String())
	}
}

func TestRunBinderScopesEveryAgentRun(t *testing.T) {
	pool, s := openRoutePool(t)
	if _, err := pool.Scan(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	s.m.tasks["7"] = &Task{ID: "7", Name: "任务七"}
	for _, tc := range []struct {
		name     string
		run      agent.RunRef
		holder   string
		taskID   string
		taskName string
		intentID int64
	}{
		{"worker intent", agent.RunRef{AgentKey: "worker", TaskID: 7, IntentID: 9}, "task:7:intent:9", "7", "任务七", 9},
		{"main agent turn", agent.RunRef{AgentKey: "mainagent", TaskID: 7}, "task:7:mainagent", "7", "任务七", 0},
		{"pentest chat turn", agent.RunRef{AgentKey: "pentest", SessionID: "chat-1"}, "session:chat-1", "", "pentest 会话", 0},
		{"auto chat turn", agent.RunRef{AgentKey: "auto", SessionID: "chat-2"}, "session:chat-2", "", "auto 会话", 0},
		{"task missing from memory", agent.RunRef{AgentKey: "worker", TaskID: 8}, "task:8:worker", "8", "任务 8", 0},
	} {
		ctx, block, release := s.runBinder(context.Background(), tc.run)
		scope := device.ScopeFrom(ctx)
		if scope == nil || !strings.Contains(block, "设备池") || !strings.Contains(block, routeMuMu) || release == nil {
			t.Fatalf("%s: binder ctx/block/release incomplete: block=%q", tc.name, block)
		}
		// The run's test-account holder rides on the same ctx its tools see.
		if holder := accountHolderFrom(ctx); holder != tc.holder {
			t.Fatalf("%s: account holder = %q, want %q", tc.name, holder, tc.holder)
		}
		// The run acquires a device and keeps it for its tools, then gives it back.
		lease, err := scope.Acquire("", nil)
		if err != nil {
			t.Fatalf("%s: scope acquire: %v", tc.name, err)
		}
		held, _ := lease.Device()
		if held.ID != routeMuMu || held.Lease == nil || held.Lease.TaskID != tc.taskID || held.Lease.TaskName != tc.taskName || held.Lease.IntentID != tc.intentID || held.Lease.Kind != device.HolderRun {
			t.Fatalf("%s: lease attribution = %+v", tc.name, held.Lease)
		}
		if block = pool.PromptBlock(scope); !strings.Contains(block, "本 run 已租用 "+routeMuMu) {
			t.Fatalf("%s: block while leased = %q", tc.name, block)
		}
		release()
		if d, _ := pool.Get(routeMuMu); d.Lease != nil {
			t.Fatalf("%s: release must free the device", tc.name)
		}
	}

	// With nothing registered the binder still scopes the run but adds no block.
	_, s2 := openRoutePool(t)
	ctx2, block2, release2 := s2.runBinder(context.Background(), agent.RunRef{AgentKey: "worker", TaskID: 1, IntentID: 1})
	defer release2()
	if device.ScopeFrom(ctx2) == nil || block2 != "" {
		t.Fatalf("empty pool binder: scope=%v block=%q", device.ScopeFrom(ctx2), block2)
	}

	// A server without a pool binds no device scope and adds no block, but still
	// hands out the account holder and the release that returns test accounts.
	ctx3, block3, release3 := (&Server{}).runBinder(context.Background(), agent.RunRef{AgentKey: "worker", TaskID: 3, IntentID: 5})
	if device.ScopeFrom(ctx3) != nil || block3 != "" || release3 == nil || accountHolderFrom(ctx3) != "task:3:intent:5" {
		t.Fatalf("pool-less binder: scope=%v block=%q release=%v holder=%q", device.ScopeFrom(ctx3), block3, release3 == nil, accountHolderFrom(ctx3))
	}
	release3() // no database behind it: a no-op, not a panic
	if tools := (&Server{}).deviceTools(); tools != nil {
		t.Fatal("deviceTools without a pool must be nil")
	}
}

// Real PostgreSQL: the device tools are seeded for the agents that operate endpoints.
func TestDeviceToolsSeededForOperators(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v) — skipping", err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = pg.Close() })

	keys := []string{"device_list", "device_acquire", "device_release", "device_ui_dump", "device_tap", "device_input", "device_screenshot", "device_pull_db", "frida_session"}
	want := []string{"worker", "pentest", "auto", "mainagent"}
	saved := map[string]*db.Tool{}
	for _, k := range keys {
		if row, _ := pg.GetTool(k); row != nil {
			saved[k] = row
		}
	}
	t.Cleanup(func() {
		for k, row := range saved {
			agents, _ := json.Marshal(row.Agents)
			_ = pg.UpdateTool(k, row.Description, row.Schema, agents, row.Enabled)
		}
	})
	for _, k := range keys {
		if _, err := pg.Exec(`DELETE FROM tools WHERE key=$1`, k); err != nil {
			t.Fatal(err)
		}
	}

	wireTools(pg, nil)

	for _, k := range keys {
		row, err := pg.GetTool(k)
		if err != nil || row == nil {
			t.Fatalf("tool %s not seeded: %v", k, err)
		}
		if !row.Enabled || row.Description == "" {
			t.Fatalf("tool %s = enabled %v", k, row.Enabled)
		}
		for _, agentKey := range want {
			if !slices.Contains(row.Agents, agentKey) {
				t.Fatalf("tool %s is not bound to %s: %v", k, agentKey, row.Agents)
			}
		}
		if slices.Contains(row.Agents, "planner") || slices.Contains(row.Agents, "reporter") {
			t.Fatalf("tool %s must not reach planner/reporter: %v", k, row.Agents)
		}
	}
}
