package frida

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// liveProc is the driver's current process, nil while none runs.
func (d *driver) liveProc() *driverProc {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.proc
}

func TestDriverProtocol(t *testing.T) {
	requirePython(t)
	stub := newStub(t, map[string]any{"pids": map[string]any{"com.demo": 4242}, "server_version": "17.2.1"})
	host := &fakeHost{}
	m := testManager(t, host, nil)
	d := m.driverFor("emu-1")

	if res, err := d.call(context.Background(), opPing, nil); err != nil {
		t.Fatalf("ping: %v", err)
	} else {
		var out struct{ Frida string }
		if err := json.Unmarshal(res, &out); err != nil || out.Frida != "17.2.1" {
			t.Fatalf("ping = %s (%v), want frida 17.2.1", res, err)
		}
	}

	running, version, err := m.Probe(context.Background(), "emu-1")
	if err != nil || !running || version != "17.2.1" {
		t.Fatalf("Probe = %v %q %v, want true 17.2.1", running, version, err)
	}
	assertLines(t, stubLog(t, stub), "device:127.0.0.1:27042", "probe")

	// attach a running process
	s, err := m.Attach(context.Background(), "emu-1", "com.demo", false, "")
	if err != nil {
		t.Fatalf("Attach: %v", err)
	}
	if s.pid != 4242 || s.spawned {
		t.Fatalf("attached pid=%d spawned=%v, want 4242 false", s.pid, s.spawned)
	}
	assertLines(t, stubLog(t, stub), "device:127.0.0.1:27042", "probe", "get_process:com.demo", "attach:4242", "load:oracle")

	// call
	out, err := s.Call(context.Background(), "ping", []any{1, "a"})
	if err != nil {
		t.Fatalf("Call: %v", err)
	}
	want := `{"args":[1,"a"],"export":"ping","session":1}`
	if got, _ := json.Marshal(out); string(got) != want {
		t.Fatalf("Call = %s, want %s", got, want)
	}
	if _, err := s.Call(context.Background(), "boom", nil); err == nil || !strings.Contains(err.Error(), "IllegalStateException: denied") {
		t.Fatalf("Call boom err = %v, want the script error", err)
	}
	if info := s.Info(); info.Calls != 2 {
		t.Fatalf("Calls = %d, want 2", info.Calls)
	}
	assertLines(t, stubLog(t, stub), "device:127.0.0.1:27042", "probe", "get_process:com.demo", "attach:4242", "load:oracle", "call:ping", "call:boom")

	// messages: three at load, one late; since filters
	msgs := waitMessages(t, s, 0, 3)
	for i, msg := range msgs {
		if msg.Seq != i+1 || msg.Time.IsZero() {
			t.Fatalf("message %d = %+v, want seq %d with a time", i, msg, i+1)
		}
	}
	msgs = waitMessages(t, s, 3, 1)
	if msgs[0].Seq != 4 || msgs[0].Data.(map[string]any)["n"] != "late" {
		t.Fatalf("late message = %+v", msgs[0])
	}
	if got := s.Messages(4, 0); len(got) != 0 {
		t.Fatalf("Messages(4) = %+v, want none", got)
	}
	if got := s.Messages(2, 0); len(got) != 2 || got[0].Seq != 3 || got[1].Seq != 4 {
		t.Fatalf("Messages(2) = %+v, want seq 3,4", got)
	}
	// a page is cut at the byte budget, oldest first, and never left empty
	if got := s.Messages(2, 1); len(got) != 1 || got[0].Seq != 3 {
		t.Fatalf("Messages(2, 1) = %+v, want only seq 3", got)
	}

	// detach: exactly one python-side detach, Close is idempotent
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if m.Get("emu-1", "com.demo") != nil {
		t.Fatal("Get after Close is not nil")
	}
	assertLines(t, stubLog(t, stub), "device:127.0.0.1:27042", "probe", "get_process:com.demo", "attach:4242", "load:oracle", "call:ping", "call:boom", "detach:1")
	if _, err := s.Call(context.Background(), "ping", nil); err == nil {
		t.Fatal("Call on closed session succeeded")
	}
}

func TestAttachSpawnAndExtraScript(t *testing.T) {
	requirePython(t)
	stub := newStub(t, nil)
	m := testManager(t, &fakeHost{}, nil)
	extra := filepath.Join(t.TempDir(), "extra.js")
	if err := os.WriteFile(extra, []byte("// ARTEX_EXTRA_SCRIPT\nsend(1);\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	s, err := m.Attach(context.Background(), "emu-1", "com.demo", true, extra)
	if err != nil {
		t.Fatalf("Attach: %v", err)
	}
	if !s.spawned || s.pid != 777 {
		t.Fatalf("Info = %+v, want spawned pid 777", s.Info())
	}
	assertLines(t, stubLog(t, stub), "device:127.0.0.1:27042", "spawn:com.demo", "attach:777", "load:oracle", "load:extra", "resume:777")

	// a bundled extra script by asset name
	m.CloseAll()
	if _, err := m.Attach(context.Background(), "emu-1", "com.demo", true, "nope.js"); err == nil {
		t.Fatal("unknown extra script accepted")
	}
}

func TestManagerSessionLifecycle(t *testing.T) {
	requirePython(t)
	stub := newStub(t, map[string]any{"pids": map[string]any{"com.a": 11, "com.b": 22}})
	var dirs []string
	m := testManager(t, &fakeHost{}, func(serial, pkg string) string {
		dirs = append(dirs, serial+"/"+pkg)
		return t.TempDir()
	})
	a1, err := m.Attach(context.Background(), "d1", "com.a", false, "")
	if err != nil {
		t.Fatal(err)
	}
	a2, err := m.Attach(context.Background(), "d1", "com.a", false, "")
	if err != nil || a1 != a2 {
		t.Fatalf("Attach did not reuse the session: %v %p %p", err, a1, a2)
	}
	if _, err := m.Attach(context.Background(), "d1", "com.b", false, ""); err != nil {
		t.Fatal(err)
	}
	c, err := m.Attach(context.Background(), "d2", "com.a", false, "")
	if err != nil {
		t.Fatal(err)
	}
	logs := stubLog(t, stub)
	// one device per serial, then get_process, attach and load once per package
	if want := []string{"device:127.0.0.1:27042", "get_process:com.a", "attach:11", "load:oracle", "get_process:com.b", "attach:22", "load:oracle", "device:127.0.0.1:27042", "get_process:com.a", "attach:11", "load:oracle"}; strings.Join(logs, "|") != strings.Join(want, "|") {
		t.Fatalf("stub calls = %q", logs)
	}
	infos := m.Sessions()
	if len(infos) != 3 || infos[0].Pkg != "com.a" || infos[0].Serial != "d1" || infos[1].Pkg != "com.b" || infos[2].Serial != "d2" || infos[0].Port != 27042 {
		t.Fatalf("Sessions = %+v", infos)
	}
	if m.Get("d1", "com.a") != a1 || m.Get("d1", "zzz") != nil {
		t.Fatal("Get mismatch")
	}
	if strings.Join(dirs, " ") != "d1/com.a d1/ d1/com.b d2/com.a d2/" {
		t.Fatalf("WorkDir args = %q", dirs)
	}

	m.CloseSession("d1", "com.b")
	if m.Get("d1", "com.b") != nil || len(m.Sessions()) != 2 {
		t.Fatal("CloseSession did not release")
	}

	m.CloseDevice("d1")
	if m.Get("d1", "com.a") != nil || m.Get("d2", "com.a") == nil || len(m.Sessions()) != 1 {
		t.Fatal("CloseDevice released the wrong sessions")
	}
	m.mu.Lock()
	_, d1Alive := m.drivers["d1"]
	_, d2Alive := m.drivers["d2"]
	m.mu.Unlock()
	if d1Alive || !d2Alive {
		t.Fatalf("drivers after CloseDevice: d1=%v d2=%v", d1Alive, d2Alive)
	}
	logs = stubLog(t, stub)
	// com.b was detached explicitly; stopping the driver detaches the rest python-side.
	if tail := strings.Join(logs[len(logs)-2:], " "); tail != "detach:2 detach:1" {
		t.Fatalf("detach order = %q", logs)
	}

	// the stopped driver process is replaced transparently on the next request
	if _, err := c.Call(context.Background(), "ping", nil); err != nil {
		t.Fatalf("Call after driver restart: %v", err)
	}
	m.CloseAll()
	if len(m.Sessions()) != 0 || m.Get("d2", "com.a") != nil {
		t.Fatal("CloseAll left sessions")
	}
	if _, err := c.Call(context.Background(), "ping", nil); err == nil {
		t.Fatal("Call after CloseAll succeeded")
	}
	m.CloseAll() // idempotent
}

func TestProbeReportsUnreachableServer(t *testing.T) {
	requirePython(t)
	newStub(t, map[string]any{"probe_error": true})
	m := testManager(t, &fakeHost{}, nil)
	running, version, err := m.Probe(context.Background(), "emu-1")
	if err != nil || running || version != "" {
		t.Fatalf("Probe = %v %q %v, want false \"\" nil", running, version, err)
	}
	// Host.Forward failures are infrastructure errors.
	m.host = &fakeHost{forwardErr: errors.New("adb: device offline")}
	if _, _, err := m.Probe(context.Background(), "emu-1"); err == nil || !strings.Contains(err.Error(), "device offline") {
		t.Fatalf("Probe with a failing forward: %v", err)
	}
}

func TestDriverRecoversAfterCrash(t *testing.T) {
	requirePython(t)
	newStub(t, map[string]any{"crash_on_import": true})
	m := testManager(t, &fakeHost{}, nil)
	d := m.driverFor("emu-1")
	_, err := d.call(context.Background(), opPing, nil)
	if err == nil || !strings.Contains(err.Error(), "stub: crashing") {
		t.Fatalf("call on a crashing driver: %v, want the stderr tail", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := d.call(ctx, opPing, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled call: %v", err)
	}
	// a cancelled call must not report success from a late reply
	d.mu.Lock()
	alive := d.proc != nil
	d.mu.Unlock()
	if alive {
		t.Fatal("dead process still registered")
	}
}

// isolatedPython returns a wrapper around python3 that skips site-packages (-S), so
// the host's own frida install cannot leak into a test; with -E it also ignores
// PYTHONPATH, so it can never import frida.
func isolatedPython(t *testing.T, flags string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "python")
	if flags = strings.TrimSpace(flags); flags != "" {
		flags += " "
	}
	script := "#!/bin/sh\nexec python3 -S " + flags + "\"$@\"\n"
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestStatus(t *testing.T) {
	t.Run("missing python", func(t *testing.T) {
		m := New(&fakeHost{}, Options{Python: filepath.Join(t.TempDir(), "no-such-python")})
		py, mod, detail := m.Status()
		if py || mod || !strings.Contains(detail, "no-such-python") {
			t.Fatalf("Status = %v %v %q", py, mod, detail)
		}
	})
	t.Run("missing module", func(t *testing.T) {
		requirePython(t)
		t.Setenv("PYTHONPATH", t.TempDir())
		m := New(&fakeHost{}, Options{Python: isolatedPython(t, "-E")})
		py, mod, detail := m.Status()
		if !py || mod || !strings.Contains(detail, "frida") || !strings.Contains(detail, "No module named") {
			t.Fatalf("Status = %v %v %q", py, mod, detail)
		}
	})
	t.Run("module present", func(t *testing.T) {
		requirePython(t)
		newStub(t, nil)
		m := New(&fakeHost{}, Options{Python: isolatedPython(t, "")})
		py, mod, detail := m.Status()
		if !py || !mod || !strings.HasPrefix(detail, "frida 17.2.1") || !strings.Contains(detail, "frida-tools") {
			t.Fatalf("Status = %v %v %q", py, mod, detail)
		}
		// cached until RefreshStatus
		t.Setenv("PYTHONPATH", t.TempDir())
		if _, mod, _ := m.Status(); !mod {
			t.Fatal("Status did not use the cache")
		}
		m.RefreshStatus()
		if _, mod, _ := m.Status(); mod {
			t.Fatal("RefreshStatus did not re-check")
		}
	})
}

// within runs f and fails when it does not return in time.
func within(t *testing.T, what string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		f()
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatalf("%s blocked behind the driver", what)
	}
}

// An agent call that hangs in the target leaves the single-threaded driver busy.
// The caller's deadline still returns, nothing else waits on it — not Messages,
// not a detach — and releasing the device kills the process at once instead of
// waiting for EOF it will never read.
func TestStuckDriverDoesNotBlockMessagesOrRelease(t *testing.T) {
	requirePython(t)
	newStub(t, map[string]any{"pids": map[string]any{"com.demo": 4242}, "hang_export": "hang"})
	m := testManager(t, &fakeHost{}, nil)
	s, err := m.Attach(context.Background(), "emu-1", "com.demo", false, "")
	if err != nil {
		t.Fatal(err)
	}
	d := m.driverFor("emu-1")
	d.mu.Lock()
	proc := d.proc
	d.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	if _, err := s.Call(ctx, "hang", nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("hung call = %v, want the caller's deadline", err)
	}
	cancel()
	if !proc.isStuck() {
		t.Fatal("the driver is not marked stuck")
	}
	within(t, "Messages", func() {
		if got := s.Messages(0, 0); len(got) != 0 {
			t.Fatalf("Messages = %+v, want nothing new", got)
		}
	})
	within(t, "Close", func() {
		if err := s.Close(); err == nil || !strings.Contains(err.Error(), "busy") {
			t.Fatalf("Close on a stuck driver = %v, want the busy error", err)
		}
	})
	// The lease release path: the process is killed, not waited for.
	m.mu.Lock()
	m.sessions[sessionKey{"emu-1", "com.demo"}] = s // as if the run still held it
	m.mu.Unlock()
	within(t, "CloseDevice", func() { m.CloseDevice("emu-1") })
	select {
	case <-proc.dead:
	default:
		t.Fatal("the stuck driver process is still alive")
	}
	if proc.exitErr == nil {
		t.Fatal("a killed process must report how it ended")
	}
	if m.Get("emu-1", "com.demo") != nil {
		t.Fatal("the session survived CloseDevice")
	}
	// A fresh driver serves the next attach.
	s2, err := m.Attach(context.Background(), "emu-1", "com.demo", false, "")
	if err != nil {
		t.Fatalf("attach after the kill: %v", err)
	}
	if out, err := s2.Call(context.Background(), "ping", nil); err != nil || out == nil {
		t.Fatalf("call on the fresh driver = %v %v", out, err)
	}
}

// A call abandoned on a deadline that the driver still answers clears the mark:
// the driver is only stuck while that request is really pending.
func TestDriverRecoversFromASlowCall(t *testing.T) {
	requirePython(t)
	stub := newStub(t, map[string]any{"pids": map[string]any{"com.demo": 4242}, "slow_export": "slow"})
	m := testManager(t, &fakeHost{}, nil)
	s, err := m.Attach(context.Background(), "emu-1", "com.demo", false, "")
	if err != nil {
		t.Fatal(err)
	}
	d := m.driverFor("emu-1")
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := s.Call(ctx, "slow", nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("slow call = %v, want the caller's deadline", err)
	}
	if _, err := s.Call(context.Background(), "ping", nil); err == nil || !strings.Contains(err.Error(), "busy") {
		t.Fatalf("call right after the deadline = %v, want the busy error", err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for d.liveProc().isStuck() {
		if time.Now().After(deadline) {
			t.Fatal("the driver stayed stuck after answering the slow call")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if out, err := s.Call(context.Background(), "ping", nil); err != nil || out == nil {
		t.Fatalf("call after recovery = %v %v", out, err)
	}
	// The refused ping never reached the driver: only one ping was served.
	assertLines(t, stubLog(t, stub), "device:127.0.0.1:27042", "get_process:com.demo", "attach:4242", "load:oracle", "call:slow", "call:ping")
}
