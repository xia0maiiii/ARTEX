package frida

import (
	"bytes"
	"encoding/base64"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// emu is a scripted fake device shell for EnsureServer.
type emu struct {
	t          *testing.T
	root       bool
	running    bool
	startFails bool // the start command errors
	exits      bool // the start command succeeds but no pid appears
	pushFails  bool
	file       bytes.Buffer
	chunks     int
}

func (e *emu) shell(cmd string) (string, error) {
	su := strings.HasPrefix(cmd, "su -c '")
	if su {
		cmd = strings.ReplaceAll(strings.TrimSuffix(strings.TrimPrefix(cmd, "su -c '"), "'"), `'\''`, "'")
	} else {
		e.t.Errorf("command not run through su -c: %s", cmd)
	}
	const pidof = "pidof " + remoteServer
	switch {
	case cmd == "id":
		if !e.root {
			return "", errShell("su: not found")
		}
		return "uid=0(root) gid=0(root) context=u:r:magisk:s0\n", nil
	case cmd == pidof:
		if !e.running {
			return "", errShell("exit status 1")
		}
		return "55\n", nil
	case cmd == ": > "+remoteServer:
		e.file.Reset()
		return "", nil
	case strings.HasPrefix(cmd, "echo '") && strings.HasSuffix(cmd, "' | base64 -d >> "+remoteServer):
		e.chunks++
		if e.pushFails {
			return "", errShell("base64: write error: No space left on device")
		}
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSuffix(strings.TrimPrefix(cmd, "echo '"), "' | base64 -d >> "+remoteServer))
		if err != nil {
			e.t.Fatalf("push chunk is not base64: %v", err)
		}
		e.file.Write(raw)
		return "", nil
	case cmd == "wc -c < "+remoteServer:
		return strconv.Itoa(e.file.Len()) + "\n", nil
	case cmd == "chmod 755 "+remoteServer:
		return "", nil
	case cmd == "cd /data/local/tmp && (nohup ./frida-server >frida-server.log 2>&1 &)":
		if e.startFails {
			return "", errShell("Permission denied")
		}
		if !e.exits {
			e.running = true
		}
		return "", nil
	case cmd == "tail -n 5 "+remoteServer+".log":
		return "frida-server: unsupported Android version\n", nil
	}
	e.t.Errorf("unexpected shell command %q", cmd)
	return "", errShell("unknown command")
}

type shellErr string

func (e shellErr) Error() string { return string(e) }

func errShell(s string) error { return shellErr(s) }

func stepSummary(steps []Step) string {
	parts := make([]string, len(steps))
	for i, s := range steps {
		parts[i] = s.Name + "=" + s.Status
	}
	return strings.Join(parts, " ")
}

// makeServerBin returns a file with n pseudo-random bytes.
func makeServerBin(t *testing.T, dir string, n int) string {
	t.Helper()
	path := filepath.Join(dir, "frida-server")
	data := make([]byte, n)
	for i := range data {
		data[i] = byte(i*7 + i/251)
	}
	if err := os.WriteFile(path, data, 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func runEnsure(t *testing.T, e *emu, bin, abi string, useSu bool) ([]Step, error, *fakeHost) {
	t.Helper()
	host := &fakeHost{shell: e.shell}
	m := testManager(t, host, nil)
	m.opts.ServerBin = bin
	steps, err := m.EnsureServer(t.Context(), "emu-1", abi, useSu)
	t.Logf("steps: %s err=%v", stepSummary(steps), err)
	for _, s := range steps {
		if s.Status != "ok" && s.Status != "fail" && s.Status != "skip" {
			t.Fatalf("step %s has status %q", s.Name, s.Status)
		}
	}
	return steps, err, host
}

func TestEnsureServerPushesAndStarts(t *testing.T) {
	requirePython(t)
	t.Setenv("PYTHONPATH", t.TempDir())
	stub := newStub(t, map[string]any{"server_version": "17.2.1"})
	bin := makeServerBin(t, t.TempDir(), 400001) // three push chunks
	e := &emu{t: t, root: true}
	steps, err, host := runEnsure(t, e, bin, "arm64-v8a", true)
	if err != nil {
		t.Fatalf("EnsureServer: %v", err)
	}
	want := []Step{
		{"root", "ok", "uid=0"},
		{"binary", "ok", bin},
		{"push", "ok", "frida-server -> /data/local/tmp/frida-server"},
		{"chmod", "ok", "chmod 755 /data/local/tmp/frida-server"},
		{"start", "ok", "started (pid 55)"},
		{"verify", "ok", "frida-server 17.2.1"},
	}
	if len(steps) != len(want) {
		t.Fatalf("steps = %+v", steps)
	}
	for i := range want {
		if steps[i] != want[i] {
			t.Fatalf("step %d = %+v, want %+v", i, steps[i], want[i])
		}
	}
	local, _ := os.ReadFile(bin)
	if !bytes.Equal(local, e.file.Bytes()) || e.chunks != 3 {
		t.Fatalf("pushed %d bytes in %d chunks, want the %d-byte binary in 3", e.file.Len(), e.chunks, len(local))
	}
	if !strings.Contains(stubLog(t, stub)[0], "device:127.0.0.1:27042") || host.forwards != 1 {
		t.Fatalf("verify did not probe through the forward: %q %d", stubLog(t, stub), host.forwards)
	}
}

func TestEnsureServerAlreadyRunning(t *testing.T) {
	requirePython(t)
	newStub(t, nil)
	e := &emu{t: t, root: true, running: true}
	steps, err, _ := runEnsure(t, e, "/nowhere", "arm64-v8a", true)
	if err != nil {
		t.Fatalf("EnsureServer: %v", err)
	}
	if want := "root=ok binary=skip push=skip chmod=skip start=ok verify=ok"; stepSummary(steps) != want {
		t.Fatalf("steps = %s, want %s", stepSummary(steps), want)
	}
	if steps[4].Detail != "already running (pid 55)" || e.chunks != 0 {
		t.Fatalf("start = %+v, pushed %d chunks", steps[4], e.chunks)
	}
}

func TestEnsureServerNonRootSkips(t *testing.T) {
	e := &emu{t: t}
	steps, err, _ := runEnsure(t, e, makeServerBin(t, t.TempDir(), 10), "arm64-v8a", true)
	if err != nil {
		t.Fatalf("EnsureServer on a non-root device: %v", err)
	}
	if want := "root=skip binary=skip push=skip chmod=skip start=skip verify=skip"; stepSummary(steps) != want {
		t.Fatalf("steps = %s, want %s", stepSummary(steps), want)
	}
	if !strings.Contains(steps[0].Detail, "su: not found") || e.chunks != 0 || e.running {
		t.Fatalf("root detail = %q, pushed %d chunks, running %v", steps[0].Detail, e.chunks, e.running)
	}
}

func TestEnsureServerMissingServerBin(t *testing.T) {
	for _, bin := range []string{"", filepath.Join(t.TempDir(), "missing")} {
		e := &emu{t: t, root: true}
		steps, err, _ := runEnsure(t, e, bin, "arm64-v8a", true)
		if err == nil {
			t.Fatalf("EnsureServer with ServerBin %q: no error", bin)
		}
		if want := "root=ok binary=fail push=skip chmod=skip start=skip verify=skip"; stepSummary(steps) != want {
			t.Fatalf("steps = %s, want %s", stepSummary(steps), want)
		}
		if e.chunks != 0 {
			t.Fatal("pushed without a binary")
		}
	}
}

func TestEnsureServerPicksBinaryForAbi(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"frida-server-17.2.1-android-arm64", "frida-server-17.2.1-android-arm", "frida-server-17.2.1-android-x86_64", "notes.txt"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(name), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(dir, "frida-server-17.2.1-android-x86_64.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	for abi, want := range map[string]string{
		"arm64-v8a":   "frida-server-17.2.1-android-arm64",
		"armeabi-v7a": "frida-server-17.2.1-android-arm",
		"x86_64":      "frida-server-17.2.1-android-x86_64",
	} {
		got, err := findServerBin(dir, abi)
		if err != nil || got != filepath.Join(dir, want) {
			t.Fatalf("findServerBin(%s) = %q, %v; want %s", abi, got, err, want)
		}
	}
	for _, abi := range []string{"x86", "mips", ""} {
		if _, err := findServerBin(dir, abi); err == nil {
			t.Fatalf("findServerBin(%s) found a binary", abi)
		}
	}
	if got, err := findServerBin(filepath.Join(dir, "notes.txt"), "x86"); err != nil || got != filepath.Join(dir, "notes.txt") {
		t.Fatalf("a plain file must be used as-is: %q %v", got, err)
	}
}

func TestEnsureServerFailures(t *testing.T) {
	requirePython(t)
	t.Setenv("PYTHONPATH", t.TempDir()) // real python without the frida module: verify cannot probe
	bin := makeServerBin(t, t.TempDir(), 10)

	e := &emu{t: t, root: true, pushFails: true}
	steps, err, _ := runEnsure(t, e, bin, "arm64-v8a", true)
	if err == nil || stepSummary(steps) != "root=ok binary=ok push=fail chmod=skip start=skip verify=skip" {
		t.Fatalf("push failure: steps = %s err=%v", stepSummary(steps), err)
	}
	if !strings.Contains(steps[2].Detail, "No space left on device") {
		t.Fatalf("push detail = %q", steps[2].Detail)
	}

	for _, tc := range []struct {
		name string
		emu  *emu
		want string
	}{
		{"start command fails", &emu{t: t, root: true, startFails: true}, "Permission denied"},
		{"server exits immediately", &emu{t: t, root: true, exits: true}, "frida-server did not stay running: frida-server: unsupported Android version"},
	} {
		steps, err, _ := runEnsure(t, tc.emu, bin, "arm64-v8a", true)
		if err == nil || stepSummary(steps) != "root=ok binary=ok push=ok chmod=ok start=fail verify=skip" {
			t.Fatalf("%s: steps = %s err=%v", tc.name, stepSummary(steps), err)
		}
		if steps[4].Detail != tc.want {
			t.Fatalf("%s: start detail = %q, want %q", tc.name, steps[4].Detail, tc.want)
		}
	}

	e = &emu{t: t, root: true}
	steps, err, _ = runEnsure(t, e, bin, "arm64-v8a", true)
	if err == nil || stepSummary(steps) != "root=ok binary=ok push=ok chmod=ok start=ok verify=fail" {
		t.Fatalf("verify failure: steps = %s err=%v", stepSummary(steps), err)
	}
}
