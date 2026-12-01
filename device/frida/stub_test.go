package frida

// Stub of the PyPI `frida` module plus the protocol tests that drive driver.py with it
// through PYTHONPATH. Nothing here touches a device or the network.

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const stubFrida = `"""Test stub of the frida module: scripted, no device, no network.

Behaviour is read from config.json next to this file and every call is appended to calls.log.
"""
import json
import os
import sys
import threading
import time

_here = os.path.dirname(os.path.abspath(__file__))
__version__ = "17.2.1"
_log_lock = threading.Lock()


def _cfg(name, default=None):
    try:
        with open(os.path.join(_here, "config.json")) as f:
            return json.load(f).get(name, default)
    except Exception:
        return default


def _log(line):
    with _log_lock:
        with open(os.path.join(_here, "calls.log"), "a") as f:
            f.write(line + "\n")


class _Exports(object):
    """Like frida's _ScriptExports: reached through attributes, not subscriptable."""

    def __init__(self, script):
        self._script = script

    def __getattr__(self, name):
        if name.startswith("_"):
            raise AttributeError(name)
        return lambda *a: self._script._call(name, a)


class Script(object):
    def __init__(self, session, src):
        self.session = session
        self.src = src
        self._cb = None
        self.exports_sync = _Exports(self)

    def on(self, signal, cb):
        if signal == "message":
            self._cb = cb

    def emit(self, payload):
        if self._cb:
            self._cb({"type": "send", "payload": payload}, None)

    def load(self):
        tag = "extra" if "ARTEX_EXTRA_SCRIPT" in self.src else "oracle"
        # Frida 17+ agents only have a Java global when the host prepended the
        # bridge bundle, which declares "bridge".
        if self.src.startswith("var bridge="):
            tag += "+bridge"
        _log("load:%s" % tag)
        if not tag.startswith("oracle"):
            return
        for i in range(3):
            self.emit({"n": i})

        def late():
            time.sleep(0.3)
            self.emit({"n": "late"})

        threading.Thread(target=late, daemon=True).start()

    def _call(self, name, args):
        _log("call:%s" % name)
        if name == "boom":
            raise Exception("Error: java.lang.IllegalStateException: denied\n    at com.demo.Pay.check(Pay.java:12)")
        # An agent call that hangs in the target, and one that is merely slow.
        if name == _cfg("hang_export"):
            threading.Event().wait()
        if name == _cfg("slow_export"):
            time.sleep(0.4)
        return {"export": name, "args": list(args), "session": self.session.id}


class Session(object):
    def __init__(self, sid, pid):
        self.id = sid
        self.pid = pid

    def create_script(self, src):
        return Script(self, src)

    def detach(self):
        _log("detach:%d" % self.id)

    def on(self, signal, cb):
        pass


class DeviceManager(object):
    def add_remote_device(self, address):
        _log("device:%s" % address)
        return Device(address)


class Process(object):
    def __init__(self, pid, name):
        self.pid = pid
        self.name = name


class Device(object):
    def __init__(self, address):
        self.address = address
        self.version = _cfg("server_version", "")

    def enumerate_processes(self):
        _log("probe")
        if _cfg("probe_error"):
            raise Exception("unable to connect to remote frida-server")
        return [{"pid": 1, "name": "init"}, {"pid": 2, "name": "zygote"}]

    def get_process(self, pkg):
        _log("get_process:%s" % pkg)
        pids = _cfg("pids", {})
        if pkg not in pids:
            raise Exception("unable to find process with name '%s'" % pkg)
        return Process(pids[pkg], pkg)

    def resume(self, pid):
        _log("resume:%s" % pid)

    def spawn(self, program):
        _log("spawn:%s" % program[0] if isinstance(program, list) else "spawn:%s" % program)
        return _cfg("spawn_pid", 777)

    def attach(self, target):
        _log("attach:%s" % target)
        _next_id[0] += 1
        return Session(_next_id[0], target)


_next_id = [0]


def get_device_manager():
    return DeviceManager()


if _cfg("crash_on_import"):
    sys.stderr.write("stub: crashing on import\n")
    os._exit(3)
`

// newStub writes the stub module into a fresh temp dir (for PYTHONPATH) and returns the dir.
func newStub(t *testing.T, cfg map[string]any) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "frida"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "frida", "__init__.py"), []byte(stubFrida), 0o644); err != nil {
		t.Fatal(err)
	}
	if cfg == nil {
		cfg = map[string]any{}
	}
	data, _ := json.Marshal(cfg)
	if err := os.WriteFile(filepath.Join(dir, "frida", "config.json"), data, 0o644); err != nil {
		t.Fatal(err)
	}
	// A frida-tools package without bridges/java.js: a real install on the host
	// cannot leak a Java bridge into the test unless the test adds one.
	if err := os.MkdirAll(filepath.Join(dir, "frida_tools"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "frida_tools", "__init__.py"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PYTHONPATH", dir)
	return dir
}

// stubLog returns the calls the stub recorded, in order.
func stubLog(t *testing.T, stubDir string) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(stubDir, "frida", "calls.log"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimRight(string(data), "\n"), "\n")
}

type fakeHost struct {
	mu         sync.Mutex
	shell      func(cmd string) (string, error) // nil: empty output, success
	commands   []string
	port       int   // 0: 27042
	forwardErr error // returned by Forward when set
	forwards   int
}

func (h *fakeHost) Shell(_ context.Context, _ string, cmd string) (string, error) {
	h.mu.Lock()
	h.commands = append(h.commands, cmd)
	fn := h.shell
	h.mu.Unlock()
	if fn == nil {
		return "", nil
	}
	return fn(cmd)
}

func (h *fakeHost) Forward(_ context.Context, _ string, _ int) (int, error) {
	h.mu.Lock()
	h.forwards++
	h.mu.Unlock()
	if h.forwardErr != nil {
		return 0, h.forwardErr
	}
	if h.port == 0 {
		return 27042, nil
	}
	return h.port, nil
}

func testManager(t *testing.T, host Host, workDir func(string, string) string) *Manager {
	t.Helper()
	old := startSettle
	startSettle = 80 * time.Millisecond
	t.Cleanup(func() { startSettle = old })
	m := New(host, Options{WorkDir: workDir, Log: t.Logf})
	t.Cleanup(m.CloseAll)
	return m
}

func requirePython(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not installed")
	}
}

func assertLines(t *testing.T, got []string, want ...string) {
	t.Helper()
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("stub calls\n got: %q\nwant: %q", got, want)
	}
}

// waitMessages polls until at least want messages newer than since arrived.
func waitMessages(t *testing.T, s *Session, since, want int) []Message {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		msgs := s.Messages(since, 0)
		if len(msgs) >= want {
			return msgs
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %d messages after seq %d, got %d", want, since, len(msgs))
		}
		time.Sleep(20 * time.Millisecond)
	}
}
