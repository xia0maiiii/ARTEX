package frida

import (
	"bytes"
	"context"
	"errors"
	"os"
	"testing"
)

// pushHost is a Host that can transfer a file in one `adb push`.
type pushHost struct {
	fakeHost
	e      *emu
	pushes []string
	err    error
}

func (h *pushHost) Push(_ context.Context, serial, local, remote string) (int64, error) {
	h.pushes = append(h.pushes, serial+" "+local+" "+remote)
	if h.err != nil {
		return 0, h.err
	}
	data, err := os.ReadFile(local)
	if err != nil {
		return 0, err
	}
	h.e.file.Write(data)
	return int64(len(data)), nil
}

func TestEnsureServerUsesHostPushWhenAvailable(t *testing.T) {
	requirePython(t)
	newStub(t, nil)
	bin := makeServerBin(t, t.TempDir(), 400001)
	e := &emu{t: t, root: true}
	host := &pushHost{fakeHost: fakeHost{shell: e.shell}, e: e}
	m := testManager(t, host, nil)
	m.opts.ServerBin = bin
	steps, err := m.EnsureServer(t.Context(), "emu-1", "arm64-v8a", true)
	if err != nil {
		t.Fatalf("EnsureServer: %v", err)
	}
	if want := "root=ok binary=ok push=ok chmod=ok start=ok verify=ok"; stepSummary(steps) != want {
		t.Fatalf("steps = %s, want %s", stepSummary(steps), want)
	}
	if e.chunks != 0 || len(host.pushes) != 1 || host.pushes[0] != "emu-1 "+bin+" "+remoteServer {
		t.Fatalf("pushes = %v chunks = %d, want one adb push and no shell chunks", host.pushes, e.chunks)
	}
	local, _ := os.ReadFile(bin)
	if !bytes.Equal(local, e.file.Bytes()) {
		t.Fatalf("pushed %d bytes, want %d", e.file.Len(), len(local))
	}
	if host.fakeHost.forwards != 1 {
		t.Fatalf("verify probed through %d forwards, want 1", host.fakeHost.forwards)
	}

	// A failed push stops before anything is started.
	e2 := &emu{t: t, root: true}
	host2 := &pushHost{fakeHost: fakeHost{shell: e2.shell}, e: e2, err: errors.New("adb: no space left on device")}
	m2 := testManager(t, host2, nil)
	m2.opts.ServerBin = bin
	steps, err = m2.EnsureServer(t.Context(), "emu-1", "arm64-v8a", true)
	if err == nil {
		t.Fatal("a failed push must fail EnsureServer")
	}
	if want := "root=ok binary=ok push=fail chmod=skip start=skip verify=skip"; stepSummary(steps) != want {
		t.Fatalf("failed push steps = %s, want %s", stepSummary(steps), want)
	}
	if e2.running || e2.file.Len() != 0 {
		t.Fatalf("a failed push left running=%v bytes=%d", e2.running, e2.file.Len())
	}
}
