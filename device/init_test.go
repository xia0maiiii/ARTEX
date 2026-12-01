package device

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/device/frida"
)

func requirePython(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not installed")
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
	if err := os.WriteFile(path, []byte("#!/bin/sh\nexec python3 -S "+flags+"\"$@\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

// Without the host frida module the handshake cannot run. Init still pushes and
// starts the server and then takes a server process as the evidence, found with
// pidof whichever name it runs under: ARTEX's own artex-frida-srv or the shared
// frida-server. (P1-4)
func TestInitFridaWithoutHostModuleTakesTheProcessAsEvidence(t *testing.T) {
	requirePython(t)
	t.Chdir(t.TempDir()) // the package dir holds a Go package named frida, which python would import
	w := newWorld()
	bin := filepath.Join(t.TempDir(), "frida-server")
	if err := os.WriteFile(bin, []byte("binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	p := w.open(t, nil)
	if _, _, _, err := p.SetSettings(Settings{FridaServerPath: bin, PythonPath: isolatedPython(t, "-E"), MuMuScan: true}); err != nil {
		t.Fatal(err)
	}
	mustScan(t, p, false)
	d, checks, err := p.Init(context.Background(), mumuSerial, []string{"frida"})
	if err != nil {
		t.Fatalf("init frida: %v", err)
	}
	status := map[string]Check{}
	for _, c := range checks {
		status[c.Name] = c
	}
	if status["frida"].Status != "ok" || !strings.Contains(status["frida"].Detail, "pid 55") || !strings.Contains(status["frida"].Detail, "未做握手验证") {
		t.Fatalf("frida = %+v, want the running process as evidence (checks %+v)", status["frida"], checks)
	}
	if status["frida:start"].Status != "ok" || status["frida:verify"].Status != "skip" {
		t.Fatalf("steps = %+v, want start ok and verify skipped without the module", checks)
	}
	if !d.Capabilities.Frida || d.FridaPort == 0 {
		t.Fatalf("capabilities = %+v port %d", d.Capabilities, d.FridaPort)
	}
	if got := w.adb.count("shell " + frida.RunningServerCmd); got != 1 {
		t.Fatalf("the plain-shell pidof ran %d times, want 1", got)
	}
	if strings.Contains(strings.Join(w.adb.calls, "\n"), "ps -A") {
		t.Fatal("the process check still greps the process listing")
	}

	// A server that exits right away is reported, not passed on the strength of
	// the start command alone.
	w.mu.Lock()
	w.fridaPids, w.startExits = "", true
	w.mu.Unlock()
	_, checks, err = p.Init(context.Background(), mumuSerial, []string{"frida"})
	if err != nil {
		t.Fatalf("init frida again: %v", err)
	}
	last := checks[len(checks)-1]
	if last.Status != "fail" || !strings.Contains(last.Detail, "did not stay running") {
		t.Fatalf("a server that did not stay running = %+v (checks %+v)", last, checks)
	}
}

// The Android 14+ install binds the store inside every zygote. A usap process
// lives only briefly and may be gone between the listing and the mount: it is
// skipped, and only a zygote that cannot be mounted aborts the run. The tail of
// the script, from the process listing on, runs on the host shell with the
// device's commands stubbed and /proc replaced by a directory.
func TestCAInstallScriptSurvivesAVanishingUSAP(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh not installed")
	}
	script := fmt.Sprintf(caInstallScript, testCertHash)
	anchor := strings.Index(script, "procs=$(")
	if anchor < 0 {
		t.Fatal("install script lost its process listing")
	}
	for _, tc := range []struct {
		name      string
		procs     string // the ps listing
		alive     string // pids whose /proc directory still exists
		failPID   string // pid whose namespace refuses the bind
		wantExit  int
		wantOut   []string
		wantBinds []string
	}{
		{
			name:  "usap vanished since the listing",
			procs: "  11 zygote64\n  12 usap64\n  13 zygote\n",
			alive: "11 13",
			wantOut: []string{
				"mounted in 2 zygote namespaces",
				"installed",
			},
			wantBinds: []string{"11 sys", "11 apex", "13 sys", "13 apex"},
		},
		{
			name:      "a usap namespace that cannot be mounted is skipped",
			procs:     "  11 zygote64\n  12 usap64\n  13 zygote\n",
			alive:     "11 12 13",
			failPID:   "12",
			wantOut:   []string{"mount failed in usap64 12", "mounted in 2 zygote namespaces", "installed"},
			wantBinds: []string{"11 sys", "11 apex", "13 sys", "13 apex"},
		},
		{
			name:      "a zygote that cannot be mounted aborts",
			procs:     "  11 zygote64\n  12 usap64\n  13 zygote\n",
			alive:     "11 12 13",
			failPID:   "13",
			wantExit:  1,
			wantOut:   []string{"mount failed in zygote 13"},
			wantBinds: []string{"11 sys", "11 apex", "12 sys", "12 apex"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			proc := filepath.Join(dir, "proc")
			log := filepath.Join(dir, "log")
			for _, pid := range strings.Fields(tc.alive) {
				if err := os.MkdirAll(filepath.Join(proc, pid), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			targets := map[string]string{
				"sysdir":  filepath.Join(dir, "sys"),
				"apexdir": filepath.Join(dir, "apex"),
				"stage":   filepath.Join(dir, "stage"),
				"src":     filepath.Join(dir, "cert"),
			}
			for _, d := range []string{targets["sysdir"], targets["apexdir"], proc} {
				if err := os.MkdirAll(d, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(targets["src"], []byte("cert"), 0o644); err != nil {
				t.Fatal(err)
			}
			// The stubs stand in for ps, nsenter and mount: a mount is logged as
			// "bind <pid> <which>" with the target reduced to sys / apex / stage.
			stubs := `
h=$H
sysdir=$SYSDIR
apexdir=$APEXDIR
stage=$STAGE
src=$SRC
ps() { printf '%s\n' "$PROCS"; }
short() { case "$1" in "$sysdir") echo sys;; "$apexdir") echo apex;; "$stage") echo stage;; *) echo "$1";; esac; }
nsenter() {
  pid=${1#*proc/}; pid=${pid%%/*}
  [ "$pid" = "$FAILPID" ] && return 1
  shift 2
  case "$1" in
    test) return 1 ;;
    /system/bin/mount) echo "bind $pid $(short "$4")" >> "$LOG"; return 0 ;;
  esac
  return 1
}
mount() {
  case "$1" in
    -t) mkdir -p "$3"; echo "$3 tmpfs" >> "$PROCDIR/mounts"; return 0 ;;
    --bind) echo "bind root $(short "$3")" >> "$LOG"; return 0 ;;
  esac
  return 1
}
`
			tail := strings.ReplaceAll(script[anchor:], "/proc/", "${PROCDIR}/")
			cmd := exec.Command(sh, "-c", stubs+tail)
			cmd.Env = append(os.Environ(),
				"PROCDIR="+proc, "LOG="+log, "PROCS="+tc.procs, "FAILPID="+tc.failPID,
				"H="+testCertHash, "SYSDIR="+targets["sysdir"], "APEXDIR="+targets["apexdir"], "STAGE="+targets["stage"], "SRC="+targets["src"])
			out, err := cmd.CombinedOutput()
			exit := 0
			if ee, ok := err.(*exec.ExitError); ok {
				exit = ee.ExitCode()
			} else if err != nil {
				t.Fatal(err)
			}
			if exit != tc.wantExit {
				t.Fatalf("exit %d, want %d:\n%s", exit, tc.wantExit, out)
			}
			for _, want := range tc.wantOut {
				if !strings.Contains(string(out), want) {
					t.Fatalf("output lacks %q:\n%s", want, out)
				}
			}
			for _, unwanted := range []string{"mount failed in zygote64", "mount failed in zygote 11"} {
				if tc.wantExit == 0 && strings.Contains(string(out), unwanted) {
					t.Fatalf("a zygote mount failed but the run went on:\n%s", out)
				}
			}
			binds, _ := os.ReadFile(log)
			if got := strings.Join(strings.Split(strings.TrimSpace(strings.ReplaceAll(string(binds), "bind ", "")), "\n"), "|"); got != strings.Join(tc.wantBinds, "|") {
				t.Fatalf("mounts = %q, want %q", binds, tc.wantBinds)
			}
		})
	}
}

// Init writes back only the steps it ran: a capability observed while it was busy
// (su_root here, written by the device's answer to the proxy step) stays. Before,
// the whole capability set was copied at the start and written over the record.
func TestInitWritesBackOnlyItsOwnSteps(t *testing.T) {
	w := newWorld()
	p := w.open(t, nil)
	mustScan(t, p, false)
	w.adb.fn = func(args []string) (string, error) {
		if len(args) > 3 && strings.HasPrefix(args[3], "settings put global http_proxy") {
			if _, ok, _ := p.storeUpdates(mumuSerial, func(d *Device) { d.Capabilities.SuRoot = true }); !ok {
				t.Fatal("MuMu vanished")
			}
		}
		return w.run(args)
	}
	d, checks, err := p.Init(context.Background(), mumuSerial, []string{"proxy"})
	if err != nil || len(checks) != 1 || checks[0].Status != "ok" {
		t.Fatalf("init proxy = %+v err=%v", checks, err)
	}
	if !d.Capabilities.Proxy || !d.Capabilities.SuRoot || d.Capabilities.SystemCA || d.Capabilities.QuicBlocked || d.Capabilities.Frida {
		t.Fatalf("capabilities after the proxy step = %+v, want proxy plus what was observed meanwhile and nothing else", d.Capabilities)
	}
	if stored, _ := p.Get(mumuSerial); stored.Capabilities != d.Capabilities {
		t.Fatalf("stored %+v, returned %+v", stored.Capabilities, d.Capabilities)
	}
}

// Init and Probe runs on one device take turns, so neither writes its answer over
// the other's; another device is never kept waiting.
func TestInitAndProbeSerializePerDevice(t *testing.T) {
	w := newWorld()
	p := w.open(t, nil)
	mustScan(t, p, false)
	lock := p.deviceLock(mumuSerial)
	lock.Lock()
	done := make(chan struct{})
	go func() {
		defer close(done)
		if _, _, err := p.Probe(context.Background(), mumuSerial); err != nil {
			t.Errorf("probe: %v", err)
		}
	}()
	select {
	case <-done:
		t.Fatal("probe ran while another run held the device")
	case <-time.After(150 * time.Millisecond):
	}
	if _, _, err := p.Probe(context.Background(), pixelSerial); err != nil {
		t.Fatalf("probe of another device waited: %v", err)
	}
	lock.Unlock()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("probe did not run once the device was free")
	}
}

// Saving the settings drops the cached answer about the host python and asks
// again, so a frida module installed while ARTEX runs is seen without a restart.
func TestSetSettingsObservesTheHostPythonAgain(t *testing.T) {
	requirePython(t)
	t.Chdir(t.TempDir()) // the package dir holds a Go package named frida, which python would import
	stub := t.TempDir()
	if err := os.MkdirAll(filepath.Join(stub, "frida"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stub, "frida", "__init__.py"), []byte("__version__ = '17.2.1'\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PYTHONPATH", t.TempDir()) // nothing importable yet
	w := newWorld()
	p := w.open(t, nil)
	if _, _, _, err := p.SetSettings(Settings{PythonPath: isolatedPython(t, ""), MuMuScan: true}); err != nil {
		t.Fatal(err)
	}
	if st := p.fridaStatusReady(context.Background()); !st.PythonAvailable || st.ModuleAvailable || !strings.Contains(st.Error, "No module named") {
		t.Fatalf("status = %+v, want the module missing", st)
	}
	t.Setenv("PYTHONPATH", stub)
	if _, _, _, err := p.SetSettings(p.Settings()); err != nil {
		t.Fatal(err)
	}
	if st := p.fridaStatusReady(context.Background()); !st.ModuleAvailable || !strings.HasPrefix(st.Error, "frida 17.2.1") {
		t.Fatalf("status = %+v, want the module seen after the save", st)
	}
}
