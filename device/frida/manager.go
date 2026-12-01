// Package frida is ARTEX's bridge to frida-server on Android devices: it pushes and
// starts the server, runs a python driver that speaks JSON lines, and manages one agent
// session per (device, package) with the bundled oracle.js loaded.
package frida

import (
	"context"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed assets
var embedded embed.FS

// BuiltinAssets holds driver.py and oracle.js at its root.
var BuiltinAssets fs.FS = mustSub(embedded, "assets")

func mustSub(fsys fs.FS, dir string) fs.FS {
	sub, err := fs.Sub(fsys, dir)
	if err != nil {
		panic(err)
	}
	return sub
}

// Host abstracts the adb operations the bridge needs. Implemented by the device pool.
type Host interface {
	// Shell runs `adb -s <serial> shell <cmd>` and returns combined output (exit errors returned).
	Shell(ctx context.Context, serial, cmd string) (string, error)
	// Forward ensures `adb -s <serial> forward tcp:<local> tcp:<remotePort>` and returns the stable local port.
	Forward(ctx context.Context, serial string, remotePort int) (localPort int, err error)
}

// Pusher is an optional Host capability: a file transferred in one `adb push`.
// Without it the frida-server binary travels as base64 chunks through the shell,
// which is slow for an 80 MB binary.
type Pusher interface {
	Push(ctx context.Context, serial, localPath, remotePath string) (int64, error)
}

type Options struct {
	Python    string                          // interpreter that has the `frida` module; default "python3"
	ServerBin string                          // host path: frida-server binary, or a directory holding frida-server[-*]-android-<arch>
	Assets    fs.FS                           // overrides embedded assets (tests); root contains driver.py and oracle.js
	WorkDir   func(serial, pkg string) string // directory for extracted scripts and logs
	Log       func(format string, args ...any)
}

type Step struct {
	Name   string `json:"name"`
	Status string `json:"status"` // ok | fail | skip
	Detail string `json:"detail"`
}

type SessionInfo struct {
	Serial     string    `json:"serial"`
	Pkg        string    `json:"pkg"`
	Pid        int       `json:"pid"`
	Spawned    bool      `json:"spawned"`
	Port       int       `json:"port"`
	JavaBridge bool      `json:"java_bridge"` // the agent got the Java bridge; without it every call answers "java unavailable"
	StartedAt  time.Time `json:"started_at"`
	Calls      int       `json:"calls"`
}

type Message struct {
	Seq  int       `json:"seq"`
	Time time.Time `json:"time"`
	Data any       `json:"data"` // payload passed to send() from the agent script
}

type sessionKey struct {
	serial, pkg string
}

type status struct {
	python, module bool
	bridge         string // bridges/java.js from frida-tools: Frida 17+ agents carry no Java bridge
	detail         string
}

type Manager struct {
	host   Host
	opts   Options
	assets fs.FS

	mu       sync.Mutex
	sessions map[sessionKey]*Session
	drivers  map[string]*driver
	tempDirs []string
	status   *status // nil until the first Status call
	statusMu sync.Mutex
}

// New creates a bridge for host.
func New(host Host, opts Options) *Manager {
	if opts.Python == "" {
		opts.Python = "python3"
	}
	if opts.Assets == nil {
		opts.Assets = BuiltinAssets
	}
	return &Manager{host: host, opts: opts, assets: opts.Assets, sessions: map[sessionKey]*Session{}, drivers: map[string]*driver{}}
}

func (m *Manager) logf(format string, args ...any) {
	if m.opts.Log != nil {
		m.opts.Log(format, args...)
	}
}

// ---- status ------------------------------------------------------------------------

// Status reports whether the configured python exists and imports `frida` (cached; RefreshStatus re-checks).
func (m *Manager) Status() (pythonAvailable, moduleAvailable bool, detail string) {
	m.statusMu.Lock()
	defer m.statusMu.Unlock()
	if m.status == nil {
		m.status = m.checkStatus()
	}
	return m.status.python, m.status.module, m.status.detail
}

// RefreshStatus discards the cached status; the next Status call re-checks.
func (m *Manager) RefreshStatus() {
	m.statusMu.Lock()
	m.status = nil
	m.statusMu.Unlock()
}

func (m *Manager) checkStatus() *status {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	// Frida 17+ stopped building the Java bridge into the agent runtime. frida-tools
	// ships it as bridges/java.js; the driver prepends it to the agent.
	const script = "import frida\n" +
		"print('ARTEX_FRIDA=' + frida.__version__)\n" +
		"b = ''\n" +
		"try:\n" +
		"    import frida_tools, os\n" +
		"    p = os.path.join(os.path.dirname(frida_tools.__file__), 'bridges', 'java.js')\n" +
		"    if os.path.exists(p):\n" +
		"        b = p\n" +
		"except Exception:\n" +
		"    pass\n" +
		"print('ARTEX_BRIDGE=' + b)"
	out, err := exec.CommandContext(ctx, m.opts.Python, "-c", script).Output()
	if err == nil {
		version, bridge := "", ""
		for line := range strings.SplitSeq(string(out), "\n") {
			line = strings.TrimSpace(line)
			if v := strings.TrimPrefix(line, "ARTEX_FRIDA="); v != line {
				version = v
			}
			if v := strings.TrimPrefix(line, "ARTEX_BRIDGE="); v != line {
				bridge = v
			}
		}
		if version != "" {
			detail := "frida " + version
			if bridge == "" {
				detail += "（缺 Java bridge：pip install frida-tools）"
			}
			return &status{python: true, module: true, bridge: bridge, detail: detail}
		}
		return &status{python: true, detail: m.opts.Python + ": unexpected output: " + lastLine(string(out))}
	}
	if errors.Is(err, exec.ErrNotFound) {
		return &status{detail: m.opts.Python + ": executable file not found in $PATH"}
	}
	if ctx.Err() != nil {
		return &status{python: true, detail: m.opts.Python + ": timed out importing frida"}
	}
	if text := lastLine(string(out)); text != "" {
		// The interpreter printed something on stdout: it runs, only the import failed.
		return &status{python: true, detail: "frida module: " + text}
	}
	if exit := (&exec.ExitError{}); errors.As(err, &exit) {
		// The interpreter runs but cannot import frida; stderr says why
		// (ModuleNotFoundError, an old python rejecting the syntax, ...).
		reason := lastLine(strings.TrimSpace(string(exit.Stderr))) // the exception line
		if reason == "" {
			reason = firstLine(exit.String())
		}
		return &status{python: true, detail: m.opts.Python + " 可用，但未安装 frida 模块（pip install frida）: " + reason}
	}
	return &status{detail: m.opts.Python + ": " + err.Error()}
}

func lastLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.LastIndex(s, "\n"); i != -1 {
		s = s[i+1:]
	}
	return strings.TrimSpace(s)
}

// ---- probe -------------------------------------------------------------------------

const (
	serverPort = 27042
	pushChunk  = 192 << 10
)

// ARTEX runs frida-server from a file of its own. /data/local/tmp/frida-server belongs
// to whatever tool put it there: it is never overwritten, only started when it already
// holds a binary of the host's size. The name fits the 15 characters the kernel keeps
// of a process name, so pidof still finds the server.
const (
	OwnServerName = "artex-frida-srv"
	sharedServer  = "/data/local/tmp/frida-server"
	ownServer     = "/data/local/tmp/" + OwnServerName
	// RunningServerCmd prints the pid of every frida-server ARTEX starts or reuses
	// (the shared one and its own), and nothing when none runs.
	RunningServerCmd = "pidof frida-server " + OwnServerName
)

// startSettle is how long a freshly started server gets before its pid is checked.
var startSettle = 700 * time.Millisecond

// Probe reports whether a frida-server answers for the device (forwards 27042, asks the driver to list processes).
// version is the frida-server/core version when known. err is non-nil only for infrastructure failures;
// running=false with a nil err means "no server reachable".
func (m *Manager) Probe(ctx context.Context, serial string) (running bool, version string, err error) {
	port, err := m.forward(ctx, serial)
	if err != nil {
		return false, "", err
	}
	res, err := m.driverFor(serial).call(ctx, opProbe, map[string]any{"host": driverHost, "port": port})
	if err != nil {
		return false, "", err
	}
	var out struct {
		Running bool   `json:"running"`
		Version string `json:"version"`
		Error   string `json:"error"`
	}
	if err := json.Unmarshal(res, &out); err != nil {
		return false, "", fmt.Errorf("frida probe: %w", err)
	}
	if !out.Running {
		m.logf("frida probe[%s]: %s", serial, out.Error)
	}
	return out.Running, out.Version, nil
}

func (m *Manager) forward(ctx context.Context, serial string) (int, error) {
	port, err := m.host.Forward(ctx, serial, serverPort)
	if err != nil {
		return 0, fmt.Errorf("frida forward: %w", err)
	}
	if port <= 0 || port > 65535 {
		return 0, fmt.Errorf("frida forward: invalid local port %d", port)
	}
	return port, nil
}

// ---- ensure server -----------------------------------------------------------------

// EnsureServer pushes and starts frida-server for the device (requires root: shell commands are run through `su -c`
// when useSu). abi is the Android ABI (arm64-v8a, armeabi-v7a, x86_64, x86). Returns a per-step report.
func (m *Manager) EnsureServer(ctx context.Context, serial, abi string, useSu bool) ([]Step, error) {
	log := &stepLog{}
	add := log.add
	shell := func(cmd string) (string, error) {
		if useSu {
			cmd = "su -c " + shellQuote(cmd)
		}
		return m.host.Shell(ctx, serial, cmd)
	}

	if out, err := shell("id"); err != nil || !strings.Contains(out, "uid=0") {
		why := "root unavailable (" + strings.TrimSpace(out) + ")"
		if err != nil {
			why = "root unavailable: " + firstLine(err.Error())
		}
		add("root", "skip", why)
		log.skip([]string{"binary", "push", "chmod", "start", "verify"}, why)
		return log.steps, nil
	}
	add("root", "ok", "uid=0")

	out, err := shell(RunningServerCmd)
	pid := strings.TrimSpace(out)
	if err == nil && pid != "" {
		why := "frida-server already running (pid " + pid + ")"
		add("binary", "skip", why)
		add("push", "skip", why)
		add("chmod", "skip", why)
		add("start", "ok", "already running (pid "+pid+")")
		return m.verifyServer(ctx, serial, log)
	}

	bin, err := findServerBin(m.opts.ServerBin, abi)
	if err != nil {
		add("binary", "fail", err.Error())
		log.skip([]string{"push", "chmod", "start", "verify"}, "no frida-server binary")
		return log.steps, err
	}
	add("binary", "ok", bin)

	target, present, err := serverTarget(shell, bin)
	if err != nil {
		return log.fail("push", err)
	}
	if present {
		add("push", "skip", "设备上已有同样大小的 "+filepath.Base(target))
	} else {
		var pushErr error
		if pusher, ok := m.host.(Pusher); ok {
			_, pushErr = pusher.Push(ctx, serial, bin, target)
		} else {
			if _, err := shell(": > " + target); err != nil {
				return log.fail("push", err)
			}
			pushErr = m.pushServer(shell, bin, target)
		}
		if pushErr == nil {
			var size string
			if size, err = shell("wc -c < " + target); err == nil {
				var local int64
				if local, err = fileSize(bin); err == nil && !strconvEq(size, local) {
					err = fmt.Errorf("size mismatch on device: %s, want %d", strings.TrimSpace(size), local)
				}
			}
			pushErr = err
		}
		if pushErr != nil {
			return log.fail("push", pushErr)
		}
		add("push", "ok", filepath.Base(bin)+" -> "+target)
	}
	// The exec bit is set every time: a reused copy may have arrived without it.
	if _, err := shell("chmod 755 " + target); err != nil {
		return log.fail("chmod", err)
	}
	add("chmod", "ok", "chmod 755 "+target)
	name := filepath.Base(target)
	if _, err := shell("cd /data/local/tmp && (nohup ./" + name + " >" + name + ".log 2>&1 &)"); err != nil {
		return log.fail("start", err)
	}
	select {
	case <-time.After(startSettle):
	case <-ctx.Done():
		return log.fail("start", ctx.Err())
	}
	out, err = shell(RunningServerCmd)
	pid = strings.TrimSpace(out)
	if err != nil || pid == "" {
		detail := "frida-server did not stay running"
		if logText, _ := shell("tail -n 5 /data/local/tmp/" + name + ".log"); strings.TrimSpace(logText) != "" {
			detail += ": " + firstLine(logText)
		}
		add("start", "fail", detail)
		add("verify", "skip", "server not started")
		return log.steps, errors.New("frida start: " + detail)
	}
	add("start", "ok", "started (pid "+pid+")")
	return m.verifyServer(ctx, serial, log)
}

// serverTarget is the device path to run the host binary from: a copy of the same
// size already on the device when there is one, otherwise ARTEX's own file.
func serverTarget(shell func(string) (string, error), bin string) (path string, present bool, err error) {
	local, err := fileSize(bin)
	if err != nil {
		return "", false, err
	}
	for _, candidate := range []string{sharedServer, ownServer} {
		if size, cerr := shell("wc -c < " + candidate); cerr == nil && strconvEq(size, local) {
			return candidate, true, nil
		}
	}
	return ownServer, false, nil
}

// stepLog collects the EnsureServer report.
type stepLog struct {
	steps []Step
}

func (l *stepLog) add(name, status, detail string) {
	l.steps = append(l.steps, Step{Name: name, Status: status, Detail: detail})
}

func (l *stepLog) skip(names []string, why string) {
	for _, n := range names {
		l.add(n, "skip", why)
	}
}

// fail records a failed step followed by the skipped remainder of the run.
var afterStep = map[string][]string{
	"push":  {"chmod", "start", "verify"},
	"chmod": {"start", "verify"},
	"start": {"verify"},
}

func (l *stepLog) fail(name string, err error) ([]Step, error) {
	l.add(name, "fail", firstLine(err.Error()))
	l.skip(afterStep[name], "not attempted")
	return l.steps, err
}

func (m *Manager) verifyServer(ctx context.Context, serial string, log *stepLog) ([]Step, error) {
	add := log.add
	running, version, err := m.Probe(ctx, serial)
	switch {
	case err != nil:
		add("verify", "fail", err.Error())
		return log.steps, fmt.Errorf("frida verify: %w", err)
	case !running:
		add("verify", "fail", "frida-server not reachable on port 27042")
		return log.steps, errors.New("frida verify: server not reachable")
	}
	detail := "frida-server answering"
	if version != "" {
		detail = "frida-server " + version
	}
	add("verify", "ok", detail)
	return log.steps, nil
}

// pushServer streams the binary through shell commands for a Host without Push:
// base64 chunks appended to the remote file.
func (m *Manager) pushServer(shell func(string) (string, error), bin, remote string) error {
	f, err := os.Open(bin)
	if err != nil {
		return err
	}
	defer f.Close()
	buf := make([]byte, pushChunk)
	for offset := int64(0); ; {
		n, rerr := io.ReadFull(f, buf)
		if n > 0 {
			cmd := "echo '" + base64.StdEncoding.EncodeToString(buf[:n]) + "' | base64 -d >> " + remote
			if _, err := shell(cmd); err != nil {
				return fmt.Errorf("offset %d: %w", offset, err)
			}
			offset += int64(n)
		}
		if rerr == io.EOF || rerr == io.ErrUnexpectedEOF {
			return nil
		}
		if rerr != nil {
			return rerr
		}
	}
}

func fileSize(path string) (int64, error) {
	info, err := os.Stat(path)
	if err != nil {
		return 0, err
	}
	return info.Size(), nil
}

func strconvEq(wc string, want int64) bool {
	got, err := strconv.ParseInt(strings.TrimSpace(wc), 10, 64)
	return err == nil && got == want
}

// findServerBin resolves the host binary for the Android ABI.
func findServerBin(serverBin, abi string) (string, error) {
	if serverBin == "" {
		return "", errors.New("frida_server_path is not configured")
	}
	info, err := os.Stat(serverBin)
	if err != nil {
		return "", err
	}
	if !info.IsDir() {
		return serverBin, nil
	}
	arch := map[string]string{"arm64-v8a": "arm64", "armeabi-v7a": "arm", "x86_64": "x86_64", "x86": "x86"}[abi]
	if arch == "" {
		return "", fmt.Errorf("unsupported Android ABI %q", abi)
	}
	entries, err := os.ReadDir(serverBin)
	if err != nil {
		return "", err
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	for _, name := range names {
		tokens := strings.FieldsFunc(name, func(r rune) bool {
			return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_')
		})
		if !strings.HasPrefix(name, "frida-server") {
			continue
		}
		for i := 0; i+1 < len(tokens); i++ {
			if tokens[i] == "android" && tokens[i+1] == arch {
				return filepath.Join(serverBin, name), nil
			}
		}
	}
	return "", fmt.Errorf("no frida-server for android-%s in %s", arch, serverBin)
}

// ---- files and drivers ---------------------------------------------------------------

func (m *Manager) driverFor(serial string) *driver {
	m.mu.Lock()
	defer m.mu.Unlock()
	d := m.drivers[serial]
	if d == nil {
		d = &driver{m: m, serial: serial}
		m.drivers[serial] = d
	}
	return d
}

func (m *Manager) dropDriver(serial string) *driver {
	m.mu.Lock()
	defer m.mu.Unlock()
	d := m.drivers[serial]
	delete(m.drivers, serial)
	return d
}

// workDir returns a per-(device, package) directory, created on demand.
func (m *Manager) workDir(serial, pkg string) (string, error) {
	if m.opts.WorkDir != nil {
		dir := filepath.Clean(m.opts.WorkDir(serial, pkg))
		if !filepath.IsAbs(dir) {
			return "", errors.New("frida: Options.WorkDir must return an absolute path")
		}
		return dir, os.MkdirAll(dir, 0o755)
	}
	dir, err := os.MkdirTemp("", "artex-frida-*")
	if err != nil {
		return "", err
	}
	m.mu.Lock()
	m.tempDirs = append(m.tempDirs, dir)
	m.mu.Unlock()
	return dir, nil
}

func writeAsset(assets fs.FS, name, dst string) (string, error) {
	src, err := fs.ReadFile(assets, name)
	if err != nil {
		return "", fmt.Errorf("frida asset %s: %w", name, err)
	}
	return dst, os.WriteFile(dst, src, 0o644)
}

// driverFile extracts driver.py into the device directory (pkg "" is the device root).
func (m *Manager) driverFile(serial string) (string, error) {
	dir, err := m.workDir(serial, "")
	if err != nil {
		return "", err
	}
	return writeAsset(m.assets, "driver.py", filepath.Join(dir, "driver.py"))
}

// ---- sessions ----------------------------------------------------------------------

// Attach attaches to the package's running process (or spawns it when spawn) with the bundled `oracle.js` loaded,
// plus an optional extra script (bundled asset name or absolute host path). Existing sessions are reused.
func (m *Manager) Attach(ctx context.Context, serial, pkg string, spawn bool, extraScript string) (*Session, error) {
	if pkg == "" {
		return nil, errors.New("frida: package name is empty")
	}
	if s := m.Get(serial, pkg); s != nil {
		return s, nil
	}
	port, err := m.forward(ctx, serial)
	if err != nil {
		return nil, err
	}
	dir, err := m.workDir(serial, pkg)
	if err != nil {
		return nil, err
	}
	oracle, err := writeAsset(m.assets, "oracle.js", filepath.Join(dir, "oracle.js"))
	if err != nil {
		return nil, err
	}
	fields := map[string]any{"host": driverHost, "port": port, "pkg": pkg, "spawn": spawn, "script_path": oracle}
	if bridge := m.bridgePath(); bridge != "" {
		fields["bridge_path"] = bridge
	}
	if extraScript != "" {
		path, err := m.extraScriptPath(extraScript, dir)
		if err != nil {
			return nil, err
		}
		fields["extra_script_path"] = path
	}
	res, err := m.driverFor(serial).call(ctx, opAttach, fields)
	if err != nil {
		return nil, err
	}
	var out struct {
		Session    int  `json:"session"`
		Pid        int  `json:"pid"`
		Spawned    bool `json:"spawned"`
		JavaBridge bool `json:"java_bridge"`
	}
	if err := json.Unmarshal(res, &out); err != nil || out.Session == 0 {
		return nil, fmt.Errorf("frida attach %s: malformed driver reply", pkg)
	}
	s := &Session{m: m, serial: serial, pkg: pkg, id: out.Session, pid: out.Pid, spawned: out.Spawned, port: port, javaBridge: out.JavaBridge, startedAt: time.Now()}

	m.mu.Lock()
	other, exists := m.sessions[sessionKey{serial, pkg}]
	if !exists || other.isClosed() {
		m.sessions[sessionKey{serial, pkg}] = s
		exists = false
	}
	m.mu.Unlock()
	if exists {
		// A concurrent Attach won the race: keep one session per package.
		s.abandon()
		return other, nil
	}
	return s, nil
}

// bridgePath is the frida-tools Java bridge the driver prepends to the agent; ""
// when the host has no frida-tools, in which case Java calls cannot work.
func (m *Manager) bridgePath() string {
	m.Status() // makes sure the host was observed
	m.statusMu.Lock()
	defer m.statusMu.Unlock()
	if m.status == nil {
		return ""
	}
	return m.status.bridge
}

// extraScriptPath resolves a bundled asset name or an absolute host path.
func (m *Manager) extraScriptPath(name, dir string) (string, error) {
	if filepath.IsAbs(name) {
		info, err := os.Stat(name)
		if err != nil {
			return "", fmt.Errorf("frida extra script: %w", err)
		}
		if !info.Mode().IsRegular() {
			return "", fmt.Errorf("frida extra script %s: not a regular file", name)
		}
		return name, nil
	}
	path, err := writeAsset(m.assets, name, filepath.Join(dir, filepath.Base(name)))
	if err != nil {
		return "", fmt.Errorf("frida extra script %q: %w", name, err)
	}
	return path, nil
}

// Get returns the live session for the package, or nil.
func (m *Manager) Get(serial, pkg string) *Session {
	m.mu.Lock()
	s := m.sessions[sessionKey{serial, pkg}]
	m.mu.Unlock()
	if s == nil || s.isClosed() {
		return nil
	}
	return s
}

// Sessions lists the live sessions ordered by serial then package.
func (m *Manager) Sessions() []SessionInfo {
	m.mu.Lock()
	keys := make([]sessionKey, 0, len(m.sessions))
	byKey := map[sessionKey]*Session{}
	for k, s := range m.sessions {
		keys = append(keys, k)
		byKey[k] = s
	}
	m.mu.Unlock()
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].serial != keys[j].serial {
			return keys[i].serial < keys[j].serial
		}
		return keys[i].pkg < keys[j].pkg
	})
	infos := make([]SessionInfo, 0, len(keys))
	for _, k := range keys {
		if s := byKey[k]; !s.isClosed() {
			infos = append(infos, s.Info())
		}
	}
	return infos
}

// CloseSession detaches the package's session.
func (m *Manager) CloseSession(serial, pkg string) {
	if s := m.Get(serial, pkg); s != nil {
		_ = s.Close()
	}
}

// CloseDevice releases every session of a device (lease release) and stops its
// driver. The driver goes first: on EOF it detaches every session itself, and one
// stuck in an agent call is killed at once instead of holding up the close chain,
// so the device is always given back.
func (m *Manager) CloseDevice(serial string) {
	m.mu.Lock()
	var sessions []*Session
	for k, s := range m.sessions {
		if k.serial == serial {
			sessions = append(sessions, s)
			delete(m.sessions, k)
		}
	}
	m.mu.Unlock()
	for _, s := range sessions {
		s.abandon()
	}
	if d := m.dropDriver(serial); d != nil {
		d.stop()
	}
}

// CloseAll releases every session, stops every driver and removes temporary files.
func (m *Manager) CloseAll() {
	m.mu.Lock()
	sessions := make([]*Session, 0, len(m.sessions))
	for _, s := range m.sessions {
		sessions = append(sessions, s)
	}
	m.sessions = map[sessionKey]*Session{}
	drivers := m.drivers
	m.drivers = map[string]*driver{}
	dirs := m.tempDirs
	m.tempDirs = nil
	m.mu.Unlock()
	for _, s := range sessions {
		s.abandon()
	}
	for _, d := range drivers {
		d.stop()
	}
	for _, dir := range dirs {
		_ = os.RemoveAll(dir)
	}
}

// ---- helpers -------------------------------------------------------------------------

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func firstLine(s string) string {
	if i := strings.IndexAny(s, "\r\n"); i != -1 {
		s = s[:i]
	}
	return strings.TrimSpace(s)
}
