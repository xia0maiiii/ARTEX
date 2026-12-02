package device

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/device/frida"
)

// pythonStatusCache remembers, per interpreter path, whether it provides the frida
// module. SetSettings drops the entry of the current interpreter so a module
// installed at runtime is seen without a restart.
var pythonStatusCache sync.Map

// Options configures Open.
type Options struct {
	Dir          string                                 // data directory; the registry lives at <Dir>/devices/registry.json
	ADBPath      string                                 // explicit adb binary (flag or env); "" = saved setting, PATH, then MuMu's bundled adb
	Runner       Runner                                 // adb executor; nil shells out to the resolved binary
	LookPath     func(string) (string, error)           // nil = exec.LookPath
	Glob         func(pattern string) ([]string, error) // nil = filepath.Glob
	Proxy        func() ProxyInfo                       // live recording-proxy facts; nil = no proxy
	Log          func(format string, args ...any)
	Now          func() time.Time
	RescanOnOpen bool // scan once after Open: devices registered before a restart start offline
}

// Snapshot is the complete host view behind GET /api/devices.
type Snapshot struct {
	ADB      AdbStatus   `json:"adb"`
	Proxy    ProxyInfo   `json:"proxy"`
	Settings Settings    `json:"settings"`
	Frida    FridaStatus `json:"frida"`
	Devices  []Device    `json:"devices"`
}

// Pool owns the device registry, the adb runner, the Frida bridge and the leases.
type Pool struct {
	opts  Options
	path  string
	frida *frida.Manager

	mu       sync.RWMutex // guards reg, adbPath, adbErr, runner, scanning, opLocks
	reg      registryFile
	adbPath  string
	adbErr   string
	runner   Runner
	scanning bool
	opLocks  map[string]*sync.Mutex // per-device Init/Probe serialization, keyed by device id

	fwdMu    sync.Mutex
	forwards map[string]int // "<serial>|<remote>" -> host port

	statusMu    sync.Mutex
	fridaStatus FridaStatus   // last observed host python / frida module status
	fridaDone   chan struct{} // closed once fridaStatus was observed for the current bridge

	stop chan struct{}
	once sync.Once
}

// Open loads the registry under opts.Dir and resolves adb. A missing or unusable adb
// is not an error: the pool still serves registered iOS devices and reports the
// problem through AdbStatus.
func Open(opts Options) (*Pool, error) {
	if strings.TrimSpace(opts.Dir) == "" {
		return nil, errors.New("设备池需要数据目录")
	}
	p := &Pool{
		opts:     opts,
		path:     filepath.Join(opts.Dir, "devices", "registry.json"),
		forwards: map[string]int{},
		opLocks:  map[string]*sync.Mutex{},
		stop:     make(chan struct{}),
	}
	if err := p.loadRegistry(); err != nil {
		return nil, err
	}
	p.resolveADBLocked()
	p.runner = opts.Runner
	if p.runner == nil {
		p.runner = execRunner{bin: p.adbPath}
	}
	p.rebuildFrida()
	go p.sweep()
	if opts.RescanOnOpen && p.ADBStatus().Available && hasAndroidDevices(p.reg.Devices) {
		go func() {
			if _, err := p.Scan(context.Background(), false); err != nil {
				p.logf("启动时扫描设备失败: %v", err)
			}
		}()
	}
	return p, nil
}

// hasAndroidDevices reports whether the registry holds any adb device.
func hasAndroidDevices(devices map[string]*Device) bool {
	for _, d := range devices {
		if d.Kind == KindAndroid {
			return true
		}
	}
	return false
}

// Close releases every lease and Frida session and stops the background sweeper.
func (p *Pool) Close() {
	p.once.Do(func() {
		close(p.stop)
		p.mu.Lock()
		for _, d := range p.reg.Devices {
			d.holder = nil
			d.Lease = nil
		}
		p.mu.Unlock()
		if m := p.bridge(); m != nil {
			m.CloseAll()
		}
	})
}

// RegistryPath is where the pool persists its registry.
func (p *Pool) RegistryPath() string { return p.path }

func (p *Pool) logf(format string, args ...any) {
	if p.opts.Log != nil {
		p.opts.Log("[device] "+format, args...)
		return
	}
	log.Printf("[device] "+format, args...)
}

func (p *Pool) now() time.Time {
	if p.opts.Now != nil {
		return p.opts.Now().UTC()
	}
	return time.Now().UTC()
}

func (p *Pool) lookPath(name string) (string, error) {
	if p.opts.LookPath != nil {
		return p.opts.LookPath(name)
	}
	return exec.LookPath(name)
}

func (p *Pool) glob(pattern string) ([]string, error) {
	if p.opts.Glob != nil {
		return p.opts.Glob(pattern)
	}
	return filepath.Glob(pattern)
}

// proxyInfo reads the live proxy facts (empty when no provider is wired).
func (p *Pool) proxyInfo() ProxyInfo {
	if p.opts.Proxy == nil {
		return ProxyInfo{}
	}
	info := p.opts.Proxy()
	if info.AndroidCertHash == "" && len(info.CAPEM) > 0 {
		info.AndroidCertHash = androidCertHash(info.CAPEM)
	}
	return info
}

// ProxyInfo is the recording proxy as mobile devices reach it.
func (p *Pool) ProxyInfo() ProxyInfo { return p.proxyInfo() }

// ADBStatus reports which adb the pool will run.
func (p *Pool) ADBStatus() AdbStatus {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return AdbStatus{Path: p.adbPath, Available: p.adbPath != "" || p.opts.Runner != nil, Error: p.adbErr}
}

// adbBin is the adb the pool runs, quoted as one shell word for the hints and the
// prompt block: the resolved absolute path, or a bare "adb" when none was resolved
// (a test runner stands in for the binary).
func (p *Pool) adbBin() string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.adbPath == "" {
		return "adb"
	}
	return shellQuote(p.adbPath)
}

// FridaStatus reports the last observed host python / frida module status. The
// observation runs in the background when the bridge (re)starts, so listing devices
// never waits on a python process.
func (p *Pool) FridaStatus() FridaStatus {
	p.statusMu.Lock()
	defer p.statusMu.Unlock()
	if p.fridaDone == nil {
		return FridaStatus{Error: "frida bridge not started"}
	}
	select {
	case <-p.fridaDone:
		return p.fridaStatus
	default:
		return FridaStatus{Error: "正在检测主机的 frida python 模块"}
	}
}

// fridaStatusReady waits (bounded by ctx) for the observation and returns it.
func (p *Pool) fridaStatusReady(ctx context.Context) FridaStatus {
	p.statusMu.Lock()
	done := p.fridaDone
	p.statusMu.Unlock()
	if done == nil {
		return FridaStatus{Error: "frida bridge not started"}
	}
	select {
	case <-done:
		return p.FridaStatus()
	case <-ctx.Done():
		return FridaStatus{Error: "frida python 模块检测被取消"}
	case <-time.After(15 * time.Second):
		return FridaStatus{Error: "frida python 模块检测超时"}
	}
}

// bridge returns the current Frida bridge (nil before the first rebuildFrida).
func (p *Pool) bridge() *frida.Manager {
	p.statusMu.Lock()
	defer p.statusMu.Unlock()
	return p.frida
}

// Settings returns the persisted settings.
func (p *Pool) Settings() Settings {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.reg.Settings
}

// SetSettings validates and persists settings. A changed adb path re-resolves adb; a
// changed python or frida-server path restarts the Frida bridge (open sessions end).
// Every save also drops the cached host python answer and observes it again, so
// frida or frida-tools installed while ARTEX runs are picked up without a restart.
func (p *Pool) SetSettings(s Settings) (Settings, AdbStatus, FridaStatus, error) {
	s.ADBPath = strings.TrimSpace(s.ADBPath)
	s.FridaServerPath = strings.TrimSpace(s.FridaServerPath)
	s.PythonPath = strings.TrimSpace(s.PythonPath)
	if s.PythonPath == "" {
		s.PythonPath = defaultSettings().PythonPath
	}
	if s.FridaServerPath != "" {
		if st, err := os.Stat(s.FridaServerPath); err != nil || (!st.IsDir() && !st.Mode().IsRegular()) {
			return s, p.ADBStatus(), p.FridaStatus(), fmt.Errorf("frida_server_path 不存在: %s", s.FridaServerPath)
		}
	}
	p.mu.Lock()
	prev := p.reg.Settings
	p.reg.Settings = s
	err := p.saveLocked()
	p.mu.Unlock()
	if err != nil {
		return s, p.ADBStatus(), p.FridaStatus(), err
	}
	if s.ADBPath != prev.ADBPath {
		p.mu.Lock()
		p.resolveADBLocked()
		if p.opts.Runner == nil {
			p.runner = execRunner{bin: p.adbPath}
		}
		p.mu.Unlock()
	}
	pythonStatusCache.Delete(s.PythonPath)
	if s.PythonPath != prev.PythonPath || s.FridaServerPath != prev.FridaServerPath {
		p.rebuildFrida()
	} else if m := p.bridge(); m != nil {
		m.RefreshStatus()
		p.observeFrida()
	}
	return s, p.ADBStatus(), p.FridaStatus(), nil
}

// rebuildFrida (re)creates the Frida bridge from the current settings and starts
// observing the host python in the background. The answer is cached per interpreter,
// so opening a second pool costs no extra process.
func (p *Pool) rebuildFrida() {
	if m := p.bridge(); m != nil {
		m.CloseAll()
	}
	s := p.Settings()
	m := frida.New(hostAdapter{p}, frida.Options{
		Python:    s.PythonPath,
		ServerBin: s.FridaServerPath,
		WorkDir: func(serial, pkg string) string {
			dir := filepath.Join(p.opts.Dir, "devices", "frida", sanitizePart(serial), sanitizePart(pkg))
			_ = os.MkdirAll(dir, 0o755)
			return dir
		},
		Log: p.logf,
	})
	p.statusMu.Lock()
	p.frida = m
	p.statusMu.Unlock()
	p.observeFrida()
}

// observeFrida checks the host python of the current bridge in the background and
// publishes the answer once done; only the latest observation is published.
func (p *Pool) observeFrida() {
	m, python := p.bridge(), p.Settings().PythonPath
	if m == nil {
		return
	}
	done := make(chan struct{})
	p.statusMu.Lock()
	p.fridaDone = done
	p.statusMu.Unlock()
	go func() {
		defer close(done)
		var st FridaStatus
		if cached, ok := pythonStatusCache.Load(python); ok {
			st = cached.(FridaStatus)
		} else {
			py, mod, detail := m.Status()
			st = FridaStatus{PythonAvailable: py, ModuleAvailable: mod, Error: detail}
			pythonStatusCache.Store(python, st)
		}
		p.statusMu.Lock()
		if p.fridaDone == done {
			p.fridaStatus = st
		}
		p.statusMu.Unlock()
	}()
}

// Snapshot lists everything the page needs, with live proxy facts folded in.
func (p *Pool) Snapshot() Snapshot {
	p.mu.RLock()
	adb := AdbStatus{Path: p.adbPath, Available: p.adbPath != "" || p.opts.Runner != nil, Error: p.adbErr}
	settings := p.reg.Settings
	p.mu.RUnlock()
	proxy := p.proxyInfo()
	return Snapshot{ADB: adb, Proxy: proxy, Settings: settings, Frida: p.FridaStatus(), Devices: p.list(proxy)}
}

// List returns every device, online first, with live proxy facts folded in.
func (p *Pool) List() []Device { return p.list(p.proxyInfo()) }

// list copies the registry's devices, online first.
func (p *Pool) list(proxy ProxyInfo) []Device {
	p.mu.RLock()
	defer p.mu.RUnlock()
	devs := make([]Device, 0, len(p.reg.Devices))
	for _, id := range sortedIDs(p.reg.Devices) {
		devs = append(devs, decorate(*p.reg.Devices[id], proxy))
	}
	return devs
}

// Get returns one device.
func (p *Pool) Get(id string) (Device, bool) {
	for _, d := range p.List() {
		if d.ID == id {
			return d, true
		}
	}
	return Device{}, false
}

// decorate fills the per-device proxy address and the derived mitm capability from
// live proxy facts. Devices are copies; the stored record is untouched.
func decorate(d Device, proxy ProxyInfo) Device {
	d.ProxyAddr = proxy.ProxyAddr
	if d.Kind == KindAndroid {
		d.Capabilities.MITM = d.Capabilities.Proxy && d.Capabilities.SystemCA
	}
	return d
}

// Rename sets the user label and/or note; a nil argument leaves that field alone and
// an empty note clears it.
func (p *Pool) Rename(id string, name, note *string) (Device, error) {
	p.mu.Lock()
	d := p.reg.Devices[id]
	if d == nil {
		p.mu.Unlock()
		return Device{}, fmt.Errorf("设备 %s 未登记", id)
	}
	if name != nil {
		if trimmed := strings.TrimSpace(*name); trimmed != "" {
			d.Name = trimmed
		} else {
			p.mu.Unlock()
			return Device{}, errors.New("设备名称不能为空")
		}
	}
	if note != nil {
		d.Note = strings.TrimSpace(*note)
	}
	d.UpdatedAt = p.now()
	err := p.saveLocked()
	out := *d
	p.mu.Unlock()
	if err != nil {
		return Device{}, err
	}
	return decorate(out, p.proxyInfo()), nil
}

// Forget drops a device from the registry. TCP devices (MuMu, wireless adb) are also
// disconnected so adb stops listing them; a USB device that is still plugged in comes
// back on the next scan.
func (p *Pool) Forget(id string) (int64, error) {
	p.mu.Lock()
	d := p.reg.Devices[id]
	if d == nil {
		p.mu.Unlock()
		return 0, fmt.Errorf("设备 %s 未登记", id)
	}
	delete(p.reg.Devices, id)
	delete(p.opLocks, id)
	held := d.holder
	err := p.saveLocked()
	serial, kind, transport, state := d.Serial, d.Kind, d.Transport, d.State
	p.mu.Unlock()
	if held != nil {
		held.release()
	}
	if err != nil {
		return 0, err
	}
	if kind == KindAndroid && transport == TransportTCP && state == StateOnline {
		ctx, cancel := context.WithTimeout(context.Background(), connectTimeout)
		defer cancel()
		if _, derr := p.adb(ctx, connectTimeout, "disconnect", serial); derr != nil {
			p.logf("disconnect %s: %v", serial, derr)
		}
	}
	return 1, nil
}

// RegisterIOS adds a LAN iOS device that reaches ARTEX through the Wi-Fi proxy.
func (p *Pool) RegisterIOS(r IOSRegistration) (Device, error) {
	host := strings.TrimSpace(r.Host)
	if host == "" {
		return Device{}, errors.New("host 必填（设备的局域网 IP）")
	}
	if net.ParseIP(host) == nil {
		return Device{}, fmt.Errorf("host %q 不是合法 IP 地址", host)
	}
	if r.Port < 0 || r.Port > 65535 || r.FridaPort < 0 || r.FridaPort > 65535 {
		return Device{}, errors.New("端口必须在 0–65535 之间")
	}
	id := "ios-" + host
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.now()
	d := p.reg.Devices[id]
	if d == nil {
		d = &Device{ID: id, CreatedAt: now}
		p.reg.Devices[id] = d
	}
	d.Kind = KindIOS
	d.Transport = TransportProxy
	d.Source = SourceIOS
	d.State = StateOnline
	d.Host = host
	d.Port = r.Port
	d.FridaPort = r.FridaPort
	d.Name = strings.TrimSpace(r.Name)
	if d.Name == "" {
		d.Name = "iPhone " + host
	}
	d.Note = strings.TrimSpace(r.Note)
	d.LastSeen = now
	d.UpdatedAt = now
	d.Capabilities = Capabilities{MITM: true, StoreKitIOS: true, Jailbreak: r.Jailbreak, Frida: r.FridaPort > 0}
	if err := p.saveLocked(); err != nil {
		return Device{}, err
	}
	out := decorate(*d, p.proxyInfo())
	return out, nil
}

// Release force-releases whatever lease a device has.
func (p *Pool) Release(id string) (Device, error) {
	p.mu.Lock()
	d := p.reg.Devices[id]
	if d == nil {
		p.mu.Unlock()
		return Device{}, fmt.Errorf("设备 %s 未登记", id)
	}
	held := d.holder
	p.mu.Unlock()
	if held != nil {
		held.release()
	}
	d2, _ := p.Get(id)
	return d2, nil
}

// ---------- adb plumbing ----------

// mumuADBPatterns lists where MuMu installs its own adb (macOS app bundles, system-
// and user-wide). They are only consulted when no adb is on PATH.
func mumuADBPatterns() []string {
	patterns := []string{
		"/Applications/MuMu*.app/Contents/MacOS/*/Contents/MacOS/tools/adb",
		"/Applications/MuMu*.app/Contents/MacOS/tools/adb",
	}
	if runtime.GOOS == "darwin" {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			patterns = append(patterns,
				home+"/Applications/MuMu*.app/Contents/MacOS/*/Contents/MacOS/tools/adb",
				home+"/Applications/MuMu*.app/Contents/MacOS/tools/adb",
			)
		}
	}
	return patterns
}

const adbMissing = "未找到 adb：安装 Android platform-tools，或在设备中心填写 adb 路径"

// resolveADBLocked picks the adb binary. An explicitly configured path that does not
// work is reported as the error instead of being silently replaced by another adb.
func (p *Pool) resolveADBLocked() {
	explicit := strings.TrimSpace(p.opts.ADBPath)
	saved := strings.TrimSpace(p.reg.Settings.ADBPath)
	for _, cand := range []string{explicit, saved} {
		if cand == "" {
			continue
		}
		path := cand
		if st, err := os.Stat(path); err == nil && st.IsDir() {
			path = filepath.Join(path, "adb")
			_, err = os.Stat(path)
		}
		if _, err := os.Stat(path); err == nil {
			p.adbPath, p.adbErr = path, ""
			return
		}
		p.adbPath, p.adbErr = "", "adb 路径不可用: "+cand
		return
	}
	if path, err := p.lookPath("adb"); err == nil && path != "" {
		p.adbPath, p.adbErr = path, ""
		return
	}
	for _, pat := range mumuADBPatterns() {
		matches, _ := p.glob(pat)
		if len(matches) == 0 {
			continue
		}
		sort.Strings(matches)
		p.adbPath, p.adbErr = matches[0], ""
		return
	}
	p.adbPath, p.adbErr = "", adbMissing
}

// adb runs the adb binary (or the test runner) under the given budget.
func (p *Pool) adb(ctx context.Context, timeout time.Duration, args ...string) (string, error) {
	r, err := p.currentRunner()
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return r.Run(ctx, args...)
}

// adbOutput is the binary-safe variant (exec-out).
func (p *Pool) adbOutput(ctx context.Context, timeout time.Duration, args ...string) ([]byte, error) {
	r, err := p.currentRunner()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return r.Output(ctx, args...)
}

// currentRunner returns the runner to execute adb with, or why there is none. The
// check and the snapshot are one step under the same read lock: SetSettings swaps
// the runner when the adb path changes, and an unsynchronized read of the interface
// value is a data race. A test runner stands in for the binary.
func (p *Pool) currentRunner() (Runner, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.opts.Runner != nil || p.adbPath != "" {
		return p.runner, nil
	}
	return nil, errors.New(p.adbErr)
}

// Shell runs one command on a device through `adb -s <serial> shell`.
func (p *Pool) Shell(ctx context.Context, serial, cmd string) (string, error) {
	return p.adb(ctx, shellTimeout, "-s", serial, "shell", cmd)
}

// shellRoot runs a command as root when the device allows it. It reports ok=false
// without running anything when no root is available.
func (p *Pool) shellRoot(ctx context.Context, d Device, cmd string) (out string, ok bool, err error) {
	mode, err := p.rootMode(ctx, d)
	if err != nil || mode == "" {
		return "", false, err
	}
	if mode == "adb" {
		out, err := p.Shell(ctx, d.Serial, cmd)
		return out, err == nil, err
	}
	out, err = p.Shell(ctx, d.Serial, suWrap(cmd))
	return out, err == nil, err
}

// Forward maps a host port to remotePort on the device and keeps returning that
// same port, so each device gets its own address for frida-server and friends. adb
// picks the port (`tcp:0`) and the mapping is confirmed through the forward list,
// whose lines read `<serial> tcp:<local> tcp:<remote>`.
func (p *Pool) Forward(ctx context.Context, serial string, remotePort int) (int, error) {
	key := serial + "|" + strconv.Itoa(remotePort)
	p.fwdMu.Lock()
	port := p.forwards[key]
	p.fwdMu.Unlock()
	if port > 0 && p.forwardExists(ctx, serial, port, remotePort) {
		return port, nil
	}
	local, err := p.forwardCreate(ctx, serial, remotePort)
	if err != nil {
		return 0, err
	}
	if !p.forwardExists(ctx, serial, local, remotePort) {
		return 0, fmt.Errorf("adb forward 未生效（tcp:%d → tcp:%d）", local, remotePort)
	}
	p.fwdMu.Lock()
	p.forwards[key] = local
	p.fwdMu.Unlock()
	return local, nil
}

// forwardCreate asks adb for a mapping and returns the host port. An adb too old to
// answer `tcp:0` with a port gets one picked here.
func (p *Pool) forwardCreate(ctx context.Context, serial string, remotePort int) (int, error) {
	remote := "tcp:" + strconv.Itoa(remotePort)
	out, err := p.adb(ctx, shellTimeout, "-s", serial, "forward", "tcp:0", remote)
	if err != nil {
		return 0, err
	}
	if local, perr := strconv.Atoi(firstLine(out)); perr == nil && local > 0 && local <= 65535 {
		return local, nil
	}
	local, err := freePort()
	if err != nil {
		return 0, err
	}
	if _, err := p.adb(ctx, shellTimeout, "-s", serial, "forward", "tcp:"+strconv.Itoa(local), remote); err != nil {
		return 0, err
	}
	return local, nil
}

// forwardExists reports whether adb currently holds the mapping. A restarted adb
// server drops every forward, so this is re-checked on each call.
func (p *Pool) forwardExists(ctx context.Context, serial string, local, remotePort int) bool {
	out, err := p.adb(ctx, shellTimeout, "-s", serial, "forward", "--list")
	if err != nil {
		return false
	}
	want := fmt.Sprintf("tcp:%d tcp:%d", local, remotePort)
	for line := range strings.SplitSeq(out, "\n") {
		if f := strings.Fields(line); len(f) == 3 && f[0] == serial && f[1]+" "+f[2] == want {
			return true
		}
	}
	return false
}

// Push copies a host file onto the device with `adb push` and returns its size. It
// fails when the size adb reports differs from the local file.
func (p *Pool) Push(ctx context.Context, serial, local, remote string) (int64, error) {
	info, err := os.Stat(local)
	if err != nil {
		return 0, err
	}
	out, err := p.adb(ctx, pullTimeout, "-s", serial, "push", local, remote)
	if err != nil {
		return 0, err
	}
	// `name: 1 file pushed, 84910776 bytes.`; very old adb prints no size.
	if m := pushedBytesRe.FindStringSubmatch(out); m != nil {
		if n, perr := strconv.ParseInt(strings.ReplaceAll(m[1], ",", ""), 10, 64); perr == nil && n != info.Size() {
			return n, fmt.Errorf("adb push 字节数不符: 设备上 %d，本地 %d", n, info.Size())
		}
	}
	return info.Size(), nil
}

// freePort reserves and releases a loopback port for adb forward.
func freePort() (int, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, fmt.Errorf("pick local port: %w", err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	return port, nil
}

// hostAdapter is the Frida bridge's view of the pool.
type hostAdapter struct{ p *Pool }

func (h hostAdapter) Shell(ctx context.Context, serial, cmd string) (string, error) {
	return h.p.Shell(ctx, serial, cmd)
}

func (h hostAdapter) Forward(ctx context.Context, serial string, remotePort int) (int, error) {
	return h.p.Forward(ctx, serial, remotePort)
}

func (h hostAdapter) Push(ctx context.Context, serial, local, remote string) (int64, error) {
	return h.p.Push(ctx, serial, local, remote)
}

// ---------- leases ----------

// Lease is an exclusive hold on one device. Release is idempotent.
type Lease struct {
	pool     *Pool
	deviceID string
	holder   Holder
	once     sync.Once
}

// DeviceID is the leased device's id.
func (l *Lease) DeviceID() string { return l.deviceID }

// Holder says who holds the lease.
func (l *Lease) Holder() Holder { return l.holder }

// Device returns the leased device.
func (l *Lease) Device() (Device, bool) {
	if l == nil {
		return Device{}, false
	}
	return l.pool.Get(l.deviceID)
}

// Release gives the device back and ends its Frida sessions.
func (l *Lease) Release() {
	if l != nil {
		l.once.Do(l.release)
	}
}

func (l *Lease) release() { l.pool.release(l) }

// release gives the device back. A lease can show on two records while a device
// is registered over two transports; both are freed and both lose their sessions.
func (p *Pool) release(l *Lease) {
	p.mu.Lock()
	var serials []string
	for _, d := range p.reg.Devices {
		if d.holder == l {
			d.holder = nil
			d.Lease = nil
			d.releasedAt = p.now()
			serials = append(serials, d.Serial)
		}
	}
	p.mu.Unlock()
	for _, serial := range serials {
		p.bridge().CloseDevice(serial)
	}
}

// Acquire leases a device. serial == "" picks the least recently released idle android
// device that has every capability in require. A serial names a device explicitly and
// must be online, android, idle and capable as well.
func (p *Pool) Acquire(serial string, require []string, h Holder) (*Lease, error) {
	req, err := normalizeRequire(require)
	if err != nil {
		return nil, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	var pick *Device
	if serial != "" {
		pick = p.reg.Devices[serial]
		if pick == nil {
			for _, d := range p.reg.Devices {
				if d.Serial == serial {
					pick = d
					break
				}
			}
		}
		if pick == nil {
			return nil, fmt.Errorf("设备 %s 未登记（先调用 device_list）", serial)
		}
		if err := leasable(*pick, req); err != nil {
			return nil, fmt.Errorf("设备 %s 不可租用: %w", pick.ID, err)
		}
	} else {
		for _, id := range sortedIDs(p.reg.Devices) {
			d := p.reg.Devices[id]
			if leasable(*d, req) != nil {
				continue
			}
			if pick == nil || d.releasedAt.Before(pick.releasedAt) {
				pick = d
			}
		}
		if pick == nil {
			return nil, errors.New(noIdleDeviceMessage(p, req))
		}
	}
	l := &Lease{pool: p, deviceID: pick.ID, holder: h}
	pick.holder = l
	info := h.info()
	pick.Lease = &info
	return l, nil
}

// leasable reports why a device cannot be leased, or nil.
func leasable(d Device, require []string) error {
	if d.Kind != KindAndroid {
		return errors.New("不是 adb 设备")
	}
	if d.State != StateOnline {
		return errors.New("离线")
	}
	if d.holder != nil {
		who := d.Lease.TaskName
		if who == "" {
			who = "其他任务"
		}
		return fmt.Errorf("已被 %s 租用", who)
	}
	for _, n := range require {
		if !d.Capabilities.Has(n) {
			return fmt.Errorf("缺少能力 %s", n)
		}
	}
	return nil
}

// noIdleDeviceMessage explains an empty pick. The caller holds p.mu for writing.
func noIdleDeviceMessage(p *Pool, require []string) string {
	// The caller holds p.mu for writing; reading the map directly is safe.
	total, online := 0, 0
	for _, d := range p.reg.Devices {
		if d.Kind != KindAndroid {
			continue
		}
		total++
		if d.State == StateOnline {
			online++
		}
	}
	switch {
	case total == 0:
		return "设备池为空：先在设备中心扫描或登记设备"
	case online == 0:
		return "没有在线的 adb 设备"
	case len(require) > 0:
		return "没有同时具备所需能力的空闲设备（" + strings.Join(require, ", ") + "）"
	}
	return "没有空闲设备（全部被租用）"
}

// Scope is one worker run's hold on the pool: at most one lease, released when the
// run ends. Tools find it through the run context.
type Scope struct {
	pool   *Pool
	holder Holder

	mu     sync.Mutex
	lease  *Lease
	closed bool
}

type scopeKey struct{}

// WithScope attaches a run's scope to ctx.
func WithScope(ctx context.Context, s *Scope) context.Context {
	return context.WithValue(ctx, scopeKey{}, s)
}

// ScopeFrom returns the scope of the run behind ctx, or nil outside a worker run.
func ScopeFrom(ctx context.Context) *Scope {
	s, _ := ctx.Value(scopeKey{}).(*Scope)
	return s
}

// NewScope creates the lease scope of one run.
func (p *Pool) NewScope(h Holder) *Scope { return &Scope{pool: p, holder: h} }

// Acquire leases a device for the rest of the run. A second call returns the lease the
// run already holds.
func (s *Scope) Acquire(serial string, require []string) (*Lease, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, errors.New("run 已结束")
	}
	if s.lease != nil {
		if serial == "" || serial == s.lease.deviceID {
			return s.lease, nil
		}
		return nil, fmt.Errorf("本 run 已租用 %s；换设备先调用 device_release", s.lease.deviceID)
	}
	l, err := s.pool.Acquire(serial, require, s.holder)
	if err != nil {
		return nil, err
	}
	s.lease = l
	return l, nil
}

// Lease is the run's current lease, or nil.
func (s *Scope) Lease() *Lease {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lease
}

// Release gives the run's device back early.
func (s *Scope) Release() {
	if s == nil {
		return
	}
	s.mu.Lock()
	l := s.lease
	s.lease = nil
	s.mu.Unlock()
	if l != nil {
		l.Release()
	}
}

// Close ends the scope and releases its lease. Safe to call more than once.
func (s *Scope) Close() {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	s.Release()
}

// resolve picks the lease a tool call operates on: the run's lease, else the named
// device, else any idle device. Without a run scope the lease lasts for the call and
// done releases it; inside a run it lasts until the run ends and done is a no-op.
func (p *Pool) resolve(ctx context.Context, serial string, require []string) (l *Lease, done func(), err error) {
	if s := ScopeFrom(ctx); s != nil {
		l, err := s.Acquire(serial, require)
		if err != nil {
			return nil, nil, err
		}
		return l, func() {}, nil
	}
	l, err = p.Acquire(serial, require, Holder{Kind: HolderCall})
	if err != nil {
		return nil, nil, err
	}
	return l, l.Release, nil
}

// Resolve leases a device for one operation outside a worker run (the caller must call
// done when finished); inside a run it returns the run's lease.
func (p *Pool) Resolve(ctx context.Context, serial string) (*Lease, func(), error) {
	return p.resolve(ctx, serial, nil)
}

// deviceLock serializes the Init and Probe runs of one device. Each reads the record,
// runs adb commands for a while and writes its findings back; interleaved, they
// would overwrite each other's answer.
func (p *Pool) deviceLock(id string) *sync.Mutex {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.opLocks[id] == nil {
		p.opLocks[id] = &sync.Mutex{}
	}
	return p.opLocks[id]
}

// sweep closes Frida sessions that outlived their lease by a wide margin. Sessions
// belong to whoever holds the device; one left open for half an hour on an idle device
// is a run that never came back for it.
func (p *Pool) sweep() {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-p.stop:
			return
		case <-ticker.C:
			leased := map[string]bool{}
			p.mu.RLock()
			for _, d := range p.reg.Devices {
				if d.holder != nil {
					leased[d.Serial] = true
				}
			}
			p.mu.RUnlock()
			cutoff := p.now().Add(-30 * time.Minute)
			bridge := p.bridge()
			for _, info := range bridge.Sessions() {
				if !leased[info.Serial] && info.StartedAt.Before(cutoff) {
					bridge.CloseSession(info.Serial, info.Pkg)
				}
			}
		}
	}
}
