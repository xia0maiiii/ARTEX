package device

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeADB records every invocation and answers from fn/out, standing in for the adb
// binary.
type fakeADB struct {
	mu    sync.Mutex
	calls []string
	fn    func(args []string) (string, error)
	out   func(args []string) ([]byte, error)
}

func (f *fakeADB) record(args []string) {
	f.calls = append(f.calls, strings.Join(args, " "))
}

func (f *fakeADB) Run(_ context.Context, args ...string) (string, error) {
	f.mu.Lock()
	f.record(args)
	fn := f.fn
	f.mu.Unlock()
	if fn == nil {
		return "", nil
	}
	return fn(args)
}

func (f *fakeADB) Output(_ context.Context, args ...string) ([]byte, error) {
	f.mu.Lock()
	f.record(args)
	fn := f.out
	f.mu.Unlock()
	if fn == nil {
		return nil, nil
	}
	return fn(args)
}

// count reports how many invocations contain substr.
func (f *fakeADB) count(substr string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.calls {
		if strings.Contains(c, substr) {
			n++
		}
	}
	return n
}

const (
	mumuSerial   = "127.0.0.1:16384"
	pixelSerial  = "R58M1234ABC"
	testCertHash = "d7942c29.0"
)

var (
	suCatRe     = regexp.MustCompile(`^su -c 'cat (/data/data/[^']+)'$`)
	suStatRe    = regexp.MustCompile(`^stat -c %s (/data/data/.+)$`)
	suLsRe      = regexp.MustCompile(`^ls -1 (/data/data/[^']+/[^']+)$`)
	caLsRe      = regexp.MustCompile(`^ls (/system/etc/security/cacerts/\S+)`)
	caVisibleRe = regexp.MustCompile(`^h='([0-9a-f]{8}\.0)'`)
)

// adbWorld is a scripted adb with two devices: a rooted MuMu emulator and a physical
// Pixel without root. It answers every command the pool issues.
type adbWorld struct {
	adb         *fakeADB
	mu          sync.Mutex
	online      []string
	root        map[string]bool
	mumuSDK     string
	mumuListed  bool
	proxy       string
	quicRule    bool
	caOnSys     bool
	caReadOnly  bool // the system partition refuses writes: the store gets mounted
	caOnUser    bool // the user store holds the certificate
	caRootMount bool // the mount made in the root namespace reaches every process
	pushed      map[string]string
	files       map[string][]byte
	uiXML       []byte
	png         []byte
	uiFails     int
	proxyInfo   ProxyInfo
	forwards    map[string]string // "<serial>|<remote>" -> host port, as `adb forward --list` shows
	nextFwd     int
	installed   map[string]bool
}

func newWorld() *adbWorld {
	w := &adbWorld{
		online:     []string{mumuSerial, pixelSerial},
		root:       map[string]bool{mumuSerial: true},
		mumuSDK:    "31",
		mumuListed: true,
		proxy:      ":0",
		pushed:     map[string]string{},
		files:      map[string][]byte{},
		forwards:   map[string]string{},
		installed:  map[string]bool{"com.example.app": true},
		uiXML:      []byte(sampleUIXML),
		png:        testPNG(1080, 2400),
		proxyInfo: ProxyInfo{
			Configured: true, ListenAddr: "0.0.0.0:8788", ProxyAddr: "192.168.1.10:8788",
			LANAddresses: []string{"192.168.1.10:8788"}, CAPortalURL: "http://artex.ca/",
			AndroidCertHash: testCertHash, CAPEM: []byte(testCAPEM),
		},
	}
	w.adb = &fakeADB{fn: w.run, out: w.output}
	return w
}

func (w *adbWorld) open(t *testing.T, mutate func(*Options)) *Pool {
	t.Helper()
	opts := Options{
		Dir:      t.TempDir(),
		Runner:   w.adb,
		LookPath: func(string) (string, error) { return "", errors.New("adb not on PATH") },
		Glob:     func(string) ([]string, error) { return nil, nil },
		Proxy:    func() ProxyInfo { return w.proxyInfo },
		Log:      func(string, ...any) {},
	}
	if mutate != nil {
		mutate(&opts)
	}
	p, err := Open(opts)
	if err != nil {
		t.Fatalf("open pool: %v", err)
	}
	t.Cleanup(p.Close)
	return p
}

func (w *adbWorld) props(serial string) string {
	if serial == mumuSerial {
		return fmt.Sprintf(`[ro.product.model]: [MuMu_v12]
[ro.product.brand]: [Xiaomi]
[ro.product.manufacturer]: [NetEase]
[ro.build.version.release]: [12]
[ro.build.version.sdk]: [%s]
[ro.product.cpu.abi]: [arm64-v8a]
[ro.hardware]: [nemu]
[ro.kernel.qemu]: [1]
`, w.mumuSDK)
	}
	return `[ro.product.model]: [Pixel 7]
[ro.product.brand]: [google]
[ro.product.manufacturer]: [Google]
[ro.build.version.release]: [14]
[ro.build.version.sdk]: [34]
[ro.product.cpu.abi]: [arm64-v8a]
[ro.hardware]: [tensor]
[ro.build.characteristics]: [nosdcard]
`
}

func (w *adbWorld) run(args []string) (string, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	switch {
	case args[0] == "devices":
		var b strings.Builder
		b.WriteString("List of devices attached\n* daemon started successfully\n")
		for _, serial := range w.online {
			if serial == mumuSerial && !w.mumuListed {
				continue
			}
			fmt.Fprintf(&b, "%s\tdevice product:p model:m device:d transport_id:1\n", serial)
		}
		return b.String(), nil
	case args[0] == "connect":
		if slices.Contains(w.online, args[1]) {
			w.mumuListed = true
			return "connected to " + args[1], nil
		}
		return "", &ExitError{Args: args, Code: 1, Output: "failed to connect to '" + args[1] + "'"}
	case args[0] == "disconnect":
		return "disconnected " + args[1], nil
	case args[0] == "-s" && args[2] == "shell":
		return w.shell(args[1], args[3])
	case args[0] == "-s" && args[2] == "push":
		data, err := os.ReadFile(args[3])
		if err != nil {
			return "", err
		}
		w.pushed[args[4]] = string(data)
		return fmt.Sprintf("[100%%] %s\n%s: 1 file pushed, %d bytes.\n", args[4], filepath.Base(args[3]), len(data)), nil
	case args[0] == "-s" && args[2] == "forward":
		// Real adb answers `forward tcp:0 …` with the chosen port only, and lists
		// `<serial> tcp:<local> tcp:<remote>` for --list.
		if args[3] == "--list" {
			var lines []string
			for key, local := range w.forwards {
				serial, remote, _ := strings.Cut(key, "|")
				if serial == args[1] {
					lines = append(lines, fmt.Sprintf("%s tcp:%s tcp:%s\n", serial, local, remote))
				}
			}
			slices.Sort(lines)
			return strings.Join(lines, ""), nil
		}
		local := strings.TrimPrefix(args[3], "tcp:")
		if local == "0" {
			local = strconv.Itoa(40000 + w.nextFwd)
			w.nextFwd++
		}
		w.forwards[args[1]+"|"+strings.TrimPrefix(args[4], "tcp:")] = local
		return local + "\n", nil
	}
	return "", fmt.Errorf("unexpected adb call: %v", args)
}

func (w *adbWorld) shell(serial, cmd string) (string, error) {
	switch {
	case cmd == "getprop":
		return w.props(serial), nil
	case cmd == "id":
		return "uid=2000(shell) gid=2000(shell) groups=shell", nil
	case cmd == "su -c id":
		if w.root[serial] {
			return "uid=0(root) gid=0(root)", nil
		}
		return "", &ExitError{Code: 1, Output: "/system/bin/sh: su: inaccessible or not found"}
	case strings.HasPrefix(cmd, "test -x /system/bin/uiautomator"):
		return "yes", nil
	case cmd == "settings get global http_proxy":
		return w.proxy + "\n", nil
	case strings.HasPrefix(cmd, "settings put global http_proxy "):
		w.proxy = strings.TrimPrefix(cmd, "settings put global http_proxy ")
		return "", nil
	case strings.HasPrefix(cmd, "pm path "):
		if w.installed[strings.TrimPrefix(cmd, "pm path ")] {
			return "package:/data/app/" + strings.TrimPrefix(cmd, "pm path ") + "-1/base.apk\n", nil
		}
		return "", nil
	case strings.HasPrefix(cmd, "run-as "):
		return "", &ExitError{Code: 1, Output: "run-as: package not debuggable"}
	case strings.HasPrefix(cmd, "uiautomator dump "):
		if w.uiFails > 0 {
			w.uiFails--
			return "ERROR: could not get idle state.", nil
		}
		return "UI hierchary dumped to: " + strings.TrimSpace(strings.TrimPrefix(cmd, "uiautomator dump ")), nil
	case strings.HasPrefix(cmd, "rm -f "), strings.HasPrefix(cmd, "input "):
		return "", nil
	case caLsRe.MatchString(cmd):
		if w.caOnSys {
			return caLsRe.FindStringSubmatch(cmd)[1] + "\n", nil
		}
		return "", &ExitError{Code: 1}
	case strings.HasPrefix(cmd, "su -c '"):
		// A device shell unquotes what suWrap escaped before su sees the command.
		return w.su(serial, strings.ReplaceAll(strings.TrimSuffix(strings.TrimPrefix(cmd, "su -c '"), "'"), `'\''`, "'"))
	}
	return "", &ExitError{Code: 1, Output: "unknown command: " + cmd}
}

func (w *adbWorld) su(serial, cmd string) (string, error) {
	switch {
	case !w.root[serial]:
		return "", &ExitError{Code: 1, Output: "su: permission denied"}
	case cmd == "iptables -S OUTPUT":
		if w.quicRule {
			return "-P OUTPUT ACCEPT\n-A OUTPUT -p udp -m udp --dport 443 -j REJECT\n", nil
		}
		return "-P OUTPUT ACCEPT\n", nil
	case strings.HasPrefix(cmd, "iptables -C OUTPUT "):
		if !w.quicRule {
			return "", &ExitError{Code: 1}
		}
		return "", nil
	case strings.HasPrefix(cmd, "iptables -I OUTPUT "):
		w.quicRule = true
		return "", nil
	case cmd == "sh /data/local/tmp/artex-ca-install.sh":
		// The device shell parses the script before running it; so does the host sh.
		if err := shSyntaxCheck(w.pushed["/data/local/tmp/artex-ca-install.sh"]); err != nil {
			return "", &ExitError{Code: 2, Output: err.Error()}
		}
		w.caOnSys = true
		w.caOnUser = true
		if w.caRootMount {
			return "user store: 1\npresent, mounted\n", nil
		}
		if w.caReadOnly {
			return "user store: 1\nmounted in 2 zygote namespaces\ninstalled\n", nil
		}
		return "user store: 1\ninstalled\n", nil
	case caVisibleRe.MatchString(cmd):
		out := ""
		if w.caOnSys {
			out = caVisibleRe.FindStringSubmatch(cmd)[1] + "\n"
		}
		if w.caOnUser {
			out += "user\n"
		}
		if out != "" {
			return out, nil
		}
		return "", &ExitError{Code: 1}
	case cmd == "ps -A | grep -i -e frida-server -e artex-frida-srv":
		return "", &ExitError{Code: 1}
	case suStatRe.MatchString(cmd):
		data, ok := w.files[suStatRe.FindStringSubmatch(cmd)[1]]
		if !ok {
			return "", &ExitError{Code: 1, Output: "stat: No such file"}
		}
		return fmt.Sprintf("%d\n", len(data)), nil
	case suLsRe.MatchString(cmd):
		dir := strings.TrimSuffix(suLsRe.FindStringSubmatch(cmd)[1], "/")
		var names []string
		for path := range w.files {
			rest := strings.TrimPrefix(path, dir+"/")
			if rest != path && !strings.Contains(rest, "/") {
				names = append(names, rest)
			}
		}
		slices.Sort(names)
		if len(names) == 0 {
			return "", &ExitError{Code: 1, Output: "ls: No such file or directory"}
		}
		return strings.Join(names, "\n") + "\n", nil
	}
	return "", &ExitError{Code: 1, Output: "unknown su command: " + cmd}
}

func (w *adbWorld) output(args []string) ([]byte, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	rest := strings.Join(args[3:], " ") // args: -s <serial> exec-out <cmd...>
	switch {
	case strings.HasPrefix(rest, "cat /sdcard/artex_ui_"):
		return w.uiXML, nil
	case rest == "screencap -p":
		return w.png, nil
	case suCatRe.MatchString(rest):
		data, ok := w.files[suCatRe.FindStringSubmatch(rest)[1]]
		if !ok {
			return nil, &ExitError{Code: 1, Output: "cat: No such file"}
		}
		return data, nil
	}
	return nil, fmt.Errorf("unexpected exec-out: %v", args)
}

const sampleUIXML = `<?xml version='1.0' encoding='UTF-8' standalone='yes' ?>
<hierarchy rotation="0" width="1080" height="2400">
  <node index="0" text="" resource-id="com.example:id/toolbar" class="android.widget.FrameLayout" package="com.example" content-desc="" checkable="false" checked="false" clickable="false" enabled="true" focusable="false" scrollable="false" long-clickable="false" password="false" selected="false" bounds="[0,0][1080,2400]">
    <node index="0" text="Upgrade" resource-id="com.example:id/upgrade_btn" class="android.widget.Button" package="com.example" content-desc="" clickable="true" enabled="true" focusable="true" scrollable="false" long-clickable="false" checkable="false" checked="false" selected="false" bounds="[100,200][400,300]" />
    <node index="1" text="Pro plan &amp; more" resource-id="com.example:id/plan" class="android.widget.TextView" package="com.example" content-desc="" clickable="false" enabled="true" focusable="false" scrollable="false" long-clickable="false" checkable="false" checked="false" selected="true" bounds="[100,400][980,480]" />
    <node index="2" text="" resource-id="com.example:id/price" class="android.widget.TextView" package="com.example" content-desc="Price $9.99" clickable="false" enabled="true" focusable="false" scrollable="false" long-clickable="false" checkable="false" checked="false" selected="false" bounds="[100,500][980,580]" />
    <node index="3" text="Upgrade now" resource-id="com.example:id/upgrade_now" class="android.widget.Button" package="com.example" content-desc="" clickable="true" enabled="true" focusable="true" scrollable="false" long-clickable="true" checkable="false" checked="false" selected="false" bounds="[100,600][400,700]" />
  </node>
</hierarchy>
`

// testPNG builds the head of a PNG with the given dimensions; nothing here decodes
// the image, only its header is read.
func testPNG(width, height int) []byte {
	b := []byte("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")
	b = append(b, byte(width>>24), byte(width>>16), byte(width>>8), byte(width))
	b = append(b, byte(height>>24), byte(height>>16), byte(height>>8), byte(height))
	return append(b, make([]byte, 13)...)
}

// testCAPEM is a throwaway self-signed certificate. testCertHash is what
// `openssl x509 -subject_hash_old` prints for it.
const testCAPEM = `-----BEGIN CERTIFICATE-----
MIIB9zCCAZygAwIBAgIUXP+rJqavXjFFtHEnWgylMhWBccMwCgYIKoZIzj0EAwIw
YTELMAkGA1UEBhMCQVUxEzARBgNVBAgMClNvbWUtU3RhdGUxITAfBgNVBAoMGElu
dGVybmV0IFdpZGdpdHMgUHR5IEx0ZDEaMBgGA1UEAwwRYXJ0ZXgtZGV2aWNlLXRl
c3QwHhcNMjYxMTI2MDMwMDM4WhcNMzYxMTIzMDMwMDM4WjBhMQswCQYDVQQGEwJB
VTETMBEGA1UECAwKU29tZS1TdGF0ZTEhMB8GA1UECgwYSW50ZXJuZXQgV2lkZ2l0
cyBQdHkgTHRkMRowGAYDVQQDDBFhcnRleC1kZXZpY2UtdGVzdDBZMBMGByqGSM49
AgEGCCqGSM49AwEHA0IABDYJb6xpAijiVizXVKQAIh3BCqndjm3eQRPJr2nJTc5i
HXDg2pRIx/hLNdGecB1pcJOq+KC8o0P3e12BmmfF5kKjMjAwMB0GA1UdDgQWBBQQ
4d5IGBGe3Mmiy9tQorSPhLZbGzAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMC
A0kAMEYCIQDF70UZ3pEXZauFMW0Z4VKj9WG1TMe0yMjYYeRNhIFF6AIhAINVCnqB
wrNVgbBcelENxthkqBr0vmXnwG8MGgCCeNY1
-----END CERTIFICATE-----
`

func mustScan(t *testing.T, p *Pool, probe bool) ScanResult {
	t.Helper()
	res, err := p.Scan(context.Background(), probe)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	return res
}

func mustLease(t *testing.T, p *Pool, id string) *LeaseInfo {
	t.Helper()
	d, _ := p.Get(id)
	return d.Lease
}

func TestOpenReportsMissingADB(t *testing.T) {
	p := newWorld().open(t, func(o *Options) { o.Runner = nil })
	st := p.ADBStatus()
	if st.Available || st.Error != adbMissing {
		t.Fatalf("adb status = %+v, want unavailable with %q", st, adbMissing)
	}
	snap := p.Snapshot()
	if len(snap.Devices) != 0 || !snap.Settings.MuMuScan || snap.Settings.PythonPath != "python3" {
		t.Fatalf("fresh snapshot = %+v", snap)
	}
	if _, err := p.Scan(context.Background(), true); err == nil {
		t.Fatal("scan without adb must fail")
	}
}

func TestParseDevicesListIgnoresNoise(t *testing.T) {
	out := "* daemon not running; starting now at tcp:5037\n* daemon started successfully\nList of devices attached\n" +
		"emulator-5554          device product:sdk_gphone64_arm64 model:sdk_gphone64_arm64 device:emu64xa transport_id:1\n" +
		"R58M1234ABC           unauthorized transport_id:2\n" +
		"adb: device offline\n\n"
	entries := parseDevicesList(out)
	if len(entries) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	if entries[0].Serial != "emulator-5554" || adbState(entries[0].State) != StateOnline || entries[0].Props["model"] != "sdk_gphone64_arm64" {
		t.Fatalf("first entry = %+v", entries[0])
	}
	if entries[1].Serial != "R58M1234ABC" || adbState(entries[1].State) != StateOffline {
		t.Fatalf("second entry = %+v", entries[1])
	}
	if tr, _, _ := classifyTransport("emulator-5554"); tr != TransportEmulator {
		t.Fatal("emulator serial must classify as emulator")
	}
	if tr, host, port := classifyTransport("192.168.1.20:5555"); tr != TransportTCP || host != "192.168.1.20" || port != 5555 {
		t.Fatalf("tcp serial classified as %s %s %d", tr, host, port)
	}
	if tr, _, _ := classifyTransport("R58M1234ABC"); tr != TransportUSB {
		t.Fatal("plain serial must classify as usb")
	}
	for serial, want := range map[string]int{"127.0.0.1:16384": 0, "127.0.0.1:16416": 1, "127.0.0.1:7555": 0} {
		if idx, ok := mumuInstance(serial); !ok || idx != want {
			t.Fatalf("mumuInstance(%s) = %d %v, want %d", serial, idx, ok, want)
		}
	}
	for _, serial := range []string{"127.0.0.1:5555", "192.168.1.20:16384", "127.0.0.1:16400"} {
		if _, ok := mumuInstance(serial); ok {
			t.Fatalf("%s is not a MuMu instance port", serial)
		}
	}
	if parseConnect("failed to connect to '127.0.0.1:16416'") || !parseConnect("connected to 127.0.0.1:16384") {
		t.Fatal("connect output parsing failed")
	}
}

func TestScanDiscoversAndProbes(t *testing.T) {
	w := newWorld()
	p := w.open(t, nil)
	res := mustScan(t, p, true)
	if len(res.Added) != 2 || len(res.Devices) != 2 {
		t.Fatalf("added=%v devices=%d", res.Added, len(res.Devices))
	}
	if got := w.adb.count("connect 127.0.0.1:16384"); got != 0 {
		t.Fatalf("connect called for a device adb already lists: %d", got)
	}
	if got := w.adb.count("connect 127.0.0.1:"); got != len(mumuPorts())-1 {
		t.Fatalf("connect calls = %d, want %d", got, len(mumuPorts())-1)
	}

	mumu, ok := p.Get(mumuSerial)
	if !ok {
		t.Fatal("MuMu not registered")
	}
	if mumu.Name != "MuMu-0" || mumu.Source != SourceMuMu || mumu.Transport != TransportTCP || !mumu.Emulator ||
		mumu.AndroidVersion != "12" || mumu.SDK != 31 || mumu.ABI != "arm64-v8a" || mumu.Host != "127.0.0.1" || mumu.Port != 16384 {
		t.Fatalf("MuMu record = %+v", mumu)
	}
	if caps := mumu.Capabilities; !caps.ADB || !caps.SuRoot || !caps.UIAutomator || caps.RealAttestation || caps.Frida || caps.Proxy || caps.SystemCA || caps.QuicBlocked || caps.MITM {
		t.Fatalf("MuMu capabilities = %+v", caps)
	}
	if mumu.ProxyAddr != "192.168.1.10:8788" {
		t.Fatalf("proxy_addr = %q", mumu.ProxyAddr)
	}

	pixel, _ := p.Get(pixelSerial)
	if pixel.Name != "Pixel 7" || pixel.Source != SourceADB || pixel.Transport != TransportUSB || pixel.Emulator ||
		pixel.SDK != 34 || pixel.Capabilities.SuRoot || !pixel.Capabilities.RealAttestation {
		t.Fatalf("Pixel record = %+v", pixel)
	}

	// The registry survives a restart, and an adb device is offline until a scan
	// sees it again.
	dir := filepath.Dir(filepath.Dir(p.RegistryPath()))
	p.Close()
	p2 := w.open(t, func(o *Options) { o.Dir = dir })
	if d, ok := p2.Get(mumuSerial); !ok || d.State != StateOffline || d.Name != "MuMu-0" || d.Model != "MuMu_v12" || !d.Capabilities.SuRoot {
		t.Fatalf("reloaded MuMu = %+v ok=%v", d, ok)
	}
	// A device adb stops listing goes offline, never away; it comes back when adb
	// lists it again.
	w.mu.Lock()
	w.online = []string{mumuSerial}
	w.mu.Unlock()
	mustScan(t, p2, false)
	if d, _ := p2.Get(pixelSerial); d.State != StateOffline {
		t.Fatalf("Pixel state = %s, want offline", d.State)
	}
	w.mu.Lock()
	w.online = []string{mumuSerial, pixelSerial}
	w.mu.Unlock()
	res = mustScan(t, p2, false)
	if d, _ := p2.Get(pixelSerial); d.State != StateOnline || !slices.Contains(res.Changed, pixelSerial) {
		t.Fatalf("Pixel did not come back: %+v changed=%v", d, res.Changed)
	}
}

func TestScanConnectsMuMuThatAdbDoesNotListYet(t *testing.T) {
	w := newWorld()
	w.mumuListed = false
	p := w.open(t, nil)
	mustScan(t, p, false)
	if got := w.adb.count("connect 127.0.0.1:16384"); got != 1 {
		t.Fatalf("MuMu port tried %d times, want 1", got)
	}
	if _, ok := p.Get(mumuSerial); !ok {
		t.Fatal("MuMu not registered after connect")
	}
	// Switching the MuMu scan off leaves that port alone.
	w.mumuListed = false
	if _, _, _, err := p.SetSettings(Settings{MuMuScan: false}); err != nil {
		t.Fatal(err)
	}
	before := w.adb.count("connect 127.0.0.1:16384")
	mustScan(t, p, false)
	if got := w.adb.count("connect 127.0.0.1:16384"); got != before {
		t.Fatal("MuMu port was tried although mumu_scan is off")
	}
}

func TestLeaseExclusiveScopeAndLRU(t *testing.T) {
	w := newWorld()
	clock := time.Unix(1_000, 0)
	p := w.open(t, func(o *Options) {
		o.Now = func() time.Time { clock = clock.Add(time.Second); return clock }
	})
	mustScan(t, p, true)

	run := Holder{TaskID: "1", TaskName: "任务A", IntentID: 5, Kind: HolderRun}
	l1, err := p.Acquire(mumuSerial, nil, run)
	if err != nil {
		t.Fatalf("acquire MuMu: %v", err)
	}
	if lease := mustLease(t, p, mumuSerial); lease == nil || lease.TaskName != "任务A" || lease.IntentID != 5 || lease.Kind != HolderRun {
		t.Fatalf("lease = %+v", lease)
	}
	if _, err := p.Acquire(mumuSerial, nil, Holder{Kind: HolderCall}); err == nil || !strings.Contains(err.Error(), "任务A") {
		t.Fatalf("second acquire error = %v, want busy naming the holder", err)
	}
	l2, err := p.Acquire("", []string{"real_attestation"}, run)
	if err != nil || l2.DeviceID() != pixelSerial {
		t.Fatalf("acquire by capability = %v %v, want the physical device", l2, err)
	}
	if _, err := p.Acquire("", nil, run); err == nil || !strings.Contains(err.Error(), "空闲") {
		t.Fatalf("acquire with nothing idle error = %v", err)
	}
	if _, err := p.Acquire("", []string{"root"}, run); err == nil || !strings.Contains(err.Error(), "unknown capability") {
		t.Fatalf("unknown capability error = %v", err)
	}
	if _, err := p.Acquire("nope", nil, run); err == nil {
		t.Fatal("unknown serial must fail")
	}
	if d, _ := l1.Device(); d.ID != mumuSerial {
		t.Fatal("lease.Device returned the wrong device")
	}

	l1.Release()
	l1.Release() // idempotent
	if mustLease(t, p, mumuSerial) != nil {
		t.Fatal("lease survived Release")
	}
	l2.Release()

	// Least recently released first: MuMu was given back before the Pixel.
	l3, err := p.Acquire("", nil, Holder{Kind: HolderCall})
	if err != nil || l3.DeviceID() != mumuSerial {
		t.Fatalf("LRU pick = %v %v", l3, err)
	}
	l3.Release()

	// Outside a run the lease lasts for the call and done gives it back.
	if l, done, err := p.Resolve(context.Background(), pixelSerial); err != nil || l.DeviceID() != pixelSerial {
		t.Fatalf("resolve outside a run: %v %v", l, err)
	} else {
		if lease := mustLease(t, p, pixelSerial); lease == nil || lease.Kind != HolderCall {
			t.Fatalf("per-call lease = %+v", lease)
		}
		done()
		if mustLease(t, p, pixelSerial) != nil {
			t.Fatal("per-call lease was not released by done")
		}
	}

	// Inside a run one lease is kept, whatever later calls ask for.
	ctx := context.Background()
	s := p.NewScope(run)
	a, err := s.Acquire(mumuSerial, nil)
	if err != nil {
		t.Fatalf("scope acquire: %v", err)
	}
	if b, err := s.Acquire("", nil); err != nil || b != a {
		t.Fatalf("second scope acquire must return the same lease: %v %v", b, err)
	}
	if _, err := s.Acquire(pixelSerial, nil); err == nil || !strings.Contains(err.Error(), "本 run 已租用") {
		t.Fatalf("switching device inside a run error = %v", err)
	}
	if l, done, err := p.Resolve(WithScope(ctx, s), ""); err != nil || l != a {
		t.Fatalf("resolve inside a run must reuse the lease: %v %v", l, err)
	} else {
		done()
		if mustLease(t, p, mumuSerial) == nil {
			t.Fatal("done must be a no-op for a run lease")
		}
	}
	if ScopeFrom(ctx) != nil || ScopeFrom(WithScope(ctx, s)) != s {
		t.Fatal("scope context round trip failed")
	}
	s.Close()
	s.Close()
	if mustLease(t, p, mumuSerial) != nil {
		t.Fatal("Close must release the run lease")
	}
	if _, err := s.Acquire("", nil); err == nil {
		t.Fatal("acquire after Close must fail")
	}

	// Release and Forget both drop a live lease.
	l4, _ := p.Acquire(mumuSerial, nil, run)
	if _, err := p.Release(mumuSerial); err != nil {
		t.Fatalf("force release: %v", err)
	}
	if mustLease(t, p, mumuSerial) != nil || l4.DeviceID() != mumuSerial {
		t.Fatal("force release left the lease in place")
	}
	l5, _ := p.Acquire(pixelSerial, nil, run)
	n, err := p.Forget(pixelSerial)
	if err != nil || n != 1 {
		t.Fatalf("forget: n=%d err=%v", n, err)
	}
	if _, ok := p.Get(pixelSerial); ok {
		t.Fatal("forgotten device still listed")
	}
	if w.adb.count("disconnect") != 0 {
		t.Fatal("forgetting a usb device must not call adb disconnect")
	}
	l5.Release() // the record is gone; releasing must not panic
	if _, err := p.Forget("ios-0.0.0.0"); err == nil {
		t.Fatal("forgetting an unknown device must fail")
	}
}

func TestProbeAndInitSteps(t *testing.T) {
	w := newWorld()
	p := w.open(t, nil)
	mustScan(t, p, false)

	// A device that was never probed has no capabilities beyond adb itself.
	if mumu, _ := p.Get(mumuSerial); mumu.Capabilities.SuRoot || mumu.Capabilities.UIAutomator {
		t.Fatalf("unprobed capabilities = %+v", mumu.Capabilities)
	}
	if _, _, err := p.Probe(context.Background(), "nope"); err == nil {
		t.Fatal("probe of unknown device must fail")
	}
	d, checks, err := p.Probe(context.Background(), mumuSerial)
	if err != nil {
		t.Fatalf("probe: %v", err)
	}
	status := map[string]Check{}
	for _, c := range checks {
		status[c.Name] = c
	}
	for _, name := range []string{"adb", "su_root", "uiautomator"} {
		if status[name].Status != "ok" {
			t.Fatalf("%s = %+v, want ok", name, status[name])
		}
	}
	if status["real_attestation"].Status != "skip" {
		t.Fatalf("emulator real_attestation = %+v, want skip", status["real_attestation"])
	}
	for _, name := range []string{"proxy", "system_ca", "frida", "quic_blocked"} {
		if status[name].Status == "ok" {
			t.Fatalf("%s = %+v, want not ok on an unprepared device", name, status[name])
		}
	}
	if !d.Capabilities.SuRoot || !d.Capabilities.UIAutomator || d.Capabilities.Proxy || d.Capabilities.MITM {
		t.Fatalf("probe stored %+v", d.Capabilities)
	}
	if !strings.Contains(status["proxy"].Detail, "192.168.1.10:8788") {
		t.Fatalf("proxy check should name the expected proxy: %+v", status["proxy"])
	}

	if pixel, _, err := p.Probe(context.Background(), pixelSerial); err != nil {
		t.Fatalf("probe pixel: %v", err)
	} else if pixel.Capabilities.SuRoot || !pixel.Capabilities.RealAttestation {
		t.Fatalf("pixel probe stored %+v", pixel.Capabilities)
	}

	// Proxy, CA (classic store on Android ≤ 13) and QUIC on the rooted emulator.
	d, checks, err = p.Init(context.Background(), mumuSerial, []string{"proxy", "ca", "quic"})
	if err != nil {
		t.Fatalf("init: %v", err)
	}
	if len(checks) != 3 {
		t.Fatalf("checks = %+v", checks)
	}
	for _, c := range checks {
		if c.Status != "ok" {
			t.Fatalf("init step %+v, want ok", c)
		}
	}
	if !d.Capabilities.Proxy || !d.Capabilities.SystemCA || !d.Capabilities.QuicBlocked || !d.Capabilities.MITM {
		t.Fatalf("init stored %+v", d.Capabilities)
	}
	if w.proxy != "192.168.1.10:8788" {
		t.Fatalf("device proxy = %q", w.proxy)
	}
	w.mu.Lock()
	script, cert := w.pushed["/data/local/tmp/artex-ca-install.sh"], w.pushed["/data/local/tmp/artex-"+testCertHash]
	w.mu.Unlock()
	if !strings.Contains(script, "remount") || !strings.Contains(script, "nsenter") || !strings.Contains(script, "cacerts-added") {
		t.Fatalf("Android 12 must try the persistent install first, then the mounted one, and always fill the user store:\n%s", script)
	}
	if !strings.Contains(checks[1].Detail, "系统证书") || strings.Contains(checks[1].Detail, "失效") || !strings.Contains(checks[1].Detail, "用户证书") {
		t.Fatalf("a writable system partition gets a persistent certificate plus the user store: %+v", checks[1])
	}
	if !strings.Contains(cert, "BEGIN CERTIFICATE") {
		t.Fatalf("pushed certificate = %q", cert)
	}

	// Without root every privileged step fails and says why.
	if _, checks, err = p.Init(context.Background(), pixelSerial, []string{"ca", "quic", "frida"}); err != nil {
		t.Fatalf("init pixel: %v", err)
	}
	for _, c := range checks {
		if c.Status != "fail" || !strings.Contains(c.Detail, "root") {
			t.Fatalf("pixel step %+v, want a failure that names the missing root", c)
		}
	}
	if _, _, err := p.Init(context.Background(), mumuSerial, []string{"reboot"}); err == nil {
		t.Fatal("unknown init step must fail")
	}
	// A rooted device without frida-server configured reports that, not a crash.
	if _, checks, err = p.Init(context.Background(), mumuSerial, []string{"frida"}); err != nil {
		t.Fatalf("init frida: %v", err)
	} else if last := checks[len(checks)-1]; last.Status != "fail" || !strings.Contains(last.Detail, "frida_server_path") {
		t.Fatalf("frida step = %+v", checks)
	}

	// A rooted device whose system partition refuses writes (MuMu): the store is
	// mounted, and the lookup through zygote sees it on the next run.
	w.mu.Lock()
	w.caOnSys = false
	w.caOnUser = false
	w.caReadOnly = true
	w.mu.Unlock()
	if _, checks, err = p.Init(context.Background(), mumuSerial, []string{"ca"}); err != nil {
		t.Fatalf("init mounted: %v", err)
	} else if checks[0].Status != "ok" || !strings.Contains(checks[0].Detail, "临时挂载") {
		t.Fatalf("mounted step = %+v", checks[0])
	}
	if probed, _, err := p.Probe(context.Background(), mumuSerial); err != nil || !probed.Capabilities.SystemCA || !probed.Capabilities.MITM {
		t.Fatalf("probe after a mounted install: caps=%+v err=%v", probed.Capabilities, err)
	}
	if _, checks, err = p.Init(context.Background(), mumuSerial, []string{"ca"}); err != nil {
		t.Fatalf("init again: %v", err)
	} else if !strings.Contains(checks[0].Detail, "已存在") {
		t.Fatalf("second init = %+v", checks[0])
	}
	// The user store lost the certificate, as after an install by an older version:
	// the script runs again although the system store still has it.
	w.mu.Lock()
	w.caOnUser = false
	w.caRootMount = true
	w.mu.Unlock()
	if _, checks, err = p.Init(context.Background(), mumuSerial, []string{"ca"}); err != nil {
		t.Fatalf("init after losing the user store: %v", err)
	} else if checks[0].Status != "ok" || !strings.Contains(checks[0].Detail, "重启后失效）") || strings.Contains(checks[0].Detail, "之后启动") || !strings.Contains(checks[0].Detail, "用户证书") {
		t.Fatalf("root-mounted step = %+v", checks[0])
	}

	// Android 14+ keeps the store in the conscrypt APEX: always the mounted install.
	w.mu.Lock()
	w.mumuSDK = "34"
	w.caOnSys = false
	w.caOnUser = false
	w.caRootMount = false
	w.mu.Unlock()
	mustScan(t, p, false)
	if _, checks, err = p.Init(context.Background(), mumuSerial, []string{"ca"}); err != nil {
		t.Fatalf("init apex: %v", err)
	} else if checks[0].Status != "ok" || !strings.Contains(checks[0].Detail, "临时挂载") {
		t.Fatalf("apex step = %+v", checks[0])
	}
	w.mu.Lock()
	script = w.pushed["/data/local/tmp/artex-ca-install.sh"]
	w.mu.Unlock()
	if !strings.Contains(script, "tmpfs") || !strings.Contains(script, "nsenter") {
		t.Fatalf("Android 14 must use the mounted install script:\n%s", script)
	}
}

func TestIOSRegistrationAndRename(t *testing.T) {
	p := newWorld().open(t, nil)
	if _, err := p.RegisterIOS(IOSRegistration{Host: "not-an-ip"}); err == nil {
		t.Fatal("invalid host must fail")
	}
	if _, err := p.RegisterIOS(IOSRegistration{Host: "192.168.1.23", Port: 70000}); err == nil {
		t.Fatal("out-of-range port must fail")
	}
	d, err := p.RegisterIOS(IOSRegistration{Host: "192.168.1.23", Name: "我的 iPhone", Jailbreak: true, Note: "test"})
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	if d.ID != "ios-192.168.1.23" || d.Kind != KindIOS || d.Source != SourceIOS || d.Transport != TransportProxy ||
		!d.Capabilities.MITM || !d.Capabilities.StoreKitIOS || !d.Capabilities.Jailbreak || d.Capabilities.ADB {
		t.Fatalf("ios device = %+v", d)
	}
	if d.ProxyAddr != "192.168.1.10:8788" {
		t.Fatalf("ios proxy_addr = %q", d.ProxyAddr)
	}
	if _, err := p.Acquire(d.ID, nil, Holder{Kind: HolderRun}); err == nil {
		t.Fatal("an iOS device cannot be leased")
	}
	empty := ""
	if d, err = p.Rename(d.ID, nil, &empty); err != nil || d.Note != "" {
		t.Fatalf("clear note = %+v err=%v", d, err)
	}
	blank := "  "
	if _, err := p.Rename(d.ID, &blank, nil); err == nil {
		t.Fatal("blank name must fail")
	}
	name, note := "备机", "越狱"
	if d, err = p.Rename(d.ID, &name, &note); err != nil || d.Name != "备机" || d.Note != "越狱" {
		t.Fatalf("rename = %+v err=%v", d, err)
	}
	if d, _ := p.Get(d.ID); d.Name != "备机" {
		t.Fatal("rename was not stored")
	}
	// Re-registering the same host updates the entry instead of adding one.
	if d, err = p.RegisterIOS(IOSRegistration{Host: "192.168.1.23", Name: "iPhone 15"}); err != nil || len(p.List()) != 1 || d.Name != "iPhone 15" {
		t.Fatalf("re-register = %+v err=%v list=%d", d, err, len(p.List()))
	}
	if n, err := p.Forget(d.ID); err != nil || n != 1 || len(p.List()) != 0 {
		t.Fatalf("forget ios: n=%d err=%v", n, err)
	}
}

func TestSetSettingsReResolvesADB(t *testing.T) {
	p := newWorld().open(t, nil)
	if _, _, _, err := p.SetSettings(Settings{FridaServerPath: "/nonexistent/frida-server"}); err == nil {
		t.Fatal("missing frida-server path must fail")
	}
	adb := filepath.Join(t.TempDir(), "platform-tools", "adb")
	if err := os.MkdirAll(filepath.Dir(adb), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(adb, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	s, st, _, err := p.SetSettings(Settings{ADBPath: filepath.Dir(adb), MuMuScan: true})
	if err != nil {
		t.Fatalf("set settings: %v", err)
	}
	if s.PythonPath != "python3" || !s.MuMuScan {
		t.Fatalf("defaults were not kept: %+v", s)
	}
	if !st.Available || st.Path != adb || st.Error != "" {
		t.Fatalf("adb status = %+v, want the directory's adb", st)
	}
	if p.ADBStatus().Path != adb || p.Settings().ADBPath != filepath.Dir(adb) {
		t.Fatal("setting was neither applied nor persisted")
	}
}

func TestAndroidCertHashMatchesLegacyFilename(t *testing.T) {
	if got := androidCertHash([]byte(testCAPEM)); got != testCertHash {
		t.Fatalf("android cert hash = %q, want %q", got, testCertHash)
	}
	if androidCertHash([]byte("not a cert")) != "" {
		t.Fatal("garbage must produce no hash")
	}
}

// The exec runner passes arguments to a real process untouched and merges stderr
// into the error, which is how adb reports most failures.
func TestExecRunnerAgainstScriptedADB(t *testing.T) {
	script := filepath.Join(t.TempDir(), "adb")
	body := "#!/bin/sh\n" +
		"if [ \"$1 $2\" = \"devices -l\" ]; then echo 'List of devices attached'; echo 'emulator-5554 device product:p model:Pixel_6 device:d'; exit 0; fi\n" +
		"if [ \"$1\" = \"connect\" ]; then echo \"failed to connect to '$2'\" >&2; exit 1; fi\n" +
		"echo \"args=$*\"\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	p, err := Open(Options{
		Dir:      t.TempDir(),
		ADBPath:  filepath.Dir(script),
		LookPath: func(string) (string, error) { return "", errors.New("not on PATH") },
		Glob:     func(string) ([]string, error) { return nil, nil },
		Log:      func(string, ...any) {},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if st := p.ADBStatus(); !st.Available || st.Path != script {
		t.Fatalf("adb status = %+v", st)
	}
	res, err := p.Scan(context.Background(), false)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if len(res.Devices) != 1 || res.Devices[0].ID != "emulator-5554" || res.Devices[0].State != StateOnline ||
		res.Devices[0].Transport != TransportEmulator || res.Devices[0].Name != "emulator-5554" {
		t.Fatalf("scan result = %+v", res)
	}
	if out, err := p.Shell(context.Background(), "emulator-5554", "su -c 'echo a b'"); err != nil || !strings.Contains(out, "args=-s emulator-5554 shell su -c 'echo a b'") {
		t.Fatalf("shell call = %q err=%v", out, err)
	}
	var ee *ExitError
	if _, err := p.adb(context.Background(), time.Second, "connect", "127.0.0.1:16384"); !errors.As(err, &ee) || ee.Code != 1 {
		t.Fatalf("connect error = %v, want an ExitError with code 1", err)
	}
	if _, err := p.adbOutput(context.Background(), time.Second, "exec-out", "x"); err != nil {
		t.Fatalf("exec-out: %v", err)
	}
}

func TestForwardLetsAdbPickThePortAndRechecksTheList(t *testing.T) {
	w := newWorld()
	p := w.open(t, nil)
	ctx := context.Background()
	port, err := p.Forward(ctx, mumuSerial, 27042)
	if err != nil || port != 40000 {
		t.Fatalf("first forward = %d %v, want the port adb chose", port, err)
	}
	if again, err := p.Forward(ctx, mumuSerial, 27042); err != nil || again != port {
		t.Fatalf("second forward = %d %v, want the same port %d", again, err, port)
	}
	if got := w.adb.count("-s " + mumuSerial + " forward tcp:0 tcp:27042"); got != 1 {
		t.Fatalf("adb was asked for a new mapping %d times, want 1", got)
	}
	// A restarted adb server drops every mapping: the pool notices and remaps.
	w.mu.Lock()
	w.forwards = map[string]string{}
	w.mu.Unlock()
	renewed, err := p.Forward(ctx, mumuSerial, 27042)
	if err != nil || renewed != 40001 {
		t.Fatalf("forward after an adb restart = %d %v, want a fresh port", renewed, err)
	}
	// Each device gets its own mapping for the same remote port.
	if port, err := p.Forward(ctx, pixelSerial, 27042); err != nil || port != 40002 || w.forwards[pixelSerial+"|27042"] != "40002" {
		t.Fatalf("second device forward = %d %v", port, err)
	}
}

func TestForwardReportsAMappingAdbDidNotCreate(t *testing.T) {
	w := newWorld()
	w.adb.fn = func(args []string) (string, error) {
		if args[0] == "-s" && args[2] == "forward" {
			return "", nil // says nothing, lists nothing
		}
		return w.run(args)
	}
	p := w.open(t, nil)
	if _, err := p.Forward(context.Background(), mumuSerial, 27042); err == nil || !strings.Contains(err.Error(), "adb forward 未生效") {
		t.Fatalf("forward without a mapping error = %v", err)
	}
}

// shSyntaxCheck parses a script with the host sh, as the device shell would before
// running it. It is skipped where no sh exists.
func shSyntaxCheck(script string) error {
	sh, err := exec.LookPath("sh")
	if err != nil {
		return nil
	}
	f, err := os.CreateTemp("", "artex-sh-*.sh")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := f.WriteString(script); err != nil {
		f.Close()
		return err
	}
	f.Close()
	out, err := exec.Command(sh, "-n", f.Name()).CombinedOutput()
	if err != nil {
		return fmt.Errorf("syntax error: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

func TestRescanOnOpenBringsRegisteredDevicesBack(t *testing.T) {
	w := newWorld()
	dir := t.TempDir()
	p := w.open(t, func(o *Options) { o.Dir = dir })
	mustScan(t, p, false)
	p.Close()

	// Without the option a restart leaves adb devices offline until a manual scan.
	p2 := w.open(t, func(o *Options) { o.Dir = dir })
	time.Sleep(150 * time.Millisecond)
	if d, _ := p2.Get(mumuSerial); d.State != StateOffline {
		t.Fatalf("without RescanOnOpen the device came back as %s", d.State)
	}
	p2.Close()

	p3 := w.open(t, func(o *Options) { o.Dir = dir; o.RescanOnOpen = true })
	deadline := time.Now().Add(5 * time.Second)
	for {
		if d, _ := p3.Get(mumuSerial); d.State == StateOnline {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("RescanOnOpen did not bring the device back")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
