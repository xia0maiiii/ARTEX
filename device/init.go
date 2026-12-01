package device

import (
	"context"
	"crypto/md5"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/device/frida"
)

// InitSteps are the environment steps Init knows how to run, in their default order.
var InitSteps = []string{"proxy", "ca", "frida", "quic"}

// normalizeSteps validates the requested init steps; none means all of them.
func normalizeSteps(steps []string) ([]string, error) {
	if len(steps) == 0 {
		return append([]string(nil), InitSteps...), nil
	}
	known := map[string]bool{}
	for _, s := range InitSteps {
		known[s] = true
	}
	var out []string
	seen := map[string]bool{}
	for _, raw := range steps {
		s := strings.ToLower(strings.TrimSpace(raw))
		if !known[s] {
			return nil, fmt.Errorf("未知的初始化步骤 %q（可选 %s）", raw, strings.Join(InitSteps, ", "))
		}
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out, nil
}

// androidCertHash computes Android's legacy subject_hash_old certificate filename
// (`<8 hex>.0`) for a PEM certificate; "" when the PEM does not parse.
func androidCertHash(pemBytes []byte) string {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return ""
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return ""
	}
	sum := md5.Sum(cert.RawSubject)
	return fmt.Sprintf("%08x.0", binary.LittleEndian.Uint32(sum[:4]))
}

// Init prepares an android device for traffic work: point it at the recording proxy,
// trust the proxy CA as a system certificate, start frida-server, and keep QUIC from
// bypassing the proxy. Each step reports its own outcome; a failing step does not stop
// the others.
func (p *Pool) Init(ctx context.Context, id string, steps []string) (Device, []Check, error) {
	lock := p.deviceLock(id)
	lock.Lock()
	defer lock.Unlock()
	d, ok := p.Get(id)
	if !ok {
		return Device{}, nil, fmt.Errorf("设备 %s 未登记", id)
	}
	if d.Kind != KindAndroid {
		return Device{}, nil, fmt.Errorf("%s 不是 adb 设备", id)
	}
	if d.State != StateOnline {
		return Device{}, nil, fmt.Errorf("设备 %s 离线", id)
	}
	steps, err := normalizeSteps(steps)
	if err != nil {
		return Device{}, nil, err
	}
	var checks []Check
	proxy := p.proxyInfo()
	caps := d.Capabilities
	ran := map[string]bool{}
	for _, step := range steps {
		ran[step] = true
		switch step {
		case "proxy":
			caps.Proxy = false
			checks = append(checks, p.initProxy(ctx, &d, proxy, &caps))
		case "ca":
			caps.SystemCA = false
			checks = append(checks, p.initCA(ctx, &d, proxy, &caps)...)
		case "frida":
			caps.Frida = false
			checks = append(checks, p.initFrida(ctx, &d, &caps)...)
		case "quic":
			caps.QuicBlocked = false
			checks = append(checks, p.initQuic(ctx, &d, &caps))
		}
	}
	// Only the steps that ran write their own fields back, onto the record as it is
	// now: a Probe or Scan that observed other fields meanwhile keeps its answer.
	d, ok, err = p.storeUpdates(id, func(cur *Device) {
		if ran["proxy"] {
			cur.Capabilities.Proxy = caps.Proxy
		}
		if ran["ca"] {
			cur.Capabilities.SystemCA = caps.SystemCA
		}
		if ran["frida"] {
			cur.Capabilities.Frida = caps.Frida
			cur.FridaPort = d.FridaPort
			cur.FridaVersion = d.FridaVersion
		}
		if ran["quic"] {
			cur.Capabilities.QuicBlocked = caps.QuicBlocked
		}
	})
	if err != nil {
		return decorate(d, proxy), checks, err
	}
	if !ok {
		return Device{}, checks, fmt.Errorf("设备 %s 已被移除", id)
	}
	return decorate(d, proxy), checks, nil
}

func (p *Pool) initProxy(ctx context.Context, d *Device, proxy ProxyInfo, caps *Capabilities) Check {
	c := Check{Name: "proxy"}
	if proxy.ProxyAddr == "" {
		c.Status, c.Detail = "fail", "ARTEX 流量代理未监听局域网（用 -proxy 0.0.0.0:8788 启动）"
		return c
	}
	if _, err := p.Shell(ctx, d.Serial, "settings put global http_proxy "+proxy.ProxyAddr); err != nil {
		c.Status, c.Detail = "fail", err.Error()
		return c
	}
	out, err := p.Shell(ctx, d.Serial, "settings get global http_proxy")
	cur := strings.TrimPrefix(firstLine(out), "http://")
	if err != nil || cur != proxy.ProxyAddr {
		c.Status, c.Detail = "fail", fmt.Sprintf("设置后读回为 %q（期望 %s）", cur, proxy.ProxyAddr)
		return c
	}
	caps.Proxy = true
	c.Status, c.Detail = "ok", "全局代理已指向 "+proxy.ProxyAddr
	return c
}

// caInstallScript installs the proxy CA for the apps of this device. It always puts
// the certificate into the user store: Chrome keeps its own root store and only adds
// what the user installed. For the system store, Android 13 and below with a
// writable system partition get a persistent file. Everything else, a read-only
// system partition (emulators) and Android 14+, gets a tmpfs copy of the store
// bind-mounted over it. On Android 13 and below one mount in the root namespace
// reaches zygote, the running apps and the processes zygote pre-forks; elsewhere
// the copy is bound inside each zygote namespace, so only apps started afterwards
// see it. A reboot undoes all of it.
const caInstallScript = `h='%s'
src=/data/local/tmp/artex-$h
sysdir=/system/etc/security/cacerts
apexdir=/apex/com.android.conscrypt/cacerts
stage=/data/local/tmp/artex-ca-stage
[ -f "$src" ] || { echo "cert missing"; exit 1; }
# The store's own SELinux label (system_security_cacerts_file on newer builds) is
# the one apps read system certificates through.
ctx=$(ls -Zd "$sysdir" 2>/dev/null | cut -d' ' -f1)
case "$ctx" in u:object_r:*:s0) ;; *) ctx=u:object_r:system_file:s0;; esac
users=0
for ud in /data/misc/user/[0-9]*; do
  [ -d "$ud" ] || continue
  mkdir -p "$ud/cacerts-added" 2>/dev/null || continue
  cp "$src" "$ud/cacerts-added/$h" 2>/dev/null || continue
  chown system:system "$ud/cacerts-added/$h" 2>/dev/null
  chmod 644 "$ud/cacerts-added/$h"
  users=$((users+1))
done
echo "user store: $users"
[ -d "$apexdir" ] || apexdir=""
if [ -z "$apexdir" ]; then
  if [ -f "$sysdir/$h" ]; then echo present; exit 0; fi
  mount -o rw,remount /system 2>/dev/null || mount -o rw,remount / 2>/dev/null
  if touch "$sysdir/.artex-write-test" 2>/dev/null; then
    rm -f "$sysdir/.artex-write-test"
    status=1
    if cp "$src" "$sysdir/$h"; then
      chown 0:0 "$sysdir/$h"
      chmod 644 "$sysdir/$h"
      chcon "$ctx" "$sysdir/$h" 2>/dev/null
      echo installed
      status=0
    else
      echo "copy failed"
    fi
    mount -o ro,remount /system 2>/dev/null || mount -o ro,remount / 2>/dev/null
    exit $status
  fi
fi
procs=$(ps -A -o PID,NAME 2>/dev/null | grep -i -E '(^|[[:space:]])(zygote|usap)')
pids=$(echo "$procs" | while read -r pid ignore; do echo "$pid"; done)
[ -n "$pids" ] || { echo "no zygote process found"; exit 1; }
stage_store() {
  if ! grep -qs " $stage tmpfs" /proc/mounts; then
    rm -rf "$stage"
    mkdir -p "$stage" || { echo "mkdir failed"; exit 1; }
    mount -t tmpfs tmpfs "$stage" || { echo "tmpfs mount failed"; exit 1; }
    cp "$sysdir"/* "$stage"/ 2>/dev/null
    [ -z "$apexdir" ] || cp "$apexdir"/* "$stage"/ 2>/dev/null
  fi
  cp "$src" "$stage/$h" || { echo "stage failed"; exit 1; }
  chown 0:0 "$stage" "$stage"/*
  chmod 755 "$stage"
  chmod 644 "$stage"/*
  chcon "$ctx" "$stage" "$stage"/* 2>/dev/null
}
everywhere() {
  miss=0
  for pid in $pids; do
    nsenter --mount="/proc/$pid/ns/mnt" -- test -f "$sysdir/$h" 2>/dev/null || miss=1
  done
  [ "$miss" = 0 ]
}
# One mount in the root namespace reaches zygote, the apps already running and the
# processes zygote keeps pre-forked, because they all take mount events from the
# root. It is made only where the store is not visible yet, so a second run adds
# nothing. The APEX directory of Android 14+ does not exist in the root namespace.
if [ -z "$apexdir" ] && ! [ -f "$sysdir/$h" ]; then
  stage_store
  mount --bind "$stage" "$sysdir" 2>/dev/null || echo "root mount failed"
fi
if everywhere; then echo "present, mounted"; exit 0; fi
# Namespaces that take no mount events from the root get the store bound inside
# each zygote; apps started afterwards inherit it, running ones do not. A usap
# process lives only briefly and may be gone since the listing: it is skipped,
# and only a zygote that cannot be mounted aborts the run. The loop reads the
# listing from a here-document so it stays in this shell and keeps n.
stage_store
n=0
while read -r pid name; do
  [ -d "/proc/$pid" ] || continue
  if nsenter --mount="/proc/$pid/ns/mnt" -- test -f "$sysdir/$h" 2>/dev/null; then n=$((n+1)); continue; fi
  if nsenter --mount="/proc/$pid/ns/mnt" -- /system/bin/mount --bind "$stage" "$sysdir" 2>/dev/null; then
    [ -z "$apexdir" ] || nsenter --mount="/proc/$pid/ns/mnt" -- /system/bin/mount --bind "$stage" "$apexdir" 2>/dev/null
    n=$((n+1))
    continue
  fi
  echo "mount failed in $name $pid"
  case "$name" in zygote*) exit 1 ;; esac
done <<EOF
$procs
EOF
echo "mounted in $n zygote namespaces"
[ -f "$stage/$h" ] && echo installed
`

// caVisibleScript prints the certificate hash when the proxy CA is in the system
// store and `user` when the user store holds it. A mounted store exists only inside
// zygote's mount namespace, where apps inherit it from, so that namespace is asked too.
const caVisibleScript = `h='%s'
if [ -f /system/etc/security/cacerts/$h ] || [ -f /apex/com.android.conscrypt/cacerts/$h ]; then
  echo $h
else
  z=$(ps -A -o PID,NAME 2>/dev/null | grep -i -E '(^|[[:space:]])zygote' | head -n 1 | while read -r pid ignore; do echo "$pid"; done)
  [ -n "$z" ] && nsenter --mount="/proc/$z/ns/mnt" -- test -f /system/etc/security/cacerts/$h 2>/dev/null && echo $h
fi
[ -f /data/misc/user/0/cacerts-added/$h ] && echo user
`

func (p *Pool) initCA(ctx context.Context, d *Device, proxy ProxyInfo, caps *Capabilities) []Check {
	c := Check{Name: "ca"}
	if proxy.AndroidCertHash == "" || len(proxy.CAPEM) == 0 {
		c.Status, c.Detail = "fail", "代理 CA 未就绪"
		return []Check{c}
	}
	mode, _ := p.rootMode(ctx, *d)
	if mode == "" {
		c.Status, c.Detail = "fail", "需要 root（su -c）才能安装系统证书"
		return []Check{c}
	}
	hash := proxy.AndroidCertHash
	if out, err := p.caVisible(ctx, *d, mode, hash); err == nil && strings.Contains(out, hash) && strings.Contains(out, "user") {
		caps.SystemCA = true
		c.Status, c.Detail = "ok", "已存在 "+hash
		return []Check{c}
	}

	cert, err := os.CreateTemp("", "artex-ca-*.0")
	if err != nil {
		c.Status, c.Detail = "fail", err.Error()
		return []Check{c}
	}
	certName := cert.Name()
	_, werr := cert.Write(proxy.CAPEM)
	cert.Close()
	defer os.Remove(certName)
	if werr != nil {
		c.Status, c.Detail = "fail", werr.Error()
		return []Check{c}
	}
	remote := "/data/local/tmp/artex-" + hash
	if _, err := p.Push(ctx, d.Serial, certName, remote); err != nil {
		c.Status, c.Detail = "fail", err.Error()
		return []Check{c}
	}
	defer p.Shell(context.WithoutCancel(ctx), d.Serial, "rm -f "+remote+" /data/local/tmp/artex-ca-install.sh")

	script := fmt.Sprintf(caInstallScript, hash)
	scriptFile, err := os.CreateTemp("", "artex-ca-install-*.sh")
	if err != nil {
		c.Status, c.Detail = "fail", err.Error()
		return []Check{c}
	}
	scriptName := scriptFile.Name()
	_, werr = scriptFile.WriteString(script)
	scriptFile.Close()
	defer os.Remove(scriptName)
	if werr != nil {
		c.Status, c.Detail = "fail", werr.Error()
		return []Check{c}
	}
	if _, err := p.Push(ctx, d.Serial, scriptName, "/data/local/tmp/artex-ca-install.sh"); err != nil {
		c.Status, c.Detail = "fail", err.Error()
		return []Check{c}
	}
	out, _, err := p.shellRoot(ctx, *d, "sh /data/local/tmp/artex-ca-install.sh")
	out = strings.TrimSpace(out)
	if err != nil || !scriptSucceeded(out) {
		c.Status = "fail"
		c.Detail = "安装脚本未完成: " + clipText(out, 300)
		if err != nil {
			c.Detail += " (" + err.Error() + ")"
		}
		return []Check{c}
	}
	caps.SystemCA = true
	c.Status = "ok"
	c.Detail = "已安装 " + hash
	switch {
	case strings.Contains(out, "zygote namespaces"):
		c.Detail += "（临时挂载，重启后失效；之后启动的应用才信任）"
	case strings.Contains(out, "mounted"):
		c.Detail += "（临时挂载，重启后失效）"
	default:
		c.Detail += "（系统证书）"
	}
	if usersInstalled(out) > 0 {
		c.Detail += "；另装为用户证书，只认用户证书的应用（如新版 Chrome）重启后信任"
	}
	return []Check{c}
}

// scriptSucceeded reports whether the install script ended with the certificate in
// the system store, freshly or from an earlier run.
func scriptSucceeded(out string) bool {
	return strings.Contains(out, "installed") || strings.Contains(out, "present")
}

// usersInstalled is the number of device users whose user store received the
// certificate, as the install script reports it.
func usersInstalled(out string) int {
	for line := range strings.SplitSeq(out, "\n") {
		if count, ok := strings.CutPrefix(strings.TrimSpace(line), "user store: "); ok {
			n, _ := strconv.Atoi(strings.TrimSpace(count))
			return n
		}
	}
	return 0
}

// caVisible says where the proxy CA is installed: the hash is printed when the
// system store holds it, `user` when the user store does. A store mounted over the
// system one exists only inside zygote's mount namespace, where apps inherit it
// from, so a rooted device is asked through zygote as well.
func (p *Pool) caVisible(ctx context.Context, d Device, mode, hash string) (string, error) {
	if mode == "" {
		return p.Shell(ctx, d.Serial, "ls /system/etc/security/cacerts/"+hash+" /apex/com.android.conscrypt/cacerts/"+hash+" 2>/dev/null")
	}
	out, _, err := p.shellRoot(ctx, d, fmt.Sprintf(caVisibleScript, hash))
	return out, err
}

func (p *Pool) initFrida(ctx context.Context, d *Device, caps *Capabilities) []Check {
	c := Check{Name: "frida"}
	mode, _ := p.rootMode(ctx, *d)
	if mode == "" {
		c.Status, c.Detail = "fail", "需要 root（su -c）才能启动 frida-server"
		return []Check{c}
	}
	if d.ABI == "" {
		c.Status, c.Detail = "fail", "未知设备 ABI，先执行探测"
		return []Check{c}
	}
	p.mu.RLock()
	bin := p.reg.Settings.FridaServerPath
	p.mu.RUnlock()
	if bin == "" {
		c.Status, c.Detail = "fail", "未配置 frida_server_path（主机上的 frida-server，版本需与 frida python 模块一致）"
		return []Check{c}
	}
	var checks []Check
	st := p.fridaStatusReady(ctx)
	hostModule := st.PythonAvailable && st.ModuleAvailable
	steps, err := p.bridge().EnsureServer(ctx, d.Serial, d.ABI, mode == "su")
	for _, s := range steps {
		checks = append(checks, Check{Name: "frida:" + s.Name, Status: s.Status, Detail: s.Detail})
	}
	started := stepStatus(steps, "start") == "ok"
	if err != nil && (hostModule || !started) {
		checks = append(checks, Check{Name: "frida", Status: "fail", Detail: err.Error()})
		return checks
	}
	if !started {
		c.Status, c.Detail = "fail", "frida-server 未能启动"
		checks = append(checks, c)
		return checks
	}
	if hostModule {
		running, ver, perr := p.bridge().Probe(ctx, d.Serial)
		switch {
		case perr != nil:
			c.Status, c.Detail = "fail", perr.Error()
		case !running:
			c.Status, c.Detail = "fail", "frida-server 已推送并启动，但握手失败"
		default:
			port, ferr := p.Forward(ctx, d.Serial, 27042)
			if ferr != nil {
				c.Status, c.Detail = "fail", ferr.Error()
				break
			}
			caps.Frida = true
			d.FridaPort = port
			d.FridaVersion = ver
			c.Status, c.Detail = "ok", fmt.Sprintf("frida-server 运行中，转发到 127.0.0.1:%d", port)
		}
		checks = append(checks, c)
		return checks
	}
	// Without the host python module the handshake cannot be checked: verify failed
	// for that reason alone, so it is reported as skipped, and a server process —
	// ARTEX's own or the shared one — is the best evidence left. pidof names the
	// processes instead of grepping the listing, which also matched itself.
	for i := range checks {
		if checks[i].Name == "frida:verify" && checks[i].Status == "fail" {
			checks[i].Status, checks[i].Detail = "skip", "主机缺少 frida python 模块，未做握手验证"
		}
	}
	out, _ := p.Shell(ctx, d.Serial, frida.RunningServerCmd)
	if pid := firstLine(out); pid != "" {
		port, _ := p.Forward(ctx, d.Serial, 27042)
		caps.Frida = true
		d.FridaPort = port
		c.Status, c.Detail = "ok", "frida-server 进程在运行（pid "+pid+"；主机缺少 frida python 模块，未做握手验证）"
	} else {
		c.Status, c.Detail = "fail", "未见 frida-server 进程"
	}
	checks = append(checks, c)
	return checks
}

// stepStatus is the outcome of the named EnsureServer step, "" when there is none.
func stepStatus(steps []frida.Step, name string) string {
	for _, s := range steps {
		if s.Name == name {
			return s.Status
		}
	}
	return ""
}

func (p *Pool) initQuic(ctx context.Context, d *Device, caps *Capabilities) Check {
	c := Check{Name: "quic"}
	mode, _ := p.rootMode(ctx, *d)
	if mode == "" {
		c.Status, c.Detail = "fail", "需要 root（su -c）才能修改 iptables"
		return c
	}
	rule := "-p udp --dport 443 -j REJECT"
	if _, _, err := p.shellRoot(ctx, *d, "iptables -C OUTPUT "+rule); err == nil {
		caps.QuicBlocked = true
		c.Status, c.Detail = "ok", "已存在 UDP 443 屏蔽规则"
		return c
	}
	if out, _, err := p.shellRoot(ctx, *d, "iptables -I OUTPUT 1 "+rule); err != nil {
		c.Status, c.Detail = "fail", clipText(strings.TrimSpace(out)+" "+err.Error(), 300)
		return c
	}
	if _, _, err := p.shellRoot(ctx, *d, "iptables -C OUTPUT "+rule); err != nil {
		c.Status, c.Detail = "fail", "规则插入后未能确认"
		return c
	}
	caps.QuicBlocked = true
	c.Status, c.Detail = "ok", "已屏蔽 UDP 443（QUIC 回退到 TCP，进入代理）"
	return c
}
