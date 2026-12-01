package device

import (
	"context"
	"fmt"
	"regexp"
	"strings"
)

var quicRuleRe = regexp.MustCompile(`-p udp .*--dport 443 -j (REJECT|DROP)`)

func okFail(ok bool) string {
	if ok {
		return "ok"
	}
	return "fail"
}

// firstLine trims an adb shell answer down to its first line without CR.
func firstLine(out string) string {
	line, _, _ := strings.Cut(out, "\n")
	return strings.TrimRight(strings.TrimSpace(line), "\r")
}

// detectRoot finds out how a root shell is obtained: the adb shell itself already runs
// as root, or `su -c` works. Empty when neither does.
func (p *Pool) detectRoot(ctx context.Context, d Device) (mode, detail string) {
	if out, err := p.Shell(ctx, d.Serial, "id"); err == nil && strings.Contains(out, "uid=0(") {
		return "adb", "adb shell 已是 root"
	}
	out, err := p.Shell(ctx, d.Serial, "su -c id")
	if err == nil && strings.Contains(out, "uid=0(") {
		return "su", "su -c 可用"
	}
	detail = "无 root（su 不可用）"
	if txt := strings.TrimSpace(out); txt != "" {
		if len(txt) > 160 {
			txt = txt[:160] + "…"
		}
		detail += ": " + txt
	}
	return "", detail
}

// rootMode returns the cached root mode, observing it on first use.
func (p *Pool) rootMode(ctx context.Context, d Device) (string, error) {
	if d.rootMode != "" {
		return d.rootMode, nil
	}
	mode, _ := p.detectRoot(ctx, d)
	p.mu.Lock()
	if cur := p.reg.Devices[d.ID]; cur != nil {
		cur.rootMode = mode
		cur.Capabilities.SuRoot = mode != ""
	}
	p.mu.Unlock()
	return mode, nil
}

// Probe re-observes what an android device can currently do and stores the result.
// It never waits for another device: runs on the same device take turns.
func (p *Pool) Probe(ctx context.Context, id string) (Device, []Check, error) {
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
	caps := d.Capabilities
	caps.ADB = true
	proxy := p.proxyInfo()
	checks := []Check{{Name: "adb", Status: "ok", Detail: "在线"}}

	mode, rootDetail := p.detectRoot(ctx, d)
	caps.SuRoot = mode != ""
	checks = append(checks, Check{Name: "su_root", Status: okFail(caps.SuRoot), Detail: rootDetail})

	caps.UIAutomator = false
	if out, err := p.Shell(ctx, d.Serial, "test -x /system/bin/uiautomator && echo yes"); err == nil && strings.Contains(out, "yes") {
		caps.UIAutomator = true
	}
	checks = append(checks, Check{Name: "uiautomator", Status: okFail(caps.UIAutomator), Detail: map[bool]string{true: "uiautomator 可用", false: "/system/bin/uiautomator 不存在"}[caps.UIAutomator]})

	cur := ""
	if out, err := p.Shell(ctx, d.Serial, "settings get global http_proxy"); err == nil {
		cur = firstLine(out)
	}
	unset := cur == "" || cur == "null" || cur == ":0"
	switch {
	case proxy.ProxyAddr == "":
		caps.Proxy = false
		checks = append(checks, Check{Name: "proxy", Status: "skip", Detail: "ARTEX 流量代理未监听局域网（用 -proxy 0.0.0.0:8788 启动）"})
	case unset:
		caps.Proxy = false
		checks = append(checks, Check{Name: "proxy", Status: "fail", Detail: "未设置全局代理，期望 " + proxy.ProxyAddr})
	case strings.TrimPrefix(cur, "http://") == proxy.ProxyAddr:
		caps.Proxy = true
		checks = append(checks, Check{Name: "proxy", Status: "ok", Detail: "全局代理 " + cur})
	default:
		caps.Proxy = false
		checks = append(checks, Check{Name: "proxy", Status: "fail", Detail: fmt.Sprintf("全局代理为 %s，期望 %s", cur, proxy.ProxyAddr)})
	}

	if proxy.AndroidCertHash == "" {
		caps.SystemCA = false
		checks = append(checks, Check{Name: "system_ca", Status: "skip", Detail: "代理 CA 未就绪"})
	} else {
		out, _ := p.caVisible(ctx, d, mode, proxy.AndroidCertHash)
		caps.SystemCA = strings.Contains(out, proxy.AndroidCertHash)
		detail := "ARTEX CA 未安装为系统证书"
		if caps.SystemCA {
			detail = "已安装为系统证书 " + proxy.AndroidCertHash
		}
		checks = append(checks, Check{Name: "system_ca", Status: okFail(caps.SystemCA), Detail: detail})
	}

	caps.Frida = false
	d.FridaPort = 0
	d.FridaVersion = ""
	st := p.fridaStatusReady(ctx)
	switch {
	case !st.PythonAvailable || !st.ModuleAvailable:
		checks = append(checks, Check{Name: "frida", Status: "skip", Detail: "主机未安装 frida python 模块（pip install frida），无法探测 frida-server"})
	default:
		running, ver, err := p.bridge().Probe(ctx, d.Serial)
		switch {
		case err != nil:
			checks = append(checks, Check{Name: "frida", Status: "fail", Detail: err.Error()})
		case running:
			port, perr := p.Forward(ctx, d.Serial, 27042)
			if perr != nil {
				checks = append(checks, Check{Name: "frida", Status: "fail", Detail: "frida-server 在运行，但端口转发失败: " + perr.Error()})
				break
			}
			caps.Frida = true
			d.FridaPort = port
			d.FridaVersion = ver
			detail := fmt.Sprintf("frida-server 在运行，转发到 127.0.0.1:%d", port)
			if ver != "" {
				detail += "（版本 " + ver + "）"
			}
			checks = append(checks, Check{Name: "frida", Status: "ok", Detail: detail})
		default:
			checks = append(checks, Check{Name: "frida", Status: "fail", Detail: "frida-server 未运行（在设备中心执行初始化）"})
		}
	}

	caps.QuicBlocked = false
	if mode == "" {
		checks = append(checks, Check{Name: "quic_blocked", Status: "skip", Detail: "需要 root"})
	} else {
		out, _, err := p.shellRoot(ctx, d, "iptables -S OUTPUT")
		caps.QuicBlocked = err == nil && quicRuleRe.MatchString(out)
		detail := "未屏蔽 UDP 443（QUIC 可能绕过代理）"
		if caps.QuicBlocked {
			detail = "已屏蔽 UDP 443"
		} else if err != nil {
			detail += ": " + err.Error()
		}
		checks = append(checks, Check{Name: "quic_blocked", Status: okFail(caps.QuicBlocked), Detail: detail})
	}

	attest := Check{Name: "real_attestation", Status: "skip", Detail: "模拟器，无硬件证明"}
	if caps.RealAttestation {
		attest = Check{Name: "real_attestation", Status: "ok", Detail: "物理设备"}
	}
	checks = append(checks, attest)

	// Each observed field is written onto the live record; real_attestation and the
	// other static tags a Scan may have set meanwhile stay as they are.
	d, ok, err := p.storeUpdates(id, func(cur *Device) {
		cur.Capabilities.ADB = caps.ADB
		cur.Capabilities.SuRoot = caps.SuRoot
		cur.Capabilities.UIAutomator = caps.UIAutomator
		cur.Capabilities.Proxy = caps.Proxy
		cur.Capabilities.SystemCA = caps.SystemCA
		cur.Capabilities.Frida = caps.Frida
		cur.Capabilities.QuicBlocked = caps.QuicBlocked
		cur.rootMode = mode
		cur.FridaPort = d.FridaPort
		cur.FridaVersion = d.FridaVersion
	})
	if err != nil {
		return decorate(d, proxy), checks, err
	}
	if !ok {
		return Device{}, checks, fmt.Errorf("设备 %s 已被移除", id)
	}
	return decorate(d, proxy), checks, nil
}

// storeUpdates writes observed fields back into a record that may have changed while
// the caller was running adb commands, and persists the registry.
func (p *Pool) storeUpdates(id string, apply func(*Device)) (Device, bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	d := p.reg.Devices[id]
	if d == nil {
		return Device{}, false, nil
	}
	apply(d)
	d.UpdatedAt = p.now()
	return *d, true, p.saveLocked()
}
