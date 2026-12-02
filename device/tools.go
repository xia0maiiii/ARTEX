package device

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// toolOutputLimit bounds every device tool's JSON answer.
const toolOutputLimit = 12000

// toolArgs is the input every device tool shares.
type toolArgs struct {
	Serial string `json:"serial"`
}

// SeedToolMetas returns the device tools' names, descriptions and schemas for the
// tools table; their Run functions need a real pool.
func SeedToolMetas() []actool.CoreTool { return (*Pool)(nil).Tools() }

// Tools builds the agent tools of the pool. Every tool resolves the device the same
// way: the run's lease, else the `serial` argument, else any idle device.
func (p *Pool) Tools() []actool.CoreTool {
	allow := func(context.Context, json.RawMessage, permission.Context) permission.Decision {
		return permission.Allowed()
	}
	ro := func(json.RawMessage) bool { return true }
	str := func(desc string) map[string]any { return map[string]any{"type": "string", "description": desc} }
	boolParam := func(desc string, def bool) map[string]any {
		return map[string]any{"type": "boolean", "default": def, "description": desc}
	}

	point := map[string]any{
		"type":     "object",
		"required": []any{"x", "y"},
		"properties": map[string]any{
			"x": map[string]any{"type": "integer"},
			"y": map[string]any{"type": "integer"},
		},
	}

	listTool := actool.Build(actool.Spec{
		Name:        "device_list",
		Description: "列出设备池里的真机 / MuMu 模拟器 / iOS 设备：id（即 adb serial）、名称、在线状态、能力标签（su_root、frida、system_ca、proxy、quic_blocked、uiautomator、real_attestation 等）与当前租用情况；default 是本 run 已租用的设备。其余设备工具不传 serial 时就作用于它。",
		Schema:      map[string]any{"type": "object", "properties": map[string]any{}},
		ReadOnly:    ro, Concurrent: ro, Permissions: allow,
		Run: func(ctx context.Context, _ json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			if p == nil {
				return actool.Errorf("设备池未启用"), nil
			}
			var def any
			if l := ScopeFrom(ctx).Lease(); l != nil {
				def = l.DeviceID()
			}
			devs := p.List()
			briefs := make([]deviceBrief, 0, len(devs))
			for _, d := range devs {
				briefs = append(briefs, brief(d))
			}
			proxy := p.proxyInfo()
			return out(map[string]any{
				"default": def,
				"proxy": map[string]any{
					"proxy_addr": proxy.ProxyAddr, "lan_addresses": proxy.LANAddresses,
					"ca_portal_url": proxy.CAPortalURL, "android_system_cert_hash": proxy.AndroidCertHash,
				},
				"devices": briefs,
			})
		},
	})

	acquireTool := actool.Build(actool.Spec{
		Name:        "device_acquire",
		Description: "租用一台设备（同一时间只有一个 run 能操作它，run 结束自动释放）。可按 serial 指定，或用 require 按能力标签挑选空闲设备（如 [\"su_root\",\"frida\"]）。返回的 hints 给出可直接在 Bash 里执行的 adb 前缀（含本机 adb 的路径——MuMu 自带的 adb 通常不在 PATH 上）与 frida 地址；其余设备工具之后可省略 serial。",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"serial":  str("设备 id（device_list 的 id）"),
				"require": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "必须具备的能力标签"},
			},
		},
		Permissions: allow,
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var a struct {
				Serial  string   `json:"serial"`
				Require []string `json:"require"`
			}
			if err := decodeTool(in, &a); err != nil {
				return actool.Errorf("参数错误: " + err.Error()), nil
			}
			if p == nil {
				return actool.Errorf("设备池未启用"), nil
			}
			d, held, err := p.acquireForRun(ctx, a.Serial, a.Require)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var lease any
			if held {
				lease = d.Lease
			}
			payload := map[string]any{"device": d.ID, "name": d.Name, "serial": d.Serial, "capabilities": d.Capabilities.Tags(), "frida_port": d.FridaPort, "lease": lease, "hints": p.hints(d)}
			if !held {
				payload["note"] = "当前会话没有 run 级作用域：设备只在每次工具调用期间借用、调用后立即归还，其余设备工具请显式传 serial。"
			}
			return out(payload)
		},
	})

	releaseTool := actool.Build(actool.Spec{
		Name:        "device_release",
		Description: "提前释放本 run 租用的设备（不调用也会在 run 结束时自动释放）。",
		Schema:      map[string]any{"type": "object", "properties": map[string]any{}},
		Permissions: allow,
		Run: func(ctx context.Context, _ json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			s := ScopeFrom(ctx)
			if s == nil {
				return actool.Errorf("当前会话没有 run 级租约：设备在每次工具调用后自动归还，无需释放"), nil
			}
			l := s.Lease()
			if l == nil {
				return actool.Errorf("本 run 没有租用设备"), nil
			}
			s.Release()
			return out(map[string]any{"released": l.DeviceID()})
		},
	})

	uiDumpTool := actool.Build(actool.Spec{
		Name:        "device_ui_dump",
		Description: "读取设备当前界面的控件树（uiautomator）：每个控件的文本、resource_id、bounds 与可直接点击的中心坐标 center、是否可点击 / 可滚动 / 已选中。操作界面前先用它拿真实坐标，不要凭截图猜坐标。完整 XML 保存在 file。界面控件很多时只返回前面放得下的一部分并标 truncated=true，用 filter 缩小范围或改读 file。",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"serial":           str("设备 id；省略时用本 run 租用的设备，或自动租用一台空闲设备"),
				"interactive_only": boolParam("只返回有文本或可操作的控件（默认 true）", true),
				"filter":           str("可选：按文本 / resource_id / 类名子串过滤"),
			},
		},
		Permissions: allow,
		Run: func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			var a struct {
				Serial          string `json:"serial"`
				InteractiveOnly *bool  `json:"interactive_only"`
				Filter          string `json:"filter"`
			}
			if err := decodeTool(in, &a); err != nil {
				return actool.Errorf("参数错误: " + err.Error()), nil
			}
			d, done, err := p.begin(ctx, a.Serial)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			defer done()
			interactive := a.InteractiveOnly == nil || *a.InteractiveOnly
			dump, err := p.UIDump(ctx, d, workDir(tc), interactive, strings.TrimSpace(a.Filter))
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			// The node list has to stay under the tool's output limit: a denser screen
			// is cut after the last node that fits, and the answer says so.
			dump.Nodes, dump.Truncated = boundNodes(dump.Nodes, toolOutputLimit-512)
			dump.Count = len(dump.Nodes)
			return out(dump)
		},
	})

	tapTool := actool.Build(actool.Spec{
		Name:        "device_tap",
		Description: "点击设备屏幕。给 x/y 点击坐标；或给 text / resource_id，由工具重新读取控件树定位后点击其中心（多个匹配时用 index 选择，candidates 会列出）。",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"serial":      str("设备 id；省略时用本 run 租用的设备"),
				"x":           map[string]any{"type": "integer", "description": "横坐标（与 text/resource_id 二选一）"},
				"y":           map[string]any{"type": "integer", "description": "纵坐标"},
				"text":        str("按控件文本定位（精确匹配优先，其次子串）"),
				"resource_id": str("按 resource-id 定位（完整 id 或 :/ 之后的名字）"),
				"index":       map[string]any{"type": "integer", "default": 0, "description": "匹配到多个时的序号"},
			},
		},
		Permissions: allow,
		Run: func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			var a struct {
				Serial     string `json:"serial"`
				X          *int   `json:"x"`
				Y          *int   `json:"y"`
				Text       string `json:"text"`
				ResourceID string `json:"resource_id"`
				Index      int    `json:"index"`
			}
			if err := decodeTool(in, &a); err != nil {
				return actool.Errorf("参数错误: " + err.Error()), nil
			}
			d, done, err := p.begin(ctx, a.Serial)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			defer done()
			x, y := -1, -1
			if a.X != nil && a.Y != nil {
				x, y = *a.X, *a.Y
			}
			res, err := p.Tap(ctx, d, workDir(tc), x, y, a.Text, a.ResourceID, a.Index)
			if res != nil && (err != nil || len(res.Candidates) > 0) {
				payload := map[string]any{"device": d.ID, "x": res.X, "y": res.Y, "by": res.By}
				if len(res.Candidates) > 0 {
					payload["candidates"] = clipNodes(res.Candidates, 12)
				}
				// With several matches the answer still names the node that was tapped.
				if res.Matched != nil {
					payload["matched"] = *res.Matched
				}
				if err != nil {
					payload["error"] = err.Error()
				}
				return out(payload)
			}
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return out(res)
		},
	})

	inputTool := actool.Build(actool.Spec{
		Name:        "device_input",
		Description: "向设备发送输入：text 输入可打印 ASCII 文本，key 按键（BACK/HOME/ENTER/APP_SWITCH/DPAD_* 等，或 KEYCODE 数值），swipe 滑动，long_press 长按。四者只提供一个。",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"serial": str("设备 id；省略时用本 run 租用的设备"),
				"text":   str("要输入的文本（仅可打印 ASCII）"),
				"key":    str("按键名，如 BACK、HOME、ENTER"),
				"swipe": map[string]any{
					"type":     "object",
					"required": []any{"from", "to"},
					"properties": map[string]any{
						"from":        map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "minItems": 2, "maxItems": 2},
						"to":          map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "minItems": 2, "maxItems": 2},
						"duration_ms": map[string]any{"type": "integer", "default": 300},
					},
				},
				"long_press": point,
			},
		},
		Permissions: allow,
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var a struct {
				Serial    string     `json:"serial"`
				Text      string     `json:"text"`
				Key       string     `json:"key"`
				Swipe     *SwipeArgs `json:"swipe"`
				LongPress *Point     `json:"long_press"`
			}
			if err := decodeTool(in, &a); err != nil {
				return actool.Errorf("参数错误: " + err.Error()), nil
			}
			d, done, err := p.begin(ctx, a.Serial)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			defer done()
			detail, err := p.Input(ctx, d, InputArgs{Text: a.Text, Key: a.Key, Swipe: a.Swipe, LongPress: a.LongPress})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return out(map[string]any{"device": d.ID, "action": detail})
		},
	})

	screenshotTool := actool.Build(actool.Spec{
		Name:        "device_screenshot",
		Description: "截取设备当前屏幕，PNG 保存到本 run 工作目录（file 为绝对路径），返回分辨率与字节数，可作为漏洞证据附件。",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"serial":   str("设备 id；省略时用本 run 租用的设备"),
				"filename": str("可选：保存的文件名（默认 screenshot_<时间戳>.png）"),
			},
		},
		Permissions: allow,
		Run: func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			var a struct {
				Serial   string `json:"serial"`
				Filename string `json:"filename"`
			}
			if err := decodeTool(in, &a); err != nil {
				return actool.Errorf("参数错误: " + err.Error()), nil
			}
			d, done, err := p.begin(ctx, a.Serial)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			defer done()
			file, _, w, h, err := p.Screenshot(ctx, d, workDir(tc), a.Filename)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var size int64
			if fi, err := os.Stat(file); err == nil {
				size = fi.Size()
			}
			return out(map[string]any{"device": d.ID, "file": file, "width": w, "height": h, "bytes": size})
		},
	})

	pullTool := actool.Build(actool.Spec{
		Name:        "device_pull_db",
		Description: "把应用私有目录里的数据取到本 run 工作目录：sqlite（databases/*.db 及 -wal/-shm，并列出表名与行数）、prefs（shared_prefs/*.xml）、files。需要 root（su -c）或可调试应用（run-as）。适合从本地缓存里挖 SKU / token / 配置等种子。",
		Schema: map[string]any{
			"type":     "object",
			"required": []any{"package"},
			"properties": map[string]any{
				"serial":    str("设备 id；省略时用本 run 租用的设备"),
				"package":   str("应用包名，如 com.example.app"),
				"kinds":     map[string]any{"type": "array", "items": map[string]any{"type": "string", "enum": []string{"sqlite", "prefs", "files"}}, "description": "要取的内容，默认 [sqlite, prefs]"},
				"max_files": map[string]any{"type": "integer", "default": 20},
				"max_mb":    map[string]any{"type": "integer", "default": 64, "description": "单个文件上限（MB）"},
			},
		},
		Permissions: allow,
		Run: func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			var a struct {
				Serial   string   `json:"serial"`
				Package  string   `json:"package"`
				Kinds    []string `json:"kinds"`
				MaxFiles int      `json:"max_files"`
				MaxMB    int64    `json:"max_mb"`
			}
			if err := decodeTool(in, &a); err != nil {
				return actool.Errorf("参数错误: " + err.Error()), nil
			}
			d, done, err := p.begin(ctx, a.Serial)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			defer done()
			dir, files, err := p.PullAppData(ctx, d, workDir(tc), strings.TrimSpace(a.Package), a.Kinds, a.MaxFiles, a.MaxMB)
			if len(files) == 0 && err != nil {
				return actool.Errorf(err.Error()), nil
			}
			payload := map[string]any{"device": d.ID, "package": a.Package, "dir": dir, "files": files}
			if err != nil {
				payload["warnings"] = err.Error()
			}
			return out(payload)
		},
	})

	fridaTool := actool.Build(actool.Spec{
		Name:        "frida_session",
		Description: "在设备上的目标进程内运行 Frida 代理（内置脚本随会话加载）。action=attach：附加到 package（spawn=true 时由 frida 拉起）并返回会话；call：调用脚本的 RPC 导出并返回结果；messages：读取脚本 send() 回传的消息（如 sniff 捕获），since 为上次读到的 seq，每次最多一页，用返回的 last_seq 继续；detach：结束会话。会话按 设备+package 复用。",
		Schema: map[string]any{
			"type":     "object",
			"required": []any{"action"},
			"properties": map[string]any{
				"action":  map[string]any{"type": "string", "enum": []string{"attach", "call", "messages", "detach"}},
				"serial":  str("设备 id；省略时用本 run 租用的设备"),
				"package": str("目标应用包名"),
				"spawn":   boolParam("attach 时由 frida 启动应用（默认 false，附加到已运行的进程）", false),
				"script":  str("可选：额外加载的脚本名或主机绝对路径"),
				"export":  str("call 时要调用的 RPC 导出名：ping、activities、classLoaders、findLoader、loadDex、resolve、call、newInstance、service、sniff、sniffOff、sniffed（args 为上次最后一条的 t，首次 0；每次最多一页，用最后一条的 t 继续，返回空数组即读完）。resolve / call / newInstance 的 opts.loader 填 app、boot、sdk，或 loadDex 返回的 \"sdk:<n>\"、findLoader / classLoaders 返回的 \"loader:<n>\""),
				"args":    map[string]any{"type": "array", "description": "call 的参数数组，按导出签名顺序"},
				"since":   map[string]any{"type": "integer", "description": "messages：只返回 seq 大于该值的消息"},
			},
		},
		Permissions: allow,
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var a struct {
				Action  string `json:"action"`
				Serial  string `json:"serial"`
				Package string `json:"package"`
				Spawn   bool   `json:"spawn"`
				Script  string `json:"script"`
				Export  string `json:"export"`
				Args    []any  `json:"args"`
				Since   *int   `json:"since"`
			}
			if err := decodeTool(in, &a); err != nil {
				return actool.Errorf("参数错误: " + err.Error()), nil
			}
			if p == nil {
				return actool.Errorf("设备池未启用"), nil
			}
			a.Package = strings.TrimSpace(a.Package)
			switch a.Action {
			case "attach", "call", "messages":
				if !pkgNameRe.MatchString(a.Package) {
					return actool.Errorf("package 必填且必须是应用包名"), nil
				}
			case "detach":
				if a.Package != "" && !pkgNameRe.MatchString(a.Package) {
					return actool.Errorf("package 必须是应用包名"), nil
				}
			default:
				return actool.Errorf("action 必须是 attach / call / messages / detach"), nil
			}
			d, done, err := p.begin(ctx, a.Serial)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			defer done()

			switch a.Action {
			case "attach":
				sess, err := p.bridge().Attach(ctx, d.Serial, a.Package, a.Spawn, strings.TrimSpace(a.Script))
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				info := sess.Info()
				payload := map[string]any{"session": info, "frida_addr": fmt.Sprintf("127.0.0.1:%d", info.Port), "exports": fridaExports}
				if !info.JavaBridge {
					payload["warning"] = "主机的 frida 环境缺少 Java bridge（pip install frida-tools）：attach 成功，但 Java 相关调用会返回 java unavailable"
				}
				return out(payload)
			case "call":
				sess := p.bridge().Get(d.Serial, a.Package)
				if sess == nil {
					if sess, err = p.bridge().Attach(ctx, d.Serial, a.Package, false, ""); err != nil {
						return actool.Errorf(err.Error()), nil
					}
				}
				if a.Export == "" {
					return actool.Errorf("export 必填"), nil
				}
				res, err := sess.Call(ctx, a.Export, a.Args)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return out(map[string]any{"package": a.Package, "export": a.Export, "result": res})
			case "messages":
				sess := p.bridge().Get(d.Serial, a.Package)
				if sess == nil {
					return actool.Errorf(fmt.Sprintf("设备 %s 上没有 %s 的会话，先 action=attach", d.ID, a.Package)), nil
				}
				since := 0
				if a.Since != nil && *a.Since > 0 {
					since = *a.Since
				}
				msgs := sess.Messages(since, toolOutputLimit-512)
				last := since
				if len(msgs) > 0 {
					last = msgs[len(msgs)-1].Seq
				}
				return out(map[string]any{"package": a.Package, "messages": msgs, "last_seq": last})
			default: // detach
				closed := []string{}
				for _, info := range p.bridge().Sessions() {
					if info.Serial == d.Serial && (a.Package == "" || info.Pkg == a.Package) {
						p.bridge().CloseSession(d.Serial, info.Pkg)
						closed = append(closed, info.Pkg)
					}
				}
				return out(map[string]any{"detached": closed, "device": d.ID})
			}
		},
	})

	return []actool.CoreTool{listTool, acquireTool, releaseTool, uiDumpTool, tapTool, inputTool, screenshotTool, pullTool, fridaTool}
}

// fridaExports are the RPC exports of the bundled agent, listed so the model knows
// what `call` accepts without reading the script.
var fridaExports = []string{
	"ping", "activities", "classLoaders", "findLoader", "loadDex", "resolve",
	"call", "newInstance", "service", "sniff", "sniffOff", "sniffed",
}

type deviceBrief struct {
	ID             string       `json:"id"`
	Serial         string       `json:"serial"`
	Name           string       `json:"name"`
	Model          string       `json:"model"`
	Source         Source       `json:"source"`
	State          State        `json:"state"`
	Emulator       bool         `json:"emulator"`
	AndroidVersion string       `json:"android_version,omitempty"`
	ABI            string       `json:"abi,omitempty"`
	Capabilities   Capabilities `json:"capabilities"`
	FridaPort      int          `json:"frida_port,omitempty"`
	ProxyAddr      string       `json:"proxy_addr,omitempty"`
	Lease          *LeaseInfo   `json:"lease"`
}

func brief(d Device) deviceBrief {
	return deviceBrief{
		ID: d.ID, Serial: d.Serial, Name: d.Name, Model: d.Model, Source: d.Source, State: d.State,
		Emulator: d.Emulator, AndroidVersion: d.AndroidVersion, ABI: d.ABI, Capabilities: d.Capabilities,
		FridaPort: d.FridaPort, ProxyAddr: d.ProxyAddr, Lease: d.Lease,
	}
}

// hints tells the model how to reach a leased device from Bash. The adb prefix is
// the binary the pool itself runs: MuMu's bundled adb is often not on PATH, and a
// bare `adb` there sends the model hunting for it.
func (p *Pool) hints(d Device) map[string]string {
	h := map[string]string{"adb": p.adbBin() + " -s " + d.Serial}
	if d.FridaPort > 0 {
		h["frida"] = fmt.Sprintf("frida -H 127.0.0.1:%d", d.FridaPort)
	}
	return h
}

// PromptBlock is the device note a worker run appends to its system prompt: what the
// pool holds right now and whether this run already has a device. It states facts and
// leaves the how to the model.
func (p *Pool) PromptBlock(s *Scope) string {
	devs := p.List()
	android, online, ios := 0, 0, 0
	var lines []string
	for _, d := range devs {
		if d.Kind != KindAndroid {
			ios++
			continue
		}
		android++
		if d.State != StateOnline {
			continue
		}
		online++
		// The list shows the first eight; the count above covers every one.
		if len(lines) >= 8 {
			continue
		}
		line := "  - " + d.summary()
		if d.Lease != nil {
			line += "（被占用）"
		}
		lines = append(lines, line)
	}
	if len(devs) == 0 {
		return ""
	}
	head := "本 run 尚未租用设备。"
	if s != nil {
		if l := s.Lease(); l != nil {
			if ld, ok := l.Device(); ok {
				head = "本 run 已租用 " + ld.summary() + "。"
			}
		}
	}
	cnt := fmt.Sprintf("%d 台 adb 设备（在线 %d）", android, online)
	if ios > 0 {
		cnt += fmt.Sprintf("、%d 台 iOS 设备", ios)
	}
	text := "\n\n**设备池**：" + cnt + "。\n"
	if len(lines) > 0 {
		text += strings.Join(lines, "\n") + "\n"
	}
	return text + head +
		"需要操作真机 / 模拟器时使用设备工具：`device_acquire` 租用（run 结束自动释放，同一时间只有持租约的 run 能操作该设备）→ " +
		"`device_ui_dump` 读取控件与真实坐标 → `device_tap` / `device_input` 操作 → `device_screenshot` 留证；" +
		"应用沙盒数据用 `device_pull_db`；在目标进程内加载类、调用 SDK 或嗅探参数用 `frida_session`。" +
		"在 Bash 里直接使用 adb / frida 时，对租用设备显式指定 `" + p.adbBin() + " -s <serial>` 与 `frida -H 127.0.0.1:<frida_port>`。"
}

// begin resolves the device a tool call operates on. The returned done must be
// deferred: it releases a per-call lease and is a no-op for a run's own lease.
func (p *Pool) begin(ctx context.Context, serial string) (Device, func(), error) {
	if p == nil {
		return Device{}, nil, errors.New("设备池未启用")
	}
	l, done, err := p.resolve(ctx, strings.TrimSpace(serial), nil)
	if err != nil {
		return Device{}, nil, err
	}
	d, ok := l.Device()
	if !ok {
		done()
		return Device{}, nil, errors.New("设备记录已不存在")
	}
	return d, done, nil
}

// acquireForRun leases a device for the run behind ctx and reports whether the
// lease is held. Without a run scope nobody is left to release a lease once the
// call returns, so the device is only checked — it must be idle and capable now —
// and not held: every later tool call borrows it for the length of the call.
func (p *Pool) acquireForRun(ctx context.Context, serial string, require []string) (Device, bool, error) {
	if s := ScopeFrom(ctx); s != nil {
		l, err := s.Acquire(serial, require)
		if err != nil {
			return Device{}, false, err
		}
		d, _ := l.Device()
		return d, true, nil
	}
	l, err := p.Acquire(serial, require, Holder{Kind: HolderCall})
	if err != nil {
		return Device{}, false, err
	}
	defer l.Release()
	d, _ := l.Device()
	return d, false, nil
}

func decodeTool(in json.RawMessage, v any) error {
	dec := json.NewDecoder(bytes.NewReader(in))
	dec.UseNumber()
	return dec.Decode(v)
}

func out(v any) (actool.Result, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return actool.Result{}, err
	}
	return actool.Text(clipText(string(b), toolOutputLimit)), nil
}

// workDir is where a tool saves files: the run's working directory when it has one.
func workDir(tc *actool.ToolContext) string {
	if tc == nil {
		return ""
	}
	return tc.WorkingDir
}
