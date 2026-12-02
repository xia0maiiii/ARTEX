package device

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

func toolByName(t *testing.T, p *Pool, name string) actool.CoreTool {
	t.Helper()
	for _, tool := range p.Tools() {
		if tool.Name() == name {
			return tool
		}
	}
	t.Fatalf("tool %s not found", name)
	return nil
}

// call runs a tool and returns its flattened text and error flag.
func call(t *testing.T, tool actool.CoreTool, ctx context.Context, input, workDir string) (string, bool) {
	t.Helper()
	res, err := tool.Call(ctx, json.RawMessage(input), &actool.ToolContext{WorkingDir: workDir})
	if err != nil {
		t.Fatalf("%s: %v", tool.Name(), err)
	}
	return res.Flatten(), res.IsError
}

func TestSeedToolMetas(t *testing.T) {
	want := []string{"device_list", "device_acquire", "device_release", "device_ui_dump", "device_tap", "device_input", "device_screenshot", "device_pull_db", "frida_session"}
	metas := SeedToolMetas()
	if len(metas) != len(want) {
		t.Fatalf("tools = %d, want %d", len(metas), len(want))
	}
	for i, tool := range metas {
		if tool.Name() != want[i] || tool.Description() == "" || tool.InputSchema()["type"] != "object" {
			t.Fatalf("tool #%d = %s", i, tool.Name())
		}
	}
	// A meta without a pool explains itself instead of panicking.
	if text, isErr := call(t, metas[0], context.Background(), `{}`, ""); !isErr || !strings.Contains(text, "设备池未启用") {
		t.Fatalf("nil pool list = %q isErr=%v", text, isErr)
	}
}

func TestToolsFollowTheRunLease(t *testing.T) {
	w := newWorld()
	p := w.open(t, nil)
	mustScan(t, p, true)
	s := p.NewScope(Holder{TaskID: "9", TaskName: "任务", IntentID: 3, Kind: HolderRun})
	ctx := WithScope(context.Background(), s)
	workDir := t.TempDir()

	text, isErr := call(t, toolByName(t, p, "device_list"), ctx, `{}`, "")
	if isErr {
		t.Fatalf("device_list: %s", text)
	}
	var list struct {
		Default any            `json:"default"`
		Proxy   map[string]any `json:"proxy"`
		Devices []deviceBrief  `json:"devices"`
	}
	if err := json.Unmarshal([]byte(text), &list); err != nil || list.Default != nil || len(list.Devices) != 2 || list.Proxy["proxy_addr"] != "192.168.1.10:8788" {
		t.Fatalf("device_list = %s err=%v", text, err)
	}
	if list.Devices[0].ID != mumuSerial || list.Devices[0].Lease != nil || list.Devices[0].Name != "MuMu-0" {
		t.Fatalf("first device = %+v", list.Devices[0])
	}

	// Without serial a tool leases an idle device for the run and keeps it.
	text, isErr = call(t, toolByName(t, p, "device_ui_dump"), ctx, `{"interactive_only":true}`, workDir)
	if isErr || !strings.Contains(text, `"count":4`) {
		t.Fatalf("device_ui_dump = %s isErr=%v", text, isErr)
	}
	if s.Lease() == nil || mustLease(t, p, s.Lease().DeviceID()) == nil || mustLease(t, p, s.Lease().DeviceID()).TaskName != "任务" {
		t.Fatal("device_ui_dump did not lease a device for the run")
	}
	held := s.Lease().DeviceID()
	if _, isErr = call(t, toolByName(t, p, "device_acquire"), ctx, `{"serial":"`+other(held)+`"}`, ""); !isErr || s.Lease().DeviceID() != held {
		t.Fatalf("switching devices inside a run must fail (held=%s)", held)
	}
	// The run's device is the default for every later call and for device_list.
	text, _ = call(t, toolByName(t, p, "device_list"), ctx, `{}`, "")
	if !strings.Contains(text, `"default":"`+held+`"`) {
		t.Fatalf("device_list default = %s", text)
	}
	text, isErr = call(t, toolByName(t, p, "device_tap"), ctx, `{"text":"Upgrade"}`, workDir)
	if isErr || !strings.Contains(text, `"x":250`) || !strings.Contains(text, `"y":250`) || !strings.Contains(text, `"device":"`+held+`"`) {
		t.Fatalf("device_tap = %s isErr=%v", text, isErr)
	}
	text, isErr = call(t, toolByName(t, p, "device_input"), ctx, `{"key":"BACK"}`, "")
	if isErr || !strings.Contains(text, "keyevent BACK(4)") {
		t.Fatalf("device_input = %s isErr=%v", text, isErr)
	}
	text, isErr = call(t, toolByName(t, p, "device_screenshot"), ctx, `{"filename":"proof.png"}`, workDir)
	var shot struct {
		File   string `json:"file"`
		Width  int    `json:"width"`
		Height int    `json:"height"`
		Bytes  int64  `json:"bytes"`
	}
	if isErr || json.Unmarshal([]byte(text), &shot) != nil || shot.File != filepath.Join(workDir, "proof.png") || shot.Width != 1080 || shot.Height != 2400 || shot.Bytes != int64(len(w.png)) {
		t.Fatalf("device_screenshot = %s isErr=%v", text, isErr)
	}
	if _, err := os.Stat(shot.File); err != nil {
		t.Fatalf("screenshot file: %v", err)
	}

	text, isErr = call(t, toolByName(t, p, "device_release"), ctx, `{}`, "")
	if isErr || !strings.Contains(text, held) || s.Lease() != nil || mustLease(t, p, held) != nil {
		t.Fatalf("device_release = %s isErr=%v", text, isErr)
	}
	text, isErr = call(t, toolByName(t, p, "device_acquire"), ctx, `{"require":["real_attestation","su_root"]}`, "")
	if !isErr || !strings.Contains(text, "所需能力") {
		t.Fatalf("device_acquire impossible requirement = %s isErr=%v", text, isErr)
	}
	text, isErr = call(t, toolByName(t, p, "device_acquire"), ctx, `{"require":["real_attestation"]}`, "")
	if isErr || !strings.Contains(text, pixelSerial) || !strings.Contains(text, `"adb":"adb -s `+pixelSerial+`"`) || s.Lease().DeviceID() != pixelSerial {
		t.Fatalf("device_acquire by capability = %s isErr=%v", text, isErr)
	}
	if w.adb.count("-s "+held+" shell input") != 2 {
		t.Fatal("operations were not all addressed to the leased device")
	}
	s.Close()
	if mustLease(t, p, pixelSerial) != nil {
		t.Fatal("closing the run must release its device")
	}
}

func other(id string) string {
	if id == mumuSerial {
		return pixelSerial
	}
	return mumuSerial
}

func TestToolsOutsideARunBorrowPerCall(t *testing.T) {
	w := newWorld()
	p := w.open(t, nil)
	mustScan(t, p, true)
	ctx := context.Background()

	if text, isErr := call(t, toolByName(t, p, "device_tap"), ctx, `{"x":1,"y":2}`, ""); isErr || !strings.Contains(text, `"x":1`) {
		t.Fatalf("device_tap = %s isErr=%v", text, isErr)
	}
	if mustLease(t, p, mumuSerial) != nil || mustLease(t, p, pixelSerial) != nil {
		t.Fatal("a per-call lease must be released when the call returns")
	}
	// Outside a run nobody is left to release a held lease, so acquire only
	// checks the device and says so; nothing stays held and later calls work.
	text, isErr := call(t, toolByName(t, p, "device_acquire"), ctx, `{"serial":"`+mumuSerial+`"}`, "")
	if isErr || !strings.Contains(text, mumuSerial) || !strings.Contains(text, "没有 run 级作用域") || strings.Contains(text, `"lease":{`) {
		t.Fatalf("device_acquire = %s isErr=%v", text, isErr)
	}
	if lease := mustLease(t, p, mumuSerial); lease != nil {
		t.Fatalf("acquire outside a run left a lease behind: %+v", lease)
	}
	if text, isErr = call(t, toolByName(t, p, "device_ui_dump"), ctx, `{"serial":"`+mumuSerial+`"}`, t.TempDir()); isErr || !strings.Contains(text, `"count":4`) {
		t.Fatalf("device_ui_dump after acquire = %s isErr=%v", text, isErr)
	}
	if text, isErr = call(t, toolByName(t, p, "device_release"), ctx, `{}`, ""); !isErr || !strings.Contains(text, "没有 run 级租约") {
		t.Fatalf("device_release outside a run = %s isErr=%v", text, isErr)
	}
	if mustLease(t, p, mumuSerial) != nil {
		t.Fatal("release outside a run must not leave a lease")
	}
	// A device a run holds is reported, not silently swapped for another one.
	holder := p.NewScope(Holder{TaskID: "3", TaskName: "任务三", Kind: HolderRun})
	defer holder.Close()
	if _, err := holder.Acquire(mumuSerial, nil); err != nil {
		t.Fatal(err)
	}
	if text, isErr = call(t, toolByName(t, p, "device_tap"), ctx, `{"serial":"`+mumuSerial+`","x":1,"y":2}`, ""); !isErr || !strings.Contains(text, "任务三") {
		t.Fatalf("busy device tap = %s isErr=%v", text, isErr)
	}
}

func TestToolsExplainAnEmptyPool(t *testing.T) {
	p := newWorld().open(t, nil)
	ctx := context.Background()
	for name, input := range map[string]string{
		"device_tap":     `{"x":1,"y":2}`,
		"device_ui_dump": `{}`,
		"device_acquire": `{}`,
	} {
		if text, isErr := call(t, toolByName(t, p, name), ctx, input, ""); !isErr || !strings.Contains(text, "设备池为空") {
			t.Fatalf("%s on an empty pool = %q isErr=%v", name, text, isErr)
		}
	}
	for _, tc := range []struct{ name, input string }{
		{"device_tap", `{"x":"1","y":2}`},
		{"device_input", `{"text":1}`},
		{"frida_session", `{"action":"teleport"}`},
		{"frida_session", `{"action":"call","export":"ping"}`},
	} {
		if text, isErr := call(t, toolByName(t, p, tc.name), ctx, tc.input, ""); !isErr {
			t.Fatalf("%s accepted %s: %q", tc.name, tc.input, text)
		}
	}
}

func TestPromptBlock(t *testing.T) {
	w := newWorld()
	p := w.open(t, nil)
	if p.PromptBlock(p.NewScope(Holder{})) != "" {
		t.Fatal("an empty pool must not add a prompt block")
	}
	mustScan(t, p, true)
	if _, err := p.RegisterIOS(IOSRegistration{Host: "192.168.1.23"}); err != nil {
		t.Fatal(err)
	}
	s := p.NewScope(Holder{Kind: HolderRun})
	block := p.PromptBlock(s)
	for _, want := range []string{"**设备池**", "2 台 adb 设备（在线 2）", "1 台 iOS 设备", mumuSerial, "MuMu-0", "su_root", "本 run 尚未租用设备", "device_acquire", "adb -s <serial>"} {
		if !strings.Contains(block, want) {
			t.Fatalf("prompt block lacks %q:\n%s", want, block)
		}
	}
	l, err := s.Acquire(mumuSerial, nil)
	if err != nil {
		t.Fatal(err)
	}
	block = p.PromptBlock(s)
	if !strings.Contains(block, "本 run 已租用 "+mumuSerial) || strings.Contains(block, "尚未租用") {
		t.Fatalf("leased prompt block = %s", block)
	}
	l.Release()
}

// The adb prefix a lease hands out is the binary the pool resolved: MuMu's bundled
// adb is usually not on PATH, and a bare `adb` sends the model hunting for it.
func TestAcquireHintNamesTheResolvedADB(t *testing.T) {
	const bundled = "/Applications/MuMu Player.app/tools/adb"
	w := newWorld()
	p := w.open(t, func(o *Options) {
		o.LookPath = func(string) (string, error) { return bundled, nil }
	})
	mustScan(t, p, false)
	ctx := WithScope(context.Background(), p.NewScope(Holder{Kind: HolderRun}))
	text, isErr := call(t, toolByName(t, p, "device_acquire"), ctx, `{}`, "")
	var res struct {
		Serial string            `json:"serial"`
		Hints  map[string]string `json:"hints"`
	}
	if isErr || json.Unmarshal([]byte(text), &res) != nil || res.Serial == "" {
		t.Fatalf("device_acquire = %s isErr=%v", text, isErr)
	}
	want := `'` + bundled + `' -s `
	if res.Hints["adb"] != want+res.Serial {
		t.Fatalf("hints.adb = %q, want %q", res.Hints["adb"], want+res.Serial)
	}
	if block := p.PromptBlock(ScopeFrom(ctx)); !strings.Contains(block, "`"+want+"<serial>`") {
		t.Fatalf("prompt block lacks the resolved adb:\n%s", block)
	}
}

// The prompt block lists at most eight devices but counts every online one.
func TestPromptBlockCountsPastTheEightListed(t *testing.T) {
	w := newWorld()
	w.mumuListed = false
	for i := range 10 {
		w.online = append(w.online, "192.168.1."+strconv.Itoa(20+i)+":5555")
	}
	w.online = w.online[2:] // ten TCP phones, no MuMu
	p := w.open(t, nil)
	if res := mustScan(t, p, false); len(res.Devices) != 10 {
		t.Fatalf("scan listed %d devices", len(res.Devices))
	}
	block := p.PromptBlock(p.NewScope(Holder{}))
	if !strings.Contains(block, "10 台 adb 设备（在线 10）") {
		t.Fatalf("online count was cut to the listed lines:\n%s", block)
	}
	if n := strings.Count(block, "  - "); n != 8 {
		t.Fatalf("prompt block lists %d devices, want 8:\n%s", n, block)
	}
}

// A dense screen must not push the answer past the tool's output limit, where it
// would be cut into invalid JSON: the node list is bounded and the answer says so.
func TestUIDumpAnswerStaysUnderTheOutputLimit(t *testing.T) {
	w := newWorld()
	var b strings.Builder
	b.WriteString(`<?xml version='1.0' encoding='UTF-8' standalone='yes' ?><hierarchy rotation="0" width="1440" height="3200">`)
	for i := range 150 {
		b.WriteString(`<node index="` + strconv.Itoa(i) + `" text="设置项 ` + strconv.Itoa(i) + `" resource-id="com.example:id/title_` + strconv.Itoa(i) + `" class="android.widget.TextView" package="com.example" content-desc="" checkable="false" checked="false" clickable="true" enabled="true" focusable="true" scrollable="false" long-clickable="false" password="false" selected="false" bounds="[0,` + strconv.Itoa(i*10) + `][1440,` + strconv.Itoa(i*10+8) + `]"></node>`)
	}
	b.WriteString(`</hierarchy>`)
	w.uiXML = []byte(b.String())
	p := w.open(t, nil)
	mustScan(t, p, true)
	ctx := WithScope(context.Background(), p.NewScope(Holder{TaskID: "9", TaskName: "任务", IntentID: 3, Kind: HolderRun}))

	text, isErr := call(t, toolByName(t, p, "device_ui_dump"), ctx, `{"serial":"`+mumuSerial+`","interactive_only":true}`, t.TempDir())
	if isErr {
		t.Fatalf("device_ui_dump: %s", text)
	}
	if len(text) > toolOutputLimit {
		t.Fatalf("answer is %d bytes, over the %d-byte limit", len(text), toolOutputLimit)
	}
	var out UIDumpResult
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatalf("answer is not JSON: %v\n%s", err, text[:200])
	}
	if !out.Truncated || out.Matching != 150 || out.Count >= 150 || out.Count != len(out.Nodes) || out.Total != 150 {
		t.Fatalf("bounded answer = count %d matching %d total %d truncated %v", out.Count, out.Matching, out.Total, out.Truncated)
	}

	// A filter narrows the answer to what fits.
	text, _ = call(t, toolByName(t, p, "device_ui_dump"), ctx, `{"serial":"`+mumuSerial+`","filter":"title_149"}`, t.TempDir())
	if !strings.Contains(text, `"count":1`) || strings.Contains(text, `"truncated"`) {
		t.Fatalf("filtered answer = %s", text)
	}
}
