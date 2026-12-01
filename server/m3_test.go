package server

import (
	"context"
	"encoding/json"
	"fmt"
	"iter"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

// m3Server is a real server (PostgreSQL + wired tools) with a fresh task, plus an
// authenticated request helper.
func m3Server(t *testing.T) (*Server, *Task, func(method, path, body string) *httptest.ResponseRecorder) {
	t.Helper()
	if _, _, err := db.DSN(); err != nil {
		t.Skipf("no database config (%v) — skipping", err)
	}
	s, _, request := trafficEvidenceServer(t)
	task, err := s.m.CreateTask("m3 seeds", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	tid := taskNum(t, task)
	t.Cleanup(func() {
		_, _ = s.m.pg.Exec(`DELETE FROM task_archives WHERE task_id=$1`, tid)
		_ = s.m.pg.DeleteTask(tid)
	})
	return s, task, request
}

func taskNum(t *testing.T, task *Task) int64 {
	t.Helper()
	id, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// call resolves an agent's real toolset and calls the named tool with in.
func call(t *testing.T, ctx context.Context, agentKey, name, in string) actool.Result {
	t.Helper()
	tools, _, cleanup := agent.AugmentTools(ctx, agentKey, nil)
	defer cleanup()
	var names []string
	for _, tl := range tools {
		names = append(names, tl.Name())
		if tl.Name() == name {
			res, err := tl.Call(ctx, json.RawMessage(in), nil)
			if err != nil {
				t.Fatalf("%s.%s call: %v", agentKey, name, err)
			}
			return res
		}
	}
	t.Fatalf("%s has no tool %q: %v", agentKey, name, names)
	return actool.Result{}
}

// mustJSON calls a tool and parses its JSON answer.
func mustToolJSON(t *testing.T, ctx context.Context, agentKey, name, in string) map[string]any {
	t.Helper()
	text := call(t, ctx, agentKey, name, in).Flatten()
	var out map[string]any
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatalf("%s.%s result is not JSON: %v\n%s", agentKey, name, err, text)
	}
	return out
}

// mustErr calls a tool and fails unless its answer carries want.
func mustErr(t *testing.T, ctx context.Context, agentKey, name, in, want string) {
	t.Helper()
	if text := call(t, ctx, agentKey, name, in).Flatten(); !strings.Contains(text, want) {
		t.Fatalf("%s.%s %s = %q, want it to contain %q", agentKey, name, in, text, want)
	}
}

func runCtx(taskID int64) context.Context {
	return agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: taskID})
}

func TestM3SeedRoutesCRUDAndErrors(t *testing.T) {
	_, task, do := m3Server(t)
	base := "/api/tasks/" + task.ID + "/seeds"
	const sku = "storefront.example.test/sku/premium"

	if w := do("GET", "/api/tasks/999999999/seeds", ""); w.Code != http.StatusNotFound {
		t.Fatalf("unknown task: %d %s", w.Code, w.Body.String())
	}
	if w := do("GET", base, ""); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"seeds":[]`) {
		t.Fatalf("empty list: %d %s", w.Code, w.Body.String())
	}

	// Single-seed body.
	w := do("POST", base, fmt.Sprintf(`{"kind":"sku","value":" %s ","surface":"web","attrs":{"price_cents":9900,"currency":"USD"},"source_ref":"traffic:12"}`, sku))
	var up struct {
		Upserted int     `json:"upserted"`
		IDs      []int64 `json:"ids"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &up); err != nil || w.Code != http.StatusOK || up.Upserted != 1 || len(up.IDs) != 1 {
		t.Fatalf("single upsert: %d %s err=%v", w.Code, w.Body.String(), err)
	}
	// Batch body: the same key is merged, the android row is new.
	w = do("POST", base, fmt.Sprintf(`{"seeds":[{"kind":"sku","value":"%s","surface":"web","attrs":{"trial_days":30},"status":"eligible"},{"kind":"sku","value":"%s","surface":"android","app_id":"com.example.store","attrs":{"price_cents":0}},{"kind":"offer_token","value":"tier.promo.1month_trial","surface":"web"}]}`, sku, sku))
	if err := json.Unmarshal(w.Body.Bytes(), &up); err != nil || w.Code != http.StatusOK || up.Upserted != 3 {
		t.Fatalf("batch upsert: %d %s err=%v", w.Code, w.Body.String(), err)
	}
	webID := up.IDs[0]

	// List + filters.
	w = do("GET", base+"?surface=web", "")
	var list struct {
		Seeds []*db.BusinessSeed `json:"seeds"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil || w.Code != http.StatusOK || len(list.Seeds) != 2 {
		t.Fatalf("list web: %d %s err=%v", w.Code, w.Body.String(), err)
	}
	for _, s := range list.Seeds {
		if s.Surface != "web" {
			t.Fatalf("surface filter leaked %s", s.Surface)
		}
	}
	if w = do("GET", base+"?status=eligible", ""); strings.Count(w.Body.String(), `"id":`) != 1 || !strings.Contains(w.Body.String(), `"status":"eligible"`) {
		t.Fatalf("status filter: %d %s", w.Code, w.Body.String())
	}
	if w = do("GET", base+"?kind=coupon", ""); w.Code != http.StatusBadRequest {
		t.Fatalf("bad kind filter: %d %s", w.Code, w.Body.String())
	}
	if w = do("GET", base+"?limit=x", ""); w.Code != http.StatusBadRequest {
		t.Fatalf("bad limit: %d %s", w.Code, w.Body.String())
	}

	// Diff.
	w = do("GET", base+"/diff", "")
	var diff db.SeedDiff
	if err := json.Unmarshal(w.Body.Bytes(), &diff); err != nil || w.Code != http.StatusOK || len(diff.ActiveSurfaces) != 2 || len(diff.AttrMismatches) != 1 || diff.AttrMismatches[0].Value != sku {
		t.Fatalf("diff: %d %s err=%v", w.Code, w.Body.String(), err)
	}
	if diff.AttrMismatches[0].DiffKeys[0] != "price_cents" || len(diff.Asymmetric) != 1 || diff.Asymmetric[0].Kind != "offer_token" {
		t.Fatalf("diff content = %+v", diff)
	}
	w = do("GET", base+"/diff?kind=offer_token&limit=1", "")
	if err := json.Unmarshal(w.Body.Bytes(), &diff); err != nil || w.Code != http.StatusOK || diff.Summary.TotalRows != 1 {
		t.Fatalf("kind diff: %d %s err=%v", w.Code, w.Body.String(), err)
	}
	if w = do("GET", base+"/diff?kind=coupon", ""); w.Code != http.StatusBadRequest {
		t.Fatalf("bad diff kind: %d %s", w.Code, w.Body.String())
	}
	// surface narrows the raw seeds list only; the diff still aggregates every surface.
	w = do("GET", base+"/diff?surface=web", "")
	if err := json.Unmarshal(w.Body.Bytes(), &diff); err != nil || w.Code != http.StatusOK || len(diff.Seeds) != 2 || diff.Summary.TotalRows != 3 || len(diff.ActiveSurfaces) != 2 {
		t.Fatalf("surface diff: %d %s err=%v", w.Code, w.Body.String(), err)
	}
	for _, s := range diff.Seeds {
		if s.Surface != "web" {
			t.Fatalf("surface filter leaked %s", s.Surface)
		}
	}
	if w = do("GET", base+"/diff?surface=tv", ""); w.Code != http.StatusBadRequest {
		t.Fatalf("bad diff surface: %d %s", w.Code, w.Body.String())
	}

	// Bad input → 400 and nothing written.
	for name, body := range map[string]string{
		"bad kind":    `{"seeds":[{"kind":"coupon","value":"x","surface":"web"}]}`,
		"blank value": `{"kind":"sku","value":"  ","surface":"web"}`,
		"attrs array": `{"kind":"sku","value":"x","surface":"web","attrs":[1]}`,
		"broken json": `{"`,
		"empty body":  `{}`,
	} {
		if w = do("POST", base, body); w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", name, w.Code, w.Body.String())
		}
	}
	if w = do("GET", base+"?kind=sku", ""); strings.Count(w.Body.String(), `"id":`) != 2 {
		t.Fatalf("rejected batches wrote rows: %s", w.Body.String())
	}

	// Delete.
	if w = do("DELETE", base+"/"+strconv.FormatInt(webID, 10), ""); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), fmt.Sprintf(`"deleted":%d`, webID)) {
		t.Fatalf("delete: %d %s", w.Code, w.Body.String())
	}
	if w = do("DELETE", base+"/"+strconv.FormatInt(webID, 10), ""); w.Code != http.StatusNotFound {
		t.Fatalf("delete twice: %d %s", w.Code, w.Body.String())
	}
	if w = do("DELETE", base+"/abc", ""); w.Code != http.StatusBadRequest {
		t.Fatalf("bad seed id: %d %s", w.Code, w.Body.String())
	}
	if w = do("GET", base, ""); strings.Count(w.Body.String(), `"id":`) != 2 {
		t.Fatalf("rows after delete: %s", w.Body.String())
	}
}

func TestM3AccountRoutesCRUDAndErrors(t *testing.T) {
	_, task, do := m3Server(t)
	base := "/api/tasks/" + task.ID + "/accounts"

	if w := do("GET", "/api/tasks/999999999/accounts", ""); w.Code != http.StatusNotFound {
		t.Fatalf("unknown task: %d %s", w.Code, w.Body.String())
	}
	// Create (defaults), then upsert the same label with a partial update.
	w := do("POST", base, `{"label":"white-01","region":"us"}`)
	var created struct {
		Account *db.TestAccount `json:"account"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil || w.Code != http.StatusOK || created.Account.State != "virgin" || !created.Account.ProtectVirgin || created.Account.Surface != "multi" || created.Account.Region != "us" {
		t.Fatalf("create: %d %s err=%v", w.Code, w.Body.String(), err)
	}
	w = do("POST", base, `{"label":"white-01","state":"trial","entitlements":["sku.pro"],"protect_virgin":false,"attrs":{"plan":"promo"}}`)
	var updated struct {
		Account *db.TestAccount `json:"account"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &updated); err != nil || w.Code != http.StatusOK || updated.Account.ID != created.Account.ID || updated.Account.State != "trial" || updated.Account.ProtectVirgin || updated.Account.Region != "us" || !slices.Equal(updated.Account.Entitlements, []string{"sku.pro"}) {
		t.Fatalf("upsert: %d %s err=%v", w.Code, w.Body.String(), err)
	}
	id := created.Account.ID
	path := base + "/" + strconv.FormatInt(id, 10)

	if w = do("POST", base, `{"label":"used-01","state":"burned","surface":"android"}`); w.Code != http.StatusOK {
		t.Fatalf("second account: %d %s", w.Code, w.Body.String())
	}
	w = do("GET", base+"?state=burned", "")
	var list struct {
		Accounts []*db.TestAccount `json:"accounts"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil || w.Code != http.StatusOK || len(list.Accounts) != 1 || list.Accounts[0].Label != "used-01" {
		t.Fatalf("list state: %d %s err=%v", w.Code, w.Body.String(), err)
	}
	if w = do("GET", base+"?region=us", ""); strings.Count(w.Body.String(), `"label":`) != 1 {
		t.Fatalf("region filter: %s", w.Body.String())
	}
	if w = do("GET", base+"?state=fresh", ""); w.Code != http.StatusBadRequest {
		t.Fatalf("bad state filter: %d %s", w.Code, w.Body.String())
	}

	// Patch only the named fields.
	w = do("PATCH", path, `{"payment_bound":true,"device_id":"emu-1"}`)
	var patched struct {
		Account *db.TestAccount `json:"account"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &patched); err != nil || w.Code != http.StatusOK || !patched.Account.PaymentBound || patched.Account.DeviceID != "emu-1" || patched.Account.State != "trial" || patched.Account.Region != "us" {
		t.Fatalf("patch: %d %s err=%v", w.Code, w.Body.String(), err)
	}
	if w = do("PATCH", path, `{}`); w.Code != http.StatusBadRequest {
		t.Fatalf("empty patch: %d %s", w.Code, w.Body.String())
	}
	if w = do("PATCH", path, `{"state":"fresh"}`); w.Code != http.StatusBadRequest {
		t.Fatalf("bad patch state: %d %s", w.Code, w.Body.String())
	}
	if w = do("PATCH", base+"/999999999", `{"region":"eu"}`); w.Code != http.StatusNotFound {
		t.Fatalf("patch unknown: %d %s", w.Code, w.Body.String())
	}

	// Force release: 200 even for an unleased account, 404 for an unknown one.
	if w = do("POST", path+"/release", ""); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"leased_by":""`) {
		t.Fatalf("release: %d %s", w.Code, w.Body.String())
	}
	if w = do("POST", base+"/999999999/release", ""); w.Code != http.StatusNotFound {
		t.Fatalf("release unknown: %d %s", w.Code, w.Body.String())
	}

	for name, body := range map[string]string{
		"blank label": `{"region":"us"}`,
		"bad state":   `{"label":"x","state":"fresh"}`,
		"bad surface": `{"label":"x","surface":"tv"}`,
		"attrs array": `{"label":"x","attrs":[]}`,
	} {
		if w = do("POST", base, body); w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", name, w.Code, w.Body.String())
		}
	}
	if w = do("GET", base, ""); strings.Count(w.Body.String(), `"label":`) != 2 {
		t.Fatalf("rejected creates wrote rows: %s", w.Body.String())
	}

	if w = do("DELETE", path, ""); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), fmt.Sprintf(`"deleted":%d`, id)) {
		t.Fatalf("delete: %d %s", w.Code, w.Body.String())
	}
	if w = do("DELETE", path, ""); w.Code != http.StatusNotFound {
		t.Fatalf("delete twice: %d %s", w.Code, w.Body.String())
	}
	if w = do("DELETE", base+"/xyz", ""); w.Code != http.StatusBadRequest {
		t.Fatalf("bad account id: %d %s", w.Code, w.Body.String())
	}
}

// TestM3ToolBindingMatrix checks the seeded bindings and the toolsets each agent
// really resolves, then proves the planner can call seed_diff and account_pool in a
// real planning round.
func TestM3ToolBindingMatrixAndPlannerReachability(t *testing.T) {
	s, task, _ := m3Server(t)
	tid := taskNum(t, task)
	pg := s.m.pg
	all := []string{"seed_upsert", "seed_diff", "account_pool"}

	for name, want := range seedToolAgents() {
		row, err := pg.GetTool(name)
		if err != nil || row == nil || !row.Enabled {
			t.Fatalf("tool %s not seeded: %v %v", name, row, err)
		}
		if got := append([]string(nil), row.Agents...); !slices.Equal(sortedCopy(got), sortedCopy(want)) {
			t.Fatalf("%s bound to %v, want %v", name, got, want)
		}
	}
	for agentKey, want := range map[string]struct{ have, lack []string }{
		"worker":    {have: all},
		"pentest":   {have: all},
		"auto":      {have: all},
		"mainagent": {have: all},
		// planner reads; the write tool and the device/MITM writers never reach it.
		"planner":  {have: []string{"seed_diff", "account_pool"}, lack: []string{"seed_upsert", "device_acquire", "mitm_rule_upsert"}},
		"reporter": {lack: all},
	} {
		tools, _, cleanup := agent.AugmentTools(runCtx(tid), agentKey, nil)
		got := toolNamesSet(tools)
		cleanup()
		for _, n := range want.have {
			if _, ok := got[n]; !ok {
				t.Errorf("%s is missing %s", agentKey, n)
			}
		}
		for _, n := range want.lack {
			if _, ok := got[n]; ok {
				t.Errorf("%s must not have %s", agentKey, n)
			}
		}
	}

	// Seeds written by the worker's real tool, read back by the planner's round.
	if _, err := pg.UpsertBusinessSeeds(context.Background(), tid, []db.BusinessSeedInput{
		{Kind: "sku", Value: "storefront.example.test/sku/premium", Surface: "web", Attrs: json.RawMessage(`{"price_cents":9900,"eligible":true}`)},
		{Kind: "sku", Value: "storefront.example.test/sku/premium", Surface: "android", AppID: "com.example.store", Attrs: json.RawMessage(`{"price_cents":0,"eligible":false}`)},
		{Kind: "offer_token", Value: "tier.promo.1month_trial", Surface: "web"},
	}); err != nil {
		t.Fatal(err)
	}
	if out := mustToolJSON(t, runCtx(tid), "worker", "seed_upsert", `{"seeds":[{"kind":"rpc_action","value":"GetCoupons","surface":"api"}]}`); out["upserted"] != float64(1) || out["task_id"] != float64(tid) {
		t.Fatalf("worker seed_upsert = %v", out)
	}
	if _, err := pg.UpsertTestAccount(context.Background(), tid, "us-virgin-01", db.TestAccountPatch{Region: new("us")}); err != nil {
		t.Fatal(err)
	}

	prov := &m3Provider{turns: [][]llm.StreamEvent{
		{{Type: llm.SEToolUseStart, ToolID: "c1", ToolName: "seed_diff"}, {Type: llm.SEToolInputJSON, Text: `{"kind":"sku"}`}, {Type: llm.SEMessageDelta, StopReason: "tool_use"}},
		{{Type: llm.SEToolUseStart, ToolID: "c2", ToolName: "account_pool"}, {Type: llm.SEToolInputJSON, Text: `{"action":"list"}`}, {Type: llm.SEMessageDelta, StopReason: "tool_use"}},
		{{Type: llm.SETextDelta, Text: "done"}, {Type: llm.SEMessageDelta, StopReason: "end_turn"}},
	}}
	pl := agent.NewPlanner(prov, "test-model", t.TempDir(), nil, 0, 6)
	if _, _, err := pl.Plan(runCtx(tid), tid, nil, pg.Exploration(task.ExpID), "goal", nil, nil); err != nil {
		t.Fatalf("plan: %v", err)
	}
	if prov.calls != 3 || len(prov.results) != 3 {
		t.Fatalf("planner turns = %d, results recorded = %d", prov.calls, len(prov.results))
	}
	if diff := prov.results[1]; !strings.Contains(diff, `"diff_keys":["price_cents","eligible"]`) || strings.Contains(diff, "GetCoupons") {
		t.Fatalf("planner seed_diff result = %s", diff)
	}
	if acct := prov.results[2]; !strings.Contains(acct, `"label":"us-virgin-01"`) || !strings.Contains(acct, `"task_id":`+task.ID) {
		t.Fatalf("planner account_pool result = %s", acct)
	}
	// The planner has no run binder: it may look, not lease.
	mustErr(t, runCtx(tid), "planner", "account_pool", `{"action":"claim"}`, "租约作用域")
	if busy := leasedBy(t, pg, tid); len(busy) != 0 {
		t.Fatalf("planner left a lease: %v", busy)
	}
	// Nor may it write to the pool: upsert and transition are refused, list is not.
	mustErr(t, runCtx(tid), "planner", "account_pool", `{"action":"upsert","label":"planner-01"}`, readOnlyAccountPool)
	mustErr(t, runCtx(tid), "planner", "account_pool", `{"action":"transition","label":"us-virgin-01","state":"burned"}`, readOnlyAccountPool)
	if rows, _ := pg.ListTestAccounts(context.Background(), tid, db.TestAccountFilter{}); len(rows) != 1 || rows[0].Label != "us-virgin-01" || rows[0].State != "virgin" {
		t.Fatalf("planner wrote to the pool: %+v", rows)
	}
}

func sortedCopy(s []string) []string {
	out := append([]string(nil), s...)
	slices.Sort(out)
	return out
}

// m3Provider plays a fixed script, one turn per Stream call. results[i] is the
// tool-result text the model was shown before turn i+1.
type m3Provider struct {
	turns   [][]llm.StreamEvent
	calls   int
	results []string
}

func (p *m3Provider) Stream(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	p.calls++
	if p.calls <= len(p.turns) {
		var texts []string
		for _, m := range req.Messages {
			for _, b := range m.Content {
				if b.Type == llm.BlockToolResult {
					for _, c := range b.Content {
						texts = append(texts, c.Text)
					}
				}
			}
		}
		p.results = append(p.results, strings.Join(texts, "\n"))
	}
	events := []llm.StreamEvent{{Type: llm.SETextDelta, Text: "done"}, {Type: llm.SEMessageDelta, StopReason: "end_turn"}}
	if p.calls <= len(p.turns) {
		events = p.turns[p.calls-1]
	}
	return func(yield func(llm.StreamEvent, error) bool) {
		for _, event := range events {
			if !yield(event, nil) {
				return
			}
		}
	}
}

func (p *m3Provider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return accumulateStreamForTest(ctx, p.Stream, req)
}

// TestM3WorkerRunReleasesAccountLease: a worker run leases an account through
// account_pool(claim); the run's binder returns it when the run ends, and another
// holder's lease is left alone.
func TestM3WorkerRunReleasesAccountLease(t *testing.T) {
	s, task, _ := m3Server(t)
	tid := taskNum(t, task)
	pg := s.m.pg
	for _, label := range []string{"mine-01", "theirs-01"} {
		if _, err := pg.UpsertTestAccount(context.Background(), tid, label, db.TestAccountPatch{ProtectVirgin: new(false)}); err != nil {
			t.Fatal(err)
		}
	}
	if _, ok, err := pg.ClaimTestAccount(context.Background(), tid, db.TestAccountFilter{Label: "theirs-01"}, "other-run", 0); err != nil || !ok {
		t.Fatalf("setup claim: %v %v", ok, err)
	}

	prov := &m3Provider{turns: [][]llm.StreamEvent{
		{{Type: llm.SEToolUseStart, ToolID: "c1", ToolName: "account_pool"}, {Type: llm.SEToolInputJSON, Text: `{"action":"claim"}`}, {Type: llm.SEMessageDelta, StopReason: "tool_use"}},
		{{Type: llm.SETextDelta, Text: "done"}, {Type: llm.SEMessageDelta, StopReason: "end_turn"}},
	}}
	worker := agent.NewWorker(prov, "test-model", t.TempDir(), nil, 0, 4)
	worker.SetRunBinder(s.runBinder)
	ts := pg.Exploration(task.ExpID)
	intentID, err := ts.AddNode("intent", map[string]any{"summary": "claim an account"}, 0, "running", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}
	rawIntent, _ := json.Marshal(map[string]any{"summary": "claim an account"})
	ctx := intercept.WithTaskContext(t.Context(), task.ID, "test-agent", nil)
	if _, _, err := worker.Execute(ctx, "test-agent", tid, nil, ts, &db.Node{ID: intentID, Payload: rawIntent}, guard.NewWithInterceptor(intercept.New(pg)).Hooks(), nil, nil, nil); err != nil {
		t.Fatalf("execute: %v", err)
	}
	if prov.calls != 2 {
		t.Fatalf("worker turns = %d", prov.calls)
	}
	holder := fmt.Sprintf("task:%s:intent:%d", task.ID, intentID)
	if got := prov.results[1]; !strings.Contains(got, `"claimed":true`) || !strings.Contains(got, `"label":"mine-01"`) || !strings.Contains(got, `"holder":"`+holder+`"`) {
		t.Fatalf("claim result = %s", got)
	}
	if busy := leasedBy(t, pg, tid); len(busy) != 1 || busy["theirs-01"] != "other-run" {
		t.Fatalf("after the run: %v", busy)
	}
}

func TestM3ToolsTaskIDResolution(t *testing.T) {
	s, task, _ := m3Server(t)
	tid := taskNum(t, task)
	pg := s.m.pg
	chat := agent.WithRunInfo(context.Background(), agent.RunInfo{SessionID: "chat-1"})
	// bound is the ctx of a run the binder scoped, as every chat / worker run is in
	// production; its release runs at the end of the test.
	bound := func(run agent.RunRef) context.Context {
		ctx, _, release := s.runBinder(agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: run.TaskID, SessionID: run.SessionID}), run)
		t.Cleanup(release)
		return ctx
	}
	workerRun := bound(agent.RunRef{AgentKey: "worker", TaskID: tid, IntentID: 7})
	chatRun := bound(agent.RunRef{AgentKey: "pentest", SessionID: "chat-1"})

	// No task context and no task_id → refused, for every chat agent.
	for _, agentKey := range []string{"pentest", "auto"} {
		mustErr(t, chat, agentKey, "seed_diff", `{}`, "task_id")
		mustErr(t, chat, agentKey, "seed_upsert", `{"seeds":[{"kind":"sku","value":"x","surface":"web"}]}`, "task_id")
		mustErr(t, chat, agentKey, "account_pool", `{"action":"list"}`, "task_id")
	}
	// Unknown or malformed task_id → refused.
	for _, in := range []string{`{"task_id":999999999}`, `{"task_id":"abc"}`, `{"task_id":0}`} {
		mustErr(t, chat, "pentest", "seed_diff", in, "task 不存在")
	}
	// A live task_id works from a bound chat session like a task run does; without
	// a binder the same call is read-only.
	mustErr(t, chat, "pentest", "account_pool", `{"action":"upsert","task_id":`+task.ID+`,"label":"chat-01"}`, readOnlyAccountPool)
	if out := mustToolJSON(t, chatRun, "pentest", "account_pool", `{"action":"upsert","task_id":`+task.ID+`,"label":"chat-01"}`); out["task_id"] != float64(tid) {
		t.Fatalf("chat upsert = %v", out)
	}
	if out := mustToolJSON(t, chat, "auto", "seed_upsert", `{"task_id":"`+task.ID+`","seeds":[{"kind":"sku","value":"x","surface":"web"}]}`); out["upserted"] != float64(1) {
		t.Fatalf("chat seed_upsert = %v", out)
	}
	// Inside a task run the explicit id must agree with the run's task.
	mustErr(t, workerRun, "worker", "seed_upsert", `{"task_id":999999999,"seeds":[{"kind":"sku","value":"x","surface":"web"}]}`, "不能操作")
	if out := mustToolJSON(t, workerRun, "worker", "seed_upsert", `{"task_id":`+task.ID+`,"seeds":[{"kind":"sku","value":"x","surface":"web"}]}`); out["upserted"] != float64(1) || out["task_id"] != float64(tid) {
		t.Fatalf("matching task_id = %v", out)
	}
	// Bad payloads are plain tool errors.
	mustErr(t, workerRun, "worker", "seed_upsert", `{"seeds":[]}`, "1–50")
	mustErr(t, workerRun, "worker", "seed_upsert", `{"seeds":[{"kind":"coupon","value":"x","surface":"web"}]}`, "白名单")
	for _, c := range []struct{ in, want string }{
		{`{"action":"steal"}`, "action 必须是"},
		{`{"action":"list","state":"fresh"}`, "白名单"},
		{`{"action":"upsert"}`, "需要提供 label"},
		{`{"action":"transition","label":"chat-01"}`, "需要提供 state"},
		{`{"action":"transition","label":"nope","state":"trial"}`, "账号不存在"},
	} {
		mustErr(t, workerRun, "worker", "account_pool", c.in, c.want)
	}
	// Every account write needs the run's lease scope: a bare ctx (no binder) is
	// refused and writes nothing.
	for _, in := range []string{`{"action":"claim"}`, `{"action":"release"}`} {
		mustErr(t, runCtx(tid), "worker", "account_pool", in, "租约作用域")
	}
	for _, in := range []string{`{"action":"upsert","label":"bare-01"}`, `{"action":"transition","label":"chat-01","state":"burned"}`} {
		mustErr(t, runCtx(tid), "worker", "account_pool", in, readOnlyAccountPool)
	}
	if rows, _ := pg.ListTestAccounts(context.Background(), tid, db.TestAccountFilter{}); len(rows) != 1 || rows[0].Label != "chat-01" || rows[0].State != "virgin" {
		t.Fatalf("a refused write changed the pool: %+v", rows)
	}
	// transition through the tool carries the soft note for a protected virgin.
	if out := mustToolJSON(t, workerRun, "worker", "account_pool", `{"action":"transition","label":"chat-01","state":"trial","entitlements":["sku.pro"]}`); out["note"] == "" {
		t.Fatalf("protected transition note = %v", out)
	}
	out := mustToolJSON(t, chat, "pentest", "account_pool", `{"action":"list","task_id":`+task.ID+`,"label":"chat-01"}`)
	raw, _ := json.Marshal(out["accounts"])
	var accounts []db.TestAccount
	if err := json.Unmarshal(raw, &accounts); err != nil || len(accounts) != 1 || accounts[0].State != "trial" || !slices.Equal(accounts[0].Entitlements, []string{"sku.pro"}) {
		t.Fatalf("after transition = %s err=%v", raw, err)
	}
}

// TestM3RunBinderReleasesOnlyItsOwnLeases drives the binder directly: a claim made
// under the bound ctx is returned by the release, and a lease this run does not own
// is never freed — not by the tool, not by the binder's release.
func TestM3RunBinderReleasesOnlyItsOwnLeases(t *testing.T) {
	s, task, _ := m3Server(t)
	tid := taskNum(t, task)
	pg := s.m.pg
	for _, label := range []string{"a", "b"} {
		if _, err := pg.UpsertTestAccount(context.Background(), tid, label, db.TestAccountPatch{ProtectVirgin: new(false)}); err != nil {
			t.Fatal(err)
		}
	}
	if _, ok, err := pg.ClaimTestAccount(context.Background(), tid, db.TestAccountFilter{Label: "b"}, "other-run", 0); err != nil || !ok {
		t.Fatalf("other claim: %v %v", ok, err)
	}
	holder := fmt.Sprintf("task:%d:intent:42", tid)
	ctx, _, release := s.runBinder(runCtx(tid), agent.RunRef{AgentKey: "worker", TaskID: tid, IntentID: 42})
	if out := mustToolJSON(t, ctx, "worker", "account_pool", `{"action":"claim"}`); out["claimed"] != true || out["holder"] != holder {
		t.Fatalf("bound claim = %v", out)
	}
	// Claiming again under the same run renews its account instead of taking another.
	if out := mustToolJSON(t, ctx, "worker", "account_pool", `{"action":"claim"}`); out["claimed"] != true {
		t.Fatalf("renewal = %v", out)
	}
	leased := map[string]string{"a": holder, "b": "other-run"}
	if busy := leasedBy(t, pg, tid); !reflect.DeepEqual(busy, leased) {
		t.Fatalf("leased: %v", busy)
	}
	// Releasing an account this run does not own is refused and frees nothing.
	mustErr(t, ctx, "worker", "account_pool", `{"action":"release","label":"b"}`, "已不由本次 run 持有")
	mustErr(t, ctx, "worker", "account_pool", `{"action":"release","label":"nope"}`, "账号不存在")
	if busy := leasedBy(t, pg, tid); !reflect.DeepEqual(busy, leased) {
		t.Fatalf("a foreign release freed a lease: %v", busy)
	}
	// Releasing its own account by label works; the other holder keeps theirs.
	if out := mustToolJSON(t, ctx, "worker", "account_pool", `{"action":"release","label":"a"}`); out["released"] != float64(1) {
		t.Fatalf("own release = %v", out)
	}
	if busy := leasedBy(t, pg, tid); !reflect.DeepEqual(busy, map[string]string{"b": "other-run"}) {
		t.Fatalf("after own release: %v", busy)
	}
	// The binder's release returns what is left of this run — nothing — and leaves
	// the foreign lease alone; it is idempotent.
	release()
	release()
	if busy := leasedBy(t, pg, tid); !reflect.DeepEqual(busy, map[string]string{"b": "other-run"}) {
		t.Fatalf("after binder release: %v", busy)
	}
	// No database behind the server: a no-op, not a panic.
	(&Server{}).releaseTestAccounts("task:1:intent:1")
}

func leasedBy(t *testing.T, pg *db.DB, taskID int64) map[string]string {
	t.Helper()
	rows, err := pg.ListTestAccounts(context.Background(), taskID, db.TestAccountFilter{})
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, a := range rows {
		if a.LeasedBy != "" {
			out[a.Label] = a.LeasedBy
		}
	}
	return out
}

// TestM3ReporterEvidenceLineUpgrade: the reporter prompt's new evidence rule reaches
// an existing database only when the `## 证据` line is still the untouched default.
func TestM3ReporterEvidenceLineUpgrade(t *testing.T) {
	s, _, _ := m3Server(t)
	pg := s.m.pg
	a, err := pg.GetAgentByKey("reporter")
	if err != nil || a == nil {
		t.Skipf("reporter agent not seeded: %v", err)
	}
	const flag = "reporter_prompt_seed_evidence_v1"
	setPrompt := func(tmpl string) {
		t.Helper()
		if _, err := pg.ResetPromptToDefault(a.ID, tmpl); err != nil {
			t.Fatal(err)
		}
		_ = pg.SetSetting(flag, "false")
	}
	// A user-edited evidence line is left exactly as it is.
	edited := strings.Replace(agent.ReporterDefaultPrompt, agent.ReporterEvidenceLine, "- `## 证据`：我的自定义证据规则。", 1)
	setPrompt(edited)
	s.upgradeReporterEvidenceLine()
	if cur, _ := pg.CurrentPrompt(a.ID); cur != edited {
		t.Fatalf("edited reporter prompt was rewritten")
	}
	// The untouched previous default is upgraded to the current one, as a new version.
	old := strings.Replace(agent.ReporterDefaultPrompt, agent.ReporterEvidenceLine, agent.ReporterEvidenceLineV1, 1)
	setPrompt(old)
	s.upgradeReporterEvidenceLine()
	cur, _ := pg.CurrentPrompt(a.ID)
	if cur != agent.ReporterDefaultPrompt {
		t.Fatalf("reporter prompt after upgrade lacks the seed evidence rule")
	}
	versions, _ := pg.ListPromptVersions(a.ID)
	if len(versions) < 3 {
		t.Fatalf("prompt history = %d versions, want the old ones kept", len(versions))
	}
	// Running again changes nothing.
	_ = pg.SetSetting(flag, "false")
	s.upgradeReporterEvidenceLine()
	if again, _ := pg.CurrentPrompt(a.ID); again != cur {
		t.Fatalf("second upgrade rewrote the prompt")
	}
}
