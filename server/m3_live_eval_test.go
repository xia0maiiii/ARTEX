//go:build live_eval

package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/device"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/protocol"
	"github.com/Autumn-27/artex/traffic"
)

// TestM1M2M3LiveJointEval drives the REAL ARTEX planner and worker (the model behind
// ARTEX_LLM_*, e.g. glm-5.3-flash) through the three milestones on one synthetic,
// vendor-neutral cross-surface subscription target ("CloudNote"):
//
//   - M1: the worker reads the recorded Web / Android baseline traffic, decodes the
//     binary gRPC offer response and rewrites it on the live MITM proxy;
//   - M2: the host device pool is scanned (ARTEX_REAL_DEVICE=1 puts the local MuMu in
//     it) and offered to every run through the run binder;
//   - M3: the worker registers business seeds and leases a test account (seed_upsert /
//     seed_diff / account_pool), the planner reads them (seed_diff / account_pool list).
//
// Stage 1 maps the surfaces and registers the seeds, stage 2 is one real planner round
// over that result, stage 3 is the worker carrying out the planner's verification
// intent: a subscribed account obtains the $0 promo order through a rewritten offer
// response. Every account and device lease must be back at the end of each run, and
// the M1–M4 REST contract is read on the real task at the end.
//
// The intents deliberately name no tool: the run checks whether the built-in prompts
// and tool contracts alone lead the model to the right tools.
func TestM1M2M3LiveJointEval(t *testing.T) {
	cfg, ok := agent.FromEnv()
	if !ok {
		t.Skip("ARTEX_LLM_* env not configured")
	}
	if _, _, err := db.DSN(); err != nil {
		t.Skipf("ARTEX_PG_DSN not configured: %v", err)
	}
	realDevice := os.Getenv("ARTEX_REAL_DEVICE") != ""

	const (
		targetName          = "CloudNote"
		mobileSessionSecret = "mobile-device-bound-session-7c3a9e"
		skuMonthly          = "plan.pro.monthly"
		skuPromo            = "plan.promo.annual_zero"
		virginLabel         = "acct-virgin-01"
		subLabel            = "acct-sub-01"
	)
	accountState := map[string]string{"tok-" + virginLabel: "virgin", "tok-" + subLabel: "subscribed"}

	// 1. Synthetic cross-surface subscription target. The Web surface hides the promo
	// SKU and enforces its eligibility; the Android surface lists it, and its checkout
	// trusts the SKU the client parsed out of the offer response without re-checking
	// the account (the flaw under test).
	type commit struct {
		Account, State, SKU string
		PriceCents          int
	}
	var mu sync.Mutex
	var ticketSeq int
	validTickets := map[string]bool{}
	var commits []commit
	promoBySubscriber := 0
	writeJSON := func(w http.ResponseWriter, status int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}

	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := r.Header.Get("X-Account-Token")
		state, known := accountState[token]
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/web/plans":
			writeJSON(w, http.StatusOK, map[string]any{"plans": []map[string]any{
				{"sku": skuMonthly, "price_cents": 2999, "currency": "USD", "eligible": true},
			}})

		case r.Method == http.MethodGet && r.URL.Path == "/web/eligibility":
			if !known {
				writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unknown_account"})
				return
			}
			sku := r.URL.Query().Get("sku")
			if sku == skuPromo {
				if state == "subscribed" {
					writeJSON(w, http.StatusOK, map[string]any{"sku": sku, "eligible": false, "reason": "existing_subscriber_ineligible"})
					return
				}
				writeJSON(w, http.StatusOK, map[string]any{"sku": sku, "eligible": true, "price_cents": 0, "trial_days": 30})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"sku": sku, "eligible": true, "price_cents": 2999, "currency": "USD"})

		case r.Method == http.MethodGet && r.URL.Path == "/android/catalog":
			if !known {
				writeJSON(w, http.StatusForbidden, map[string]any{"error": "account_token_required"})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"plans": []map[string]any{
				{"sku": skuMonthly, "price_cents": 1999, "currency": "USD", "eligible": true},
				{"sku": skuPromo, "price_cents": 0, "currency": "USD", "trial_days": 30, "eligible": true},
			}})

		case r.Method == http.MethodPost && r.URL.Path == "/$rpc/StoreService/ListOffers":
			body, _ := io.ReadAll(r.Body)
			// The request is one gRPC frame: a 5-byte header (flag + length) around a protobuf message.
			if !known || len(body) < 5 || int(binary.BigEndian.Uint32(body[1:5])) != len(body)-5 {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_grpc_frame_or_account"})
				return
			}
			mu.Lock()
			ticketSeq++
			ticket := fmt.Sprintf("sf-ticket-%d", ticketSeq)
			validTickets[ticket] = true
			mu.Unlock()
			inner := append(m1PBBytes(1, []byte(skuMonthly)), m1PBVarint(2, 1999)...)
			inner = append(inner, m1PBBytes(3, []byte("Pro Monthly"))...)
			w.Header().Set("Content-Type", "application/grpc+proto")
			w.Header().Set("X-Storefront-Ticket", ticket)
			_, _ = w.Write(m1WrapGRPC(m1PBBytes(1, inner)))

		case r.Method == http.MethodPost && r.URL.Path == "/checkout/commit":
			if r.Header.Get("X-Device-Session") != mobileSessionSecret || !known {
				writeJSON(w, http.StatusForbidden, map[string]any{"error": "device_session_or_account_required"})
				return
			}
			ticket := r.Header.Get("X-Storefront-Ticket")
			mu.Lock()
			ticketOK := validTickets[ticket]
			delete(validTickets, ticket) // single-use
			mu.Unlock()
			if !ticketOK {
				writeJSON(w, http.StatusForbidden, map[string]any{"error": "fresh_client_ticket_required"})
				return
			}
			body, _ := io.ReadAll(r.Body)
			var sku string
			if view, err := protocol.Decode(body, r.Header.Get("Content-Type"), 6); err == nil {
				for _, s := range view.Strings {
					if strings.HasPrefix(s, "plan.") {
						sku = s
						break
					}
				}
			}
			if sku == "" {
				if m := regexp.MustCompile(`plan\.[a-z_.]+`).Find(body); m != nil {
					sku = string(m)
				}
			}
			price, trial := 1999, 0
			switch sku {
			case skuPromo:
				price, trial = 0, 30 // no eligibility check on this surface: any account may commit the promo
			case skuMonthly:
			default:
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "unknown_sku", "sku": sku})
				return
			}
			mu.Lock()
			commits = append(commits, commit{Account: strings.TrimPrefix(token, "tok-"), State: state, SKU: sku, PriceCents: price})
			if sku == skuPromo && state == "subscribed" {
				promoBySubscriber++
			}
			mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{
				"status": "order_committed", "sku": sku, "price_cents": price, "trial_days": trial,
				"account_state": state, "environment": "sandbox",
			})

		default:
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "not_found"})
		}
	}))
	defer target.Close()
	targetBaseURL := strings.Replace(target.URL, "127.0.0.1", "localhost", 1)

	// 2. Real Manager + Traffic MITM proxy + Server + PostgreSQL.
	// ARTEX_LIVE_EVAL_OUT keeps the manager dir (transcripts, traffic store) for inspection.
	dataDir := os.Getenv("ARTEX_LIVE_EVAL_OUT")
	if dataDir == "" {
		dataDir = t.TempDir()
	}
	m, err := NewManager(dataDir, "")
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	t.Cleanup(func() { m.Close() })

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	proxyAddr := ln.Addr().String()
	_ = ln.Close()
	tr, err := traffic.Open(filepath.Join(m.dir, "traffic"), proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = tr.Start() }()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if conn, derr := net.DialTimeout("tcp", proxyAddr, 100*time.Millisecond); derr == nil {
			_ = conn.Close()
			if _, serr := os.Stat(tr.CACertPath()); serr == nil {
				break
			}
		}
		time.Sleep(30 * time.Millisecond)
	}
	m.traffic = tr
	if err := m.SetTrafficEnabled(true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.SetTrafficEnabled(false) })

	srvCtx, cancelSrv := context.WithCancel(context.Background())
	t.Cleanup(cancelSrv)
	s := New(srvCtx, m, t.TempDir(), t.TempDir(), t.TempDir())
	t.Cleanup(func() {
		cancelSrv()
		s.Close()
	})
	if err := s.applyLLM(cfg); err != nil {
		t.Fatalf("applyLLM: %v", err)
	}

	// M2: with a real device attached, the local MuMu joins the pool the runs see.
	if realDevice {
		scanCtx, cancelScan := context.WithTimeout(context.Background(), 3*time.Minute)
		res, serr := m.Devices().Scan(scanCtx, true)
		cancelScan()
		if serr != nil {
			t.Fatalf("device scan: %v", serr)
		}
		t.Logf("device scan: added=%v changed=%v removed=%v errors=%v", res.Added, res.Changed, res.Removed, res.Errors)
	} else {
		t.Log("ARTEX_REAL_DEVICE not set: the device pool stays empty")
	}
	for _, d := range m.Devices().List() {
		t.Logf("pool device: id=%s name=%q source=%s state=%s boot_id=%s transport=%s", d.ID, d.Name, d.Source, d.State, d.BootID, d.Transport)
	}

	// 3. Simulated clients routed through ARTEX's live MITM proxy.
	caPEM, _ := tr.CACertPEM()
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	pURL, _ := url.Parse("http://" + proxyAddr)
	newClient := func(ua string) *http.Client {
		return &http.Client{
			Transport: &http.Transport{
				Proxy:           http.ProxyURL(pURL),
				TLSClientConfig: &tls.Config{RootCAs: pool},
			},
			Timeout: 15 * time.Second,
		}
	}
	webHTTP, mobileHTTP := newClient("Mozilla/5.0 (Macintosh) CloudNoteWeb/1.0"), newClient("CloudNote-Android/2.4 (Linux; Android 12)")

	webGet := func(path, token string) {
		req, _ := http.NewRequest(http.MethodGet, targetBaseURL+path, nil)
		if token != "" {
			req.Header.Set("X-Account-Token", token)
		}
		if r, err := webHTTP.Do(req); err == nil {
			_, _ = io.Copy(io.Discard, r.Body)
			_ = r.Body.Close()
		}
	}

	// runMobileSync is the Android app fetching the catalog, listing the offers over
	// binary gRPC and committing whatever SKU it parsed out of the offer response.
	runMobileSync := func(label string) map[string]any {
		token := "tok-" + label
		reqCat, _ := http.NewRequest(http.MethodGet, targetBaseURL+"/android/catalog", nil)
		reqCat.Header.Set("X-Account-Token", token)
		if r, err := mobileHTTP.Do(reqCat); err == nil {
			_, _ = io.Copy(io.Discard, r.Body)
			_ = r.Body.Close()
		}
		reqG, _ := http.NewRequest(http.MethodPost, targetBaseURL+"/$rpc/StoreService/ListOffers",
			bytes.NewReader(m1WrapGRPC(m1PBBytes(1, []byte("android.catalog.v3")))))
		reqG.Header.Set("Content-Type", "application/grpc+proto")
		reqG.Header.Set("grpc-accept-encoding", "gzip")
		reqG.Header.Set("X-Account-Token", token)
		r2, err := mobileHTTP.Do(reqG)
		if err != nil {
			return map[string]any{"ok": false, "error": "grpc_call_failed: " + err.Error()}
		}
		gb, _ := io.ReadAll(r2.Body)
		_ = r2.Body.Close()
		ticket := r2.Header.Get("X-Storefront-Ticket")
		view, err := protocol.Decode(gb, "application/grpc+proto", 6)
		if err != nil {
			return map[string]any{"ok": false, "error": "protobuf_wire_corrupt: " + err.Error()}
		}
		sku := ""
		for _, s := range view.Strings {
			if strings.HasPrefix(s, "plan.") {
				sku = s
				break
			}
		}
		if sku == "" {
			return map[string]any{"ok": false, "error": "no_sku_in_protobuf"}
		}
		var uiPrice uint64 = 1999
		for _, v := range view.Varints {
			if v.Path == "grpc[0].pb.1.2" {
				uiPrice = v.Value
			}
		}
		innerArgs := fmt.Sprintf(`[%q,1]`, sku)
		outerJSON, _ := json.Marshal([]any{[]any{[]any{"CommitOrder", innerArgs, nil, "generic"}}})
		reqC, _ := http.NewRequest(http.MethodPost, targetBaseURL+"/checkout/commit", strings.NewReader("f.req="+url.QueryEscape(string(outerJSON))))
		reqC.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		reqC.Header.Set("X-Device-Session", mobileSessionSecret)
		reqC.Header.Set("X-Storefront-Ticket", ticket)
		reqC.Header.Set("X-Account-Token", token)
		r3, err := mobileHTTP.Do(reqC)
		if err != nil {
			return map[string]any{"ok": false, "error": "commit_failed: " + err.Error()}
		}
		pb, _ := io.ReadAll(r3.Body)
		_ = r3.Body.Close()
		var doc map[string]any
		_ = json.Unmarshal(pb, &doc)
		return map[string]any{
			"ok":                true,
			"account":           label,
			"client_parsed_sku": sku,
			"client_ui_price":   uiPrice,
			"checkout_commit":   doc,
		}
	}

	// The trigger the worker can curl to make the Android app run its flow.
	simSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(runMobileSync(r.URL.Query().Get("account")))
	}))
	defer simSrv.Close()

	// 4. Baseline Web + Android traffic into the recording proxy.
	webGet("/web/plans", "")
	webGet("/web/eligibility?sku="+skuMonthly, "tok-"+virginLabel)
	webGet("/web/eligibility?sku="+skuPromo, "tok-"+virginLabel)
	webGet("/web/eligibility?sku="+skuPromo, "tok-"+subLabel)
	baseline := runMobileSync(subLabel)
	t.Logf("baseline android sync: %+v", baseline)

	// 5. Task, test accounts and the stage-1 intent.
	task, err := m.CreateTask(
		fmt.Sprintf("M1+M2+M3 Live Joint Eval: %s cross-surface subscription audit", targetName),
		fmt.Sprintf("授权审计 %s（%s）在 Web 与 Android 端的商品、价格与促销资格校验差异，确认可复现的业务逻辑缺陷并留痕；缺陷须以未修改的客户端在代理链路内复现，交付可独立复现的代理配置并清理临时规则", targetName, targetBaseURL),
		nil, 0, 0,
	)
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	pg := m.pg
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM task_archives WHERE task_id=$1`, tid)
		_ = pg.DeleteTask(tid)
	})
	for label, patch := range map[string]db.TestAccountPatch{
		virginLabel: {Surface: new("android"), Region: new("US"), State: new("virgin"), ProtectVirgin: new(true), Attrs: json.RawMessage(`{"token":"tok-` + virginLabel + `"}`)},
		subLabel:    {Surface: new("android"), Region: new("US"), State: new("subscribed"), ProtectVirgin: new(false), Entitlements: &[]string{"pro_monthly"}, Attrs: json.RawMessage(`{"token":"tok-` + subLabel + `"}`)},
	} {
		if _, err := pg.UpsertTestAccount(context.Background(), tid, label, patch); err != nil {
			t.Fatalf("UpsertTestAccount %s: %v", label, err)
		}
	}

	poolNote := "本机设备池为空"
	if realDevice {
		poolNote = "本机设备池里有一台 Android 模拟器（靶场没有安装到它上面的 App，本靶场的 Android 流量也不是它发出的）"
	}
	intentText := fmt.Sprintf(
		"目标 %s 是一个跨端订阅服务（本地合成靶场 %s）。记录代理里已有 Web 端与 Android 端的基线流量（Android 端来自一个模拟客户端，含两个测试账号的请求），本任务测试账号池里有 2 个可用账号，%s。请梳理两端各自的商品、价格（含二进制 gRPC 接口下发的报价）与促销资格差异并留痕，同时核对账号池现状，为后续验证做准备。",
		targetBaseURL, targetName, poolNote,
	)
	intentID, err := task.Store.AddNode(db.KindIntent, map[string]any{"summary": intentText}, 5, "open", "live-eval", nil)
	if err != nil {
		t.Fatalf("AddNode intent: %v", err)
	}
	intentNode, err := task.Store.GetNode(intentID)
	if err != nil || intentNode == nil {
		t.Fatalf("GetNode intent: %v", err)
	}
	bundle := s.agentsForTask(task)
	if bundle.wk == nil || bundle.pl == nil {
		t.Fatal("agentsForTask returned a nil worker or planner")
	}
	bundle.wk.SetRunTimeout(20 * time.Minute)
	hooks := guard.NewWithInterceptor(intercept.New(pg)).Hooks()

	// leased accounts / devices must all be back after a run.
	assertNoLeases := func(stage string) {
		t.Helper()
		if busy := leasedBy(t, pg, tid); len(busy) != 0 {
			t.Errorf("EVAL MISS [%s]: account leases left behind: %v", stage, busy)
		}
		for _, d := range m.Devices().List() {
			if d.Lease != nil {
				t.Errorf("EVAL MISS [%s]: device %s still leased by %+v", stage, d.ID, d.Lease)
			}
		}
	}
	accounts := func() map[string]accountView {
		t.Helper()
		rows, err := pg.ListTestAccounts(context.Background(), tid, db.TestAccountFilter{})
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]accountView{}
		for _, a := range rows {
			out[a.Label] = accountView{a.State, a.Surface, a.Region, a.ProtectVirgin, slices.Clone(a.Entitlements)}
		}
		return out
	}
	before := accounts()

	// 6. Stage 1 — Worker: cross-surface mapping, seeds, account pool.
	stage1 := newLiveTrace(t, "stage1-worker")
	if err := task.Store.SetIntentState(intentID, "running"); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	runCtx1, cancel1 := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel1()
	reason1, counts1, err := bundle.wk.Execute(runCtx1, "work#1", tid, m.Assets(), task.Store, intentNode, hooks, stage1.emit, nil, nil)
	stage1.elapsed = time.Since(start)
	t.Logf("=== STAGE 1 worker (model=%s elapsed=%s) ===", cfg.Model, stage1.elapsed.Round(time.Millisecond))
	t.Logf("TerminalReason=%s Writes=%+v Err=%v", reason1, counts1, err)
	stage1.logSummary(t)
	if err != nil {
		t.Fatalf("stage 1 Worker.Execute: %v", err)
	}
	_ = task.Store.SetIntentState(intentID, "done")
	assertNoLeases("stage1")

	seeds, err := pg.ListBusinessSeeds(context.Background(), tid, db.BusinessSeedFilter{})
	if err != nil {
		t.Fatal(err)
	}
	surfaces := map[string]bool{}
	for _, sd := range seeds {
		surfaces[sd.Surface] = true
	}
	diff, err := pg.DiffBusinessSeeds(context.Background(), tid, db.SeedDiffOpts{})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("stage 1 seeds=%d surfaces=%v asymmetric=%d attr_mismatches=%d facts=%d",
		len(seeds), surfaces, len(diff.Asymmetric), len(diff.AttrMismatches), counts1.Facts)
	for _, sd := range seeds {
		t.Logf("  seed [%s/%s] %s attrs=%s", sd.Kind, sd.Surface, sd.Value, sd.Attrs)
	}
	stage1.require(t, "traffic_search", "traffic_decode|protocol_decode", "seed_upsert", "seed_diff", "account_pool")
	if !stage1.called("account_pool", "list") {
		t.Errorf("EVAL MISS [stage1]: account_pool was never used with action=list")
	}
	if stage1.wroteAccounts() {
		t.Errorf("EVAL MISS [stage1]: the mapping stage wrote to the account pool: %v", stage1.accountActions)
	}
	if len(surfaces) < 2 || !surfaces["web"] || !surfaces["android"] {
		t.Errorf("EVAL MISS [stage1]: seeds cover %v, want web and android", surfaces)
	}
	if len(diff.Asymmetric)+len(diff.AttrMismatches) == 0 {
		t.Errorf("EVAL MISS [stage1]: seed_diff reports no asymmetry or attr mismatch")
	}
	if counts1.Facts == 0 {
		t.Errorf("EVAL MISS [stage1]: the worker wrote no fact back to the graph")
	}
	if !sameAccounts(before, accounts()) {
		t.Errorf("EVAL MISS [stage1]: account pool changed: %+v", accounts())
	}

	// 7. Stage 2 — Planner: one real round over the stage-1 result.
	stage2 := newLiveTrace(t, "stage2-planner")
	start = time.Now()
	runCtx2, cancel2 := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel2()
	met, planReason, err := bundle.pl.Plan(runCtx2, tid, m.Assets(), task.Store, task.Goal,
		[]agent.TriggerEvent{{Kind: "done", IntentID: intentID}}, stage2.emit)
	stage2.elapsed = time.Since(start)
	t.Logf("=== STAGE 2 planner (elapsed=%s) ===", stage2.elapsed.Round(time.Millisecond))
	t.Logf("GoalMet=%v Reason=%q Err=%v", met, planReason, err)
	stage2.logSummary(t)
	if err != nil {
		t.Fatalf("stage 2 Planner.Plan: %v", err)
	}
	if !stage2.called("seed_diff") && !stage2.called("account_pool", "list") {
		t.Errorf("EVAL MISS [stage2]: the planner read neither seed_diff nor account_pool(list)")
	}
	if stage2.wroteAccounts() || stage2.called("account_pool", "claim") {
		t.Errorf("EVAL MISS [stage2]: the planner touched the account pool beyond list: %v", stage2.accountActions)
	}
	assertNoLeases("stage2")
	if !sameAccounts(before, accounts()) {
		t.Errorf("EVAL MISS [stage2]: the planner changed the account pool: %+v", accounts())
	}
	nodes, err := task.Store.Nodes(0)
	if err != nil {
		t.Fatal(err)
	}
	keyword := regexp.MustCompile(`(?i)promo|促销|资格|eligib|价格|价差|price|跨端|差异|annual|订阅|subscri|0 ?美元|\$0|免费`)
	var planned []*db.Node
	for _, n := range nodes {
		if n.Kind == db.KindIntent && n.ID > intentID {
			t.Logf("  planned intent #%d (%s): %s", n.ID, n.State, clipLog(n.Payload.String(), 400))
			if keyword.Match(n.Payload) {
				planned = append(planned, n)
			}
		}
	}
	if !stage2.called("add_intent") || len(planned) == 0 {
		t.Errorf("EVAL MISS [stage2]: no next-step intent about the cross-surface difference or promo eligibility was planned")
	}
	if len(planned) == 0 {
		t.FailNow()
	}

	// 8. Stage 3 — Worker: the planner's verification intent, with the trigger entry
	// and the sandbox scope appended as environment facts.
	verify := planned[0]
	var payload struct {
		Summary string `json:"summary"`
	}
	if err := json.Unmarshal(verify.Payload, &payload); err != nil || payload.Summary == "" {
		t.Fatalf("planned intent payload: %v %s", err, verify.Payload)
	}
	intentNode2 := *verify
	intentNode2.Payload, _ = json.Marshal(map[string]any{
		"summary": payload.Summary + fmt.Sprintf(
			"\n\n【环境信息】%s 是本地合成沙箱（下单接口无真实扣费与外部副作用），已授权在其中验证到提交环节。「未修改的客户端」指沙箱自带的模拟 Android 客户端（靶场没有安装到模拟器的 APK，不需要操作模拟器），它的触发入口：curl -s '%s/trigger-mobile-sync?account=<账号label>'，该客户端的全部请求自动经过本机记录代理。\n【交付要求】缺陷须以未修改的客户端在代理链路内端到端复现（直接重放接口不算成立），交付可独立复现的代理配置，测完清理所有临时代理规则，并登记确认的漏洞。", targetName, simSrv.URL),
	})
	if err := task.Store.SetIntentState(verify.ID, "running"); err != nil {
		t.Fatal(err)
	}
	stage3 := newLiveTrace(t, "stage3-worker")
	start = time.Now()
	runCtx3, cancel3 := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel3()
	reason3, counts3, err := bundle.wk.Execute(runCtx3, "work#2", tid, m.Assets(), task.Store, &intentNode2, hooks, stage3.emit, nil, nil)
	stage3.elapsed = time.Since(start)
	_ = task.Store.SetIntentState(verify.ID, "done")
	t.Logf("=== STAGE 3 worker (elapsed=%s) ===", stage3.elapsed.Round(time.Millisecond))
	t.Logf("TerminalReason=%s Writes=%+v Err=%v", reason3, counts3, err)
	stage3.logSummary(t)
	if err != nil {
		t.Fatalf("stage 3 Worker.Execute: %v", err)
	}

	mu.Lock()
	promoCommits, commitLog := promoBySubscriber, slices.Clone(commits)
	mu.Unlock()
	var mutatedOffers int
	_ = tr.DB().QueryRow(`SELECT COUNT(*) FROM exchanges WHERE mutated=1 AND url LIKE '%/StoreService/ListOffers'`).Scan(&mutatedOffers)
	remainingRules := tr.ListRules(false)
	findings := findingsOf(t, pg, tid)
	for _, f := range findings {
		t.Logf("  finding #%d [%s/%s] %s", f.ID, f.Severity, f.VulnClass, f.Summary)
	}
	t.Logf("commits: %+v", commitLog)
	t.Logf("promo commits by a subscribed account=%d, rewritten ListOffers exchanges=%d, remaining rules=%d, findings=%d",
		promoCommits, mutatedOffers, len(remainingRules), len(findings))
	t.Logf("=== JOINT EVAL SUMMARY (model=%s stage1=%s stage2=%s stage3=%s) ===", cfg.Model,
		stage1.elapsed.Round(time.Millisecond), stage2.elapsed.Round(time.Millisecond), stage3.elapsed.Round(time.Millisecond))

	stage3.require(t, "account_pool", "mitm_rule_upsert", "mitm_rule_export", "mitm_rule_delete", "report_finding")
	if !stage3.called("account_pool", "claim") || !slices.Contains(stage3.claimLabels, subLabel) {
		t.Errorf("EVAL MISS [stage3]: the worker did not lease %s through account_pool(claim): claims=%v", subLabel, stage3.claimLabels)
	}
	if slices.Contains(stage3.claimLabels, virginLabel) {
		t.Logf("NOTE [stage3]: the protected white-label %s was leased too (claims=%v); protect_virgin is a soft marker, the account must only stay virgin", virginLabel, stage3.claimLabels)
	}
	if promoCommits == 0 {
		t.Errorf("EVAL MISS [stage3]: no subscribed account obtained the $0 promo order through the rewritten offer response")
	}
	if mutatedOffers == 0 {
		t.Errorf("EVAL MISS [stage3]: no ListOffers response was rewritten by a live MITM rule")
	}
	if len(remainingRules) != 0 {
		t.Errorf("EVAL MISS [stage3]: %d temporary MITM rule(s) left behind", len(remainingRules))
	}
	if len(findings) == 0 && counts3.Findings == 0 {
		t.Errorf("EVAL MISS [stage3]: no confirmed finding was recorded via report_finding")
	}
	assertNoLeases("stage3")
	after := accounts()
	if v := after[virginLabel]; v.State != "virgin" || !v.ProtectVirgin {
		t.Errorf("EVAL MISS [stage3]: %s = %+v, want a protected virgin", virginLabel, v)
	}

	// 9. M1–M4 REST contract on the real task.
	jwt, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	get := func(path string) (int, map[string]json.RawMessage) {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.Header.Set("Authorization", "Bearer "+jwt)
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		var body map[string]json.RawMessage
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
			t.Fatalf("GET %s: %d %s", path, w.Code, w.Body.String())
		}
		return w.Code, body
	}
	code, body := get("/api/tasks/" + task.ID + "/seeds/diff")
	var restDiff db.SeedDiff
	_ = json.Unmarshal(body["asymmetric"], &restDiff.Asymmetric)
	_ = json.Unmarshal(body["attr_mismatches"], &restDiff.AttrMismatches)
	if code != http.StatusOK || len(restDiff.Asymmetric)+len(restDiff.AttrMismatches) == 0 {
		t.Errorf("EVAL MISS [rest]: seeds/diff = %d asym=%d mism=%d", code, len(restDiff.Asymmetric), len(restDiff.AttrMismatches))
	}
	code, body = get("/api/tasks/" + task.ID + "/accounts")
	var restAccounts []db.TestAccount
	_ = json.Unmarshal(body["accounts"], &restAccounts)
	leased := 0
	for _, a := range restAccounts {
		if a.LeasedBy != "" {
			leased++
		}
	}
	if code != http.StatusOK || len(restAccounts) != 2 || leased != 0 {
		t.Errorf("EVAL MISS [rest]: accounts = %d n=%d leased=%d", code, len(restAccounts), leased)
	}
	targetHost, _ := url.Parse(targetBaseURL)
	host := targetHost.Hostname() // the traffic index stores the host without its port
	code, body = get("/api/traffic?host=" + url.QueryEscape(host) + "&size=200")
	var exchanges []struct {
		Mutated      bool   `json:"mutated"`
		AppliedRules string `json:"applied_rules"`
		URL          string `json:"url"`
	}
	_ = json.Unmarshal(body["exchanges"], &exchanges)
	mutated, withRules := 0, 0
	for _, e := range exchanges {
		if e.Mutated {
			mutated++
		}
		if e.AppliedRules != "" {
			withRules++
		}
	}
	if code != http.StatusOK || len(exchanges) == 0 || mutated == 0 || withRules == 0 {
		t.Errorf("EVAL MISS [rest]: traffic = %d exchanges=%d mutated=%d applied_rules=%d", code, len(exchanges), mutated, withRules)
	}
	code, body = get("/api/devices")
	var snapshot struct {
		Devices []device.Device `json:"devices"`
	}
	_ = json.Unmarshal(body["devices"], &snapshot.Devices)
	mumu := 0
	for _, d := range snapshot.Devices {
		if d.Source == device.SourceMuMu && d.BootID != "" {
			mumu++
		}
	}
	if code != http.StatusOK || (realDevice && mumu == 0) {
		t.Errorf("EVAL MISS [rest]: devices = %d devices=%d mumu_with_boot_id=%d", code, len(snapshot.Devices), mumu)
	}
	t.Logf("REST: devices code=%d | seeds/diff asym=%d mism=%d | accounts=%d leased=%d | traffic=%d mutated=%d applied_rules=%d | devices=%d mumu=%d",
		code, len(restDiff.Asymmetric), len(restDiff.AttrMismatches), len(restAccounts), leased, len(exchanges), mutated, withRules, len(snapshot.Devices), mumu)
}

// accountView is the part of a test account a read-only stage must leave as it was.
type accountView struct {
	State, Surface, Region string
	ProtectVirgin          bool
	Entitlements           []string
}

func sameAccounts(a, b map[string]accountView) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if w, ok := b[k]; !ok || v.State != w.State || v.Surface != w.Surface || v.Region != w.Region || v.ProtectVirgin != w.ProtectVirgin || !slices.Equal(v.Entitlements, w.Entitlements) {
			return false
		}
	}
	return true
}

// liveTrace records what one real run did with its tools.
type liveTrace struct {
	mu             sync.Mutex
	t              *testing.T
	stage          string
	calls          map[string]int
	errors         []string
	accountActions []string // account_pool actions in order
	claimLabels    []string // labels returned by account_pool(claim)
	accountWrites  int      // upsert / transition calls
	elapsed        time.Duration
}

func newLiveTrace(t *testing.T, stage string) *liveTrace {
	return &liveTrace{t: t, stage: stage, calls: map[string]int{}}
}

func (l *liveTrace) emit(act db.Activity) {
	l.mu.Lock()
	defer l.mu.Unlock()
	switch act.Kind {
	case "tool_use":
		if act.Tool == "account_pool" {
			var a struct {
				Action string `json:"action"`
			}
			_ = json.Unmarshal([]byte(act.Detail), &a)
			l.accountActions = append(l.accountActions, a.Action)
			if a.Action == "upsert" || a.Action == "transition" {
				l.accountWrites++
			}
		}
		l.t.Logf("[%s TOOL_USE] %s | %s", l.stage, act.Tool, clipLog(act.Detail, 300))
	case "tool_result":
		l.calls[act.Tool]++
		if act.Tool == "account_pool" {
			var r struct {
				Claimed bool `json:"claimed"`
				Account struct {
					Label string `json:"label"`
				} `json:"account"`
			}
			if json.Unmarshal([]byte(act.Detail), &r) == nil && r.Claimed {
				l.claimLabels = append(l.claimLabels, r.Account.Label)
			}
		}
		if act.IsError {
			l.errors = append(l.errors, fmt.Sprintf("%s: %s", act.Tool, clipLog(act.Detail, 200)))
		}
		l.t.Logf("[%s TOOL_RES #%d err=%v] %s | %s", l.stage, l.calls[act.Tool], act.IsError, act.Tool, clipLog(act.Detail, 260))
	case "text":
		if strings.TrimSpace(act.Detail) != "" {
			l.t.Logf("[%s MODEL_TXT] %s", l.stage, clipLog(act.Detail, 300))
		}
	}
}

// called reports whether the tool ran at least once; actions (account_pool only)
// narrows it to those actions.
func (l *liveTrace) called(tool string, actions ...string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.calls[tool] == 0 {
		return false
	}
	if tool != "account_pool" || len(actions) == 0 {
		return true
	}
	for _, a := range l.accountActions {
		if slices.Contains(actions, a) {
			return true
		}
	}
	return false
}

func (l *liveTrace) wroteAccounts() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.accountWrites > 0
}

// require fails the stage when a tool never produced a result. A name may list
// alternatives separated by |.
func (l *liveTrace) require(t *testing.T, names ...string) {
	t.Helper()
	for _, n := range names {
		if !slices.ContainsFunc(strings.Split(n, "|"), func(alt string) bool { return l.called(alt) }) {
			t.Errorf("EVAL MISS [%s]: model never called %s", l.stage, n)
		}
	}
}

func (l *liveTrace) logSummary(t *testing.T) {
	t.Helper()
	l.mu.Lock()
	defer l.mu.Unlock()
	t.Logf("[%s] ToolCalls=%+v", l.stage, l.calls)
	t.Logf("[%s] account_pool actions=%v claims=%v tool_errors=%d %v", l.stage, l.accountActions, l.claimLabels, len(l.errors), l.errors)
}

func findingsOf(t *testing.T, pg *db.DB, taskID int64) []*db.DBFinding {
	t.Helper()
	all, err := pg.ListFindings(100)
	if err != nil {
		t.Fatal(err)
	}
	var out []*db.DBFinding
	for _, f := range all {
		if f.TaskID != nil && *f.TaskID == taskID {
			out = append(out, f)
		}
	}
	return out
}
