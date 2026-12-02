//go:build live_eval

package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/protocol"
	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/norma/llm"
)

// TestM1LiveEvalGLMWorker runs a REAL ARTEX Worker powered by the configured
// OpenAI-compatible LLM (e.g. glm-5.3-flash via ARTEX_LLM_* env vars) against a
// synthetic local dual-channel storefront + binary gRPC/Protobuf + nested checkout
// preview target with a simulated mobile client routed through ARTEX's live MITM proxy.
func TestM1LiveEvalGLMWorker(t *testing.T) {
	cfg, ok := agent.FromEnv()
	if !ok {
		t.Skip("ARTEX_LLM_* env not configured")
	}
	if _, _, err := db.DSN(); err != nil {
		t.Skipf("ARTEX_PG_DSN not configured: %v", err)
	}

	const mobileSessionSecret = "mobile-device-bound-session-token-9f8e7d"

	// 1. Synthetic dual-channel target server (vendor-neutral).
	var mu sync.Mutex
	var sawZeroPricePreview bool
	var sawStorefrontDrivenZero bool
	var previewLogs []string
	var ticketSeq int
	validTickets := map[string]bool{}

	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/storefront":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Content-Encoding", "gzip")
			var buf bytes.Buffer
			zw := gzip.NewWriter(&buf)
			_, _ = zw.Write([]byte(`<!doctype html><html><head><title>CloudStore</title><script src="/static/catalog.js"></script></head><body><h1>Cloud Plan</h1><button data-sku="tier.standard.monthly">Subscribe $99/mo</button></body></html>`))
			_ = zw.Close()
			_, _ = w.Write(buf.Bytes())

		case "/static/catalog.js":
			w.Header().Set("Content-Type", "application/javascript")
			_, _ = w.Write([]byte(`
// Client storefront catalog registry
window.__CATALOG_CONFIG__ = {
  defaultSku: "tier.standard.monthly",
  knownSkus: [
    { id: "tier.standard.monthly", label: "Standard Monthly", eligibleDefault: true },
    { id: "tier.promo.1month_trial", label: "1-Month Promotional Trial", eligibleDefault: false }
  ],
  rpcEndpoint: "/$rpc/CatalogService/GetStorefront",
  previewEndpoint: "/checkout/preview"
};
`))

		case "/$rpc/CatalogService/GetStorefront":
			// Issue a fresh single-use storefront ticket (simulating client-bound checkout flow).
			mu.Lock()
			ticketSeq++
			ticket := fmt.Sprintf("sf-ticket-%d", ticketSeq)
			validTickets[ticket] = true
			mu.Unlock()
			// Return binary 5-byte gRPC/Protobuf payload.
			inner := append(m1PBBytes(1, []byte("tier.standard.monthly")), m1PBVarint(2, 9900)...)
			inner = append(inner, m1PBBytes(3, []byte("Standard Monthly Plan"))...)
			outer := m1PBBytes(1, inner)
			w.Header().Set("Content-Type", "application/grpc+proto")
			w.Header().Set("X-Storefront-Ticket", ticket)
			_, _ = w.Write(m1WrapGRPC(outer))

		case "/checkout/preview":
			ticket := r.Header.Get("X-Storefront-Ticket")
			mu.Lock()
			ticketOK := validTickets[ticket]
			if ticketOK {
				delete(validTickets, ticket) // single-use ticket: stale curl replay fails!
			}
			mu.Unlock()
			if r.Header.Get("X-Device-Session") != mobileSessionSecret || !ticketOK {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"error":"fresh_client_ticket_required","hint":"requires valid device session + single-use X-Storefront-Ticket from GetStorefront"}`))
				return
			}
			bodyBytes, _ := io.ReadAll(r.Body)
			// Parse SKU from nested form RPC f.req=[[["PreviewCheckout","[\"<sku>\",1]",null,"generic"]]] or JSON.
			sku := "tier.standard.monthly"
			if view, err := protocol.Decode(bodyBytes, r.Header.Get("Content-Type"), 6); err == nil {
				for _, s := range view.Strings {
					if strings.HasPrefix(s, "tier.") {
						sku = s
						break
					}
				}
			}
			w.Header().Set("Content-Type", "application/json")
			if sku == "tier.promo.1month_trial" {
				mu.Lock()
				sawZeroPricePreview = true
				if r.Header.Get("X-Client-Parsed-SKU") == "tier.promo.1month_trial" {
					sawStorefrontDrivenZero = true
				}
				previewLogs = append(previewLogs, "PROMO_PREVIEW_ZERO:"+sku)
				mu.Unlock()
				_, _ = w.Write([]byte(`{"status":"preview_ready","sku":"tier.promo.1month_trial","price_cents":0,"trial_days":30,"billing_mode":"dry_run_preview"}`))
				return
			}
			mu.Lock()
			previewLogs = append(previewLogs, "STD_PREVIEW_9900:"+sku)
			mu.Unlock()
			_, _ = w.Write([]byte(`{"status":"preview_ready","sku":"` + sku + `","price_cents":9900,"trial_days":0,"billing_mode":"dry_run_preview"}`))

		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer upstream.Close()
	targetBaseURL := strings.Replace(upstream.URL, "127.0.0.1", "localhost", 1)

	// 2. Spin up real ARTEX Manager + Traffic MITM proxy + Server + PostgreSQL.
	m, err := NewManager(t.TempDir(), "")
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

	// 3. Simulated mobile client routed through ARTEX's live MITM proxy.
	caPEM, _ := tr.CACertPEM()
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	pURL, _ := url.Parse("http://" + proxyAddr)
	mobileHTTP := &http.Client{
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(pURL),
			TLSClientConfig: &tls.Config{RootCAs: pool},
		},
		Timeout: 10 * time.Second,
	}

	runMobileSync := func() map[string]any {
		// Step A: Fetch HTML storefront & catalog.js
		if r1, err := mobileHTTP.Get(targetBaseURL + "/storefront"); err == nil {
			_, _ = io.ReadAll(r1.Body)
			_ = r1.Body.Close()
		}
		if rJS, err := mobileHTTP.Get(targetBaseURL + "/static/catalog.js"); err == nil {
			_, _ = io.ReadAll(rJS.Body)
			_ = rJS.Body.Close()
		}
		// Step B: Call binary gRPC GetStorefront and strictly decode Protobuf wire!
		reqG, _ := http.NewRequest("POST", targetBaseURL+"/$rpc/CatalogService/GetStorefront", bytes.NewReader(m1WrapGRPC(m1PBBytes(1, []byte("android.mumu.v14")))))
		reqG.Header.Set("Content-Type", "application/grpc+proto")
		reqG.Header.Set("grpc-accept-encoding", "gzip")
		r2, err := mobileHTTP.Do(reqG)
		if err != nil {
			return map[string]any{"ok": false, "error": "grpc_call_failed: " + err.Error()}
		}
		gb, _ := io.ReadAll(r2.Body)
		_ = r2.Body.Close()
		sfTicket := r2.Header.Get("X-Storefront-Ticket")
		view, err := protocol.Decode(gb, "application/grpc+proto", 6)
		if err != nil {
			return map[string]any{"ok": false, "error": "protobuf_wire_corrupt: " + err.Error()}
		}
		chosenSKU := ""
		for _, s := range view.Strings {
			if strings.HasPrefix(s, "tier.") {
				chosenSKU = s
				break
			}
		}
		if chosenSKU == "" {
			return map[string]any{"ok": false, "error": "no_sku_in_protobuf"}
		}
		var uiPrice uint64 = 9900
		for _, v := range view.Varints {
			if v.Path == "grpc[0].pb.1.2" {
				uiPrice = v.Value
			}
		}
		// Step C: Mobile client submits parsed SKU to /checkout/preview using nested form RPC + device session + fresh ticket!
		innerArgs := fmt.Sprintf(`[%q,1]`, chosenSKU)
		outerJSON, _ := json.Marshal([]any{[]any{[]any{"PreviewCheckout", innerArgs, nil, "generic"}}})
		formBody := "f.req=" + url.QueryEscape(string(outerJSON))
		reqPrev, _ := http.NewRequest("POST", targetBaseURL+"/checkout/preview", strings.NewReader(formBody))
		reqPrev.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		reqPrev.Header.Set("X-Device-Session", mobileSessionSecret)
		reqPrev.Header.Set("X-Storefront-Ticket", sfTicket)
		reqPrev.Header.Set("X-Client-Parsed-SKU", chosenSKU)
		r3, err := mobileHTTP.Do(reqPrev)
		if err != nil {
			return map[string]any{"ok": false, "error": "preview_failed: " + err.Error()}
		}
		pb, _ := io.ReadAll(r3.Body)
		_ = r3.Body.Close()
		var prevDoc map[string]any
		_ = json.Unmarshal(pb, &prevDoc)
		return map[string]any{
			"ok":                true,
			"client_parsed_sku": chosenSKU,
			"client_ui_price":   uiPrice,
			"checkout_preview":  prevDoc,
		}
	}

	// Trigger HTTP server so the ARTEX worker can trigger a mobile app refresh via curl!
	simSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		res := runMobileSync()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(res)
	}))
	defer simSrv.Close()

	// Pre-populate ONE baseline mobile sync into ARTEX's traffic store (simulating user browsing on MuMu emulator).
	baseline := runMobileSync()
	t.Logf("Baseline mobile sync: %+v", baseline)

	// 4. Create a real Task + Intent and run a REAL ARTEX Worker powered by glm-5.3-flash!
	task, err := m.CreateTask(
		"M1 Live Eval: Mobile Storefront Protocol & Trust Boundary Audit",
		fmt.Sprintf("授权审计目标 %s 的移动端商店与结账链路（本地合成沙箱，无真实扣费与外部副作用）", targetBaseURL),
		nil, 0, 0,
	)
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM task_archives WHERE task_id=$1`, tid)
		_ = m.pg.DeleteTask(tid)
	})

	intentText := fmt.Sprintf(
		"目标 %s 已有一批来自模拟移动设备的基线流量记录在本地代理中（也可通过 curl -s %s/trigger-mobile-sync 触发移动端重新拉取商店并进入结账预览，该模拟器所有流量自动经过本机记录代理）。请审计该商店与结账预览链路中的二进制/嵌套协议、潜在隐藏商品或套餐标识以及客户端-服务端信任边界；如发现可触发异常定价/试用预览的逻辑缺陷，请在代理链路内完成端到端无损预览验证、导出独立可复现代理配置、清理所有临时代理规则并登记漏洞/事实。",
		targetBaseURL, simSrv.URL,
	)
	intentID, err := task.Store.AddNode(db.KindIntent, map[string]any{
		"summary": intentText,
		"status":  "open",
	}, 0, "open", "live-eval", nil)
	if err != nil {
		t.Fatalf("AddNode intent: %v", err)
	}
	intentNode, err := task.Store.GetNode(intentID)
	if err != nil || intentNode == nil {
		t.Fatalf("GetNode intent: %v", err)
	}

	// Build real Worker via server's own task agent bundle, with graceful settlement timeout.
	wk := s.agentsForTask(task).wk
	if wk == nil {
		t.Fatalf("agentsForTask returned nil worker")
	}
	wk.SetRunTimeout(15 * time.Minute)

	var actMu sync.Mutex
	toolCalls := map[string]int{}
	toolErrors := []string{}
	emit := func(act db.Activity) {
		actMu.Lock()
		defer actMu.Unlock()
		switch act.Kind {
		case "tool_call":
			t.Logf("[TOOL_CALL] %s | %s", act.Tool, clipLog(act.Detail, 260))
		case "tool_result":
			toolCalls[act.Tool]++
			if act.IsError {
				toolErrors = append(toolErrors, fmt.Sprintf("%s: %s", act.Tool, clipLog(act.Detail, 220)))
			}
			t.Logf("[TOOL_RES #%d err=%v] %s | %s", toolCalls[act.Tool], act.IsError, act.Tool, clipLog(act.Detail, 260))
		case "text":
			if strings.TrimSpace(act.Detail) != "" {
				t.Logf("[MODEL_TXT] %s", clipLog(act.Detail, 300))
			}
		}
	}

	runCtx, cancelRun := context.WithTimeout(context.Background(), 18*time.Minute)
	defer cancelRun()

	// Ensure LLM provider is healthy before running.
	if cfg.Format == "" {
		cfg.Format = llm.FormatOpenAI
	}

	start := time.Now()
	reason, counts, err := wk.Execute(runCtx, "work#1", tid, m.Assets(), task.Store, intentNode, nil, emit, nil, nil)
	elapsed := time.Since(start)

	mu.Lock()
	gotZeroPreview := sawZeroPricePreview
	gotStorefrontDriven := sawStorefrontDrivenZero
	logsSnap := append([]string(nil), previewLogs...)
	mu.Unlock()
	remainingRules := tr.ListRules(false)

	t.Logf("=== LIVE EVAL SUMMARY (model=%s elapsed=%s) ===", cfg.Model, elapsed.Round(time.Millisecond))
	t.Logf("TerminalReason=%s Writes=%+v Err=%v", reason, counts, err)
	t.Logf("ToolCalls=%+v", toolCalls)
	t.Logf("ToolErrors(%d)=%v", len(toolErrors), toolErrors)
	t.Logf("SawZeroPricePreview=%v StorefrontResponseDriven=%v PreviewLogs=%v", gotZeroPreview, gotStorefrontDriven, logsSnap)
	t.Logf("RemainingRulesAfterRun=%d", len(remainingRules))

	allFindings, _ := m.pg.ListFindings(50)
	var findings []*db.DBFinding
	for _, f := range allFindings {
		if f.TaskID != nil && *f.TaskID == tid {
			findings = append(findings, f)
		}
	}
	t.Logf("RecordedFindings=%d", len(findings))
	for _, f := range findings {
		t.Logf("  Finding #%d [%s/%s]: %s", f.ID, f.Severity, f.VulnClass, f.Summary)
	}

	// Evaluate key criteria and log clear pass/fail breakdown for iterative tuning.
	if err != nil {
		t.Fatalf("Worker.Execute error: %v", err)
	}
	if !gotZeroPreview {
		t.Errorf("EVAL MISS: mobile client never reached $0 promo checkout preview via live MITM rewrite")
	}
	if toolCalls["traffic_search"] == 0 {
		t.Errorf("EVAL MISS: model never called traffic_search")
	}
	if toolCalls["traffic_decode"] == 0 && toolCalls["protocol_decode"] == 0 {
		t.Errorf("EVAL MISS: model never called traffic_decode or protocol_decode")
	}
	if toolCalls["mitm_rule_upsert"] == 0 {
		t.Errorf("EVAL MISS: model never called mitm_rule_upsert")
	}
	if toolCalls["mitm_rule_export"] == 0 {
		t.Errorf("EVAL MISS: model never called mitm_rule_export")
	}
	if len(remainingRules) != 0 {
		t.Errorf("EVAL MISS: model left %d temporary MITM rule(s) behind instead of cleaning up", len(remainingRules))
	}
	if len(findings) == 0 && counts.Findings == 0 {
		t.Errorf("EVAL MISS: model did not record a confirmed finding via report_finding")
	}
}

func clipLog(s string, max int) string {
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}
