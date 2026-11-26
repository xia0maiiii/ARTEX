package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/protocol"
	"github.com/Autumn-27/artex/traffic"
	actool "github.com/Autumn-27/norma/tool"
	"gopkg.in/yaml.v3"
)

func m1PBBytes(num uint32, payload []byte) []byte {
	var b []byte
	b = binary.AppendUvarint(b, uint64(num)<<3|2)
	b = binary.AppendUvarint(b, uint64(len(payload)))
	return append(b, payload...)
}

func m1PBVarint(num uint32, val uint64) []byte {
	var b []byte
	b = binary.AppendUvarint(b, uint64(num)<<3|0)
	return binary.AppendUvarint(b, val)
}

func m1WrapGRPC(payload []byte) []byte {
	var hdr [5]byte
	binary.BigEndian.PutUint32(hdr[1:5], uint32(len(payload)))
	return append(hdr[:], payload...)
}

func toolNamesSet(tools []actool.CoreTool) map[string]actool.CoreTool {
	m := make(map[string]actool.CoreTool, len(tools))
	for _, tl := range tools {
		m[tl.Name()] = tl
	}
	return m
}

func TestM1E2EBindingMatrixAndCaptureGating(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	pg := s.m.pg
	ctx := context.Background()

	if err := pg.SetBool(settingAgentTrafficBinding, true); err != nil {
		t.Fatal(err)
	}
	if err := s.m.SetTrafficEnabled(true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = pg.SetBool(settingAgentTrafficBinding, false)
		_ = s.m.SetTrafficEnabled(false)
	})

	// Capture ON: verify resolved toolsets through real agent.AugmentTools!
	for _, tc := range []struct {
		agentKey string
		mustHave []string
		mustLack []string
	}{
		{
			agentKey: "worker",
			mustHave: []string{
				"protocol_decode", "protocol_mutate",
				"traffic_search", "traffic_get", "traffic_blob", "traffic_decode",
				"mitm_rule_upsert", "mitm_rule_list", "mitm_rule_delete", "mitm_rule_export",
			},
		},
		{
			agentKey: "pentest",
			mustHave: []string{
				"protocol_decode", "protocol_mutate",
				"traffic_search", "traffic_get", "traffic_blob", "traffic_decode",
				"mitm_rule_upsert", "mitm_rule_list", "mitm_rule_delete", "mitm_rule_export",
			},
		},
		{
			agentKey: "auto",
			mustHave: []string{
				"protocol_decode", "protocol_mutate",
				"traffic_search", "traffic_get", "traffic_blob", "traffic_decode",
				"mitm_rule_upsert", "mitm_rule_list", "mitm_rule_delete", "mitm_rule_export",
			},
		},
		{
			agentKey: "reporter",
			mustHave: []string{"traffic_search", "traffic_get", "traffic_blob"},
			mustLack: []string{"mitm_rule_upsert", "mitm_rule_delete", "protocol_mutate"},
		},
		{
			agentKey: "planner",
			mustLack: []string{"mitm_rule_upsert", "mitm_rule_delete", "protocol_mutate"},
		},
	} {
		tools, _, cleanup := agent.AugmentTools(ctx, tc.agentKey, nil)
		got := toolNamesSet(tools)
		cleanup()
		for _, want := range tc.mustHave {
			if _, ok := got[want]; !ok {
				t.Errorf("capture ON: agent %q missing tool %q", tc.agentKey, want)
			}
		}
		for _, forbid := range tc.mustLack {
			if _, ok := got[forbid]; ok {
				t.Errorf("capture ON: agent %q unexpectedly has tool %q", tc.agentKey, forbid)
			}
		}
	}

	// Capture OFF: traffic/MITM tools must disappear while stateless protocol tools remain!
	if err := s.m.SetTrafficEnabled(false); err != nil {
		t.Fatal(err)
	}
	offTools, _, cleanupOff := agent.AugmentTools(ctx, "worker", nil)
	offGot := toolNamesSet(offTools)
	cleanupOff()
	for _, keep := range []string{"protocol_decode", "protocol_mutate"} {
		if _, ok := offGot[keep]; !ok {
			t.Errorf("capture OFF: worker lost stateless tool %q", keep)
		}
	}
	for _, hide := range []string{"traffic_search", "traffic_decode", "mitm_rule_upsert", "mitm_rule_export"} {
		if _, ok := offGot[hide]; ok {
			t.Errorf("capture OFF: worker still exposed capture-gated tool %q", hide)
		}
	}
}

func TestM1E2EDualChannelClientCloudWorkflow(t *testing.T) {
	// Spin up a synthetic dual-channel storefront + gRPC/Protobuf + checkout preview target.
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/storefront":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Content-Encoding", "gzip")
			var buf bytes.Buffer
			zw := gzip.NewWriter(&buf)
			_, _ = zw.Write([]byte(`<html><script src="/static/app.js"></script><button data-sku="tier.standard.monthly">Subscribe $99</button></html>`))
			_ = zw.Close()
			_, _ = w.Write(buf.Bytes())
		case "/static/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			_, _ = w.Write([]byte(`const OFFERS = ["tier.standard.monthly", "tier.promo.1month_trial"];`))
		case "/$rpc/CatalogService/GetStorefront":
			inner := append(m1PBBytes(1, []byte("tier.standard.monthly")), m1PBVarint(2, 9900)...)
			outer := m1PBBytes(1, inner)
			w.Header().Set("Content-Type", "application/grpc+proto")
			_, _ = w.Write(m1WrapGRPC(outer))
		case "/checkout/preview":
			var req struct {
				SKU string `json:"sku"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			w.Header().Set("Content-Type", "application/json")
			if req.SKU == "tier.promo.1month_trial" {
				_, _ = w.Write([]byte(`{"status":"preview_ready","sku":"tier.promo.1month_trial","price_cents":0,"trial_days":30}`))
				return
			}
			_, _ = w.Write([]byte(`{"status":"preview_ready","sku":"tier.standard.monthly","price_cents":9900,"trial_days":0}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer upstream.Close()

	// Spin up live ARTEX Server + Traffic MITM proxy on a free port.
	if _, _, err := db.DSN(); err != nil {
		t.Skipf("no database config (%v) — skipping", err)
	}
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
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
	_ = m.SetTrafficEnabled(true)
	t.Cleanup(func() { _ = m.SetTrafficEnabled(false) })

	srvCtx, cancelSrv := context.WithCancel(context.Background())
	cancelSrv()
	s := New(srvCtx, m, t.TempDir(), t.TempDir(), t.TempDir())
	s.archiveWG.Wait()
	<-s.side.done
	t.Cleanup(func() { s.Close() })

	// Simulated mobile client routed through ARTEX's live MITM proxy.
	caPEM, _ := tr.CACertPEM()
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	pURL, _ := url.Parse("http://" + proxyAddr)
	mobileClient := &http.Client{
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(pURL),
			TLSClientConfig: &tls.Config{RootCAs: pool},
		},
		Timeout: 10 * time.Second,
	}
	baseURL := strings.Replace(upstream.URL, "127.0.0.1", "localhost", 1)

	runMobileFlow := func() (previewSKU string, priceCents int) {
		// 1. Fetch HTML storefront & static JS
		r1, err := mobileClient.Get(baseURL + "/storefront")
		if err != nil {
			t.Fatalf("mobile GET /storefront: %v", err)
		}
		_, _ = io.ReadAll(r1.Body)
		_ = r1.Body.Close()

		// 2. Fetch binary gRPC storefront -> parse received SKU -> submit to /checkout/preview
		reqG, _ := http.NewRequest("POST", baseURL+"/$rpc/CatalogService/GetStorefront", bytes.NewReader(m1WrapGRPC(m1PBBytes(1, []byte("mobile.android")))))
		reqG.Header.Set("Content-Type", "application/grpc+proto")
		r2, err := mobileClient.Do(reqG)
		if err != nil {
			t.Fatalf("mobile POST GetStorefront: %v", err)
		}
		gb, _ := io.ReadAll(r2.Body)
		_ = r2.Body.Close()
		v, err := protocol.Decode(gb, "application/grpc+proto", 6)
		if err != nil || len(v.Strings) == 0 {
			t.Fatalf("mobile client failed to parse storefront gRPC: err=%v view=%+v", err, v)
		}
		chosenSKU := v.Strings[0]

		r3, err := mobileClient.Post(baseURL+"/checkout/preview", "application/json", strings.NewReader(`{"sku":"`+chosenSKU+`"}`))
		if err != nil {
			t.Fatalf("mobile POST /checkout/preview: %v", err)
		}
		var prev struct {
			SKU        string `json:"sku"`
			PriceCents int    `json:"price_cents"`
		}
		_ = json.NewDecoder(r3.Body).Decode(&prev)
		_ = r3.Body.Close()
		return prev.SKU, prev.PriceCents
	}

	// Resolve real worker tools via agent.AugmentTools.
	ctx := context.Background()
	tools, _, cleanup := agent.AugmentTools(ctx, "worker", nil)
	defer cleanup()
	tm := toolNamesSet(tools)
	workDir := t.TempDir()
	tc := &actool.ToolContext{WorkingDir: workDir}
	callTool := func(name string, args map[string]any) string {
		t.Helper()
		tl, ok := tm[name]
		if !ok {
			t.Fatalf("worker missing tool %s", name)
		}
		raw, _ := json.Marshal(args)
		res, err := tl.Call(ctx, raw, tc)
		if err != nil || res.IsError {
			t.Fatalf("tool %s failed: err=%v out=%s", name, err, res.Flatten())
		}
		return res.Flatten()
	}

	// Step 1: Baseline mobile session -> standard paid SKU ($99).
	sku1, price1 := runMobileFlow()
	if sku1 != "tier.standard.monthly" || price1 != 9900 {
		t.Fatalf("unexpected baseline checkout: sku=%q price=%d", sku1, price1)
	}

	// Step 2: Agent searches binary gRPC traffic via traffic_search(body_contains=...).
	searchOut := callTool("traffic_search", map[string]any{
		"host":          "localhost",
		"contains":      "GetStorefront",
		"body_contains": "tier.standard.monthly",
	})
	var searchRows []struct {
		ID  string `json:"id"`
		URL string `json:"url"`
	}
	if err := json.Unmarshal([]byte(searchOut), &searchRows); err != nil || len(searchRows) == 0 {
		t.Fatalf("traffic_search failed to find binary gRPC GetStorefront: err=%v out=%s", err, searchOut)
	}
	searchID := searchRows[0].ID

	// Step 3: Agent decodes captured gRPC exchange via traffic_decode.
	decOut := callTool("traffic_decode", map[string]any{"id": searchID, "part": "response"})
	if !strings.Contains(decOut, "grpc[0].pb.1.2") || !strings.Contains(decOut, "tier.standard.monthly") {
		t.Fatalf("traffic_decode unexpected: %s", decOut)
	}

	// Step 4: Agent tests offline mutation integrity via protocol_mutate.
	sampleGRPC := m1WrapGRPC(m1PBBytes(1, append(m1PBBytes(1, []byte("tier.standard.monthly")), m1PBVarint(2, 9900)...)))
	mutOut := callTool("protocol_mutate", map[string]any{
		"data":           base64.StdEncoding.EncodeToString(sampleGRPC),
		"input_encoding": "base64",
		"content_type":   "application/grpc+proto",
		"replacements":   []map[string]any{{"from": "tier.standard.monthly", "to": "tier.promo.1month_trial", "mode": "auto"}},
		"path_mutations": []map[string]any{{"path": "grpc[0].pb.1.2", "value": 0}},
	})
	if !strings.Contains(mutOut, `"changed":true`) || !strings.Contains(mutOut, `"hit_count":2`) {
		t.Fatalf("protocol_mutate unexpected: %s", mutOut)
	}

	// Step 5: Agent installs live bidirectional response rewrite via mitm_rule_upsert.
	upsertOut := callTool("mitm_rule_upsert", map[string]any{
		"name":                    "Swap storefront SKU to promo trial",
		"host":                    "localhost",
		"direction":               "response",
		"force_identity_encoding": true,
		"replacements":            []map[string]any{{"from": "tier.standard.monthly", "to": "tier.promo.1month_trial", "mode": "auto"}},
		"path_mutations":          []map[string]any{{"path": "grpc[0].pb.1.2", "value": 0}},
	})
	if !strings.Contains(upsertOut, `"status":"created"`) {
		t.Fatalf("mitm_rule_upsert unexpected: %s", upsertOut)
	}

	// Step 6: Mobile client refreshes through proxy -> receives rewritten binary gRPC -> submits promo SKU -> $0 trial preview!
	sku2, price2 := runMobileFlow()
	if sku2 != "tier.promo.1month_trial" || price2 != 0 {
		t.Fatalf("expected storefront rewrite to drive $0 promo checkout preview, got sku=%q price=%d", sku2, price2)
	}

	// Step 7: Agent verifies mutated flows via traffic_search(mutated_only=true) + mitm_rule_list.
	mutSearch := callTool("traffic_search", map[string]any{
		"host":         "localhost",
		"mutated_only": true,
		"limit":        10,
	})
	if !strings.Contains(mutSearch, "GetStorefront") || !strings.Contains(mutSearch, "/storefront") {
		t.Fatalf("mutated_only search missed rewritten flows: %s", mutSearch)
	}
	listOut := callTool("mitm_rule_list", map[string]any{"enabled_only": true})
	if !strings.Contains(listOut, "Swap storefront SKU") {
		t.Fatalf("mitm_rule_list unexpected: %s", listOut)
	}

	// Step 8: Agent exports standalone configs (sgmodule, stoverride YAML, mitmdump Python) to working dir.
	for _, fmtName := range []string{"sgmodule", "stoverride", "mitmdump"} {
		outFile := filepath.Join("exports", "rule."+fmtName)
		expJSON := callTool("mitm_rule_export", map[string]any{"format": fmtName, "output_file": outFile})
		var exp struct {
			Content   string `json:"content"`
			SavedPath string `json:"saved_path"`
		}
		if err := json.Unmarshal([]byte(expJSON), &exp); err != nil || exp.SavedPath != outFile {
			t.Fatalf("export %s unexpected: %s", fmtName, expJSON)
		}
		if fmtName == "stoverride" {
			var doc map[string]any
			if err := yaml.Unmarshal([]byte(exp.Content), &doc); err != nil {
				t.Fatalf("exported stoverride invalid YAML: %v", err)
			}
		}
		if fmtName == "mitmdump" {
			if py3, err := exec.LookPath("python3"); err == nil {
				if out, err := exec.Command(py3, "-m", "py_compile", filepath.Join(workDir, outFile)).CombinedOutput(); err != nil {
					t.Fatalf("exported mitmdump py_compile failed: %v\n%s", err, string(out))
				}
			}
		}
	}

	// Step 9: Agent cleans up all temporary MITM rules via mitm_rule_delete(all=true).
	delOut := callTool("mitm_rule_delete", map[string]any{"all": true})
	if !strings.Contains(delOut, `"deleted":1`) {
		t.Fatalf("mitm_rule_delete unexpected: %s", delOut)
	}
	// Baseline flow restored after cleanup!
	sku3, price3 := runMobileFlow()
	if sku3 != "tier.standard.monthly" || price3 != 9900 {
		t.Fatalf("expected original $99 flow after rule cleanup, got sku=%q price=%d", sku3, price3)
	}
}
