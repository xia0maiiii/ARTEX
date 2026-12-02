package traffic

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/xml"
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

	"github.com/Autumn-27/artex/protocol"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
	"gopkg.in/yaml.v3"
)

func pbFieldBytes(num uint32, payload []byte) []byte {
	var b []byte
	b = binary.AppendUvarint(b, uint64(num)<<3|2)
	b = binary.AppendUvarint(b, uint64(len(payload)))
	return append(b, payload...)
}

func pbFieldVarint(num uint32, val uint64) []byte {
	var b []byte
	b = binary.AppendUvarint(b, uint64(num)<<3|0)
	return binary.AppendUvarint(b, val)
}

func wrapGRPC(payload []byte) []byte {
	var hdr [5]byte
	binary.BigEndian.PutUint32(hdr[1:5], uint32(len(payload)))
	return append(hdr[:], payload...)
}

func freeLocalAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen free port: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func startTestProxy(t *testing.T) (*Traffic, string) {
	t.Helper()
	dir := t.TempDir()
	addr := freeLocalAddr(t)
	tr, err := Open(dir, addr)
	if err != nil {
		t.Fatalf("Open traffic: %v", err)
	}
	go func() { _ = tr.Start() }()
	// Wait until proxy TCP port accepts connections and CA cert file is generated.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			if _, serr := os.Stat(tr.CACertPath()); serr == nil {
				break
			}
		}
		time.Sleep(30 * time.Millisecond)
	}
	t.Cleanup(func() { _ = tr.Close() })
	return tr, "http://" + addr
}

// trafficGet calls the traffic_get tool the way an agent does and returns its text.
func trafficGet(t *testing.T, tr *Traffic, id string) string {
	t.Helper()
	for _, tool := range tr.Tools() {
		if tool.Name() != "traffic_get" {
			continue
		}
		input, _ := json.Marshal(map[string]string{"id": id})
		result, err := tool.Call(context.Background(), input, nil)
		if err != nil || result.IsError {
			t.Fatalf("traffic_get(%s) err=%v result=%s", id, err, result.Flatten())
		}
		return result.Flatten()
	}
	t.Fatal("traffic_get tool not registered")
	return ""
}

func TestLiveMITMBidirectionalRewriteProtobufAndFTS5(t *testing.T) {
	// Target test server simulating dual-channel storefront (gzipped HTML + binary gRPC Protobuf)
	// and a request-side nested form RPC.
	var sawIdentityAccept, sawIdentityGRPC, sawMutatedReqBody string
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/storefront":
			sawIdentityAccept = r.Header.Get("Accept-Encoding")
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Content-Encoding", "gzip")
			var buf bytes.Buffer
			zw := gzip.NewWriter(&buf)
			_, _ = zw.Write([]byte(`<html><button data-sku="tier.standard.monthly">Upgrade $99</button></html>`))
			_ = zw.Close()
			_, _ = w.Write(buf.Bytes())
		case "/$rpc/CatalogService/GetStorefront":
			sawIdentityGRPC = r.Header.Get("grpc-accept-encoding")
			inner := append(pbFieldBytes(1, []byte("tier.standard.monthly")), pbFieldVarint(2, 9999)...)
			outer := pbFieldBytes(1, inner)
			w.Header().Set("Content-Type", "application/grpc+proto")
			_, _ = w.Write(wrapGRPC(outer))
		case "/rpc/checkout":
			body, _ := io.ReadAll(r.Body)
			sawMutatedReqBody = string(body)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true,"received":` + jsonQuote(sawMutatedReqBody) + `}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer upstream.Close()

	tr, proxyURL := startTestProxy(t)
	caPEM, err := tr.CACertPEM()
	if err != nil {
		t.Fatalf("CACertPEM: %v", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		t.Fatal("failed to add MITM CA to cert pool")
	}
	pURL, _ := url.Parse(proxyURL)
	client := &http.Client{
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(pURL),
			TLSClientConfig: &tls.Config{RootCAs: pool},
		},
		Timeout: 5 * time.Second,
	}

	// Use "localhost" hostname so go-mitmproxy issues a DNS SAN leaf cert verified strictly by RootCAs.
	baseURL := strings.Replace(upstream.URL, "127.0.0.1", "localhost", 1)
	uParsed, _ := url.Parse(baseURL)
	respRule, status, err := tr.UpsertRule(RewriteRule{
		Name:                  "Rewrite standard SKU to promo trial",
		Enabled:               true,
		Host:                  uParsed.Hostname(),
		Direction:             "response",
		ForceIdentityEncoding: true,
		Replacements: []protocol.Replacement{
			{From: "tier.standard.monthly", To: "tier.promo.1month_zero.trial", Mode: "auto"},
		},
		PathMutations: []protocol.PathMutation{
			{Path: "grpc[0].pb.1.2", Value: 0},
		},
	})
	if err != nil || status != "created" {
		t.Fatalf("UpsertRule response failed: status=%q err=%v", status, err)
	}

	// 2. Install request rewrite rule for nested RPC checkout.
	_, _, err = tr.UpsertRule(RewriteRule{
		Name:      "Rewrite checkout request SKU",
		Enabled:   true,
		Host:      uParsed.Hostname(),
		URLRegex:  `/rpc/checkout`,
		Method:    "POST",
		Direction: "request",
		Replacements: []protocol.Replacement{
			{From: "tier.standard.monthly", To: "tier.promo.1month_zero.trial", Mode: "nested"},
		},
	})
	if err != nil {
		t.Fatalf("UpsertRule request failed: %v", err)
	}

	// --- Test A: Gzipped HTML response rewrite ---
	reqHTML, _ := http.NewRequest("GET", baseURL+"/storefront", nil)
	reqHTML.Header.Set("Accept-Encoding", "gzip, br")
	r1, err := client.Do(reqHTML)
	if err != nil {
		t.Fatalf("GET /storefront failed: %v", err)
	}
	b1, _ := io.ReadAll(r1.Body)
	_ = r1.Body.Close()
	if sawIdentityAccept != "identity" {
		t.Fatalf("expected outbound Accept-Encoding=identity, got %q", sawIdentityAccept)
	}
	if !strings.Contains(string(b1), "tier.promo.1month_zero.trial") {
		t.Fatalf("expected rewritten HTML body, got: %s", string(b1))
	}

	// --- Test B: Binary gRPC Protobuf response rewrite with varint recalculation ---
	reqGRPC, _ := http.NewRequest("POST", baseURL+"/$rpc/CatalogService/GetStorefront", bytes.NewReader(wrapGRPC(pbFieldBytes(1, []byte("client.ios")))))
	reqGRPC.Header.Set("Content-Type", "application/grpc+proto")
	reqGRPC.Header.Set("grpc-accept-encoding", "gzip")
	r2, err := client.Do(reqGRPC)
	if err != nil {
		t.Fatalf("POST gRPC failed: %v", err)
	}
	b2, _ := io.ReadAll(r2.Body)
	_ = r2.Body.Close()
	if sawIdentityGRPC != "identity" {
		t.Fatalf("expected outbound grpc-accept-encoding=identity, got %q", sawIdentityGRPC)
	}
	decGRPC, err := protocol.Decode(b2, "application/grpc+proto", 6)
	if err != nil {
		t.Fatalf("client failed to decode mutated gRPC frame: %v", err)
	}
	if !strings.Contains(strings.Join(decGRPC.Strings, ","), "tier.promo.1month_zero.trial") {
		t.Fatalf("mutated gRPC missing promo SKU: %v", decGRPC.Strings)
	}
	foundZero := false
	for _, v := range decGRPC.Varints {
		if v.Path == "grpc[0].pb.1.2" && v.Value == 0 {
			foundZero = true
		}
	}
	if !foundZero {
		t.Fatalf("expected grpc[0].pb.1.2 == 0 after mutation, got %+v", decGRPC.Varints)
	}

	// --- Test C: Request-side nested JSON-in-form rewrite ---
	formBody := "f.req=" + url.QueryEscape(`[[["Checkout","[\"tier.standard.monthly\",1]",null,"generic"]]]`)
	r3, err := client.Post(baseURL+"/rpc/checkout", "application/x-www-form-urlencoded", strings.NewReader(formBody))
	if err != nil {
		t.Fatalf("POST /rpc/checkout failed: %v", err)
	}
	_, _ = io.ReadAll(r3.Body)
	_ = r3.Body.Close()
	if !strings.Contains(sawMutatedReqBody, "tier.promo.1month_zero.trial") {
		t.Fatalf("expected upstream to receive mutated request body, got: %s", sawMutatedReqBody)
	}
	// Verify R2-1 regression fix: request-side rewrite MUST be audited with mutated=1, applied_rules,
	// orig_req_head/body, traffic_decode.orig_request_body, and the traffic_get banner.
	reqRows, err := tr.queryFiltered(uParsed.Hostname(), "/rpc/checkout", "", "", true, 0, 5)
	if err != nil || len(reqRows) != 1 || !reqRows[0].Mutated || reqRows[0].AppliedRules == "" {
		t.Fatalf("expected request-side rewrite to be recorded as mutated with applied_rules, got rows=%+v err=%v", reqRows, err)
	}
	reqDec, err := tr.DecodeExchange(reqRows[0].ID, "request", 6)
	if err != nil || !reqDec.Mutated || reqDec.OrigRequestBody == nil || reqDec.OrigRequestHead == "" {
		t.Fatalf("expected request-side DecodeExchange to include orig_request_body and orig_request_head, got %+v err=%v", reqDec, err)
	}
	if !strings.Contains(strings.Join(reqDec.OrigRequestBody.Strings, ","), "tier.standard.monthly") {
		t.Fatalf("expected orig_request_body to preserve original SKU, got %v", reqDec.OrigRequestBody.Strings)
	}
	if !strings.Contains(strings.Join(reqDec.RequestBody.Strings, ","), "tier.promo.1month_zero.trial") {
		t.Fatalf("expected mutated request_body to contain promo SKU, got %v", reqDec.RequestBody.Strings)
	}
	// The raw read (UI drawer / Repeater) carries the rewritten request verbatim and no
	// agent-facing hint; traffic_get alone flags the rewrite and points at the decoder.
	reqRaw, respRaw, err := tr.Get(reqRows[0].ID)
	if err != nil || !strings.Contains(reqRaw, "tier.promo.1month_zero.trial") || !strings.Contains(respRaw, `"ok":true`) ||
		strings.Contains(reqRaw+respRaw, "traffic_decode") || strings.Contains(reqRaw+respRaw, "MITM REWRITTEN") {
		t.Fatalf("raw Get of a request-side rewrite = req:%q resp:%q err=%v", reqRaw, respRaw, err)
	}
	if out := trafficGet(t, tr, reqRows[0].ID); !strings.Contains(out, "[MITM REWRITTEN") || !strings.Contains(out, `call traffic_decode("`+reqRows[0].ID+`")`) {
		t.Fatalf("traffic_get of a request-side rewrite lacks the MITM banner: %s", out)
	}

	// --- Test D: Verify FTS5 binary Protobuf search + client_ip + mutated_only + DecodeExchange ---
	rows, err := tr.queryFiltered(uParsed.Hostname(), "GetStorefront", "tier.promo.1month_zero", "127.0.0.1", true, 0, 5)
	if err != nil {
		t.Fatalf("queryFiltered failed: %v", err)
	}
	if len(rows) != 1 || !rows[0].Mutated || rows[0].ClientIP != "127.0.0.1" {
		t.Fatalf("expected 1 mutated gRPC exchange from 127.0.0.1, got: %+v", rows)
	}
	// A gRPC body is never raw bytes in either read: both show its tag and the leading
	// hex; only traffic_get adds the decoder call and the MITM banner.
	_, grpcRaw, err := tr.Get(rows[0].ID)
	if err != nil || !strings.Contains(grpcRaw, "[binary application/grpc+proto,") || !strings.Contains(grpcRaw, "hex: 000000") ||
		strings.Contains(grpcRaw, "traffic_decode") || strings.Contains(grpcRaw, "MITM REWRITTEN") || strings.ContainsRune(grpcRaw, 0) {
		t.Fatalf("raw Get of a gRPC exchange = %q err=%v", grpcRaw, err)
	}
	if out := trafficGet(t, tr, rows[0].ID); !strings.Contains(out, "[binary application/grpc+proto,") || !strings.Contains(out, "hex: 000000") ||
		!strings.Contains(out, "[MITM REWRITTEN") || !strings.Contains(out, `调用 traffic_decode("`+rows[0].ID+`")`) {
		t.Fatalf("traffic_get of a gRPC exchange = %s", out)
	}
	// Also verify original pre-mutation string is searchable via FTS5!
	origHits, err := tr.queryFiltered(uParsed.Hostname(), "GetStorefront", "tier.standard.monthly", "", true, 0, 5)
	if err != nil || len(origHits) != 1 {
		t.Fatalf("expected FTS5 to index pre-mutation Protobuf string too, got rows=%+v err=%v", origHits, err)
	}
	decEx, err := tr.DecodeExchange(rows[0].ID, "both", 6)
	if err != nil {
		t.Fatalf("DecodeExchange failed: %v", err)
	}
	if !decEx.Mutated || decEx.ResponseBody == nil || decEx.OrigResponse == nil {
		t.Fatalf("expected both mutated and original decoded response views: %+v", decEx)
	}
	if !strings.Contains(strings.Join(decEx.OrigResponse.Strings, ","), "tier.standard.monthly") {
		t.Fatalf("orig response missing standard SKU: %v", decEx.OrigResponse.Strings)
	}
	if !strings.Contains(strings.Join(decEx.ResponseBody.Strings, ","), "tier.promo.1month_zero.trial") {
		t.Fatalf("mutated response missing promo SKU: %v", decEx.ResponseBody.Strings)
	}

	// Verify hit counter incremented.
	rules := tr.ListRules(true)
	var foundHit int64
	for _, rl := range rules {
		if rl.ID == respRule.ID {
			foundHit = rl.HitCount
		}
	}
	if foundHit < 2 {
		t.Fatalf("expected response rule hit_count >= 2, got %d", foundHit)
	}

	// --- Test E: CA onboarding portal over http://artex.ca/ and XML validation ---
	mcResp, err := client.Get("http://artex.ca/ca.mobileconfig")
	if err != nil {
		t.Fatalf("GET http://artex.ca/ca.mobileconfig failed: %v", err)
	}
	mcBody, _ := io.ReadAll(mcResp.Body)
	_ = mcResp.Body.Close()
	if mcResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for mobileconfig, got %d: %s", mcResp.StatusCode, string(mcBody))
	}
	var plistDoc any
	if err := xml.Unmarshal(mcBody, &plistDoc); err != nil {
		t.Fatalf("ca.mobileconfig is not valid XML: %v", err)
	}
	hash, err := tr.AndroidSystemCertHash()
	if err != nil || !strings.HasSuffix(hash, ".0") || len(hash) != 10 {
		t.Fatalf("unexpected AndroidSystemCertHash: %q err=%v", hash, err)
	}
}

func TestExportRulesFormatsAndPythonSyntax(t *testing.T) {
	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer tr.Close()

	_, _, err = tr.UpsertRule(RewriteRule{
		Name:                  "Dual channel storefront rewrite",
		Enabled:               true,
		Host:                  "storefront.example.test",
		URLRegex:              `^https://storefront\.example\.test/.*`,
		Direction:             "response",
		ForceIdentityEncoding: true,
		Replacements: []protocol.Replacement{
			{From: "tier.standard.monthly", To: "tier.promo.trial", Mode: "auto"},
		},
	})
	if err != nil {
		t.Fatalf("UpsertRule: %v", err)
	}

	sg, n, _, err := tr.ExportRules("sgmodule", nil)
	if err != nil || n != 1 {
		t.Fatalf("ExportRules sgmodule: n=%d err=%v", n, err)
	}
	if !strings.Contains(sg, "UDP") || !strings.Contains(sg, "443") || !strings.Contains(sg, "Accept-Encoding identity") || !strings.Contains(sg, "storefront.example.test") {
		t.Fatalf("sgmodule missing expected directives:\n%s", sg)
	}

	st, n, _, err := tr.ExportRules("stoverride", nil)
	if err != nil || n != 1 {
		t.Fatalf("ExportRules stoverride: n=%d err=%v", n, err)
	}
	if !strings.Contains(st, "script-providers:") || !strings.Contains(st, "grpc-accept-encoding identity") {
		t.Fatalf("stoverride missing expected directives:\n%s", st)
	}
	var parsedYAML map[string]any
	if err := yaml.Unmarshal([]byte(st), &parsedYAML); err != nil {
		t.Fatalf("stoverride output is not valid YAML: %v\n%s", err, st)
	}

	py, n, _, err := tr.ExportRules("mitmdump", nil)
	if err != nil || n != 1 {
		t.Fatalf("ExportRules mitmdump: n=%d err=%v", n, err)
	}
	if python3, err := exec.LookPath("python3"); err == nil {
		pyFile := filepath.Join(t.TempDir(), "artex_rewrite.py")
		if err := os.WriteFile(pyFile, []byte(py), 0o644); err != nil {
			t.Fatalf("write pyFile: %v", err)
		}
		if out, err := exec.Command(python3, "-m", "py_compile", pyFile).CombinedOutput(); err != nil {
			t.Fatalf("exported mitmdump python script failed py_compile: %v\n%s", err, string(out))
		}
	}
}

func countFlowAudit(tr *Traffic) int {
	n := 0
	tr.flowAudit.Range(func(_, _ any) bool {
		n++
		return true
	})
	return n
}

func TestFlowAuditNoLeakOnConnectStreamAndSSE(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/normal":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("plain-unchanged"))
		case "/sse":
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("data: hello\n\n"))
			if fl, ok := w.(http.Flusher); ok {
				fl.Flush()
			}
		case "/large":
			w.Header().Set("Content-Type", "application/octet-stream")
			// >5MB triggers go-mitmproxy stream transfer mode.
			chunk := bytes.Repeat([]byte("A"), 1024*1024)
			for range 6 {
				_, _ = w.Write(chunk)
			}
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer upstream.Close()

	tr, proxyURL := startTestProxy(t)
	caPEM, _ := tr.CACertPEM()
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	pURL, _ := url.Parse(proxyURL)
	client := &http.Client{
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(pURL),
			TLSClientConfig: &tls.Config{RootCAs: pool},
		},
		Timeout: 10 * time.Second,
	}
	baseURL := strings.Replace(upstream.URL, "127.0.0.1", "localhost", 1)

	// Install a rule that matches host so header/body hooks execute, plus an unmatched body.
	if _, _, err := tr.UpsertRule(RewriteRule{
		Name:                  "Watch localhost",
		Enabled:               true,
		Host:                  "localhost",
		Direction:             "response",
		ForceIdentityEncoding: true,
		Replacements:          []protocol.Replacement{{From: "never-present", To: "x", Mode: "literal"}},
	}); err != nil {
		t.Fatalf("UpsertRule: %v", err)
	}

	for _, p := range []string{"/normal", "/sse", "/large"} {
		resp, err := client.Get(baseURL + p)
		if err != nil {
			t.Fatalf("GET %s failed: %v", p, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}
	// Close idle connections so ClientDisconnected fires too.
	client.CloseIdleConnections()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && countFlowAudit(tr) > 0 {
		time.Sleep(25 * time.Millisecond)
	}
	if leaks := countFlowAudit(tr); leaks != 0 {
		t.Fatalf("expected 0 flowAudit entries after CONNECT/normal/SSE/6MB stream, got %d", leaks)
	}
}

func TestLiveMITMCompressedEncodingsAndCorruptSkip(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/br":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Encoding", "br")
			var buf bytes.Buffer
			bw := brotli.NewWriter(&buf)
			_, _ = bw.Write([]byte(`{"sku":"tier.standard.monthly"}`))
			_ = bw.Close()
			_, _ = w.Write(buf.Bytes())
		case "/zstd":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Encoding", "zstd")
			var buf bytes.Buffer
			zw, _ := zstd.NewWriter(&buf)
			_, _ = zw.Write([]byte(`{"sku":"tier.standard.monthly"}`))
			_ = zw.Close()
			_, _ = w.Write(buf.Bytes())
		case "/deflate":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Encoding", "deflate")
			var buf bytes.Buffer
			zw := zlib.NewWriter(&buf)
			_, _ = zw.Write([]byte(`{"sku":"tier.standard.monthly"}`))
			_ = zw.Close()
			_, _ = w.Write(buf.Bytes())
		case "/corrupt":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Encoding", "gzip")
			_, _ = w.Write([]byte("not-actually-gzip-tier.standard.monthly"))
		}
	}))
	defer upstream.Close()

	tr, proxyURL := startTestProxy(t)
	caPEM, _ := tr.CACertPEM()
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	pURL, _ := url.Parse(proxyURL)
	client := &http.Client{
		Transport: &http.Transport{
			Proxy:              http.ProxyURL(pURL),
			TLSClientConfig:    &tls.Config{RootCAs: pool},
			DisableCompression: true,
		},
		Timeout: 5 * time.Second,
	}
	baseURL := strings.Replace(upstream.URL, "127.0.0.1", "localhost", 1)

	if _, _, err := tr.UpsertRule(RewriteRule{
		Name:                  "Rewrite compressed SKUs",
		Enabled:               true,
		Host:                  "localhost",
		Direction:             "response",
		ForceIdentityEncoding: false,
		Replacements:          []protocol.Replacement{{From: "tier.standard.monthly", To: "tier.promo.zero", Mode: "auto"}},
	}); err != nil {
		t.Fatalf("UpsertRule: %v", err)
	}

	for _, path := range []string{"/br", "/zstd", "/deflate"} {
		resp, err := client.Get(baseURL + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.Header.Get("Content-Encoding") != "" {
			t.Fatalf("%s: expected Content-Encoding stripped after mutation, got %q", path, resp.Header.Get("Content-Encoding"))
		}
		if !strings.Contains(string(body), "tier.promo.zero") {
			t.Fatalf("%s: expected mutated body, got %q", path, string(body))
		}
	}

	// Corrupt gzip body must NOT be mutated or stripped — pass through safely.
	cResp, err := client.Get(baseURL + "/corrupt")
	if err != nil {
		t.Fatalf("GET /corrupt: %v", err)
	}
	cBody, _ := io.ReadAll(cResp.Body)
	_ = cResp.Body.Close()
	if string(cBody) != "not-actually-gzip-tier.standard.monthly" {
		t.Fatalf("corrupt gzip response was altered: %q", string(cBody))
	}

	// Verify DecodeExchange decodes original compressed snapshot for /br as well.
	rows, err := tr.queryFiltered("localhost", "/br", "tier.promo.zero", "", true, 0, 5)
	if err != nil || len(rows) != 1 {
		t.Fatalf("expected 1 mutated /br row via FTS5, got rows=%+v err=%v", rows, err)
	}
	dec, err := tr.DecodeExchange(rows[0].ID, "response", 6)
	if err != nil || dec.OrigResponse == nil || !strings.Contains(strings.Join(dec.OrigResponse.Strings, ","), "tier.standard.monthly") {
		t.Fatalf("DecodeExchange failed to decode original brotli snapshot: %+v err=%v", dec, err)
	}
}

func TestCompileRuleValidationAndNormalization(t *testing.T) {
	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer tr.Close()

	badCases := []struct {
		label string
		rule  RewriteRule
	}{
		{"newline in name", RewriteRule{Name: "a\nb", Host: "api.example.test", Direction: "response"}},
		{"comma in id", RewriteRule{ID: "bad,id", Name: "ok", Host: "api.example.test", Direction: "response"}},
		{"newline in host", RewriteRule{Name: "ok", Host: "api.example.test\n[Script]", Direction: "response"}},
		{"invalid client_ip", RewriteRule{Name: "ok", Host: "api.example.test", Direction: "response", ClientIP: "not-an-ip"}},
		{"newline in header value", RewriteRule{Name: "ok", Host: "api.example.test", Direction: "request", RequestHeadersSet: map[string]string{"X-Test": "a\r\nX-Injected: 1"}}},
		{"invalid header name", RewriteRule{Name: "ok", Host: "api.example.test", Direction: "request", RequestHeadersSet: map[string]string{"Bad Header": "1"}}},
		{"forbidden Content-Length header", RewriteRule{Name: "ok", Host: "api.example.test", Direction: "response", ResponseHeadersSet: map[string]string{"Content-Length": "99"}}},
		{"forbidden Content-Encoding header", RewriteRule{Name: "ok", Host: "api.example.test", Direction: "response", ResponseHeadersDelete: []string{"Content-Encoding"}}},
		{"forbidden Host header delete", RewriteRule{Name: "ok", Host: "api.example.test", Direction: "request", RequestHeadersDelete: []string{"Host"}}},
		{"empty wildcard base", RewriteRule{Name: "ok", Host: "*.", Direction: "response"}},
		{"non-numeric host port", RewriteRule{Name: "ok", Host: "api.example.test:notaport", Direction: "response"}},
	}
	for _, tc := range badCases {
		if _, _, err := tr.UpsertRule(tc.rule); err == nil {
			t.Errorf("expected error for %s, got nil", tc.label)
		}
	}

	// Valid rule with mixed-case host, trailing dot, IPv4-mapped IPv6, uppercase mode.
	r, _, err := tr.UpsertRule(RewriteRule{
		Name:         "Normalized rule",
		Enabled:      true,
		Host:         "https://API.Example.Test.:8443/path",
		ClientIP:     "::ffff:192.168.1.50",
		Direction:    "BOTH",
		Replacements: []protocol.Replacement{{From: "a", To: "b", Mode: "AUTO"}},
	})
	if err != nil {
		t.Fatalf("expected normalized rule to succeed, got %v", err)
	}
	if r.Host != "api.example.test" || r.ClientIP != "192.168.1.50" || r.Direction != "both" || r.Replacements[0].Mode != "auto" {
		t.Fatalf("unexpected normalized rule: %+v", r)
	}
}

func TestExportHardeningParityAndOutputFileSecurity(t *testing.T) {
	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer tr.Close()

	// Rule with YAML-tricky characters, regex $1 + backslashes, JSON path_mutations, Protobuf path_mutations, client_ip.
	_, _, err = tr.UpsertRule(RewriteRule{
		Name:                  `Rule: "quoted" #comment [v1]`,
		Enabled:               true,
		Host:                  "storefront.example.test",
		URLRegex:              `(?i)^https://storefront\.example\.test/api/.*`,
		Method:                "POST",
		ClientIP:              "10.0.0.5",
		Direction:             "response",
		ForceIdentityEncoding: true,
		Replacements: []protocol.Replacement{
			{From: `sku=([a-z0-9_.-]+)`, To: `sku=C:\new\dir\$1$$`, Mode: "regex"},
			{From: "tier.standard.monthly", To: "tier.promo.zero.trial", Mode: "auto"},
		},
		PathMutations: []protocol.PathMutation{
			{Path: "json.price_cents", Value: 0},
			{Path: "grpc[0].pb.1.2", Value: 0},
		},
	})
	if err != nil {
		t.Fatalf("UpsertRule: %v", err)
	}

	// 1. stoverride must parse as valid YAML even with hostile rule name & regex.
	st, n, _, err := tr.ExportRules("stoverride", nil)
	if err != nil || n != 1 {
		t.Fatalf("ExportRules stoverride: n=%d err=%v", n, err)
	}
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(st), &doc); err != nil {
		t.Fatalf("stoverride YAML parse failed: %v\n%s", err, st)
	}

	// 2. sgmodule must emit the rule via [Script] ONLY (not duplicated in [Body Rewrite]).
	sg, n, _, err := tr.ExportRules("sgmodule", nil)
	if err != nil || n != 1 {
		t.Fatalf("ExportRules sgmodule: n=%d err=%v", n, err)
	}
	if strings.Contains(sg, "[Body Rewrite]") {
		t.Fatalf("sgmodule emitted duplicate [Body Rewrite] alongside [Script]:\n%s", sg)
	}

	// 3. mitmdump Python runtime parity check (regex $1 + backslashes, JSON path, gRPC/Protobuf path + varint cascade, client_ip).
	py, n, _, err := tr.ExportRules("mitmdump", nil)
	if err != nil || n != 1 {
		t.Fatalf("ExportRules mitmdump: n=%d err=%v", n, err)
	}
	if python3, err := exec.LookPath("python3"); err == nil {
		tmp := t.TempDir()
		pyFile := filepath.Join(tmp, "addon.py")
		if err := os.WriteFile(pyFile, []byte(py), 0o644); err != nil {
			t.Fatalf("write addon.py: %v", err)
		}
		pbInner := append(pbFieldBytes(1, []byte("tier.standard.monthly")), pbFieldVarint(2, 9999)...)
		grpcBytes := wrapGRPC(pbFieldBytes(1, pbInner))
		harness := `
import importlib.util, sys, types, json, base64

# Minimal mitmproxy.http stub
m_pkg = types.ModuleType("mitmproxy")
m_http = types.ModuleType("mitmproxy.http")
class HTTPFlow: pass
m_http.HTTPFlow = HTTPFlow
m_pkg.http = m_http
sys.modules["mitmproxy"] = m_pkg
sys.modules["mitmproxy.http"] = m_http

spec = importlib.util.spec_from_file_location("addon", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
inst = mod.addons[0]

class Headers(dict):
    def get(self, k, d=""):
        for hk, hv in self.items():
            if hk.lower() == k.lower(): return hv
        return d
    def pop(self, k, d=None):
        for hk in list(self.keys()):
            if hk.lower() == k.lower(): return super().pop(hk)
        return d

class Req:
    def __init__(self, host, url, method):
        self.pretty_host = host
        self.pretty_url = url
        self.method = method
        self.headers = Headers()
        self.content = b""
        self.raw_content = b""

class Resp:
    def __init__(self, ct, content):
        self.headers = Headers({"Content-Type": ct})
        self.content = content
        self.raw_content = content

class ClientConn:
    def __init__(self, ip):
        self.peername = (ip, 55555)

class Flow:
    def __init__(self, host, url, method, ip, ct, content):
        self.request = Req(host, url, method)
        self.response = Resp(ct, content)
        self.client_conn = ClientConn(ip)

# Test 1: client_ip mismatch -> unchanged
f_miss = Flow("storefront.example.test", "https://storefront.example.test/api/v1", "POST", "10.0.0.99", "application/json", b'{"price_cents":9900,"q":"sku=abc"}')
inst.response(f_miss)
assert b'9900' in f_miss.response.content, f"expected unchanged on client_ip mismatch: {f_miss.response.content}"

# Test 2: JSON path_mutations + regex $1 with backslashes + $$
f_json = Flow("storefront.example.test", "https://storefront.example.test/API/v1", "POST", "::ffff:10.0.0.5", "application/json", b'{"price_cents":9900,"q":"sku=abc"}')
inst.response(f_json)
obj = json.loads(f_json.response.content.decode())
assert obj["price_cents"] == 0, f"expected price_cents=0, got {obj}"
assert obj["q"] == r"sku=C:\new\dir\abc$", f"unexpected regex expansion: {obj['q']!r}"

# Test 3: gRPC/Protobuf replacement + path_mutations varint cascade
f_grpc = Flow("storefront.example.test", "https://storefront.example.test/api/rpc", "POST", "10.0.0.5", "application/grpc+proto", base64.b64decode(sys.argv[2]))
inst.response(f_grpc)
print(base64.b64encode(f_grpc.response.content).decode())
`
		cmd := exec.Command(python3, "-c", harness, pyFile, base64Encode(grpcBytes))
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("python mitmdump parity test failed: %v\n%s", err, string(out))
		}
		mutGRPC, err := base64Decode(strings.TrimSpace(string(out)))
		if err != nil {
			t.Fatalf("decode python grpc output: %v (raw=%q)", err, string(out))
		}
		dec, err := protocol.Decode(mutGRPC, "application/grpc+proto", 6)
		if err != nil {
			t.Fatalf("Go protocol.Decode failed on Python-mutated gRPC payload: %v", err)
		}
		if !strings.Contains(strings.Join(dec.Strings, ","), "tier.promo.zero.trial") {
			t.Fatalf("Python-mutated gRPC missing promo SKU: %v", dec.Strings)
		}
		foundZero := false
		for _, v := range dec.Varints {
			if v.Path == "grpc[0].pb.1.2" && v.Value == 0 {
				foundZero = true
			}
		}
		if !foundZero {
			t.Fatalf("Python-mutated gRPC missing varint 0 at grpc[0].pb.1.2: %+v", dec.Varints)
		}
	}

	// 4. mitm_rule_export output_file security: normal write succeeds, overwrite & symlink escape fail.
	var expTool actool.CoreTool
	for _, tl := range tr.mitmTools() {
		if tl.Name() == "mitm_rule_export" {
			expTool = tl
			break
		}
	}
	workDir := t.TempDir()
	outsideDir := t.TempDir()
	if err := os.Symlink(outsideDir, filepath.Join(workDir, "escape")); err != nil {
		t.Fatalf("create symlink: %v", err)
	}
	tc := &actool.ToolContext{WorkingDir: workDir}
	rOK, err := expTool.Call(context.Background(), json.RawMessage(`{"format":"sgmodule","output_file":"sub/rule.sgmodule"}`), tc)
	if err != nil || rOK.IsError {
		t.Fatalf("expected valid relative output_file to succeed: err=%v res=%s", err, rOK.Flatten())
	}
	// Refuses silent overwrite of existing file.
	rDup, err := expTool.Call(context.Background(), json.RawMessage(`{"format":"sgmodule","output_file":"sub/rule.sgmodule"}`), tc)
	if err != nil || !rDup.IsError {
		t.Fatalf("expected overwrite refusal, got err=%v res=%s", err, rDup.Flatten())
	}
	// Refuses symlink escape outside WorkingDir.
	rSym, err := expTool.Call(context.Background(), json.RawMessage(`{"format":"sgmodule","output_file":"escape/pwn.sgmodule"}`), tc)
	if err != nil || !rSym.IsError {
		t.Fatalf("expected symlink escape refusal, got err=%v res=%s", err, rSym.Flatten())
	}
	if _, statErr := os.Stat(filepath.Join(outsideDir, "pwn.sgmodule")); !os.IsNotExist(statErr) {
		t.Fatal("symlink escape wrote outside working directory!")
	}
}

func base64Encode(b []byte) string {
	return base64.StdEncoding.EncodeToString(b)
}

func base64Decode(s string) ([]byte, error) {
	return base64.StdEncoding.DecodeString(s)
}

func jsonQuote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}
