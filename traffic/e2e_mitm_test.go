package traffic

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/protocol"
)

func TestE2EZlibDeflateRequestChunkedGzipAndEdgeStatusCodes(t *testing.T) {
	var sawDeflateReqBody, sawDeflateReqCE string
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/deflate-req":
			sawDeflateReqCE = r.Header.Get("Content-Encoding")
			b, _ := io.ReadAll(r.Body)
			sawDeflateReqBody = string(b)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/chunked-gzip":
			w.Header().Set("Content-Type", "text/plain")
			w.Header().Set("Content-Encoding", "gzip")
			w.WriteHeader(http.StatusOK)
			zw := gzip.NewWriter(w)
			_, _ = zw.Write([]byte("part1-tier.standard.monthly-"))
			if fl, ok := w.(http.Flusher); ok {
				_ = zw.Flush()
				fl.Flush()
			}
			_, _ = zw.Write([]byte("part2"))
			_ = zw.Close()
		case "/head":
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(http.StatusOK)
		case "/nocontent":
			w.WriteHeader(http.StatusNoContent)
		case "/notmodified":
			w.WriteHeader(http.StatusNotModified)
		case "/range":
			w.Header().Set("Content-Type", "text/plain")
			w.Header().Set("Content-Range", "bytes 0-20/100")
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write([]byte("tier.standard.monthly"))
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
		Timeout: 10 * time.Second,
	}
	baseURL := strings.Replace(upstream.URL, "127.0.0.1", "localhost", 1)

	// Rule using trailing-dot host + IPv4-mapped IPv6 client_ip normalization!
	_, _, err := tr.UpsertRule(RewriteRule{
		Name:                  "Bidirectional compressed + edge status rule",
		Enabled:               true,
		Host:                  "LOCALHOST.",
		ClientIP:              "::ffff:127.0.0.1",
		Direction:             "both",
		ForceIdentityEncoding: false,
		Replacements: []protocol.Replacement{
			{From: "tier.standard.monthly", To: "tier.promo.zero", Mode: "auto"},
		},
	})
	if err != nil {
		t.Fatalf("UpsertRule: %v", err)
	}

	// 1. zlib-wrapped deflate REQUEST rewrite
	var zbuf bytes.Buffer
	zw := zlib.NewWriter(&zbuf)
	_, _ = zw.Write([]byte(`{"sku":"tier.standard.monthly"}`))
	_ = zw.Close()
	reqDef, _ := http.NewRequest("POST", baseURL+"/deflate-req", bytes.NewReader(zbuf.Bytes()))
	reqDef.Header.Set("Content-Type", "application/json")
	reqDef.Header.Set("Content-Encoding", "deflate")
	respDef, err := client.Do(reqDef)
	if err != nil {
		t.Fatalf("POST /deflate-req: %v", err)
	}
	_, _ = io.ReadAll(respDef.Body)
	_ = respDef.Body.Close()
	if sawDeflateReqCE != "" || !strings.Contains(sawDeflateReqBody, "tier.promo.zero") {
		t.Fatalf("expected plain mutated deflate request at upstream, got ce=%q body=%q", sawDeflateReqCE, sawDeflateReqBody)
	}
	rows, err := tr.queryFiltered("localhost", "/deflate-req", "tier.promo.zero", "127.0.0.1", true, 0, 5)
	if err != nil || len(rows) != 1 {
		t.Fatalf("expected mutated /deflate-req in FTS5, got rows=%+v err=%v", rows, err)
	}
	dec, err := tr.DecodeExchange(rows[0].ID, "request", 6)
	if err != nil || dec.OrigRequestBody == nil || !strings.Contains(strings.Join(dec.OrigRequestBody.Strings, ","), "tier.standard.monthly") {
		t.Fatalf("DecodeExchange failed on zlib-deflate request audit: %+v err=%v", dec, err)
	}

	// 2. Chunked + gzip response rewrite
	rCG, err := client.Get(baseURL + "/chunked-gzip")
	if err != nil {
		t.Fatalf("GET /chunked-gzip: %v", err)
	}
	bCG, _ := io.ReadAll(rCG.Body)
	_ = rCG.Body.Close()
	if !strings.Contains(string(bCG), "tier.promo.zero") || !strings.Contains(string(bCG), "part2") {
		t.Fatalf("unexpected chunked+gzip rewritten response: %q", string(bCG))
	}

	// 3. HEAD / 204 / 304 / Range must not panic or corrupt responses
	for _, tc := range []struct {
		method, path string
		wantStatus   int
	}{
		{"HEAD", "/head", http.StatusOK},
		{"GET", "/nocontent", http.StatusNoContent},
		{"GET", "/notmodified", http.StatusNotModified},
		{"GET", "/range", http.StatusPartialContent},
	} {
		req, _ := http.NewRequest(tc.method, baseURL+tc.path, nil)
		if tc.path == "/range" {
			req.Header.Set("Range", "bytes=0-20")
		}
		r, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s %s failed: %v", tc.method, tc.path, err)
		}
		_, _ = io.ReadAll(r.Body)
		_ = r.Body.Close()
		if r.StatusCode != tc.wantStatus {
			t.Fatalf("%s %s: status=%d want=%d", tc.method, tc.path, r.StatusCode, tc.wantStatus)
		}
	}
}

func TestE2EFlowAuditZeroLeakOnMutatedRequestStreamAndWebSocket(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/mutated-stream":
			w.Header().Set("Content-Type", "application/octet-stream")
			chunk := bytes.Repeat([]byte("X"), 1024*1024)
			for range 6 {
				_, _ = w.Write(chunk)
			}
		case "/ws":
			hj, ok := w.(http.Hijacker)
			if !ok {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			conn, rw, err := hj.Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n")
			_ = rw.Flush()
			time.Sleep(50 * time.Millisecond)
		}
	}))
	defer upstream.Close()

	tr, proxyURL := startTestProxy(t)
	pURL, _ := url.Parse(proxyURL)
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(pURL)},
		Timeout:   10 * time.Second,
	}
	uParsed, _ := url.Parse(upstream.URL)

	_, _, err := tr.UpsertRule(RewriteRule{
		Name:              "Mutate request headers on stream & ws",
		Enabled:           true,
		Host:              uParsed.Hostname(),
		Direction:         "request",
		RequestHeadersSet: map[string]string{"X-Test": "mutated"},
	})
	if err != nil {
		t.Fatalf("UpsertRule: %v", err)
	}

	// 1. Mutated request followed by 6MB streamed response.
	resp, err := client.Get(upstream.URL + "/mutated-stream")
	if err != nil {
		t.Fatalf("GET /mutated-stream: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()

	// 2. Raw HTTP WebSocket upgrade through proxy.
	conn, err := net.DialTimeout("tcp", pURL.Host, 3*time.Second)
	if err != nil {
		t.Fatalf("dial proxy for ws: %v", err)
	}
	reqLine := fmt.Sprintf("GET %s/ws HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n", upstream.URL, uParsed.Host)
	_, _ = conn.Write([]byte(reqLine))
	br := bufio.NewReader(conn)
	statusLine, _ := br.ReadString('\n')
	_ = conn.Close()
	if !strings.Contains(statusLine, "101") {
		t.Fatalf("expected 101 WebSocket upgrade, got %q", statusLine)
	}

	client.CloseIdleConnections()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && countFlowAudit(tr) > 0 {
		time.Sleep(25 * time.Millisecond)
	}
	if leaks := countFlowAudit(tr); leaks != 0 {
		t.Fatalf("expected 0 flowAudit leaks after mutated 6MB stream + WebSocket, got %d", leaks)
	}
}

func TestE2EConcurrentFlowsAndRuleChurnUnderRace(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"sku":"tier.standard.monthly","price":9900}`))
	}))
	defer upstream.Close()

	tr, proxyURL := startTestProxy(t)
	caPEM, _ := tr.CACertPEM()
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	pURL, _ := url.Parse(proxyURL)
	baseURL := strings.Replace(upstream.URL, "127.0.0.1", "localhost", 1)

	var wg sync.WaitGroup
	// 50 concurrent HTTPS flows hitting proxy simultaneously.
	for i := range 50 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			cli := &http.Client{
				Transport: &http.Transport{
					Proxy:           http.ProxyURL(pURL),
					TLSClientConfig: &tls.Config{RootCAs: pool},
				},
				Timeout: 10 * time.Second,
			}
			defer cli.CloseIdleConnections()
			resp, err := cli.Get(fmt.Sprintf("%s/item/%d", baseURL, idx))
			if err != nil {
				t.Errorf("flow %d failed: %v", idx, err)
				return
			}
			_, _ = io.ReadAll(resp.Body)
			_ = resp.Body.Close()
		}(i)
	}

	// Concurrent rule churn (upsert / list / export / delete) while flows are in flight.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := range 15 {
			r, _, err := tr.UpsertRule(RewriteRule{
				Name:         fmt.Sprintf("churn-%d", i),
				Enabled:      true,
				Host:         "localhost",
				Direction:    "response",
				Replacements: []protocol.Replacement{{From: "tier.standard.monthly", To: "tier.promo.zero", Mode: "auto"}},
			})
			if err != nil {
				t.Errorf("churn UpsertRule %d: %v", i, err)
				continue
			}
			_ = tr.ListRules(false)
			_, _, _, _ = tr.ExportRules("mitmdump", []string{r.ID})
			_, _ = tr.DeleteRule(r.ID)
		}
	}()

	wg.Wait()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && countFlowAudit(tr) > 0 {
		time.Sleep(25 * time.Millisecond)
	}
	if leaks := countFlowAudit(tr); leaks != 0 {
		t.Fatalf("expected 0 flowAudit entries after 50-goroutine stress + rule churn, got %d", leaks)
	}
}

func TestE2EMitmdumpRejectsNonIntegralFloatOnProtobufInt(t *testing.T) {
	python3, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not installed")
	}
	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer tr.Close()

	_, _, err = tr.UpsertRule(RewriteRule{
		Name:          "Float int check",
		Enabled:       true,
		Host:          "api.example.test",
		Direction:     "response",
		PathMutations: []protocol.PathMutation{{Path: "pb.1", Value: 1.5}},
	})
	if err != nil {
		t.Fatalf("UpsertRule: %v", err)
	}
	py, _, _, err := tr.ExportRules("mitmdump", nil)
	if err != nil {
		t.Fatalf("ExportRules: %v", err)
	}
	pyFile := filepath.Join(t.TempDir(), "addon.py")
	if err := os.WriteFile(pyFile, []byte(py), 0o644); err != nil {
		t.Fatalf("write py: %v", err)
	}
	harness := `
import importlib.util, sys, types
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
try:
    mod._require_int(1.5)
    raise AssertionError("expected ValueError for 1.5")
except ValueError:
    pass
try:
    mod._require_int(True)
    raise AssertionError("expected ValueError for bool")
except ValueError:
    pass
assert mod._require_int(42.0) == 42
print("OK")
`
	if out, err := exec.Command(python3, "-c", harness, pyFile).CombinedOutput(); err != nil || !strings.Contains(string(out), "OK") {
		t.Fatalf("mitmdump integral check failed: err=%v out=%s", err, string(out))
	}
}
