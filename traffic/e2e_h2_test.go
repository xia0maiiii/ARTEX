//go:build !race

package traffic

// HTTP/2 MITM E2E tests are built without -race due to a known data race inside
// upstream go-mitmproxy v1.9.5 (attacker.start vs attacker.serveConn lazily
// configuring HTTP/2 on the inner http.Server; no ARTEX frames in the stack).
// Run `go test -v ./traffic/... -run TestE2EHTTP2\|TestRequestMutationAuditOverHTTP2`
// without -race to verify full HTTP/2 & gRPC/h2 MITM coverage.

import (
	"bytes"
	"compress/gzip"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/protocol"
)

func wrapCompressedGRPC(payload []byte) []byte {
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = zw.Write(payload)
	_ = zw.Close()
	var hdr [5]byte
	hdr[0] = 1
	binary.BigEndian.PutUint32(hdr[1:5], uint32(gz.Len()))
	return append(hdr[:], gz.Bytes()...)
}

func newH2ProxyClient(t *testing.T, tr *Traffic, proxyURL string) *http.Client {
	t.Helper()
	caPEM, err := tr.CACertPEM()
	if err != nil {
		t.Fatalf("CACertPEM: %v", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		t.Fatal("append MITM CA failed")
	}
	pURL, _ := url.Parse(proxyURL)
	return &http.Client{
		Transport: &http.Transport{
			Proxy:             http.ProxyURL(pURL),
			TLSClientConfig:   &tls.Config{RootCAs: pool},
			ForceAttemptHTTP2: true,
		},
		Timeout: 10 * time.Second,
	}
}

func TestRequestMutationAuditOverHTTP2(t *testing.T) {
	var sawHeader, sawQuery, sawBody string
	var sawProtoMajor int
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawProtoMajor = r.ProtoMajor
		sawHeader = r.Header.Get("X-Injected")
		sawQuery = r.URL.RawQuery
		b, _ := io.ReadAll(r.Body)
		sawBody = string(b)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	upstream.EnableHTTP2 = true
	upstream.StartTLS()
	defer upstream.Close()

	tr, proxyURL := startTestProxy(t)
	client := newH2ProxyClient(t, tr, proxyURL)
	baseURL := strings.Replace(upstream.URL, "127.0.0.1", "localhost", 1)

	rule, _, err := tr.UpsertRule(RewriteRule{
		Name:              "HTTP2 request rewrite",
		Enabled:           true,
		Host:              "localhost",
		URLRegex:          `/h2/mutate`,
		Direction:         "request",
		RequestHeadersSet: map[string]string{"X-Injected": "yes"},
		Replacements:      []protocol.Replacement{{From: "tier.old", To: "tier.new", Mode: "auto"}},
		PathMutations:     []protocol.PathMutation{{Path: "query.qty", Value: "7"}},
	})
	if err != nil {
		t.Fatalf("UpsertRule: %v", err)
	}

	resp, err := client.Post(baseURL+"/h2/mutate?qty=1", "application/json", strings.NewReader(`{"sku":"tier.old"}`))
	if err != nil {
		t.Fatalf("HTTP/2 POST failed: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	if resp.ProtoMajor != 2 || sawProtoMajor != 2 {
		t.Fatalf("expected HTTP/2 negotiation on both client and upstream, got client=%d upstream=%d", resp.ProtoMajor, sawProtoMajor)
	}
	if sawHeader != "yes" || !strings.Contains(sawQuery, "qty=7") || !strings.Contains(sawBody, "tier.new") {
		t.Fatalf("upstream did not receive full HTTP/2 request rewrite: hdr=%q query=%q body=%q", sawHeader, sawQuery, sawBody)
	}
	rows, err := tr.queryFiltered("localhost", "/h2/mutate", "", "", true, 0, 5)
	if err != nil || len(rows) != 1 || !rows[0].Mutated || !strings.Contains(rows[0].AppliedRules, rule.ID) {
		t.Fatalf("expected HTTP/2 request rewrite audited as mutated with rule %s, got rows=%+v err=%v", rule.ID, rows, err)
	}
	dec, err := tr.DecodeExchange(rows[0].ID, "request", 6)
	if err != nil || !dec.Mutated || dec.OrigRequestHead == "" || dec.OrigRequestBody == nil {
		t.Fatalf("DecodeExchange missing HTTP/2 orig request audit: %+v err=%v", dec, err)
	}
	if !strings.Contains(strings.Join(dec.OrigRequestBody.Strings, ","), "tier.old") {
		t.Fatalf("orig_request_body missing tier.old: %v", dec.OrigRequestBody.Strings)
	}
	if !strings.Contains(strings.Join(dec.RequestBody.Strings, ","), "tier.new") {
		t.Fatalf("request_body missing tier.new: %v", dec.RequestBody.Strings)
	}
}

func TestE2EHTTP2GRPCBidirectionalCompressedStreamingAndTrailers(t *testing.T) {
	var sawReqGRPC []byte
	var sawProtoMajor int
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawProtoMajor = r.ProtoMajor
		switch r.URL.Path {
		case "/CatalogService/StreamOffers":
			sawReqGRPC, _ = io.ReadAll(r.Body)
			w.Header().Set("Content-Type", "application/grpc+proto")
			w.Header().Set("Trailer", "Grpc-Status, Grpc-Message")
			// Multi-frame server-streaming response: frame 0 compressed gzip, frame 1 uncompressed, frame 2 uncompressed.
			f0 := wrapCompressedGRPC(append(pbFieldBytes(1, []byte("tier.standard.monthly")), pbFieldVarint(2, 9900)...))
			f1 := wrapGRPC(append(pbFieldBytes(1, []byte("tier.standard.annual")), pbFieldVarint(2, 99000)...))
			f2 := wrapGRPC(pbFieldBytes(1, []byte("tier.keep.unchanged")))
			_, _ = w.Write(f0)
			_, _ = w.Write(f1)
			_, _ = w.Write(f2)
			w.Header().Set("Grpc-Status", "0")
		case "/CatalogService/TrailersOnlyErr":
			w.Header().Set("Content-Type", "application/grpc+proto")
			w.Header().Set("Grpc-Status", "7")
			w.Header().Set("Grpc-Message", "permission denied")
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	upstream.EnableHTTP2 = true
	upstream.StartTLS()
	defer upstream.Close()

	tr, proxyURL := startTestProxy(t)
	client := newH2ProxyClient(t, tr, proxyURL)
	baseURL := strings.Replace(upstream.URL, "127.0.0.1", "localhost", 1)

	_, _, err := tr.UpsertRule(RewriteRule{
		Name:                  "Bidirectional gRPC H2 rewrite",
		Enabled:               true,
		Host:                  "localhost",
		URLRegex:              `/CatalogService/`,
		Direction:             "both",
		ForceIdentityEncoding: true,
		Replacements: []protocol.Replacement{
			{From: "client.standard", To: "client.override", Mode: "protobuf"},
			{From: "tier.standard.monthly", To: "tier.promo.1month_trial", Mode: "protobuf"},
		},
		PathMutations: []protocol.PathMutation{
			{Path: "grpc[1].pb.2", Value: 0},
		},
	})
	if err != nil {
		t.Fatalf("UpsertRule: %v", err)
	}

	// 1. Compressed gRPC request -> multi-frame (compressed + uncompressed) gRPC streaming response.
	reqBody := wrapCompressedGRPC(pbFieldBytes(1, []byte("client.standard")))
	req, _ := http.NewRequest("POST", baseURL+"/CatalogService/StreamOffers", bytes.NewReader(reqBody))
	req.Header.Set("Content-Type", "application/grpc+proto")
	req.Header.Set("grpc-encoding", "gzip")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("POST StreamOffers: %v", err)
	}
	respBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	if resp.ProtoMajor != 2 || sawProtoMajor != 2 {
		t.Fatalf("expected HTTP/2 for gRPC, got client=%d upstream=%d", resp.ProtoMajor, sawProtoMajor)
	}
	// Verify upstream saw mutated request frame.
	decReq, err := protocol.Decode(sawReqGRPC, "application/grpc+proto", 6)
	if err != nil || !strings.Contains(strings.Join(decReq.Strings, ","), "client.override") {
		t.Fatalf("upstream did not receive mutated gRPC request: err=%v view=%+v", err, decReq)
	}
	// Verify client received valid 3-frame gRPC stream with frame 0 mutated + decompressed & frame 1 price=0.
	decResp, err := protocol.Decode(respBody, "application/grpc+proto", 6)
	if err != nil {
		t.Fatalf("Decode mutated 3-frame gRPC failed: %v", err)
	}
	joined := strings.Join(decResp.Strings, ",")
	if !strings.Contains(joined, "tier.promo.1month_trial") || !strings.Contains(joined, "tier.keep.unchanged") {
		t.Fatalf("mutated gRPC stream strings unexpected: %v", decResp.Strings)
	}
	varVals := map[string]uint64{}
	for _, v := range decResp.Varints {
		varVals[v.Path] = v.Value
	}
	if varVals["grpc[0].pb.2"] != 9900 || varVals["grpc[1].pb.2"] != 0 {
		t.Fatalf("expected grpc[0].pb.2=9900 & grpc[1].pb.2=0, got %+v", varVals)
	}

	// 2. Trailers-only gRPC error response must pass through cleanly without error.
	reqErr, _ := http.NewRequest("POST", baseURL+"/CatalogService/TrailersOnlyErr", nil)
	reqErr.Header.Set("Content-Type", "application/grpc+proto")
	respErr, err := client.Do(reqErr)
	if err != nil {
		t.Fatalf("POST TrailersOnlyErr: %v", err)
	}
	_, _ = io.ReadAll(respErr.Body)
	_ = respErr.Body.Close()
	if respErr.StatusCode != http.StatusOK || respErr.Header.Get("Grpc-Status") != "7" {
		t.Fatalf("unexpected trailers-only gRPC response: status=%d grpc-status=%q", respErr.StatusCode, respErr.Header.Get("Grpc-Status"))
	}
}
