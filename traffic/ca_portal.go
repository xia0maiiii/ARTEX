package traffic

import (
	"crypto/md5"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"html"
	"net"
	"net/http"
	"os"
	"strings"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// ListenAddr returns the configured proxy bind address (e.g. "127.0.0.1:8788" or "0.0.0.0:8788").
func (t *Traffic) ListenAddr() string {
	if t == nil {
		return ""
	}
	return t.addr
}

// LANAddresses returns non-loopback IPv4 host:port addresses that LAN devices
// (phones, tablets, emulators) can use when the proxy listens on all interfaces.
func (t *Traffic) LANAddresses() []string {
	if t == nil || t.addr == "" {
		return nil
	}
	host, port, err := net.SplitHostPort(t.addr)
	if err != nil {
		return nil
	}
	if host != "" && host != "0.0.0.0" && host != "::" {
		return []string{net.JoinHostPort(host, port)}
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []string
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok || ipNet.IP == nil || ipNet.IP.IsLoopback() {
				continue
			}
			if ip4 := ipNet.IP.To4(); ip4 != nil {
				out = append(out, net.JoinHostPort(ip4.String(), port))
			}
		}
	}
	return out
}

// CACertPEM returns the proxy root CA certificate in PEM format.
func (t *Traffic) CACertPEM() ([]byte, error) {
	if t == nil {
		return nil, errors.New("traffic proxy is not configured")
	}
	data, err := os.ReadFile(t.CACertPath())
	if err != nil {
		return nil, err
	}
	return data, nil
}

// CACertDER returns the proxy root CA certificate in DER format.
func (t *Traffic) CACertDER() ([]byte, error) {
	pemBytes, err := t.CACertPEM()
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(pemBytes)
	if block == nil || len(block.Bytes) == 0 {
		return nil, errors.New("invalid CA certificate PEM")
	}
	return block.Bytes, nil
}

// AndroidSystemCertHash computes the legacy OpenSSL subject_hash_old filename
// (`<8-hex>.0`) required when installing a CA into Android's system cert store.
func (t *Traffic) AndroidSystemCertHash() (string, error) {
	der, err := t.CACertDER()
	if err != nil {
		return "", err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return "", err
	}
	sum := md5.Sum(cert.RawSubject)
	h := binary.LittleEndian.Uint32(sum[:4])
	return fmt.Sprintf("%08x.0", h), nil
}

// CAMobileConfig builds an iOS/macOS .mobileconfig profile containing the root CA.
func (t *Traffic) CAMobileConfig() ([]byte, error) {
	der, err := t.CACertDER()
	if err != nil {
		return nil, err
	}
	b64 := base64.StdEncoding.EncodeToString(der)
	var wrapped strings.Builder
	for i := 0; i < len(b64); i += 64 {
		end := i + 64
		if end > len(b64) {
			end = len(b64)
		}
		wrapped.WriteString("        ")
		wrapped.WriteString(b64[i:end])
		wrapped.WriteByte('\n')
	}
	profile := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>PayloadCertificateFileName</key>
      <string>artex-mitm-ca.cer</string>
      <key>PayloadContent</key>
      <data>
%s      </data>
      <key>PayloadDescription</key>
      <string>ARTEX Local Proxy Root CA Certificate</string>
      <key>PayloadDisplayName</key>
      <string>ARTEX MITM Root CA</string>
      <key>PayloadIdentifier</key>
      <string>ai.artex.mitm.ca.cert</string>
      <key>PayloadType</key>
      <string>com.apple.security.root</string>
      <key>PayloadUUID</key>
      <string>9B6F4A1E-42A1-4A12-B102-887766554433</string>
      <key>PayloadVersion</key>
      <integer>1</integer>
    </dict>
  </array>
  <key>PayloadDescription</key>
  <string>Installs the ARTEX local traffic proxy root CA certificate for authorized QA and security testing.</string>
  <key>PayloadDisplayName</key>
  <string>ARTEX MITM Root CA</string>
  <key>PayloadIdentifier</key>
  <string>ai.artex.mitm.ca.profile</string>
  <key>PayloadType</key>
  <string>Configuration</string>
  <key>PayloadUUID</key>
  <string>1A2B3C4D-5E6F-4789-A012-3456789ABCDE</string>
  <key>PayloadVersion</key>
  <integer>1</integer>
</dict>
</plist>
`, wrapped.String())
	return []byte(profile), nil
}

func isCAPortalHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(hostOnly(host)))
	return h == "artex.ca"
}

func (t *Traffic) caPortalHTML() []byte {
	hash, _ := t.AndroidSystemCertHash()
	lan := strings.Join(t.LANAddresses(), ", ")
	if lan == "" {
		lan = t.ListenAddr()
	}
	body := fmt.Sprintf(`<!doctype html>
<html lang="zh-CN">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>ARTEX CA Onboarding</title>
<style>body{font-family:system-ui,-apple-system,sans-serif;max-width:620px;margin:32px auto;padding:0 16px;line-height:1.6}a.btn{display:inline-block;margin:8px 8px 8px 0;padding:10px 16px;background:#111;color:#fff;text-decoration:none;border-radius:6px}code{background:#f2f2f2;padding:2px 6px;border-radius:4px}</style>
</head>
<body>
<h1>ARTEX Local Proxy CA</h1>
<p>Proxy Address: <code>%s</code></p>
<p>
  <a class="btn" href="/ca.mobileconfig">iOS / macOS Profile (.mobileconfig)</a>
  <a class="btn" href="/ca.cer">Android / DER (.cer)</a>
  <a class="btn" href="/ca.pem">PEM (.pem)</a>
</p>
<p><strong>iOS</strong>: Download profile &rarr; Settings &rarr; Profile Downloaded &rarr; Install &rarr; About &rarr; Certificate Trust Settings &rarr; Enable full trust.</p>
<p><strong>Android (Root / Emulator)</strong>: System cert filename: <code>%s</code></p>
</body></html>`, html.EscapeString(lan), html.EscapeString(hash))
	return []byte(body)
}

func (t *Traffic) serveCAPortalFlow(f *mproxy.Flow) bool {
	if f == nil || f.Request == nil || f.Request.URL == nil {
		return false
	}
	if !isCAPortalHost(f.Request.URL.Hostname()) {
		return false
	}
	status, ct, body, disposition := t.caPortalPayload(f.Request.URL.Path)
	hdr := make(http.Header)
	hdr.Set("Content-Type", ct)
	if disposition != "" {
		hdr.Set("Content-Disposition", disposition)
	}
	hdr.Set("Content-Length", fmt.Sprintf("%d", len(body)))
	f.Response = &mproxy.Response{
		StatusCode: status,
		Header:     hdr,
		Body:       body,
	}
	return true
}

func (t *Traffic) serveCAPortalHTTP(req *http.Request, res http.ResponseWriter) {
	status, ct, body, disposition := t.caPortalPayload(req.URL.Path)
	res.Header().Set("Content-Type", ct)
	if disposition != "" {
		res.Header().Set("Content-Disposition", disposition)
	}
	res.WriteHeader(status)
	_, _ = res.Write(body)
}

func (t *Traffic) caPortalPayload(path string) (status int, contentType string, body []byte, disposition string) {
	switch strings.ToLower(strings.TrimSpace(path)) {
	case "/ca.pem":
		b, err := t.CACertPEM()
		if err != nil {
			return http.StatusServiceUnavailable, "text/plain; charset=utf-8", []byte("CA not ready: " + err.Error()), ""
		}
		return http.StatusOK, "application/x-pem-file", b, `attachment; filename="artex-mitm-ca.pem"`
	case "/ca.cer":
		b, err := t.CACertDER()
		if err != nil {
			return http.StatusServiceUnavailable, "text/plain; charset=utf-8", []byte("CA not ready: " + err.Error()), ""
		}
		return http.StatusOK, "application/pkix-cert", b, `attachment; filename="artex-mitm-ca.cer"`
	case "/ca.mobileconfig":
		b, err := t.CAMobileConfig()
		if err != nil {
			return http.StatusServiceUnavailable, "text/plain; charset=utf-8", []byte("CA not ready: " + err.Error()), ""
		}
		return http.StatusOK, "application/x-apple-aspen-config", b, `attachment; filename="artex-mitm-ca.mobileconfig"`
	default:
		return http.StatusOK, "text/html; charset=utf-8", t.caPortalHTML(), ""
	}
}
