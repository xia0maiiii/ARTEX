package server

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/protocol"
	"github.com/Autumn-27/artex/traffic"
)

func (s *Server) decodeProtocol(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 16<<20))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeErr(w, http.StatusRequestEntityTooLarge, err.Error())
		} else {
			writeErr(w, http.StatusBadRequest, err.Error())
		}
		return
	}
	view, err := protocol.DecodeInput(body)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, view)
}

func (s *Server) mutateProtocol(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 16<<20))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeErr(w, http.StatusRequestEntityTooLarge, err.Error())
		} else {
			writeErr(w, http.StatusBadRequest, err.Error())
		}
		return
	}
	res, err := protocol.MutateInput(body)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) requireTraffic(w http.ResponseWriter) *traffic.Traffic {
	if s.m == nil || s.m.Traffic() == nil {
		writeErr(w, http.StatusServiceUnavailable, "traffic proxy is not configured")
		return nil
	}
	return s.m.Traffic()
}

func (s *Server) listTrafficRules(w http.ResponseWriter, r *http.Request) {
	tr := s.requireTraffic(w)
	if tr == nil {
		return
	}
	enabledOnly := r.URL.Query().Get("enabled_only") == "true" || r.URL.Query().Get("enabled_only") == "1"
	writeJSON(w, http.StatusOK, map[string]any{
		"rules":        tr.ListRules(enabledOnly),
		"proxy_addr":   tr.ProxyAddr(),
		"listen_addr":  tr.ListenAddr(),
		"ca_cert_path": tr.CACertPath(),
	})
}

func (s *Server) upsertTrafficRule(w http.ResponseWriter, r *http.Request) {
	tr := s.requireTraffic(w)
	if tr == nil {
		return
	}
	var req struct {
		ID                    string                  `json:"id"`
		Name                  string                  `json:"name"`
		Enabled               *bool                   `json:"enabled"`
		Host                  string                  `json:"host"`
		URLRegex              string                  `json:"url_regex"`
		Method                string                  `json:"method"`
		ClientIP              string                  `json:"client_ip"`
		Direction             string                  `json:"direction"`
		ForceIdentityEncoding *bool                   `json:"force_identity_encoding"`
		RequestHeadersSet     map[string]string       `json:"request_headers_set"`
		RequestHeadersDelete  []string                `json:"request_headers_delete"`
		ResponseHeadersSet    map[string]string       `json:"response_headers_set"`
		ResponseHeadersDelete []string                `json:"response_headers_delete"`
		Replacements          []protocol.Replacement  `json:"replacements"`
		PathMutations         []protocol.PathMutation `json:"path_mutations"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<20))
	dec.UseNumber()
	if err := dec.Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	forceID := true
	if req.ForceIdentityEncoding != nil {
		forceID = *req.ForceIdentityEncoding
	}
	rule, status, err := tr.UpsertRule(traffic.RewriteRule{
		ID:                    req.ID,
		Name:                  req.Name,
		Enabled:               enabled,
		Host:                  req.Host,
		URLRegex:              req.URLRegex,
		Method:                req.Method,
		ClientIP:              req.ClientIP,
		Direction:             req.Direction,
		ForceIdentityEncoding: forceID,
		RequestHeadersSet:     req.RequestHeadersSet,
		RequestHeadersDelete:  req.RequestHeadersDelete,
		ResponseHeadersSet:    req.ResponseHeadersSet,
		ResponseHeadersDelete: req.ResponseHeadersDelete,
		Replacements:          req.Replacements,
		PathMutations:         req.PathMutations,
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"rule": rule, "status": status})
}

func (s *Server) deleteTrafficRule(w http.ResponseWriter, r *http.Request) {
	tr := s.requireTraffic(w)
	if tr == nil {
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	n, err := tr.DeleteRule(id)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": n})
}

func (s *Server) clearTrafficRules(w http.ResponseWriter, _ *http.Request) {
	tr := s.requireTraffic(w)
	if tr == nil {
		return
	}
	n, err := tr.ClearRules()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": n})
}

func (s *Server) exportTrafficRules(w http.ResponseWriter, r *http.Request) {
	tr := s.requireTraffic(w)
	if tr == nil {
		return
	}
	var req struct {
		Format  string   `json:"format"`
		RuleIDs []string `json:"rule_ids"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	content, count, warnings, err := tr.ExportRules(req.Format, req.RuleIDs)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	resp := map[string]any{
		"format":     req.Format,
		"rule_count": count,
		"content":    content,
	}
	if len(warnings) > 0 {
		resp["warnings"] = warnings
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) decodeTrafficExchange(w http.ResponseWriter, r *http.Request) {
	tr := s.requireTraffic(w)
	if tr == nil {
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeErr(w, http.StatusBadRequest, "id is required")
		return
	}
	part := r.URL.Query().Get("part")
	maxDepth := 6
	if raw := strings.TrimSpace(r.URL.Query().Get("max_depth")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 32 {
			maxDepth = n
		}
	}
	dec, err := tr.DecodeExchange(id, part, maxDepth)
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, dec)
}

func (s *Server) getTrafficProxyInfo(w http.ResponseWriter, _ *http.Request) {
	tr := s.requireTraffic(w)
	if tr == nil {
		return
	}
	hash, hashErr := tr.AndroidSystemCertHash()
	caReady := hashErr == nil
	writeJSON(w, http.StatusOK, map[string]any{
		"listen_addr":              tr.ListenAddr(),
		"proxy_addr":               tr.ProxyAddr(),
		"lan_addresses":            tr.LANAddresses(),
		"ca_cert_path":             tr.CACertPath(),
		"ca_ready":                 caReady,
		"android_system_cert_hash": hash,
		"ca_portal_url":            "http://artex.ca/",
	})
}

func (s *Server) downloadTrafficCA(kind string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		tr := s.requireTraffic(w)
		if tr == nil {
			return
		}
		var (
			data []byte
			err  error
			ct   string
			name string
		)
		switch kind {
		case "pem":
			data, err = tr.CACertPEM()
			ct, name = "application/x-pem-file", "artex-mitm-ca.pem"
		case "cer":
			data, err = tr.CACertDER()
			ct, name = "application/pkix-cert", "artex-mitm-ca.cer"
		case "mobileconfig":
			data, err = tr.CAMobileConfig()
			ct, name = "application/x-apple-aspen-config", "artex-mitm-ca.mobileconfig"
		default:
			writeErr(w, http.StatusNotFound, "unknown ca format")
			return
		}
		if err != nil {
			writeErr(w, http.StatusServiceUnavailable, "CA certificate not ready: "+err.Error())
			return
		}
		w.Header().Set("Content-Type", ct)
		setFileDisposition(w, "attachment", name)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(data)
	}
}
