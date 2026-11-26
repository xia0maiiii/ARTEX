package traffic

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/protocol"
	"github.com/andybalholm/brotli"
	"github.com/google/uuid"
	"github.com/klauspost/compress/zstd"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

const mitmRulesSchema = `
CREATE TABLE IF NOT EXISTS mitm_rules (
  id                      TEXT PRIMARY KEY,
  name                    TEXT NOT NULL,
  enabled                 INTEGER NOT NULL DEFAULT 1,
  host                    TEXT NOT NULL,
  url_regex               TEXT NOT NULL DEFAULT '',
  method                  TEXT NOT NULL DEFAULT '',
  client_ip               TEXT NOT NULL DEFAULT '',
  direction               TEXT NOT NULL DEFAULT 'response',
  force_identity_encoding INTEGER NOT NULL DEFAULT 1,
  spec_json               TEXT NOT NULL DEFAULT '{}',
  hit_count               INTEGER NOT NULL DEFAULT 0,
  last_hit_ts             INTEGER NOT NULL DEFAULT 0,
  created_at              INTEGER NOT NULL DEFAULT 0,
  updated_at              INTEGER NOT NULL DEFAULT 0
);
`

// RewriteRule defines one live request/response interception rule on the proxy.
type RewriteRule struct {
	ID                    string                  `json:"id"`
	Name                  string                  `json:"name"`
	Enabled               bool                    `json:"enabled"`
	Host                  string                  `json:"host"`
	URLRegex              string                  `json:"url_regex,omitempty"`
	Method                string                  `json:"method,omitempty"`
	ClientIP              string                  `json:"client_ip,omitempty"`
	Direction             string                  `json:"direction"` // request | response | both
	ForceIdentityEncoding bool                    `json:"force_identity_encoding"`
	RequestHeadersSet     map[string]string       `json:"request_headers_set,omitempty"`
	RequestHeadersDelete  []string                `json:"request_headers_delete,omitempty"`
	ResponseHeadersSet    map[string]string       `json:"response_headers_set,omitempty"`
	ResponseHeadersDelete []string                `json:"response_headers_delete,omitempty"`
	Replacements          []protocol.Replacement  `json:"replacements,omitempty"`
	PathMutations         []protocol.PathMutation `json:"path_mutations,omitempty"`
	HitCount              int64                   `json:"hit_count"`
	LastHitTS             int64                   `json:"last_hit_ts"`
	CreatedAt             int64                   `json:"created_at"`
	UpdatedAt             int64                   `json:"updated_at"`
}

type ruleSpecJSON struct {
	RequestHeadersSet     map[string]string       `json:"request_headers_set,omitempty"`
	RequestHeadersDelete  []string                `json:"request_headers_delete,omitempty"`
	ResponseHeadersSet    map[string]string       `json:"response_headers_set,omitempty"`
	ResponseHeadersDelete []string                `json:"response_headers_delete,omitempty"`
	Replacements          []protocol.Replacement  `json:"replacements,omitempty"`
	PathMutations         []protocol.PathMutation `json:"path_mutations,omitempty"`
}

type compiledRule struct {
	rule     RewriteRule
	host     string // lowercased, trailing dot trimmed
	method   string // uppercased
	clientIP string // canonical netip unmapped string
	urlRe    *regexp.Regexp

	// Published to concurrent flows by loadRules: rule is read-only from then on,
	// and only these counters (and the persisted row) may change.
	hits    atomic.Int64
	lastHit atomic.Int64
}

type flowMutationState struct {
	connID       uuid.UUID
	clientIP     string
	origURL      string
	appliedRules []string
	appliedSeen  map[string]bool

	reqMutated  bool
	origReqHead string
	origReqBody []byte

	respMutated  bool
	origRespHead string
	origRespBody []byte
}

func (s *flowMutationState) addRule(id string) {
	if s.appliedSeen == nil {
		s.appliedSeen = map[string]bool{}
	}
	if !s.appliedSeen[id] {
		s.appliedSeen[id] = true
		s.appliedRules = append(s.appliedRules, id)
	}
}

func hasControlChars(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

var forbiddenRewriteHeaders = map[string]bool{
	"content-length":    true,
	"content-encoding":  true,
	"transfer-encoding": true,
	"host":              true,
	"connection":        true,
}

func validHeaderToken(name string) bool {
	if name == "" || hasControlChars(name) {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		isDigit := c >= '0' && c <= '9'
		isSym := strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0
		if !isAlpha && !isDigit && !isSym {
			return false
		}
	}
	return true
}

func normalizeClientIP(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	if h, _, err := net.SplitHostPort(raw); err == nil {
		raw = h
	}
	raw = strings.Trim(raw, "[]")
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return "", fmt.Errorf("invalid client_ip %q", raw)
	}
	return addr.Unmap().String(), nil
}

func normalizeRuleHost(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("rule host is required")
	}
	if hasControlChars(raw) || strings.ContainsAny(raw, " \t") {
		return "", fmt.Errorf("invalid rule host %q", raw)
	}
	if idx := strings.Index(raw, "://"); idx >= 0 {
		raw = raw[idx+3:]
		if slash := strings.IndexAny(raw, "/?#"); slash >= 0 {
			raw = raw[:slash]
		}
	}
	if at := strings.LastIndex(raw, "@"); at >= 0 {
		raw = raw[at+1:]
	}
	if h, port, err := net.SplitHostPort(raw); err == nil {
		if _, perr := strconv.Atoi(port); perr == nil {
			raw = h
		} else {
			return "", fmt.Errorf("invalid port in rule host %q", raw)
		}
	}
	raw = strings.Trim(raw, "[]")
	raw = strings.ToLower(raw)
	if strings.HasPrefix(raw, "*.") && strings.Trim(raw[2:], ".") == "" {
		return "", fmt.Errorf("invalid wildcard rule host %q", raw)
	}
	raw = strings.TrimRight(raw, ".")
	if raw == "" {
		return "", errors.New("rule host is required")
	}
	return raw, nil
}

func compileRule(r RewriteRule) (*compiledRule, error) {
	if r.ID != "" && (hasControlChars(r.ID) || strings.Contains(r.ID, ",")) {
		return nil, fmt.Errorf("invalid rule id %q", r.ID)
	}
	r.Name = strings.TrimSpace(r.Name)
	if r.Name == "" {
		return nil, errors.New("rule name is required")
	}
	if hasControlChars(r.Name) {
		return nil, errors.New("rule name must not contain control characters or newlines")
	}
	host, err := normalizeRuleHost(r.Host)
	if err != nil {
		return nil, err
	}
	r.Host = host

	r.Method = strings.ToUpper(strings.TrimSpace(r.Method))
	if hasControlChars(r.Method) {
		return nil, errors.New("rule method must not contain control characters")
	}
	cip, err := normalizeClientIP(r.ClientIP)
	if err != nil {
		return nil, err
	}
	r.ClientIP = cip

	r.Direction = strings.ToLower(strings.TrimSpace(r.Direction))
	if r.Direction == "" {
		r.Direction = "response"
	}
	switch r.Direction {
	case "request", "response", "both":
	default:
		return nil, fmt.Errorf("invalid direction %q (must be request, response, or both)", r.Direction)
	}

	var urlRe *regexp.Regexp
	if strings.TrimSpace(r.URLRegex) != "" {
		if hasControlChars(r.URLRegex) {
			return nil, errors.New("url_regex must not contain control characters or newlines")
		}
		urlRe, err = regexp.Compile(r.URLRegex)
		if err != nil {
			return nil, fmt.Errorf("invalid url_regex %q: %w", r.URLRegex, err)
		}
	}

	checkHeaders := func(set map[string]string, del []string, label string) error {
		for k, v := range set {
			if !validHeaderToken(k) {
				return fmt.Errorf("%s header name %q is invalid", label, k)
			}
			if forbiddenRewriteHeaders[strings.ToLower(k)] {
				return fmt.Errorf("%s header %q cannot be overridden directly", label, k)
			}
			if hasControlChars(v) {
				return fmt.Errorf("%s header %q value contains forbidden control characters or newlines", label, k)
			}
		}
		for _, k := range del {
			if !validHeaderToken(k) {
				return fmt.Errorf("%s delete header name %q is invalid", label, k)
			}
			if forbiddenRewriteHeaders[strings.ToLower(k)] {
				return fmt.Errorf("%s header %q cannot be deleted directly", label, k)
			}
		}
		return nil
	}
	if err := checkHeaders(r.RequestHeadersSet, r.RequestHeadersDelete, "request"); err != nil {
		return nil, err
	}
	if err := checkHeaders(r.ResponseHeadersSet, r.ResponseHeadersDelete, "response"); err != nil {
		return nil, err
	}

	// Normalize replacement modes in-place so persisted/exported rules are canonical.
	if len(r.Replacements) > 0 {
		norm := make([]protocol.Replacement, len(r.Replacements))
		for i, rep := range r.Replacements {
			m := strings.ToLower(strings.TrimSpace(rep.Mode))
			if m == "" {
				m = "auto"
			}
			rep.Mode = m
			norm[i] = rep
		}
		r.Replacements = norm
	}
	if err := protocol.ValidateMutations(r.Replacements, r.PathMutations); err != nil {
		return nil, err
	}
	cr := &compiledRule{
		rule:     r,
		host:     r.Host,
		method:   r.Method,
		clientIP: r.ClientIP,
		urlRe:    urlRe,
	}
	cr.hits.Store(r.HitCount)
	cr.lastHit.Store(r.LastHitTS)
	return cr, nil
}

func (cr *compiledRule) matches(host, fullURL, method, clientIP string) bool {
	if !cr.rule.Enabled {
		return false
	}
	if !matchRuleHost(cr.host, host) {
		return false
	}
	if cr.method != "" && !strings.EqualFold(cr.method, method) {
		return false
	}
	if cr.clientIP != "" && cr.clientIP != clientIP {
		return false
	}
	if cr.urlRe != nil && !cr.urlRe.MatchString(fullURL) {
		return false
	}
	return true
}

func matchRuleHost(pattern, host string) bool {
	pattern = strings.TrimRight(strings.ToLower(strings.TrimSpace(pattern)), ".")
	host = strings.TrimRight(strings.ToLower(strings.TrimSpace(hostOnly(host))), ".")
	if pattern == "" || host == "" {
		return false
	}
	if pattern == "*" {
		return true
	}
	if strings.HasPrefix(pattern, "*.") {
		base := strings.TrimPrefix(pattern, "*.")
		return host == base || strings.HasSuffix(host, "."+base)
	}
	return host == pattern
}

func clientIPOf(f *mproxy.Flow) string {
	if f == nil || f.ConnContext == nil || f.ConnContext.ClientConn == nil || f.ConnContext.ClientConn.Conn == nil {
		return ""
	}
	addr := f.ConnContext.ClientConn.Conn.RemoteAddr()
	if addr == nil {
		return ""
	}
	if norm, err := normalizeClientIP(addr.String()); err == nil {
		return norm
	}
	raw := addr.String()
	if h, _, err := net.SplitHostPort(raw); err == nil {
		return strings.Trim(h, "[]")
	}
	return strings.Trim(raw, "[]")
}

// migrateSchema adds new columns/tables idempotently on existing index.sqlite files.
func (t *Traffic) migrateSchema(execer interface {
	Exec(query string, args ...any) (sql.Result, error)
	Query(query string, args ...any) (*sql.Rows, error)
}) error {
	if _, err := execer.Exec(mitmRulesSchema); err != nil {
		return fmt.Errorf("create mitm_rules: %w", err)
	}
	ensureCols := func(table string, cols map[string]string) error {
		rows, err := execer.Query(`PRAGMA table_info(` + table + `)`)
		if err != nil {
			return err
		}
		existing := map[string]bool{}
		for rows.Next() {
			var cid int
			var name, ctype string
			var notnull int
			var dflt sql.NullString
			var pk int
			if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
				rows.Close()
				return err
			}
			existing[name] = true
		}
		rows.Close()
		for name, def := range cols {
			if existing[name] {
				continue
			}
			if _, err := execer.Exec(`ALTER TABLE ` + table + ` ADD COLUMN ` + name + ` ` + def); err != nil {
				return fmt.Errorf("alter %s add %s: %w", table, name, err)
			}
		}
		return nil
	}
	if err := ensureCols("exchanges", map[string]string{
		"client_ip":     "TEXT NOT NULL DEFAULT ''",
		"mutated":       "INTEGER NOT NULL DEFAULT 0",
		"applied_rules": "TEXT NOT NULL DEFAULT ''",
	}); err != nil {
		return err
	}
	if err := ensureCols("exchange_bodies", map[string]string{
		"orig_req_head":  "TEXT NOT NULL DEFAULT ''",
		"orig_req_body":  "BLOB",
		"orig_req_blob":  "TEXT",
		"orig_resp_head": "TEXT NOT NULL DEFAULT ''",
		"orig_resp_body": "BLOB",
		"orig_resp_blob": "TEXT",
	}); err != nil {
		return err
	}
	_, _ = execer.Exec(`CREATE INDEX IF NOT EXISTS idx_ex_client_ip ON exchanges(client_ip)`)
	_, _ = execer.Exec(`CREATE INDEX IF NOT EXISTS idx_ex_mutated ON exchanges(mutated)`)
	return nil
}

func (t *Traffic) loadRules() error {
	if t.db == nil {
		return nil
	}
	rows, err := t.db.Query(`SELECT id,name,enabled,host,url_regex,method,client_ip,direction,force_identity_encoding,spec_json,hit_count,last_hit_ts,created_at,updated_at FROM mitm_rules ORDER BY rowid ASC`)
	if err != nil {
		return err
	}
	defer rows.Close()
	var compiled []*compiledRule
	for rows.Next() {
		var r RewriteRule
		var enabledInt, forceInt int
		var specRaw string
		if err := rows.Scan(&r.ID, &r.Name, &enabledInt, &r.Host, &r.URLRegex, &r.Method, &r.ClientIP, &r.Direction, &forceInt, &specRaw, &r.HitCount, &r.LastHitTS, &r.CreatedAt, &r.UpdatedAt); err != nil {
			return err
		}
		r.Enabled = enabledInt != 0
		r.ForceIdentityEncoding = forceInt != 0
		var spec ruleSpecJSON
		dec := json.NewDecoder(strings.NewReader(specRaw))
		dec.UseNumber()
		_ = dec.Decode(&spec)
		r.RequestHeadersSet = spec.RequestHeadersSet
		r.RequestHeadersDelete = spec.RequestHeadersDelete
		r.ResponseHeadersSet = spec.ResponseHeadersSet
		r.ResponseHeadersDelete = spec.ResponseHeadersDelete
		r.Replacements = spec.Replacements
		r.PathMutations = spec.PathMutations
		cr, err := compileRule(r)
		if err != nil {
			log.Printf("[traffic] 跳过无效 MITM 规则 %s: %v", r.ID, err)
			continue
		}
		compiled = append(compiled, cr)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	t.rulesMu.Lock()
	t.rules = compiled
	t.rulesMu.Unlock()
	return nil
}

// UpsertRule inserts or updates a live MITM rewrite rule and reloads the active matcher.
func (t *Traffic) UpsertRule(r RewriteRule) (RewriteRule, string, error) {
	if t == nil || t.db == nil {
		return RewriteRule{}, "", errors.New("traffic store is not initialized")
	}
	now := time.Now().Unix()
	status := "updated"
	if strings.TrimSpace(r.ID) == "" {
		r.ID = "rule_" + uuid.NewString()[:12]
		r.CreatedAt = now
		status = "created"
	}
	r.UpdatedAt = now
	cr, err := compileRule(r)
	if err != nil {
		return RewriteRule{}, "", err
	}
	r = cr.rule
	specBytes, err := json.Marshal(ruleSpecJSON{
		RequestHeadersSet:     r.RequestHeadersSet,
		RequestHeadersDelete:  r.RequestHeadersDelete,
		ResponseHeadersSet:    r.ResponseHeadersSet,
		ResponseHeadersDelete: r.ResponseHeadersDelete,
		Replacements:          r.Replacements,
		PathMutations:         r.PathMutations,
	})
	if err != nil {
		return RewriteRule{}, "", err
	}

	t.wmu.Lock()
	var existingCreated, existingHits, existingLast int64
	if err := t.db.QueryRow(`SELECT created_at, hit_count, last_hit_ts FROM mitm_rules WHERE id=?`, r.ID).Scan(&existingCreated, &existingHits, &existingLast); err == nil {
		r.CreatedAt = existingCreated
		r.HitCount = existingHits
		r.LastHitTS = existingLast
		status = "updated"
		_, err = t.db.Exec(`UPDATE mitm_rules SET
			name=?, enabled=?, host=?, url_regex=?, method=?, client_ip=?, direction=?,
			force_identity_encoding=?, spec_json=?, hit_count=?, last_hit_ts=?, updated_at=?
			WHERE id=?`,
			r.Name, boolToInt(r.Enabled), r.Host, r.URLRegex, r.Method, r.ClientIP, r.Direction,
			boolToInt(r.ForceIdentityEncoding), string(specBytes), r.HitCount, r.LastHitTS, r.UpdatedAt, r.ID,
		)
	} else {
		if r.CreatedAt == 0 {
			r.CreatedAt = now
		}
		status = "created"
		_, err = t.db.Exec(`INSERT INTO mitm_rules(
			id,name,enabled,host,url_regex,method,client_ip,direction,force_identity_encoding,spec_json,hit_count,last_hit_ts,created_at,updated_at
		) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			r.ID, r.Name, boolToInt(r.Enabled), r.Host, r.URLRegex, r.Method, r.ClientIP, r.Direction,
			boolToInt(r.ForceIdentityEncoding), string(specBytes), r.HitCount, r.LastHitTS, r.CreatedAt, r.UpdatedAt,
		)
	}
	t.wmu.Unlock()
	if err != nil {
		return RewriteRule{}, "", err
	}
	if err := t.loadRules(); err != nil {
		return RewriteRule{}, "", err
	}
	return r, status, nil
}

// ListRules returns all stored MITM rewrite rules (optionally filtered to enabled only).
func (t *Traffic) ListRules(enabledOnly bool) []RewriteRule {
	if t == nil {
		return nil
	}
	t.rulesMu.RLock()
	defer t.rulesMu.RUnlock()
	out := make([]RewriteRule, 0, len(t.rules))
	for _, cr := range t.rules {
		if enabledOnly && !cr.rule.Enabled {
			continue
		}
		r := cr.rule
		r.HitCount = cr.hits.Load()
		r.LastHitTS = cr.lastHit.Load()
		out = append(out, r)
	}
	return out
}

// DeleteRule removes one rule by id.
func (t *Traffic) DeleteRule(id string) (int64, error) {
	if t == nil || t.db == nil {
		return 0, errors.New("traffic store is not initialized")
	}
	id = strings.TrimSpace(id)
	if id == "" {
		return 0, errors.New("rule id is required")
	}
	t.wmu.Lock()
	res, err := t.db.Exec(`DELETE FROM mitm_rules WHERE id=?`, id)
	t.wmu.Unlock()
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	_ = t.loadRules()
	return n, nil
}

// ClearRules removes every MITM rewrite rule.
func (t *Traffic) ClearRules() (int64, error) {
	if t == nil || t.db == nil {
		return 0, errors.New("traffic store is not initialized")
	}
	t.wmu.Lock()
	res, err := t.db.Exec(`DELETE FROM mitm_rules`)
	t.wmu.Unlock()
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	_ = t.loadRules()
	return n, nil
}

func (t *Traffic) bumpRuleHits(ids []string) {
	if len(ids) == 0 || t.db == nil {
		return
	}
	now := time.Now().Unix()
	idSet := make(map[string]bool, len(ids))
	for _, id := range ids {
		idSet[id] = true
	}
	t.rulesMu.RLock()
	for _, cr := range t.rules {
		if idSet[cr.rule.ID] {
			cr.hits.Add(1)
			cr.lastHit.Store(now)
		}
	}
	t.rulesMu.RUnlock()

	t.wmu.Lock()
	for id := range idSet {
		_, _ = t.db.Exec(`UPDATE mitm_rules SET hit_count = hit_count + 1, last_hit_ts = ? WHERE id = ?`, now, id)
	}
	t.wmu.Unlock()
}

func (t *Traffic) matchingRules(host, fullURL, method, clientIP string) []*compiledRule {
	if t == nil {
		return nil
	}
	t.rulesMu.RLock()
	defer t.rulesMu.RUnlock()
	if len(t.rules) == 0 {
		return nil
	}
	var out []*compiledRule
	for _, cr := range t.rules {
		if cr.matches(host, fullURL, method, clientIP) {
			out = append(out, cr)
		}
	}
	return out
}

func (t *Traffic) ensureFlowState(f *mproxy.Flow, clientIP, origURL string) *flowMutationState {
	if v, ok := t.flowAudit.Load(f.Id); ok {
		return v.(*flowMutationState)
	}
	st := &flowMutationState{clientIP: clientIP, origURL: origURL}
	if f != nil && f.ConnContext != nil && f.ConnContext.ClientConn != nil {
		st.connID = f.ConnContext.ClientConn.Id
	}
	actual, _ := t.flowAudit.LoadOrStore(f.Id, st)
	return actual.(*flowMutationState)
}

func (t *Traffic) dropFlowState(f *mproxy.Flow) {
	if t == nil || f == nil {
		return
	}
	t.flowAudit.Delete(f.Id)
}

func (t *Traffic) dropConnFlowStates(cc *mproxy.ClientConn) {
	if t == nil || cc == nil || cc.Id == uuid.Nil {
		return
	}
	t.flowAudit.Range(func(k, v any) bool {
		if st, ok := v.(*flowMutationState); ok && st.connID == cc.Id {
			t.flowAudit.Delete(k)
		}
		return true
	})
}

func (t *Traffic) applyRequestHeaders(f *mproxy.Flow) {
	if t == nil || f == nil || f.Request == nil || f.Request.URL == nil {
		return
	}
	// Never attach mutation state or rewrite headers on CONNECT tunnel handshakes.
	if strings.EqualFold(f.Request.Method, "CONNECT") {
		return
	}
	cip := clientIPOf(f)
	fullURL := f.Request.URL.String()
	matched := t.matchingRules(f.Request.URL.Hostname(), fullURL, f.Request.Method, cip)
	if len(matched) == 0 {
		return
	}
	origSnap := fmt.Sprintf("%s %s %s\n%s", f.Request.Method, f.Request.URL.RequestURI(), f.Request.Proto, requestHeaderLines(f.Request))

	var appliedIDs []string
	headerChanged := false
	for _, cr := range matched {
		r := cr.rule
		if r.ForceIdentityEncoding && (r.Direction == "response" || r.Direction == "both") {
			f.Request.Header.Set("Accept-Encoding", "identity")
			f.Request.Header.Set("grpc-accept-encoding", "identity")
		}
		if r.Direction != "request" && r.Direction != "both" {
			continue
		}
		ruleApplied := false
		for _, k := range r.RequestHeadersDelete {
			if k != "" && f.Request.Header.Get(k) != "" {
				f.Request.Header.Del(k)
				ruleApplied = true
			}
		}
		for k, v := range r.RequestHeadersSet {
			if k != "" {
				f.Request.Header.Set(k, v)
				ruleApplied = true
			}
		}
		if ruleApplied {
			headerChanged = true
			appliedIDs = append(appliedIDs, r.ID)
		}
	}
	// Only allocate flowAudit entry if headers actually changed (zero leaks on passive/streamed flows).
	if headerChanged {
		st := t.ensureFlowState(f, cip, fullURL)
		if !st.reqMutated {
			st.reqMutated = true
			st.origReqHead = origSnap
		}
		for _, id := range appliedIDs {
			st.addRule(id)
		}
		t.bumpRuleHits(appliedIDs)
	}
}

func (t *Traffic) applyRequestBody(f *mproxy.Flow) {
	if t == nil || f == nil || f.Request == nil || f.Request.URL == nil {
		return
	}
	if strings.EqualFold(f.Request.Method, "CONNECT") {
		return
	}
	cip := clientIPOf(f)
	origURL := f.Request.URL.String()
	matched := t.matchingRules(f.Request.URL.Hostname(), origURL, f.Request.Method, cip)
	if len(matched) == 0 {
		return
	}
	origHeadSnap := fmt.Sprintf("%s %s %s\n%s", f.Request.Method, f.Request.URL.RequestURI(), f.Request.Proto, requestHeaderLines(f.Request))
	origBodySnap := f.Request.Body

	var st *flowMutationState
	ensureState := func() *flowMutationState {
		if st == nil {
			st = t.ensureFlowState(f, cip, origURL)
		}
		if st.origURL == "" {
			st.origURL = origURL
		}
		if !st.reqMutated {
			st.reqMutated = true
			st.origReqHead = origHeadSnap
			st.origReqBody = append([]byte(nil), origBodySnap...)
		} else if st.origReqBody == nil && len(origBodySnap) > 0 {
			st.origReqBody = append([]byte(nil), origBodySnap...)
		}
		return st
	}

	ct := f.Request.Header.Get("Content-Type")
	var hitIDs []string
	for _, cr := range matched {
		r := cr.rule
		if r.Direction != "request" && r.Direction != "both" {
			continue
		}
		if len(r.Replacements) == 0 && len(r.PathMutations) == 0 {
			continue
		}
		mutatedThisRule := false
		// 1. Mutate URL query parameters only when RawQuery actually changes.
		if f.Request.URL.RawQuery != "" {
			beforeQ := f.Request.URL.RawQuery
			if qres, err := protocol.Mutate([]byte(f.Request.URL.String()), "", r.Replacements, r.PathMutations, 6); err == nil && qres.Changed {
				if parsed, perr := f.Request.URL.Parse(string(qres.MutatedBytes)); perr == nil && parsed.RawQuery != beforeQ {
					ensureState()
					f.Request.URL.RawQuery = parsed.RawQuery
					mutatedThisRule = true
				}
			}
		}
		// 2. Mutate request body if non-empty. Never mutate raw undecodable compressed bytes.
		if len(f.Request.Body) > 0 {
			workBody := f.Request.Body
			wasCompressed := false
			ce := strings.TrimSpace(f.Request.Header.Get("Content-Encoding"))
			if ce != "" && !strings.EqualFold(ce, "identity") {
				dec, err := decompressBodyBytes(f.Request.Body, ce)
				if err != nil {
					log.Printf("[traffic] 跳过请求体改写（无法解压 Content-Encoding=%q，rule=%s）: %v", ce, r.ID, err)
					continue
				}
				workBody = dec
				wasCompressed = true
			}
			if bres, err := protocol.Mutate(workBody, ct, r.Replacements, r.PathMutations, 6); err == nil && bres.Changed {
				ensureState()
				f.Request.Body = bres.MutatedBytes
				if wasCompressed {
					f.Request.Header.Del("Content-Encoding")
				}
				f.Request.Header.Del("Transfer-Encoding")
				f.Request.Header.Set("Content-Length", strconv.Itoa(len(f.Request.Body)))
				mutatedThisRule = true
			}
		}
		if mutatedThisRule {
			s := ensureState()
			s.addRule(r.ID)
			hitIDs = append(hitIDs, r.ID)
		}
	}
	if len(hitIDs) > 0 {
		t.bumpRuleHits(hitIDs)
	}
}

func (t *Traffic) applyResponse(f *mproxy.Flow) {
	if t == nil || f == nil || f.Request == nil || f.Request.URL == nil || f.Response == nil {
		return
	}
	cip := clientIPOf(f)
	matchURL := f.Request.URL.String()
	if v, ok := t.flowAudit.Load(f.Id); ok {
		if prev := v.(*flowMutationState); prev.origURL != "" {
			matchURL = prev.origURL
		}
	}
	matched := t.matchingRules(f.Request.URL.Hostname(), matchURL, f.Request.Method, cip)
	if len(matched) == 0 {
		return
	}
	origHeadSnap := fmt.Sprintf("HTTP %d\n%s", f.Response.StatusCode, headerLines(f.Response.Header))
	origBodySnap := f.Response.Body

	var st *flowMutationState
	ensureState := func() *flowMutationState {
		if st == nil {
			st = t.ensureFlowState(f, cip, matchURL)
		}
		if !st.respMutated {
			st.respMutated = true
			st.origRespHead = origHeadSnap
			// Store exact raw captured bytes matching origRespHead's Content-Encoding.
			st.origRespBody = append([]byte(nil), origBodySnap...)
		}
		return st
	}

	var hitIDs []string
	for _, cr := range matched {
		r := cr.rule
		if r.Direction != "response" && r.Direction != "both" {
			continue
		}
		mutatedThisRule := false
		for _, k := range r.ResponseHeadersDelete {
			if k != "" && f.Response.Header.Get(k) != "" {
				ensureState()
				f.Response.Header.Del(k)
				mutatedThisRule = true
			}
		}
		for k, v := range r.ResponseHeadersSet {
			if k != "" {
				ensureState()
				f.Response.Header.Set(k, v)
				mutatedThisRule = true
			}
		}
		if len(r.Replacements) > 0 || len(r.PathMutations) > 0 {
			if len(f.Response.Body) > 0 {
				workBody := f.Response.Body
				ce := strings.TrimSpace(f.Response.Header.Get("Content-Encoding"))
				if ce != "" && !strings.EqualFold(ce, "identity") {
					dec, decErr := decompressBodyBytes(f.Response.Body, ce)
					if decErr != nil {
						log.Printf("[traffic] 跳过响应体改写（无法解压 Content-Encoding=%q，rule=%s）: %v", ce, r.ID, decErr)
						continue
					}
					workBody = dec
				}
				ct := f.Response.Header.Get("Content-Type")
				if res, err := protocol.Mutate(workBody, ct, r.Replacements, r.PathMutations, 6); err == nil && res.Changed {
					ensureState()
					f.Response.Body = res.MutatedBytes
					f.Response.Header.Del("Content-Encoding")
					f.Response.Header.Del("Transfer-Encoding")
					f.Response.Header.Del("ETag")
					f.Response.Header.Del("Content-MD5")
					f.Response.Header.Del("Content-Range")
					f.Response.Header.Del("Digest")
					f.Response.Header.Set("Content-Length", strconv.Itoa(len(f.Response.Body)))
					mutatedThisRule = true
				}
			}
		}
		if mutatedThisRule {
			s := ensureState()
			s.addRule(r.ID)
			hitIDs = append(hitIDs, r.ID)
		}
	}
	if len(hitIDs) > 0 {
		t.bumpRuleHits(hitIDs)
	}
}

// decompressBodyBytes decodes gzip, x-gzip, deflate (zlib or raw), brotli (br),
// zstd, and comma-separated compound encodings. Returns a non-nil error if a
// non-identity encoding is unknown or corrupt so callers never corrupt compressed bytes.
func decompressBodyBytes(body []byte, contentEncoding string) ([]byte, error) {
	if len(body) == 0 {
		return body, nil
	}
	parts := strings.Split(contentEncoding, ",")
	cur := body
	for i := len(parts) - 1; i >= 0; i-- {
		enc := strings.ToLower(strings.TrimSpace(parts[i]))
		if enc == "" || enc == "identity" {
			continue
		}
		var next []byte
		var err error
		switch enc {
		case "gzip", "x-gzip":
			r, rerr := gzip.NewReader(bytes.NewReader(cur))
			if rerr != nil {
				return nil, rerr
			}
			next, err = readBounded(r, maxIndexBody)
			_ = r.Close()
		case "deflate":
			if zr, zerr := zlib.NewReader(bytes.NewReader(cur)); zerr == nil {
				next, err = readBounded(zr, maxIndexBody)
				_ = zr.Close()
			} else {
				fr := flate.NewReader(bytes.NewReader(cur))
				next, err = readBounded(fr, maxIndexBody)
				_ = fr.Close()
			}
		case "br":
			next, err = readBounded(brotli.NewReader(bytes.NewReader(cur)), maxIndexBody)
		case "zstd":
			zr, zerr := zstd.NewReader(bytes.NewReader(cur))
			if zerr != nil {
				return nil, zerr
			}
			next, err = readBounded(zr, maxIndexBody)
			zr.Close()
		default:
			return nil, fmt.Errorf("unsupported content-encoding %q", enc)
		}
		if err != nil {
			return nil, err
		}
		cur = next
	}
	return cur, nil
}

func readBounded(r io.Reader, limit int64) ([]byte, error) {
	out, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(out)) > limit {
		return nil, fmt.Errorf("decompressed payload exceeds %d bytes", limit)
	}
	return out, nil
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
