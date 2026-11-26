package traffic

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// ExportRules exports selected (or all enabled) MITM rewrite rules into a portable
// client proxy config format ("sgmodule", "stoverride", or "mitmdump"), along with
// any capability warnings (e.g. path_mutations or client_ip unsupported by mobile syntax).
func (t *Traffic) ExportRules(format string, ruleIDs []string) (content string, count int, warnings []string, err error) {
	var picked []RewriteRule
	var baseWarnings []string
	if len(ruleIDs) > 0 {
		want := make(map[string]bool, len(ruleIDs))
		for _, id := range ruleIDs {
			want[strings.TrimSpace(id)] = true
		}
		for _, r := range t.ListRules(false) {
			if want[r.ID] {
				if !r.Enabled {
					baseWarnings = append(baseWarnings, fmt.Sprintf("rule %s is disabled in ARTEX; skipped from export", r.ID))
					continue
				}
				picked = append(picked, r)
			}
		}
	} else {
		picked = t.ListRules(true)
	}
	if len(picked) == 0 {
		return "", 0, baseWarnings, errors.New("no matching enabled MITM rules to export")
	}
	for _, r := range picked {
		if _, cerr := compileRule(r); cerr != nil {
			return "", 0, nil, fmt.Errorf("rule %q invalid for export: %w", r.ID, cerr)
		}
	}

	switch strings.ToLower(strings.TrimSpace(format)) {
	case "sgmodule":
		content, warnings = renderSGModule(picked)
		return content, len(picked), append(baseWarnings, warnings...), nil
	case "stoverride":
		content, warnings = renderStashOverride(picked)
		return content, len(picked), append(baseWarnings, warnings...), nil
	case "mitmdump":
		content, warnings = renderMitmdumpScript(picked)
		return content, len(picked), append(baseWarnings, warnings...), nil
	default:
		return "", 0, nil, fmt.Errorf("unsupported export format %q (use sgmodule, stoverride, or mitmdump)", format)
	}
}

func uniqueRuleHosts(rules []RewriteRule) []string {
	seen := map[string]bool{}
	var out []string
	for _, r := range rules {
		h := strings.ToLower(strings.TrimSpace(r.Host))
		if h != "" && !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}
	sort.Strings(out)
	return out
}

func ruleURLPattern(r RewriteRule) string {
	if strings.TrimSpace(r.URLRegex) != "" {
		return r.URLRegex
	}
	if r.Host == "*" {
		return `^https?://.*$`
	}
	h := regexp.QuoteMeta(strings.TrimPrefix(r.Host, "*."))
	if strings.HasPrefix(r.Host, "*.") {
		return `^https?://(?:[^/]+\.)?` + h + `(?::\d+)?/.*$`
	}
	return `^https?://` + h + `(?::\d+)?/.*$`
}

func ruleNeedsScript(r RewriteRule) bool {
	if len(r.PathMutations) > 0 || r.Method != "" {
		return true
	}
	for _, rep := range r.Replacements {
		m := strings.ToLower(strings.TrimSpace(rep.Mode))
		if m == "" || m == "auto" || m == "protobuf" || m == "nested" {
			return true
		}
		// Shadowrocket [Body Rewrite] is whitespace-delimited; values containing spaces need script mode.
		if strings.ContainsAny(rep.From, " \t\r\n") || strings.ContainsAny(rep.To, " \t\r\n") {
			return true
		}
	}
	return false
}

func sanitizeSingleLine(s string) string {
	return strings.NewReplacer("\r", "", "\n", "").Replace(s)
}

func sortedMapKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func renderSGModule(rules []RewriteRule) (string, []string) {
	hosts := uniqueRuleHosts(rules)
	var warnings []string
	var scriptRules []RewriteRule
	var plainRules []RewriteRule
	for _, r := range rules {
		if r.ClientIP != "" {
			warnings = append(warnings, fmt.Sprintf("rule %s: client_ip=%s is not natively enforced by sgmodule", r.ID, r.ClientIP))
		}
		if len(r.PathMutations) > 0 {
			warnings = append(warnings, fmt.Sprintf("rule %s: path_mutations (%d) are not supported in sgmodule JS; use mitmdump format for full fidelity", r.ID, len(r.PathMutations)))
		}
		if len(r.Replacements) == 0 {
			continue
		}
		if ruleNeedsScript(r) || r.Direction == "request" || r.Direction == "both" {
			scriptRules = append(scriptRules, r)
		} else {
			plainRules = append(plainRules, r)
		}
	}

	var b strings.Builder
	b.WriteString("#!name=ARTEX Exported MITM Rewrite Module\n")
	fmt.Fprintf(&b, "#!desc=Exported %d rewrite rule(s) with QUIC fallback and identity encoding downgrade\n", len(rules))
	b.WriteString("#!system=ios\n")
	for _, w := range warnings {
		b.WriteString("# WARNING: " + sanitizeSingleLine(w) + "\n")
	}
	b.WriteByte('\n')

	b.WriteString("[Rule]\n")
	b.WriteString("AND,((PROTOCOL,UDP),(DEST-PORT,443)),REJECT-NO-DROP\n\n")

	b.WriteString("[Header Rewrite]\n")
	for _, r := range rules {
		pat := sanitizeSingleLine(ruleURLPattern(r))
		if r.ForceIdentityEncoding && (r.Direction == "response" || r.Direction == "both") {
			fmt.Fprintf(&b, "http-request %s header-replace Accept-Encoding identity\n", pat)
			fmt.Fprintf(&b, "http-request %s header-replace grpc-accept-encoding identity\n", pat)
		}
		for _, k := range sortedMapKeys(r.RequestHeadersSet) {
			fmt.Fprintf(&b, "http-request %s header-replace %s %s\n", pat, sanitizeSingleLine(k), sanitizeSingleLine(r.RequestHeadersSet[k]))
		}
		for _, k := range r.RequestHeadersDelete {
			fmt.Fprintf(&b, "http-request %s header-del %s\n", pat, sanitizeSingleLine(k))
		}
		for _, k := range sortedMapKeys(r.ResponseHeadersSet) {
			fmt.Fprintf(&b, "http-response %s header-replace %s %s\n", pat, sanitizeSingleLine(k), sanitizeSingleLine(r.ResponseHeadersSet[k]))
		}
		for _, k := range r.ResponseHeadersDelete {
			fmt.Fprintf(&b, "http-response %s header-del %s\n", pat, sanitizeSingleLine(k))
		}
	}
	b.WriteByte('\n')

	// Emit each rule in exactly ONE body mechanism (plainRules -> [Body Rewrite], scriptRules -> [Script]).
	if len(plainRules) > 0 {
		b.WriteString("[Body Rewrite]\n")
		for _, r := range plainRules {
			pat := sanitizeSingleLine(ruleURLPattern(r))
			for _, rep := range r.Replacements {
				from := sanitizeSingleLine(rep.From)
				if strings.EqualFold(rep.Mode, "literal") {
					from = regexp.QuoteMeta(from)
				}
				fmt.Fprintf(&b, "http-response %s %s %s\n", pat, from, sanitizeSingleLine(rep.To))
			}
		}
		b.WriteByte('\n')
	}

	if len(scriptRules) > 0 {
		b.WriteString("[Script]\n")
		for i, r := range scriptRules {
			pat := sanitizeSingleLine(ruleURLPattern(r))
			if r.Direction == "response" || r.Direction == "both" {
				fmt.Fprintf(&b, "ARTEX_Resp_%d = type=http-response,requires-body=1,binary-body-mode=1,max-size=1048576,pattern=%s,script-path=Scripts/artex-mitm-rewrite.js\n", i+1, pat)
			}
			if r.Direction == "request" || r.Direction == "both" {
				fmt.Fprintf(&b, "ARTEX_Req_%d = type=http-request,requires-body=1,binary-body-mode=1,max-size=1048576,pattern=%s,script-path=Scripts/artex-mitm-rewrite.js\n", i+1, pat)
			}
		}
		b.WriteByte('\n')
	}

	b.WriteString("[MITM]\n")
	b.WriteString("enable = true\n")
	if len(hosts) > 0 {
		b.WriteString("hostname = %APPEND% " + sanitizeSingleLine(strings.Join(hosts, ", ")) + "\n")
	}

	if len(scriptRules) > 0 {
		b.WriteString("\n# Companion JS (save as Scripts/artex-mitm-rewrite.js):\n")
		for _, line := range strings.Split(renderClientRewriteJS(scriptRules), "\n") {
			b.WriteString("# " + line + "\n")
		}
	}
	return b.String(), warnings
}

func renderStashOverride(rules []RewriteRule) (string, []string) {
	hosts := uniqueRuleHosts(rules)
	var warnings []string
	for _, r := range rules {
		if r.ClientIP != "" {
			warnings = append(warnings, fmt.Sprintf("rule %s: client_ip=%s is not natively enforced by stoverride", r.ID, r.ClientIP))
		}
		if len(r.PathMutations) > 0 {
			warnings = append(warnings, fmt.Sprintf("rule %s: path_mutations (%d) are not supported in stoverride JS; use mitmdump format for full fidelity", r.ID, len(r.PathMutations)))
		}
	}

	var b strings.Builder
	b.WriteString("name: \"ARTEX Exported MITM Override\"\n")
	fmt.Fprintf(&b, "desc: %s\n", strconv.Quote(fmt.Sprintf("Exported %d rewrite rule(s) with QUIC fallback and inline Protobuf/text mutator", len(rules))))
	b.WriteString("category: \"ARTEX\"\n")
	for _, w := range warnings {
		b.WriteString("# WARNING: " + sanitizeSingleLine(w) + "\n")
	}
	b.WriteByte('\n')

	b.WriteString("rules:\n")
	for _, h := range hosts {
		if h == "*" {
			b.WriteString("  - \"AND,((NETWORK,UDP),(DST-PORT,443)),REJECT\"\n")
			continue
		}
		bare := strings.TrimPrefix(h, "*.")
		if strings.HasPrefix(h, "*.") {
			fmt.Fprintf(&b, "  - %s\n", strconv.Quote("AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,"+bare+")),REJECT"))
		} else {
			fmt.Fprintf(&b, "  - %s\n", strconv.Quote("AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN,"+bare+")),REJECT"))
		}
	}
	b.WriteString("\nhttp:\n  mitm:\n")
	for _, h := range hosts {
		fmt.Fprintf(&b, "    - %s\n", strconv.Quote(h))
	}
	b.WriteString("  header-rewrite:\n")
	for _, r := range rules {
		pat := sanitizeSingleLine(ruleURLPattern(r))
		if r.ForceIdentityEncoding && (r.Direction == "response" || r.Direction == "both") {
			fmt.Fprintf(&b, "    - %s\n", strconv.Quote(pat+" request-replace Accept-Encoding identity"))
			fmt.Fprintf(&b, "    - %s\n", strconv.Quote(pat+" request-replace grpc-accept-encoding identity"))
		}
		for _, k := range sortedMapKeys(r.RequestHeadersSet) {
			fmt.Fprintf(&b, "    - %s\n", strconv.Quote(pat+" request-replace "+k+" "+r.RequestHeadersSet[k]))
		}
		for _, k := range r.RequestHeadersDelete {
			fmt.Fprintf(&b, "    - %s\n", strconv.Quote(pat+" request-del "+k))
		}
		for _, k := range sortedMapKeys(r.ResponseHeadersSet) {
			fmt.Fprintf(&b, "    - %s\n", strconv.Quote(pat+" response-replace "+k+" "+r.ResponseHeadersSet[k]))
		}
		for _, k := range r.ResponseHeadersDelete {
			fmt.Fprintf(&b, "    - %s\n", strconv.Quote(pat+" response-del "+k))
		}
	}
	b.WriteString("  script:\n")
	for _, r := range rules {
		if len(r.Replacements) == 0 {
			continue
		}
		pat := sanitizeSingleLine(ruleURLPattern(r))
		if r.Direction == "response" || r.Direction == "both" {
			fmt.Fprintf(&b, "    - match: %s\n      name: \"artex_mitm_rewrite\"\n      type: \"response\"\n      require-body: true\n      binary-mode: true\n      max-size: 1048576\n      timeout: 15\n", strconv.Quote(pat))
		}
		if r.Direction == "request" || r.Direction == "both" {
			fmt.Fprintf(&b, "    - match: %s\n      name: \"artex_mitm_rewrite\"\n      type: \"request\"\n      require-body: true\n      binary-mode: true\n      max-size: 1048576\n      timeout: 15\n", strconv.Quote(pat))
		}
	}
	b.WriteString("\nscript-providers:\n  artex_mitm_rewrite:\n    interval: 86400\n    payload: |\n")
	for _, line := range strings.Split(renderClientRewriteJS(rules), "\n") {
		b.WriteString("      " + line + "\n")
	}
	return b.String(), warnings
}

func renderClientRewriteJS(rules []RewriteRule) string {
	type jsPair struct {
		From string `json:"from"`
		To   string `json:"to"`
		Mode string `json:"mode"`
	}
	type jsRule struct {
		Host         string   `json:"host"`
		Method       string   `json:"method"`
		URLRegex     string   `json:"url_regex"`
		Direction    string   `json:"direction"`
		Replacements []jsPair `json:"replacements"`
	}
	var out []jsRule
	for _, r := range rules {
		var ps []jsPair
		for _, rep := range r.Replacements {
			ps = append(ps, jsPair{From: rep.From, To: rep.To, Mode: strings.ToLower(rep.Mode)})
		}
		out = append(out, jsRule{
			Host:         r.Host,
			Method:       r.Method,
			URLRegex:     r.URLRegex,
			Direction:    r.Direction,
			Replacements: ps,
		})
	}
	rulesJSON, _ := json.Marshal(out)
	return fmt.Sprintf(`(function () {
  const RULES = %s;
  const toBytes = (s) => Uint8Array.from(Array.from(unescape(encodeURIComponent(s)), (c) => c.charCodeAt(0)));
  const encVarint = (v) => { const o = []; while (true) { const b = v & 0x7f; v >>>= 7; if (v) o.push(b | 0x80); else { o.push(b); return new Uint8Array(o); } } };
  const eqBytes = (b, o, l, p) => { if (l !== p.length) return false; for (let i = 0; i < l; i++) if (b[o + i] !== p[i]) return false; return true; };
  const hasBytes = (b, o, l, p) => { if (l < p.length) return false; for (let i = o; i <= o + l - p.length; i++) { let ok = true; for (let j = 0; j < p.length; j++) if (b[i + j] !== p[j]) { ok = false; break; } if (ok) return true; } return false; };
  function matchHost(pat, url) {
    const m = /^https?:\/\/([^\/:?#]+)/i.exec(url || "");
    const h = ((m && m[1]) || "").toLowerCase().replace(/\.$/, "");
    const p = (pat || "").toLowerCase().replace(/\.$/, "");
    if (!p || !h) return false;
    if (p === "*") return true;
    if (p.startsWith("*.")) { const base = p.slice(2); return h === base || h.endsWith("." + base); }
    return h === p;
  }
  function compileRe(pat, global) {
    let flags = global ? "g" : "";
    let body = pat;
    const inline = /^\(\?([ims]+)\)/.exec(body);
    if (inline) {
      if (inline[1].includes("i")) flags += "i";
      if (inline[1].includes("m")) flags += "m";
      if (inline[1].includes("s")) flags += "s";
      body = body.slice(inline[0].length);
    }
    try { return new RegExp(body, flags); } catch (_) { return null; }
  }
  function rwPb(b, s, e, sb, db, d) {
    if (d <= 0 || !hasBytes(b, s, e - s, sb)) return null;
    const chunks = []; let p = s, hits = 0;
    while (p < e) {
      const ts = p; let tg = 0, sh = 0;
      while (p < e) { const c = b[p++]; tg |= (c & 0x7f) << sh; if (!(c & 0x80)) break; sh += 7; if (sh > 35) return null; }
      const fn = tg >>> 3, wt = tg & 7;
      if (fn <= 0) return null;
      chunks.push(b.subarray(ts, p));
      if (wt === 0) { const vs = p; while (p < e && (b[p++] & 0x80)) {} chunks.push(b.subarray(vs, p)); }
      else if (wt === 1) { if (p + 8 > e) return null; chunks.push(b.subarray(p, p + 8)); p += 8; }
      else if (wt === 5) { if (p + 4 > e) return null; chunks.push(b.subarray(p, p + 4)); p += 4; }
      else if (wt === 2) {
        let ln = 0, ls = 0;
        while (p < e) { const c = b[p++]; ln |= (c & 0x7f) << ls; if (!(c & 0x80)) break; ls += 7; if (ls > 28) return null; }
        if (ln < 0 || p + ln > e) return null;
        const ss = p; p += ln; let rep = null;
        if (eqBytes(b, ss, ln, sb)) { rep = db; hits++; }
        else if (d > 1 && hasBytes(b, ss, ln, sb)) { const n = rwPb(b, ss, ss + ln, sb, db, d - 1); if (n) { rep = n.bytes; hits += n.hits; } }
        const pl = rep || b.subarray(ss, ss + ln);
        chunks.push(encVarint(pl.length), pl);
      } else return null;
    }
    if (p !== e || !hits) return null;
    const out = new Uint8Array(chunks.reduce((a, c) => a + c.length, 0));
    let off = 0; for (const c of chunks) { out.set(c, off); off += c.length; }
    return { bytes: out, hits };
  }
  function rwGrpc(buf, sb, db) {
    if (buf.length < 5 || buf[0] > 1) return null;
    let p = 0, hits = 0; const out = [];
    while (p + 5 <= buf.length) {
      const fl = buf[p]; const ln = ((buf[p+1]<<24)|(buf[p+2]<<16)|(buf[p+3]<<8)|buf[p+4]) >>> 0;
      if (p + 5 + ln > buf.length) return null;
      const body = buf.subarray(p + 5, p + 5 + ln);
      const r = fl === 0 ? rwPb(body, 0, body.length, sb, db, 6) : null;
      const nb = r ? r.bytes : body; if (r) hits += r.hits;
      const hdr = new Uint8Array([fl, (nb.length>>>24)&255, (nb.length>>>16)&255, (nb.length>>>8)&255, nb.length&255]);
      out.push(hdr, nb); p += 5 + ln;
    }
    if (p !== buf.length || !hits) return null;
    const res = new Uint8Array(out.reduce((a, c) => a + c.length, 0));
    let off = 0; for (const c of out) { res.set(c, off); off += c.length; }
    return res;
  }
  try {
    const url = ($request && $request.url) || "";
    const method = (($request && $request.method) || "").toUpperCase();
    const isResp = typeof $response !== "undefined" && $response !== null;
    let body = isResp ? $response.body : ($request && $request.body);
    if (!body) { $done({}); return; }
    const isBin = body instanceof Uint8Array;
    let cur = isBin ? body : String(body);
    let changed = false;
    for (const rule of RULES) {
      if (rule.direction !== "both" && rule.direction !== (isResp ? "response" : "request")) continue;
      if (!matchHost(rule.host, url)) continue;
      if (rule.method && rule.method.toUpperCase() !== method) continue;
      if (rule.url_regex) { const ur = compileRe(rule.url_regex, false); if (!ur || !ur.test(url)) continue; }
      for (const rep of (rule.replacements || [])) {
        if (isBin) {
          const sb = toBytes(rep.from), db = toBytes(rep.to);
          const g = rwGrpc(cur, sb, db);
          if (g) { cur = g; changed = true; continue; }
          const p = rwPb(cur, 0, cur.length, sb, db, 6);
          if (p) { cur = p.bytes; changed = true; }
        } else {
          let next = cur;
          if (rep.mode === "regex") {
            const re = compileRe(rep.from, true);
            if (re) next = cur.replace(re, rep.to);
          } else {
            next = cur.split(rep.from).join(rep.to);
          }
          if (next !== cur) { cur = next; changed = true; }
        }
      }
    }
    $done(changed ? { body: cur } : {});
  } catch (_) {
    $done({});
  }
})();`, string(rulesJSON))
}

func renderMitmdumpScript(rules []RewriteRule) (string, []string) {
	var warnings []string
	for _, r := range rules {
		for _, rep := range r.Replacements {
			if strings.EqualFold(rep.Mode, "nested") {
				warnings = append(warnings, fmt.Sprintf("rule %s: nested URL/Base64/JSON-in-string replacement mode is approximated as flat/JSON replacement in mitmdump export", r.ID))
				break
			}
		}
		for _, pm := range r.PathMutations {
			if strings.HasPrefix(pm.Path, "query.") || strings.HasPrefix(pm.Path, "form.") || strings.HasPrefix(pm.Path, "form[") || strings.Contains(pm.Path, ".b64") {
				warnings = append(warnings, fmt.Sprintf("rule %s: path_mutation %q (query/form/b64) is not rewritten by mitmdump export; use ARTEX live proxy for full nested parity", r.ID, pm.Path))
			}
		}
	}
	rulesJSON, _ := json.MarshalIndent(rules, "", "  ")
	script := fmt.Sprintf(`"""ARTEX Exported mitmproxy (mitmdump -s) Rewrite Addon."""
import ipaddress
import json
import re
import struct
from mitmproxy import http

RULES = json.loads(%q)


def _norm_ip(raw: str) -> str:
    if not raw:
        return ""
    try:
        addr = ipaddress.ip_address(raw.strip("[]"))
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
            return str(addr.ipv4_mapped)
        return str(addr)
    except ValueError:
        return raw.strip("[]")


def _match_host(pattern: str, host: str) -> bool:
    p = (pattern or "").strip().lower().rstrip(".")
    h = (host or "").strip().lower().rstrip(".")
    if p == "*":
        return True
    if p.startswith("*."):
        base = p[2:]
        return h == base or h.endswith("." + base)
    return h == p


def _expand_go_template(tmpl: str, match: re.Match) -> str:
    out = []
    i = 0
    n = len(tmpl)
    while i < n:
        if tmpl[i] != "$":
            out.append(tmpl[i])
            i += 1
            continue
        if i + 1 >= n:
            out.append("$")
            break
        nxt = tmpl[i + 1]
        if nxt == "$":
            out.append("$")
            i += 2
            continue
        if nxt == "{":
            end = tmpl.find("}", i + 2)
            if end != -1:
                key = tmpl[i + 2:end]
                val = _lookup_group(match, key)
                out.append(val)
                i = end + 1
                continue
        j = i + 1
        while j < n and (tmpl[j].isalnum() or tmpl[j] == "_"):
            j += 1
        if j > i + 1:
            key = tmpl[i + 1:j]
            out.append(_lookup_group(match, key))
            i = j
        else:
            out.append("$")
            i += 1
    return "".join(out)


def _lookup_group(match: re.Match, key: str) -> str:
    if key.isdigit():
        idx = int(key)
        if idx <= (match.re.groups or 0):
            return match.group(idx) or ""
        return ""
    if key in match.re.groupindex:
        return match.group(key) or ""
    return ""


def _require_int(val):
    if isinstance(val, bool):
        raise ValueError("boolean is not a valid protobuf integer")
    if isinstance(val, int):
        return val
    if isinstance(val, float):
        if val.is_integer():
            return int(val)
        raise ValueError(f"non-integral float {val}")
    if isinstance(val, str):
        return int(val.strip(), 10)
    raise ValueError(f"unsupported integer value {val!r}")


def _enc_varint(val: int) -> bytes:
    if val < 0:
        val &= (1 << 64) - 1
    out = bytearray()
    while True:
        b = val & 0x7F
        val >>= 7
        if val:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _dec_varint(buf: bytes, pos: int, end: int):
    val = 0
    shift = 0
    while pos < end:
        c = buf[pos]
        pos += 1
        val |= (c & 0x7F) << shift
        if not (c & 0x80):
            return val, pos
        shift += 7
        if shift > 63:
            return None, -1
    return None, -1


def _is_printable_utf8(data: bytes) -> bool:
    try:
        s = data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return all(ch.isprintable() or ch in "\r\n\t" for ch in s)


def _rw_pb(buf: bytes, start: int, end: int, prefix: str, src: bytes, dst: bytes, path_map: dict, depth: int):
    if depth <= 0:
        return None
    fields = []
    counts = {}
    pos = start
    while pos < end:
        ts = pos
        tag, pos = _dec_varint(buf, pos, end)
        if tag is None or (tag >> 3) == 0:
            return None
        fn, wt = tag >> 3, tag & 7
        if wt == 0:
            vs = pos
            _, pos = _dec_varint(buf, pos, end)
            if pos < 0:
                return None
            fields.append((fn, wt, buf[ts:pos], buf[vs:pos]))
        elif wt == 1:
            if pos + 8 > end:
                return None
            fields.append((fn, wt, buf[ts:pos + 8], buf[pos:pos + 8]))
            pos += 8
        elif wt == 5:
            if pos + 4 > end:
                return None
            fields.append((fn, wt, buf[ts:pos + 4], buf[pos:pos + 4]))
            pos += 4
        elif wt == 2:
            ln, pos = _dec_varint(buf, pos, end)
            if ln is None or pos + ln > end:
                return None
            fields.append((fn, wt, buf[ts:pos + ln], buf[pos:pos + ln]))
            pos += ln
        else:
            return None
        counts[fn] = counts.get(fn, 0) + 1
    if pos != end:
        return None

    chunks = []
    seen = {}
    hits = 0
    for fn, wt, raw, payload in fields:
        fp = f"{prefix}.{fn}" if prefix else str(fn)
        if counts[fn] > 1:
            idx = seen.get(fn, 0)
            seen[fn] = idx + 1
            fp = f"{fp}[{idx}]"
        bare = fp[3:] if fp.startswith("pb.") else ""
        target_key = fp if fp in path_map else (bare if bare and bare in path_map else None)
        if target_key is not None:
            val = path_map[target_key]
            tag_b = _enc_varint((fn << 3) | wt)
            if wt == 0:
                chunks.append(tag_b + _enc_varint(_require_int(val)))
                hits += 1
                continue
            if wt == 1:
                chunks.append(tag_b + struct.pack("<Q", _require_int(val) & ((1 << 64) - 1)))
                hits += 1
                continue
            if wt == 5:
                chunks.append(tag_b + struct.pack("<I", _require_int(val) & ((1 << 32) - 1)))
                hits += 1
                continue
            if wt == 2:
                pb_val = val.encode("utf-8") if isinstance(val, str) else json.dumps(val).encode("utf-8")
                chunks.append(tag_b + _enc_varint(len(pb_val)) + pb_val)
                hits += 1
                continue
        if wt == 2:
            rep = None
            if src and payload == src:
                rep = dst
                hits += 1
            elif depth > 1 and ((src and src in payload) or any(k.startswith(fp + ".") for k in path_map)):
                child = _rw_pb(payload, 0, len(payload), fp, src, dst, path_map, depth - 1)
                if child is not None:
                    rep, ch = child
                    hits += ch
            if rep is not None:
                chunks.append(_enc_varint((fn << 3) | 2) + _enc_varint(len(rep)) + rep)
                continue
        chunks.append(raw)
    if hits == 0:
        return None
    return b"".join(chunks), hits


def _rw_grpc(data: bytes, src: bytes, dst: bytes, path_map: dict):
    if len(data) < 5 or data[0] > 1:
        return None
    pos = 0
    hits = 0
    out = []
    frame_idx = 0
    while pos + 5 <= len(data):
        flag = data[pos]
        ln = struct.unpack(">I", data[pos + 1:pos + 5])[0]
        if pos + 5 + ln > len(data):
            return None
        body = data[pos + 5:pos + 5 + ln]
        res = _rw_pb(body, 0, len(body), f"grpc[{frame_idx}].pb", src, dst, path_map, 6) if flag == 0 else None
        if res is not None:
            nb, ch = res
            hits += ch
        else:
            nb = body
        out.append(struct.pack(">BI", flag, len(nb)) + nb)
        pos += 5 + ln
        frame_idx += 1
    if pos != len(data) or hits == 0:
        return None
    return b"".join(out)


def _apply_str_reps(s: str, reps: list) -> str:
    cur = s
    for rep in reps or []:
        mode = (rep.get("mode") or "auto").lower()
        if mode == "regex":
            cur = re.sub(rep["from"], lambda m: _expand_go_template(rep["to"], m), cur)
        else:
            cur = cur.replace(rep["from"], rep["to"])
    return cur


def _apply_json_node(node, path: str, path_map: dict, reps: list):
    bare = path[5:] if path.startswith("json.") else ""
    if path in path_map:
        return path_map[path], 1
    if bare and bare in path_map:
        return path_map[bare], 1
    hits = 0
    if isinstance(node, str):
        ns = _apply_str_reps(node, reps)
        if ns != node:
            return ns, 1
        return node, 0
    if isinstance(node, dict):
        for k, v in list(node.items()):
            cp = f'{path}["{k}"]' if any(ch in k for ch in '.[]"\\') else f"{path}.{k}"
            nv, ch = _apply_json_node(v, cp, path_map, reps)
            if ch:
                node[k] = nv
                hits += ch
    elif isinstance(node, list):
        for i, v in enumerate(node):
            nv, ch = _apply_json_node(v, f"{path}[{i}]", path_map, reps)
            if ch:
                node[i] = nv
                hits += ch
    return node, hits


def _apply_mutations(raw: bytes, content_type: str, reps: list, path_mutations: list) -> bytes:
    cur = raw
    ct = (content_type or "").lower()
    path_map = {pm["path"]: pm["value"] for pm in (path_mutations or []) if pm.get("path")}
    is_bin_proto = ("grpc" in ct or "protobuf" in ct or not _is_printable_utf8(cur))

    # Structured JSON path + string leaf mutation preserves JSON escaping (backslashes, quotes).
    if not is_bin_proto and ("json" in ct or cur.lstrip().startswith((b"{", b"["))):
        try:
            doc = json.loads(cur.decode("utf-8"))
            ndoc, ch = _apply_json_node(doc, "json", path_map, reps)
            if ch:
                return json.dumps(ndoc, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            return cur
        except Exception:
            pass

    if path_map and is_bin_proto:
        g = _rw_grpc(cur, b"", b"", path_map)
        if g is not None:
            cur = g
        else:
            p = _rw_pb(cur, 0, len(cur), "pb", b"", b"", path_map, 6)
            if p is not None:
                cur = p[0]

    for rep in reps or []:
        src = rep["from"].encode("utf-8")
        dst = rep["to"].encode("utf-8")
        mode = (rep.get("mode") or "auto").lower()
        if mode == "regex":
            try:
                text = cur.decode("utf-8")
                cur = re.sub(rep["from"], lambda m: _expand_go_template(rep["to"], m), text).encode("utf-8")
            except Exception:
                cur = re.sub(src, lambda m: dst, cur)
            continue
        if mode == "protobuf" or (mode == "auto" and is_bin_proto):
            g = _rw_grpc(cur, src, dst, {})
            if g is not None:
                cur = g
                continue
            p = _rw_pb(cur, 0, len(cur), "pb", src, dst, {}, 6)
            if p is not None:
                cur = p[0]
                continue
        cur = cur.replace(src, dst)
    return cur


class ArtexRewriteAddon:
    def _matched(self, flow: http.HTTPFlow):
        out = []
        url = flow.request.pretty_url
        host = flow.request.pretty_host
        method = flow.request.method.upper()
        peer_ip = _norm_ip(flow.client_conn.peername[0]) if flow.client_conn and flow.client_conn.peername else ""
        for r in RULES:
            if not r.get("enabled", True):
                continue
            if not _match_host(r.get("host", ""), host):
                continue
            if r.get("method") and r["method"].upper() != method:
                continue
            if r.get("client_ip") and _norm_ip(r["client_ip"]) != peer_ip:
                continue
            if r.get("url_regex") and not re.search(r["url_regex"], url):
                continue
            out.append(r)
        return out

    def requestheaders(self, flow: http.HTTPFlow):
        for r in self._matched(flow):
            direction = r.get("direction", "response")
            if r.get("force_identity_encoding", True) and direction in ("response", "both"):
                flow.request.headers["Accept-Encoding"] = "identity"
                flow.request.headers["grpc-accept-encoding"] = "identity"
            if direction in ("request", "both"):
                for k in r.get("request_headers_delete") or []:
                    flow.request.headers.pop(k, None)
                for k, v in (r.get("request_headers_set") or {}).items():
                    flow.request.headers[k] = v

    def request(self, flow: http.HTTPFlow):
        for r in self._matched(flow):
            if r.get("direction", "response") not in ("request", "both"):
                continue
            reps = r.get("replacements") or []
            pms = r.get("path_mutations") or []
            if (reps or pms) and flow.request.raw_content:
                flow.request.content = _apply_mutations(
                    flow.request.content, flow.request.headers.get("Content-Type", ""), reps, pms
                )

    def response(self, flow: http.HTTPFlow):
        if flow.response is None:
            return
        for r in self._matched(flow):
            if r.get("direction", "response") not in ("response", "both"):
                continue
            for k in r.get("response_headers_delete") or []:
                flow.response.headers.pop(k, None)
            for k, v in (r.get("response_headers_set") or {}).items():
                flow.response.headers[k] = v
            reps = r.get("replacements") or []
            pms = r.get("path_mutations") or []
            if (reps or pms) and flow.response.raw_content:
                flow.response.content = _apply_mutations(
                    flow.response.content, flow.response.headers.get("Content-Type", ""), reps, pms
                )


addons = [ArtexRewriteAddon()]
`, string(rulesJSON))
	return script, warnings
}
