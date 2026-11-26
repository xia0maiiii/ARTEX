package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/protocol"
	"github.com/Autumn-27/artex/traffic"
)

func TestProtocolDecodeRoute(t *testing.T) {
	s := &Server{jwtKey: []byte("test-signing-key")}
	handler := s.Handler()
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		auth   bool
		method string
		body   string
		want   int
	}{
		{false, "POST", "{}", http.StatusUnauthorized},
		{true, "GET", "", http.StatusMethodNotAllowed},
		{true, "POST", "{}", http.StatusBadRequest},
		{true, "POST", `{"data":"0801","input_encoding":"hex","content_type":"application/x-protobuf"}`, http.StatusOK},
	} {
		r := httptest.NewRequest(tt.method, "/api/protocol/decode", strings.NewReader(tt.body))
		if tt.auth {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != tt.want {
			t.Fatalf("%s %t: code %d body %s", tt.method, tt.auth, w.Code, w.Body.String())
		}
		if w.Code == http.StatusOK {
			var view protocol.View
			if err := json.Unmarshal(w.Body.Bytes(), &view); err != nil || len(view.Varints) != 1 || view.Varints[0].Value != 1 {
				t.Fatal(view, err)
			}
		}
	}
}

func TestProtocolMutateAndTrafficRulesRoutes(t *testing.T) {
	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatalf("open traffic: %v", err)
	}
	defer tr.Close()

	s := &Server{
		jwtKey: []byte("test-signing-key"),
		m:      &Manager{traffic: tr},
	}
	handler := s.Handler()
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	authReq := func(method, path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}

	// 1. POST /api/protocol/mutate
	wMut := authReq("POST", "/api/protocol/mutate", `{"data":"0a07736b752e6f6c64","input_encoding":"hex","content_type":"application/x-protobuf","replacements":[{"from":"sku.old","to":"sku.promo.trial","mode":"protobuf"}]}`)
	if wMut.Code != http.StatusOK {
		t.Fatalf("mutate route failed: %d %s", wMut.Code, wMut.Body.String())
	}
	var mutRes protocol.MutateResult
	if err := json.Unmarshal(wMut.Body.Bytes(), &mutRes); err != nil || !mutRes.Changed || mutRes.OutputEncoding != "hex" {
		t.Fatalf("unexpected mutate response: %+v err=%v", mutRes, err)
	}

	// 2. POST /api/traffic/rules (create) -> GET -> Export -> DELETE
	wCreate := authReq("POST", "/api/traffic/rules", `{"name":"Test rule","host":"api.example.test","direction":"response","replacements":[{"from":"tier.a","to":"tier.b","mode":"auto"}]}`)
	if wCreate.Code != http.StatusOK {
		t.Fatalf("create rule failed: %d %s", wCreate.Code, wCreate.Body.String())
	}
	var created struct {
		Rule   traffic.RewriteRule `json:"rule"`
		Status string              `json:"status"`
	}
	if err := json.Unmarshal(wCreate.Body.Bytes(), &created); err != nil || created.Rule.ID == "" || created.Status != "created" {
		t.Fatalf("unexpected created rule: %+v err=%v", created, err)
	}

	wList := authReq("GET", "/api/traffic/rules", "")
	if wList.Code != http.StatusOK || !strings.Contains(wList.Body.String(), created.Rule.ID) {
		t.Fatalf("list rules failed: %d %s", wList.Code, wList.Body.String())
	}

	wExp := authReq("POST", "/api/traffic/rules/export", `{"format":"sgmodule"}`)
	if wExp.Code != http.StatusOK || !strings.Contains(wExp.Body.String(), "api.example.test") {
		t.Fatalf("export rules failed: %d %s", wExp.Code, wExp.Body.String())
	}

	wInfo := authReq("GET", "/api/traffic/proxy-info", "")
	if wInfo.Code != http.StatusOK || !strings.Contains(wInfo.Body.String(), "ca_portal_url") {
		t.Fatalf("proxy-info failed: %d %s", wInfo.Code, wInfo.Body.String())
	}

	wDel := authReq("DELETE", "/api/traffic/rules/"+created.Rule.ID, "")
	if wDel.Code != http.StatusOK || !strings.Contains(wDel.Body.String(), `"deleted":1`) {
		t.Fatalf("delete rule failed: %d %s", wDel.Code, wDel.Body.String())
	}
}

func TestSeedProtocolMitmToolsFreshAndUpgradedDB(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v) — skipping", err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = pg.Close() })

	// Snapshot existing rows and settings flags so cleanup restores exact DB state.
	trackedTools := []string{
		"traffic_search", "traffic_get", "traffic_blob",
		"traffic_decode", "mitm_rule_upsert", "mitm_rule_list", "mitm_rule_delete", "mitm_rule_export",
		"protocol_decode", "protocol_mutate",
	}
	savedTools := map[string]*db.Tool{}
	for _, k := range trackedTools {
		if row, _ := pg.GetTool(k); row != nil {
			savedTools[k] = row
		}
	}
	trackedFlags := []string{
		"finding_workflow_tools_v2_reporter",
		"finding_workflow_tools_v3_host_search_description",
		"protocol_mitm_tools_seed_v2",
	}
	savedFlags := map[string]string{}
	for _, f := range trackedFlags {
		if v, ok, _ := pg.GetSetting(f); ok {
			savedFlags[f] = v
		}
	}
	t.Cleanup(func() {
		for k, row := range savedTools {
			agentsRaw, _ := json.Marshal(row.Agents)
			_ = pg.UpdateTool(k, row.Description, row.Schema, agentsRaw, row.Enabled)
		}
		for _, f := range trackedFlags {
			if v, ok := savedFlags[f]; ok {
				_ = pg.SetSetting(f, v)
			} else {
				_, _ = pg.Exec(`DELETE FROM settings WHERE key=$1`, f)
			}
		}
	})

	// --- Scenario 1: Fresh database startup order (wireTools -> seedOrchestrationTools) ---
	for _, k := range trackedTools {
		_, _ = pg.Exec(`DELETE FROM tools WHERE key=$1`, k)
	}
	for _, f := range trackedFlags {
		_, _ = pg.Exec(`DELETE FROM settings WHERE key=$1`, f)
	}

	wireTools(pg, nil)
	s := &Server{m: &Manager{pg: pg}}
	s.seedFindingWorkflowTools()
	s.seedProtocolMitmTools()

	for _, k := range []string{"traffic_search", "traffic_get", "traffic_blob"} {
		row, err := pg.GetTool(k)
		if err != nil || row == nil {
			t.Fatalf("fresh DB missing %s: err=%v", k, err)
		}
		for _, ag := range []string{"worker", "reporter", "pentest", "auto"} {
			if !contains(row.Agents, ag) {
				t.Fatalf("fresh DB %s missing expected agent %q; got %v", k, ag, row.Agents)
			}
		}
	}
	for _, k := range []string{"traffic_decode", "mitm_rule_upsert", "mitm_rule_list", "mitm_rule_delete", "mitm_rule_export"} {
		row, err := pg.GetTool(k)
		if err != nil || row == nil {
			t.Fatalf("fresh DB missing MITM tool %s: err=%v", k, err)
		}
		for _, ag := range []string{"worker", "pentest", "auto"} {
			if !contains(row.Agents, ag) {
				t.Fatalf("fresh DB %s missing expected agent %q; got %v", k, ag, row.Agents)
			}
		}
	}
	for _, k := range []string{"protocol_decode", "protocol_mutate"} {
		row, err := pg.GetTool(k)
		if err != nil || row == nil {
			t.Fatalf("fresh DB missing protocol tool %s: err=%v", k, err)
		}
		for _, ag := range []string{"worker", "pentest", "auto"} {
			if !contains(row.Agents, ag) {
				t.Fatalf("fresh DB %s missing expected agent %q; got %v", k, ag, row.Agents)
			}
		}
		if contains(row.Agents, "planner") {
			t.Fatalf("fresh DB %s should not bind planner by default; got %v", k, row.Agents)
		}
	}
	tsRow, _ := pg.GetTool("traffic_search")
	if !strings.Contains(string(tsRow.Schema), `"client_ip"`) || !strings.Contains(string(tsRow.Schema), `"mutated_only"`) {
		t.Fatalf("fresh DB traffic_search schema missing client_ip/mutated_only: %s", string(tsRow.Schema))
	}

	// --- Scenario 2: Upgraded DB preserves user-edited traffic_search description ---
	oldSchema := json.RawMessage(`{"type":"object","required":["host"],"properties":{"host":{"type":"string"}}}`)
	if err := pg.UpdateTool("traffic_search", "USER CUSTOM SEARCH DESC", oldSchema, mustJSON([]string{"worker", "reporter"}), true); err != nil {
		t.Fatalf("simulate user edit: %v", err)
	}
	_, _ = pg.Exec(`DELETE FROM settings WHERE key='protocol_mitm_tools_seed_v2'`)

	s.seedProtocolMitmTools()

	upgraded, err := pg.GetTool("traffic_search")
	if err != nil || upgraded == nil {
		t.Fatalf("get upgraded traffic_search: %v", err)
	}
	if upgraded.Description != "USER CUSTOM SEARCH DESC" {
		t.Fatalf("seedProtocolMitmTools clobbered user description: got %q", upgraded.Description)
	}
	if !strings.Contains(string(upgraded.Schema), `"client_ip"`) || !strings.Contains(string(upgraded.Schema), `"mutated_only"`) {
		t.Fatalf("upgraded traffic_search schema missing merged client_ip/mutated_only: %s", string(upgraded.Schema))
	}
	for _, ag := range []string{"worker", "reporter", "pentest", "auto"} {
		if !contains(upgraded.Agents, ag) {
			t.Fatalf("upgraded traffic_search missing agent %q; got %v", ag, upgraded.Agents)
		}
	}
}
