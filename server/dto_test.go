package server

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/Autumn-27/artex/traffic"
)

// TestTrafficDTOsCarryMITMProvenance covers the M4 list-row flags: client_ip,
// mutated and applied_rules flow from ExchangeMeta into the DTO, and omitempty
// keeps plain (non-rewritten) rows byte-compatible with the pre-M4 shape.
func TestTrafficDTOsCarryMITMProvenance(t *testing.T) {
	at := time.Date(2026, time.December, 1, 9, 30, 0, 0, time.UTC)
	rows := trafficDTOs([]traffic.ExchangeMeta{
		{ID: "x-plain", TS: at.Unix(), Host: "demo.example.test", Method: "GET", URL: "https://demo.example.test/", Status: 200, ContentType: "application/json", RespLen: 10},
		{ID: "x-mitm", TS: at.Unix(), Host: "demo.example.test", Method: "POST", URL: "https://demo.example.test/v1/cart", Status: 200, ContentType: "application/json", RespLen: 20,
			ClientIP: "192.0.2.10", Mutated: true, AppliedRules: "rule-a,rule-b"},
	})
	if len(rows) != 2 {
		t.Fatalf("expected 2 rows, got %d", len(rows))
	}

	plain, mitm := rows[0], rows[1]
	if plain.ClientIP != "" || plain.Mutated || plain.AppliedRules != "" {
		t.Fatalf("plain row must carry no MITM provenance: %+v", plain)
	}
	if mitm.ClientIP != "192.0.2.10" || !mitm.Mutated || mitm.AppliedRules != "rule-a,rule-b" {
		t.Fatalf("MITM provenance lost in DTO: %+v", mitm)
	}

	// omitempty: the legacy 8-key shape is unchanged for plain rows, and the
	// three keys appear (with the right JSON names) only on rewritten rows.
	encoded := func(dto TrafficExchangeDTO) map[string]json.RawMessage {
		raw, err := json.Marshal(dto)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]json.RawMessage{}
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	plainJSON := encoded(plain)
	for _, key := range []string{"client_ip", "mutated", "applied_rules"} {
		if _, present := plainJSON[key]; present {
			t.Fatalf("plain row must omit %q: %v", key, plainJSON)
		}
	}
	if len(plainJSON) != 8 {
		t.Fatalf("plain row shape changed: %d keys (%v)", len(plainJSON), plainJSON)
	}

	mitmJSON := encoded(mitm)
	for key, want := range map[string]string{
		"client_ip":     `"192.0.2.10"`,
		"mutated":       `true`,
		"applied_rules": `"rule-a,rule-b"`,
	} {
		if string(mitmJSON[key]) != want {
			t.Fatalf("%s = %s, want %s", key, mitmJSON[key], want)
		}
	}
}
