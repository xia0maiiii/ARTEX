package protocol

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"slices"
	"testing"
)

func TestDecodeToolContract(t *testing.T) {
	tool := Tools()[0]
	if tool.Name() != "protocol_decode" || !tool.IsReadOnly(nil) || SeedToolMetas()[0].Name() != tool.Name() {
		t.Fatal("invalid decoder metadata")
	}
	props := tool.InputSchema()["properties"].(map[string]any)
	if len(props) != 4 || props["data"] == nil || props["content_type"] == nil || props["input_encoding"] == nil || props["max_depth"] == nil {
		t.Fatal(props)
	}
	wire := sizedField(3, []byte("tier.standard.monthly"))
	for _, input := range []map[string]any{
		{"data": hex.EncodeToString(wire), "input_encoding": "hex"},
		{"data": base64.RawStdEncoding.EncodeToString(wire), "input_encoding": "base64"},
		{"data": hex.EncodeToString(wire), "content_type": "application/x-protobuf"},
		{"data": base64.StdEncoding.EncodeToString(wire)},
		{"data": url.QueryEscape(`["tier.standard.monthly"]`), "input_encoding": "url"},
		{"data": `["tier.standard.monthly"]`, "input_encoding": "utf8"},
	} {
		result, err := tool.Call(context.Background(), []byte(asJSON(t, input)), nil)
		if err != nil || result.IsError {
			t.Fatalf("%v: %s, %v", input, result.Flatten(), err)
		}
		var view map[string]json.RawMessage
		if err := json.Unmarshal([]byte(result.Flatten()), &view); err != nil || len(view) != 4 {
			t.Fatal(view, err)
		}
		for _, field := range []string{"detected_format", "layers", "strings", "varints"} {
			if _, ok := view[field]; !ok {
				t.Fatalf("missing %s", field)
			}
		}
		var matches []string
		if err := json.Unmarshal(view["strings"], &matches); err != nil || !slices.Equal(matches, []string{"tier.standard.monthly"}) {
			t.Fatal(matches, err)
		}
	}
	for _, input := range []string{`{}`, `{"data":null}`, `{"data":"x","max_depth":-1}`, `{"data":"x","input_encoding":"other"}`, `{"data":"X","input_encoding":"hex"}`, `{"data":"!","input_encoding":"base64"}`} {
		result, err := tool.Call(context.Background(), []byte(input), nil)
		if err != nil || !result.IsError {
			t.Fatalf("expected error for %s", input)
		}
	}
}
