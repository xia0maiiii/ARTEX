package protocol

import (
	"bytes"
	"compress/flate"
	"compress/zlib"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

func asJSON(t *testing.T, v any) string {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestNestedFormAndEncodedQuery(t *testing.T) {
	const text = "tier.standard.monthly"
	inner := asJSON(t, []any{text})
	middle := asJSON(t, []any{inner})
	form := url.Values{"f.req": {asJSON(t, []any{[]any{[]any{"RpcId", middle, nil, "generic"}}})}}
	view, err := Decode([]byte(form.Encode()), "application/x-www-form-urlencoded; charset=utf-8", 6)
	if err != nil {
		t.Fatal(err)
	}
	leaf, ok := lookup(view.Layers, `form["f.req"].json[0][0][1].json[0].json[0]`)
	if !ok || leaf.Value != text {
		t.Fatal(view.Layers)
	}
	for _, codec := range []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding,
	} {
		slots := make([]any, 25)
		slots[4] = []any{codec.EncodeToString([]byte(asJSON(t, []string{"商品💿?", text})))}
		slots[8] = []any{"enum", 5}
		urlString := "https://storefront.example.test/cart?" + url.Values{"ctx": {asJSON(t, slots)}}.Encode()
		view, err := Decode([]byte(urlString), "", 6)
		if err != nil {
			t.Fatal(err)
		}
		for path, kind := range map[string]string{
			"query.ctx.json[4][0].b64.json[1]": "string", "query.ctx.json[8][1]": "number", "query.ctx.json[24]": "null",
		} {
			node, ok := lookup(view.Layers, path)
			if !ok || node.Kind != kind {
				t.Fatalf("missing %s %s", kind, path)
			}
		}
		if !slices.Contains(view.Strings, text) {
			t.Fatal(view.Strings)
		}
	}
}

func TestEncodingsAndLimits(t *testing.T) {
	body := sizedField(1, []byte("tier.standard.monthly"))
	var raw, wrapped bytes.Buffer
	fw, _ := flate.NewWriter(&raw, flate.DefaultCompression)
	_, _ = fw.Write(body)
	if err := fw.Close(); err != nil {
		t.Fatal(err)
	}
	zw := zlib.NewWriter(&wrapped)
	_, _ = zw.Write(body)
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		data []byte
		hint string
	}{
		{raw.Bytes(), "application/deflate"},
		{wrapped.Bytes(), ""},
		{gzipped(t, body), "application/x-protobuf"},
		{[]byte(base64.RawURLEncoding.EncodeToString(body)), ""},
	} {
		if got := ExtractSearchableStrings(tt.data, tt.hint); got != "tier.standard.monthly" {
			t.Fatalf("%q strings: %q", tt.hint, got)
		}
	}
	deep := strings.Repeat("[", 65) + "null" + strings.Repeat("]", 65)
	for _, input := range [][]byte{
		bytes.Repeat([]byte("x"), maxPayload+1),
		gzipped(t, bytes.Repeat([]byte("x"), maxPayload+1)),
		[]byte("[" + strings.Repeat("0,", maxNodes) + "0]"),
		[]byte(deep),
	} {
		if _, err := Decode(input, "", 6); !errors.Is(err, errBudget) {
			t.Fatalf("expected resource limit for %d bytes, got %v", len(input), err)
		}
	}
}

func TestParamEscapingAndDepth(t *testing.T) {
	view, err := Decode([]byte("?key=a%26b%3Dc&key=%2526"), "", 6)
	if err != nil || len(view.Layers) != 2 || view.Layers[0].Value != "a&b=c" || view.Layers[1].Value != "%26" {
		t.Fatalf("%+v %v", view, err)
	}
	raw := asJSON(t, map[string]any{"data": asJSON(t, []string{"inner"})})
	view, err = Decode([]byte(raw), "application/json", 0)
	if err != nil || slices.Contains(view.Strings, "inner") {
		t.Fatal(view, err)
	}
	for _, s := range []string{`{"x":false}[]`, `{"x":false`, `{"k":1,}`, `["k",]`} {
		if _, err := Decode([]byte(s), "application/json", 6); err == nil {
			t.Fatalf("accepted %s", s)
		}
	}
}

func TestOpaqueEncodedValues(t *testing.T) {
	raw := base64.StdEncoding.EncodeToString([]byte{0x1f, 0x8b, 0x00, 0xff})
	view, err := Decode([]byte(asJSON(t, []string{raw})), "application/json", 6)
	if err != nil || !slices.Equal(view.Strings, []string{raw}) {
		t.Fatal(view, err)
	}
	view, err = Decode([]byte("payload=%FF%01"), "application/x-www-form-urlencoded", 6)
	if err != nil || view.Layers[0].Kind != "bytes" || !bytes.Equal(view.Layers[0].Raw, []byte{0xff, 1}) {
		t.Fatal(view, err)
	}
	index := ExtractSearchableStrings([]byte(strings.Repeat("字", 30000)), "text/plain")
	if len(index) != 65535 || !utf8.ValidString(index) {
		t.Fatalf("invalid index length or encoding: %d bytes", len(index))
	}
}
