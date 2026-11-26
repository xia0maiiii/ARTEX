package protocol

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/url"
	"strings"
	"testing"
)

func pbFieldBytes(num uint32, payload []byte) []byte {
	var b []byte
	b = binary.AppendUvarint(b, uint64(num)<<3|2)
	b = binary.AppendUvarint(b, uint64(len(payload)))
	return append(b, payload...)
}

func pbFieldVarint(num uint32, val uint64) []byte {
	var b []byte
	b = binary.AppendUvarint(b, uint64(num)<<3|0)
	return binary.AppendUvarint(b, val)
}

func wrapGRPCFrame(compressed bool, payload []byte) []byte {
	var hdr [5]byte
	if compressed {
		hdr[0] = 1
	}
	binary.BigEndian.PutUint32(hdr[1:5], uint32(len(payload)))
	return append(hdr[:], payload...)
}

func TestMutateProtobufCascadeAcrossVarintBoundary(t *testing.T) {
	// Inner message is 125 bytes so growing a SKU from 20 bytes to 30 bytes crosses
	// the 127 -> 128 varint boundary on BOTH inner and outer length prefixes.
	padding := strings.Repeat("A", 97)
	inner := append(pbFieldBytes(1, []byte("tier.standard.m.v200")), pbFieldBytes(2, []byte(padding))...)
	inner = append(inner, pbFieldVarint(3, 19999)...)
	if len(inner) >= 128 {
		t.Fatalf("expected inner < 128 bytes before mutation, got %d", len(inner))
	}
	outer := append(pbFieldBytes(1, inner), pbFieldBytes(2, []byte{0x00, 0xff, 0xfe, 0x01})...)
	grpcPayload := wrapGRPCFrame(false, outer)

	res, err := Mutate(grpcPayload, "application/grpc+proto",
		[]Replacement{{From: "tier.standard.m.v200", To: "tier.promo.1month_trial.acq.v2", Mode: "auto"}},
		[]PathMutation{{Path: "grpc[0].pb.1.3", Value: 0}},
		6,
	)
	if err != nil {
		t.Fatalf("Mutate failed: %v", err)
	}
	if !res.Changed || res.HitCount != 2 {
		t.Fatalf("unexpected mutate result: %+v", res)
	}
	if res.MutatedByteLen <= res.OriginalByteLen {
		t.Fatalf("expected mutated gRPC frame to grow, got %d -> %d", res.OriginalByteLen, res.MutatedByteLen)
	}

	view, err := Decode(res.MutatedBytes, "application/grpc+proto", 6)
	if err != nil {
		t.Fatalf("re-decoding mutated gRPC frame failed: %v", err)
	}
	joined := strings.Join(view.Strings, "\n")
	if !strings.Contains(joined, "tier.promo.1month_trial.acq.v2") {
		t.Fatalf("mutated string missing after round-trip decode: %v", view.Strings)
	}
	if strings.Contains(joined, "tier.standard.m.v200") {
		t.Fatalf("old string still present after mutation: %v", view.Strings)
	}
	foundZero := false
	for _, v := range view.Varints {
		if v.Path == "grpc[0].pb.1.3" && v.Value == 0 {
			foundZero = true
		}
	}
	if !foundZero {
		t.Fatalf("expected grpc[0].pb.1.3 varint == 0, got %+v", view.Varints)
	}
	// Verify opaque binary field 2 was preserved intact.
	outerPayload := res.MutatedBytes[5:]
	if !bytes.Contains(outerPayload, []byte{0x00, 0xff, 0xfe, 0x01}) {
		t.Fatal("opaque binary bytes field was corrupted during protobuf mutation")
	}
}

func TestMutateCompressedGRPCFrame(t *testing.T) {
	msg := pbFieldBytes(1, []byte("plan.regular.pro"))
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = zw.Write(msg)
	_ = zw.Close()

	frame := wrapGRPCFrame(true, gz.Bytes())
	res, err := Mutate(frame, "application/grpc", []Replacement{{From: "plan.regular.pro", To: "plan.trial.zero", Mode: "protobuf"}}, nil, 6)
	if err != nil {
		t.Fatalf("Mutate compressed gRPC failed: %v", err)
	}
	if !res.Changed || res.MutatedBytes[0] != 0 {
		t.Fatalf("expected uncompressed mutated frame, got header=%v changed=%v", res.MutatedBytes[:5], res.Changed)
	}
	view, err := Decode(res.MutatedBytes, "application/grpc", 6)
	if err != nil {
		t.Fatalf("Decode mutated frame failed: %v", err)
	}
	if !strings.Contains(strings.Join(view.Strings, " "), "plan.trial.zero") {
		t.Fatalf("expected plan.trial.zero, got %v", view.Strings)
	}
}

func TestMutateNestedFormAndBase64QueryEnvelope(t *testing.T) {
	// Triple-nested JSON-in-string form RPC (similar to batch RPC forms).
	innerArgs := `[["tier.standard.pro",21],null,["tok_default"]]`
	outerArr := []any{[]any{[]any{"RpcAction", innerArgs, nil, "generic"}}}
	outerJSON, _ := json.Marshal(outerArr)
	formBody := "f.req=" + url.QueryEscape(string(outerJSON)) + "&at=csrf_token_123"

	res, err := Mutate([]byte(formBody), "application/x-www-form-urlencoded",
		[]Replacement{{From: "tier.standard.pro", To: "tier.promo.annual", Mode: "nested"}},
		[]PathMutation{{Path: `form["f.req"].json[0][0][1].json[2][0]`, Value: "tok_promo_override"}},
		6,
	)
	if err != nil {
		t.Fatalf("Mutate form failed: %v", err)
	}
	if !res.Changed || res.HitCount != 2 {
		t.Fatalf("unexpected form mutate result: %+v", res)
	}
	view, err := Decode(res.MutatedBytes, "application/x-www-form-urlencoded", 6)
	if err != nil {
		t.Fatalf("Decode mutated form failed: %v", err)
	}
	allStrings := strings.Join(view.Strings, " | ")
	if !strings.Contains(allStrings, "tier.promo.annual") || !strings.Contains(allStrings, "tok_promo_override") || !strings.Contains(allStrings, "csrf_token_123") {
		t.Fatalf("round-trip form strings unexpected: %s", allStrings)
	}

	// Checkout URL query with JSON array containing Base64 inner JSON & mode enum slot.
	innerCheckout := base64.StdEncoding.EncodeToString([]byte(`{"sku":"tier.standard.pro","qty":1}`))
	ctxArr := []any{nil, nil, nil, nil, []any{innerCheckout}, nil, nil, nil, []any{nil, 1}}
	ctxJSON, _ := json.Marshal(ctxArr)
	rawURL := "https://checkout.example.test/acquire?ctx=" + url.QueryEscape(string(ctxJSON))

	res2, err := Mutate([]byte(rawURL), "",
		[]Replacement{{From: "tier.standard.pro", To: "tier.promo.zero", Mode: "auto"}},
		[]PathMutation{{Path: "query.ctx.json[8][1]", Value: 5}},
		6,
	)
	if err != nil {
		t.Fatalf("Mutate URL query failed: %v", err)
	}
	if !res2.Changed || res2.HitCount != 2 {
		t.Fatalf("unexpected URL mutate result: %+v", res2)
	}
	u, err := url.Parse(string(res2.MutatedBytes))
	if err != nil {
		t.Fatalf("mutated URL invalid: %v", err)
	}
	var parsed []any
	if err := json.Unmarshal([]byte(u.Query().Get("ctx")), &parsed); err != nil {
		t.Fatalf("mutated ctx JSON invalid: %v", err)
	}
	innerB64 := parsed[4].([]any)[0].(string)
	innerRaw, err := base64.StdEncoding.DecodeString(innerB64)
	if err != nil {
		t.Fatalf("re-encoded base64 invalid: %v", err)
	}
	if !strings.Contains(string(innerRaw), "tier.promo.zero") {
		t.Fatalf("expected mutated SKU inside base64 payload, got %s", string(innerRaw))
	}
	if modeVal := parsed[8].([]any)[1].(float64); modeVal != 5 {
		t.Fatalf("expected ctx[8][1] == 5, got %v", modeVal)
	}
}

func TestMutateInputToolRoundTrip(t *testing.T) {
	msg := wrapGRPCFrame(false, pbFieldBytes(1, []byte("sku.old")))
	in, _ := json.Marshal(map[string]any{
		"data":           base64.StdEncoding.EncodeToString(msg),
		"input_encoding": "base64",
		"content_type":   "application/grpc+proto",
		"replacements":   []map[string]any{{"from": "sku.old", "to": "sku.new.longer", "mode": "auto"}},
	})
	res, err := MutateInput(in)
	if err != nil {
		t.Fatalf("MutateInput failed: %v", err)
	}
	if !res.Changed || res.OutputEncoding != "base64" {
		t.Fatalf("unexpected MutateInput result: %+v", res)
	}
	decoded, err := base64.StdEncoding.DecodeString(res.Output)
	if err != nil {
		t.Fatalf("output base64 decode failed: %v", err)
	}
	view, err := Decode(decoded, "application/grpc+proto", 6)
	if err != nil {
		t.Fatalf("re-decode failed: %v", err)
	}
	if !strings.Contains(strings.Join(view.Strings, ","), "sku.new.longer") {
		t.Fatalf("mutated string missing: %v", view.Strings)
	}
}

func TestMutateZlibHeaderCollidingProtobuf(t *testing.T) {
	// 0x08 0x3c satisfies zlib header check (0x083c % 31 == 0, CM=8) AND is a valid
	// protobuf varint field 1 = 60 followed by string field 2 = "sku.old".
	payload := append(pbFieldVarint(1, 60), pbFieldBytes(2, []byte("sku.old"))...)
	if payload[0] != 0x08 || payload[1] != 0x3c {
		t.Fatalf("expected 08 3c prefix, got %x", payload[:2])
	}
	res, err := Mutate(payload, "", []Replacement{{From: "sku.old", To: "sku.trial.zero", Mode: "auto"}}, nil, 6)
	if err != nil {
		t.Fatalf("Mutate failed on 08 3c protobuf: %v", err)
	}
	if !res.Changed || res.HitCount != 1 {
		t.Fatalf("expected 1 hit on 08 3c protobuf, got %+v", res)
	}
	view, err := Decode(res.MutatedBytes, "application/x-protobuf", 6)
	if err != nil {
		t.Fatalf("Decode mutated 08 3c protobuf failed: %v", err)
	}
	if !strings.Contains(strings.Join(view.Strings, ","), "sku.trial.zero") {
		t.Fatalf("expected sku.trial.zero, got %v", view.Strings)
	}
	if len(view.Varints) == 0 || view.Varints[0].Value != 60 {
		t.Fatalf("expected varint field 1 == 60 preserved, got %+v", view.Varints)
	}
}

func TestMutateGzipCompressedProtobuf(t *testing.T) {
	rawPB := append(pbFieldBytes(1, []byte("plan.standard")), pbFieldVarint(2, 9900)...)
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = zw.Write(rawPB)
	_ = zw.Close()

	res, err := Mutate(gz.Bytes(), "", []Replacement{{From: "plan.standard", To: "plan.promo.free", Mode: "auto"}}, []PathMutation{{Path: "gzip.pb.2", Value: 0}}, 6)
	if err != nil {
		t.Fatalf("Mutate gzipped protobuf failed: %v", err)
	}
	if !res.Changed || res.HitCount != 2 {
		t.Fatalf("expected 2 hits on gzipped protobuf, got %+v", res)
	}
	// Mutated output must remain valid gzip wrapping the updated protobuf.
	zr, err := gzip.NewReader(bytes.NewReader(res.MutatedBytes))
	if err != nil {
		t.Fatalf("output is not valid gzip: %v", err)
	}
	var out bytes.Buffer
	if _, err := out.ReadFrom(zr); err != nil {
		t.Fatalf("read gzipped output: %v", err)
	}
	_ = zr.Close()
	view, err := Decode(out.Bytes(), "application/x-protobuf", 6)
	if err != nil {
		t.Fatalf("Decode inflated protobuf failed: %v", err)
	}
	if !strings.Contains(strings.Join(view.Strings, ","), "plan.promo.free") {
		t.Fatalf("expected plan.promo.free, got %v", view.Strings)
	}
	if len(view.Varints) == 0 || view.Varints[0].Value != 0 {
		t.Fatalf("expected varint pb.2 == 0, got %+v", view.Varints)
	}
}

func TestMutateLargeIntegersBeyondFloat53AndNegativeReject(t *testing.T) {
	// 1732512000123456789 exceeds float64 exact integer range (2^53).
	const bigID uint64 = 1732512000123456789
	// 1. JSON path mutation via MutateInput
	jsonIn := `{"data":"{\"id\":1,\"tier\":\"std\"}","input_encoding":"utf8","content_type":"application/json","path_mutations":[{"path":"json.id","value":1732512000123456789}]}`
	resJSON, err := MutateInput(json.RawMessage(jsonIn))
	if err != nil {
		t.Fatalf("MutateInput JSON big int failed: %v", err)
	}
	if !strings.Contains(resJSON.Output, "1732512000123456789") {
		t.Fatalf("JSON big integer lost precision: %s", resJSON.Output)
	}

	// 2. Protobuf varint path mutation via MutateInput
	pb := pbFieldVarint(1, 42)
	pbIn := `{"data":"` + base64.StdEncoding.EncodeToString(pb) + `","input_encoding":"BASE64","content_type":"application/x-protobuf","path_mutations":[{"path":"pb.1","value":1732512000123456789}]}`
	resPB, err := MutateInput(json.RawMessage(pbIn))
	if err != nil {
		t.Fatalf("MutateInput PB big int failed: %v", err)
	}
	mutBytes, err := base64.StdEncoding.DecodeString(resPB.Output)
	if err != nil {
		t.Fatalf("decode mutated PB: %v", err)
	}
	view, err := Decode(mutBytes, "application/x-protobuf", 6)
	if err != nil {
		t.Fatalf("Decode mutated PB: %v", err)
	}
	if len(view.Varints) != 1 || view.Varints[0].Value != bigID {
		t.Fatalf("protobuf varint lost precision: got %+v want %d", view.Varints, bigID)
	}

	// 3. Non-integral float and >uint64 overflow on protobuf varint path must be rejected cleanly.
	fracIn := `{"data":"` + base64.StdEncoding.EncodeToString(pb) + `","input_encoding":"base64","content_type":"application/x-protobuf","path_mutations":[{"path":"pb.1","value":1.5}]}`
	if _, err := MutateInput(json.RawMessage(fracIn)); err == nil {
		t.Fatal("expected error for non-integral float on protobuf varint path")
	}
	overIn := `{"data":"` + base64.StdEncoding.EncodeToString(pb) + `","input_encoding":"base64","content_type":"application/x-protobuf","path_mutations":[{"path":"pb.1","value":18446744073709551616}]}`
	if _, err := MutateInput(json.RawMessage(overIn)); err == nil {
		t.Fatal("expected error for >uint64 overflow on protobuf varint path")
	}
}

func TestMutateGRPCMultiFrameNoBareCollisionAndGuards(t *testing.T) {
	f0 := wrapGRPCFrame(false, pbFieldVarint(1, 100))
	f1 := wrapGRPCFrame(false, pbFieldVarint(1, 200))
	multi := append(append([]byte(nil), f0...), f1...)

	// Bare path "1" must NOT mutate gRPC frames (must require grpc[N].pb.1).
	resBare, err := Mutate(multi, "application/grpc+proto", nil, []PathMutation{{Path: "1", Value: 999}}, 6)
	if err != nil {
		t.Fatalf("Mutate bare path failed: %v", err)
	}
	if resBare.Changed || len(resBare.UnmatchedPaths) != 1 || resBare.UnmatchedPaths[0] != "1" {
		t.Fatalf("expected bare path '1' to be unmatched on gRPC, got %+v", resBare)
	}

	// Targeted grpc[1].pb.1 mutates ONLY frame 1, leaving frame 0 intact.
	resScoped, err := Mutate(multi, "application/grpc+proto", nil, []PathMutation{{Path: "grpc[1].pb.1", Value: 777}}, 6)
	if err != nil {
		t.Fatalf("Mutate scoped gRPC failed: %v", err)
	}
	if !resScoped.Changed || resScoped.HitCount != 1 {
		t.Fatalf("expected 1 hit on grpc[1].pb.1, got %+v", resScoped)
	}
	view, err := Decode(resScoped.MutatedBytes, "application/grpc+proto", 6)
	if err != nil {
		t.Fatalf("Decode multi-frame gRPC failed: %v", err)
	}
	vals := map[string]uint64{}
	for _, v := range view.Varints {
		vals[v.Path] = v.Value
	}
	if vals["grpc[0].pb.1"] != 100 || vals["grpc[1].pb.1"] != 777 {
		t.Fatalf("unexpected multi-frame values: %+v", vals)
	}

	// Attempting to overwrite a nested protobuf message field with a JSON object must error.
	nested := pbFieldBytes(1, pbFieldBytes(1, []byte("nested.val")))
	if _, err := Mutate(nested, "application/x-protobuf", nil, []PathMutation{{Path: "pb.1", Value: map[string]any{"bad": true}}}, 6); err == nil {
		t.Fatal("expected error when overwriting protobuf message field with JSON object")
	}

	// DecodeInput accepts uppercase encoding name.
	if _, err := DecodeInput(json.RawMessage(`{"data":"0801","input_encoding":"HEX","content_type":"application/x-protobuf"}`)); err != nil {
		t.Fatalf("DecodeInput uppercase HEX failed: %v", err)
	}

	// Auto mode without Content-Type must propagate path-mutation type errors once a path matches (R2-6).
	if _, err := Mutate(pbFieldVarint(1, 5), "", nil, []PathMutation{{Path: "pb.1", Value: 1.5}}, 6); err == nil {
		t.Fatal("expected auto-mode Mutate without Content-Type to propagate non-integral float error on pb.1")
	}
}
