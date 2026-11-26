package protocol

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"slices"
	"testing"
)

func gzipped(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	if _, err := w.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func testFrame(flag byte, data []byte) []byte {
	frame := binary.BigEndian.AppendUint32([]byte{flag}, uint32(len(data)))
	return append(frame, data...)
}

func TestMultiFrameDecode(t *testing.T) {
	wire := sizedField(1, sizedField(2, sizedField(3, []byte("tier.standard.monthly"))))
	frames := append(testFrame(0, nil), testFrame(0, wire)...)
	frames = append(frames, testFrame(1, gzipped(t, wire))...)
	if !IsGRPC(frames) {
		t.Fatal("valid frames not detected")
	}
	for _, hint := range []string{"", "application/octet-stream", "application/grpc+proto"} {
		view, err := Decode(frames, hint, 6)
		if err != nil || len(view.Layers) != 3 || !slices.Equal(view.Strings, []string{"tier.standard.monthly"}) {
			t.Fatalf("hint %q: %+v, %v", hint, view, err)
		}
		if _, ok := lookup(view.Layers, "grpc[2].pb.1.2.3"); !ok {
			t.Fatal(view.Layers)
		}
	}
	for _, invalid := range [][]byte{{0}, {2, 0, 0, 0, 0}, {0, 0xff, 0xff, 0xff, 0xff}, append(frames, 0)} {
		if IsGRPC(invalid) {
			t.Fatalf("accepted incomplete stream %x", invalid)
		}
		if _, err := Decode(invalid, "application/grpc", 6); err == nil {
			t.Fatal("expected framing error")
		}
	}
	if _, err := Decode(testFrame(1, wire), "application/grpc", 6); err == nil {
		t.Fatal("accepted invalid compressed frame")
	}
}
