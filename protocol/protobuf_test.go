package protocol

import (
	"bytes"
	"encoding/binary"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func sizedField(number uint64, value []byte) []byte {
	buf := binary.AppendUvarint(nil, number<<3|2)
	buf = binary.AppendUvarint(buf, uint64(len(value)))
	return append(buf, value...)
}

func lookup(layers []Layer, path string) (Layer, bool) {
	for _, layer := range layers {
		if layer.Path == path {
			return layer, true
		}
		if match, ok := lookup(layer.Children, path); ok {
			return match, true
		}
	}
	return Layer{}, false
}

func TestWireOrderPathsAndRaw(t *testing.T) {
	name := []byte("tier.standard.monthly")
	first := sizedField(2, sizedField(3, name))
	second := sizedField(2, sizedField(3, name))
	wire := bytes.Join([][]byte{
		sizedField(1, append(first, second...)),
		{0x20, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01},
		{0x29, 8, 7, 6, 5, 4, 3, 2, 1},
		{0x33, 0x08, 0x81, 0x00, 0x34},
		{0x3d, 4, 3, 2, 1},
	}, nil)
	view, err := DecodeProtobuf(wire, 6)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(view.Strings, []string{string(name)}) {
		t.Fatal(view.Strings)
	}
	for _, path := range []string{"1.2[0].3", "1.2[1].3"} {
		layer, ok := lookup(view.Layers, path)
		if !ok || layer.Value != string(name) || !bytes.Equal(layer.Raw, sizedField(3, name)) {
			t.Fatalf("field %q = %+v", path, layer)
		}
	}
	want := []Varint{{"4", ^uint64(0)}, {"6.1", 1}}
	if !reflect.DeepEqual(view.Varints, want) {
		t.Fatal(view.Varints)
	}
	if view.Layers[2].Value != uint64(0x0102030405060708) || view.Layers[4].Value != uint32(0x01020304) {
		t.Fatal("fixed-width integer endianness")
	}
	var raw []byte
	for _, layer := range view.Layers {
		raw = append(raw, layer.Raw...)
	}
	if !bytes.Equal(raw, wire) {
		t.Fatal("original field bytes changed")
	}
}

func TestOpaqueLeavesAndMalformedWire(t *testing.T) {
	for _, invalid := range [][]byte{
		{0}, {0x0e}, {0x0f}, {0x08}, {0x09, 1}, {0x0a, 3, 'x'}, {0x0a, 0xff},
		{0x0c}, {0x0b, 0x14}, {0x0b}, {0x0d, 1}, {0x08, 1, 0x11, 0xff},
		binary.AppendUvarint(nil, 1<<32), append([]byte{8}, bytes.Repeat([]byte{0xff}, 10)...),
	} {
		if LooksLikeProtobuf(invalid) {
			t.Fatalf("accepted invalid wire %x", invalid)
		}
		if _, err := DecodeProtobuf(invalid, 6); err == nil {
			t.Fatalf("decoded invalid wire %x", invalid)
		}
		wire := sizedField(1, invalid)
		original := bytes.Clone(wire)
		view, err := DecodeProtobuf(wire, 6)
		if err != nil || view.Layers[0].Kind != "bytes" || len(view.Varints) != 0 ||
			!bytes.Equal(view.Layers[0].Raw, original) || !bytes.Equal(wire, original) {
			t.Fatalf("opaque %x: %+v, %v", invalid, view, err)
		}
	}
}

func TestWireLengthBoundariesAndDepth(t *testing.T) {
	for _, n := range []int{126, 127, 128, 129, 16383, 16384} {
		s := strings.Repeat("x", n)
		raw := sizedField(1, sizedField(2, sizedField(3, []byte(s))))
		view, err := DecodeProtobuf(raw, 2)
		if err != nil || !slices.Equal(view.Strings, []string{s}) {
			t.Fatalf("length %d: %v", n, err)
		}
		shallow, err := DecodeProtobuf(raw, 1)
		if err != nil || len(shallow.Strings) != 0 {
			t.Fatalf("unexpected deep strings for length %d", n)
		}
	}
	group := []byte{0x0b, 0x13, 0x14, 0x0c}
	if _, err := DecodeProtobuf(group, 1); err == nil {
		t.Fatal("accepted group beyond depth limit")
	}
}
