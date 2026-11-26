package protocol

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strconv"
)

type wireField struct {
	number uint32
	wire   int
	raw    []byte
	data   []byte
}

// readField consumes one complete field. For a group, raw includes both tags
// and data covers the intervening fields. Slices refer to the caller's input.
func readField(buf []byte, depth int) (wireField, error) {
	tag, n := binary.Uvarint(buf)
	if n <= 0 || tag>>3 == 0 || tag>>3 > (1<<29)-1 {
		return wireField{}, errors.New("invalid protobuf tag")
	}
	field := wireField{number: uint32(tag >> 3), wire: int(tag & 7)}
	body := buf[n:]
	size := 0
	switch field.wire {
	case 0:
		_, size = binary.Uvarint(body)
		if size <= 0 {
			return wireField{}, errors.New("invalid protobuf varint")
		}
	case 1:
		size = 8
	case 2:
		length, k := binary.Uvarint(body)
		if k <= 0 || length > uint64(len(body)-k) {
			return wireField{}, errors.New("invalid protobuf field length")
		}
		body = body[k:]
		n += k
		size = int(length)
	case 3:
		if depth <= 0 {
			return wireField{}, errors.New("protobuf group exceeds depth limit")
		}
		for size < len(body) {
			child, err := readField(body[size:], depth-1)
			if err != nil {
				return wireField{}, err
			}
			if child.wire == 4 {
				if child.number != field.number {
					return wireField{}, errors.New("mismatched protobuf end group")
				}
				field.data, field.raw = body[:size], buf[:n+size+len(child.raw)]
				return field, nil
			}
			size += len(child.raw)
		}
		return wireField{}, errors.New("unterminated protobuf group")
	case 4:
	case 5:
		size = 4
	default:
		return wireField{}, fmt.Errorf("invalid protobuf wire type %d", field.wire)
	}
	if size > len(body) {
		return wireField{}, io.ErrUnexpectedEOF
	}
	field.data, field.raw = body[:size], buf[:n+size]
	return field, nil
}

func validWire(buf []byte, depth int) bool {
	if len(buf) == 0 || len(buf) > maxPayload {
		return false
	}
	for len(buf) > 0 {
		field, err := readField(buf, depth)
		if err != nil || field.wire == 4 {
			return false
		}
		buf = buf[len(field.raw):]
	}
	return true
}

// LooksLikeProtobuf checks the complete wire encoding of a nonempty message.
func LooksLikeProtobuf(data []byte) bool {
	return validWire(data, depthLimit)
}

// DecodeProtobuf decodes fields in wire order and retains their original slices.
// Callers must keep data immutable for the lifetime of the returned view.
func DecodeProtobuf(data []byte, maxDepth int) (*View, error) {
	d, err := newDecoder(len(data), maxDepth)
	if err != nil {
		return nil, err
	}
	layers, err := d.fields(data, "", d.depth)
	if err != nil {
		return nil, err
	}
	return summarize("protobuf", layers), nil
}

func (d *decoder) fields(buf []byte, parent string, depth int) ([]Layer, error) {
	var fields []wireField
	counts := make(map[uint32]int)
	for len(buf) > 0 {
		if len(fields) >= d.nodesLeft {
			return nil, errBudget
		}
		f, err := readField(buf, depth)
		if err != nil {
			return nil, err
		}
		if f.wire == 4 {
			return nil, errors.New("unexpected protobuf end group")
		}
		fields = append(fields, f)
		counts[f.number]++
		buf = buf[len(f.raw):]
	}
	layers := make([]Layer, 0, len(fields))
	seen := make(map[uint32]int)
	for _, f := range fields {
		path := join(parent, strconv.FormatUint(uint64(f.number), 10))
		if counts[f.number] > 1 {
			path = indexPath(path, seen[f.number])
			seen[f.number]++
		}
		layer, err := d.node(path, "bytes")
		if err != nil {
			return nil, err
		}
		layer.WireType, layer.FieldNumber, layer.Raw = &f.wire, f.number, f.raw
		switch f.wire {
		case 0:
			value, _ := binary.Uvarint(f.data)
			layer.Kind, layer.Value = "varint", value
		case 1:
			layer.Kind, layer.Value = "fixed64", binary.LittleEndian.Uint64(f.data)
		case 5:
			layer.Kind, layer.Value = "fixed32", binary.LittleEndian.Uint32(f.data)
		case 2:
			switch {
			case printable(f.data, false):
				layer.Kind, layer.Value = "string", string(f.data)
			case depth > 0 && validWire(f.data, depth-1):
				layer.Kind = "message"
				layer.Children, err = d.fields(f.data, path, depth-1)
			default:
				layer.Value = len(f.data)
			}
		case 3:
			layer.Kind = "group"
			layer.Children, err = d.fields(f.data, path, depth-1)
		}
		if err != nil {
			return nil, err
		}
		layers = append(layers, layer)
	}
	return layers, nil
}
