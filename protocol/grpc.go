package protocol

import (
	"encoding/binary"
	"errors"
	"fmt"
)

func grpcFrame(data []byte) (compressed bool, payload, rest []byte, err error) {
	if len(data) < 5 || data[0] > 1 {
		return false, nil, nil, errors.New("invalid gRPC frame header")
	}
	length := binary.BigEndian.Uint32(data[1:5])
	if uint64(length) > uint64(len(data)-5) {
		return false, nil, nil, errors.New("truncated gRPC frame")
	}
	end := 5 + int(length)
	return data[0] == 1, data[5:end], data[end:], nil
}

// IsGRPC checks that all bytes belong to a complete sequence of framed messages.
// A frame can carry an empty message.
func IsGRPC(data []byte) bool {
	if len(data) == 0 || len(data) > maxPayload {
		return false
	}
	for len(data) > 0 {
		_, _, rest, err := grpcFrame(data)
		if err != nil {
			return false
		}
		data = rest
	}
	return true
}

func (d *decoder) frames(data []byte, parent string, depth int, contentType string) ([]Layer, error) {
	frames := []Layer{}
	for len(data) > 0 {
		compressed, payload, rest, err := grpcFrame(data)
		if err != nil {
			return nil, fmt.Errorf("frame %d: %w", len(frames), err)
		}
		path := indexPath(join(parent, "grpc"), len(frames))
		frame, err := d.node(path, "grpc")
		if err != nil {
			return nil, err
		}
		frame.Raw = data[:len(data)-len(rest)]
		if compressed {
			payload, err = d.inflate(payload, "gzip")
			if err != nil {
				return nil, fmt.Errorf("compressed frame %d: %w", len(frames), err)
			}
		}
		switch {
		case contentType == "application/grpc+json":
			frame.Children, err = d.jsonLayers(payload, join(path, "json"), depth)
		case len(payload) == 0 || validWire(payload, depth):
			frame.Children, err = d.fields(payload, join(path, "pb"), depth)
		case contentType == "application/grpc+proto":
			return nil, fmt.Errorf("frame %d contains invalid protobuf", len(frames))
		default:
			frame.Children, err = d.leaf(payload, path)
		}
		if err != nil {
			return nil, err
		}
		frames = append(frames, frame)
		data = rest
	}
	return frames, nil
}
