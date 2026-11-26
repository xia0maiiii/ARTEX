package protocol

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

func isJSON(data []byte) bool {
	data = bytes.TrimSpace(data)
	return len(data) > 0 && (data[0] == '{' || data[0] == '[' || data[0] == '"') && json.Valid(data)
}

func base64Bytes(s string) ([]byte, error) {
	codec := base64.StdEncoding
	if strings.ContainsAny(s, "-_") {
		codec = base64.URLEncoding
	}
	if !strings.HasSuffix(s, "=") {
		codec = codec.WithPadding(base64.NoPadding)
	}
	return codec.Strict().DecodeString(s)
}

func structured(data []byte) bool {
	return isJSON(data) || IsGRPC(data) || compression(data) != "" || (!printable(data, false) && LooksLikeProtobuf(data))
}

func (d *decoder) decode(data []byte, media, parent string, depth int) (string, []Layer, error) {
	kind := compression(data)
	explicitCompression := false
	if media == "application/gzip" || media == "application/x-gzip" {
		explicitCompression = true
		kind, media = "gzip", ""
	} else if media == "application/deflate" {
		explicitCompression = true
		if kind != "zlib" {
			kind = "deflate"
		}
		media = ""
	}
	if kind != "" && depth > 0 {
		// A valid wire message can share a two-byte compression prefix.
		// An explicit message type gets precedence when its framing is complete.
		isWire := protobufMedia(media) && validWire(data, depth)
		if !isWire {
			plain, err := d.inflate(data, kind)
			if err == nil {
				node, err := d.node(join(parent, kind), kind)
				if err != nil {
					return "", nil, err
				}
				_, node.Children, err = d.decode(plain, media, node.Path, depth-1)
				return kind, []Layer{node}, err
			}
			if explicitCompression || kind != "zlib" || errors.Is(err, errBudget) {
				return "", nil, err
			}
		}
	}
	switch {
	case media == "application/grpc" || strings.HasPrefix(media, "application/grpc+") || ((media == "" || media == "application/octet-stream") && IsGRPC(data)):
		layers, err := d.frames(data, parent, depth, media)
		return "grpc", layers, err
	case protobufMedia(media):
		layers, err := d.fields(data, join(parent, "pb"), depth)
		return "protobuf", layers, err
	case media == "application/json" || strings.HasSuffix(media, "+json") || isJSON(data):
		layers, err := d.jsonLayers(data, join(parent, "json"), depth)
		return "json", layers, err
	case media == "application/x-www-form-urlencoded":
		layers, err := d.params(string(data), join(parent, "form"), depth)
		return "form", layers, err
	case depth > 0 && len(data) >= 2 && printable(data, false):
		decoded, err := base64Bytes(string(data))
		if err == nil && structured(decoded) {
			node, err := d.node(join(parent, "b64"), "base64")
			if err != nil {
				return "", nil, err
			}
			_, node.Children, err = d.decode(decoded, "", node.Path, depth-1)
			return "base64", []Layer{node}, err
		}
	}
	if !printable(data, false) && validWire(data, depth) {
		layers, err := d.fields(data, join(parent, "pb"), depth)
		return "protobuf", layers, err
	}
	if printable(data, true) {
		s := string(data)
		if raw, ok := queryPart(s); ok {
			layers, err := d.params(raw, join(parent, "query"), depth)
			return "query", layers, err
		}
	}
	layers, err := d.leaf(data, parent)
	if err != nil {
		return "", nil, err
	}
	return layers[0].Kind, layers, nil
}

func protobufMedia(media string) bool {
	return media == "application/x-protobuf" || media == "application/protobuf" || strings.HasSuffix(media, "+protobuf")
}

func queryPart(s string) (string, bool) {
	switch {
	case strings.HasPrefix(s, "?"):
		raw, _, _ := strings.Cut(s[1:], "#")
		return raw, true
	case strings.HasPrefix(s, "/"), strings.HasPrefix(s, "http://"), strings.HasPrefix(s, "https://"):
		u, err := url.Parse(s)
		if err == nil && (u.RawQuery != "" || u.ForceQuery) {
			return u.RawQuery, true
		}
	default:
		key, value, ok := strings.Cut(s, "=")
		if ok && key != "" && !strings.ContainsAny(key, " \r\t\n&?/") && value != "=" {
			return s, true
		}
	}
	return "", false
}

func propertyPath(path, key string) string {
	if key == "" || strings.ContainsAny(key, ".[]\"\\") {
		return path + "[" + strconv.Quote(key) + "]"
	}
	return join(path, key)
}

func (d *decoder) params(raw, parent string, depth int) ([]Layer, error) {
	if strings.Count(raw, "&")+1 > d.nodesLeft {
		return nil, errBudget
	}
	values, err := url.ParseQuery(raw)
	if err != nil {
		return nil, err
	}
	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	layers := []Layer{}
	for _, key := range keys {
		path := propertyPath(parent, key)
		for i, value := range values[key] {
			fieldPath := path
			if len(values[key]) > 1 {
				fieldPath = indexPath(path, i)
			}
			node, err := d.stringLayer(fieldPath, value, depth)
			if err != nil {
				return nil, err
			}
			layers = append(layers, node)
		}
	}
	return layers, nil
}

func (d *decoder) stringLayer(path, s string, depth int) (Layer, error) {
	node, err := d.node(path, "string")
	if err != nil {
		return Layer{}, err
	}
	if !utf8.ValidString(s) {
		node.Kind, node.Value, node.Raw = "bytes", len(s), []byte(s)
		return node, nil
	}
	node.Value = s
	if depth == 0 {
		return node, nil
	}
	if isJSON([]byte(s)) {
		node.Children, err = d.jsonLayers([]byte(s), join(path, "json"), depth-1)
	} else if payload, decodeErr := base64Bytes(s); decodeErr == nil && structured(payload) {
		probe := *d
		wrapper, err := probe.node(join(path, "b64"), "base64")
		if err != nil {
			return Layer{}, err
		}
		_, wrapper.Children, err = probe.decode(payload, "", wrapper.Path, depth-1)
		if err != nil {
			if errors.Is(err, errBudget) {
				return Layer{}, err
			}
			return node, nil
		}
		*d = probe
		node.Children = []Layer{wrapper}
	}
	if len(node.Children) != 0 {
		node.Value = nil
	}
	return node, err
}

func (d *decoder) jsonLayers(data []byte, path string, depth int) ([]Layer, error) {
	if !utf8.Valid(data) {
		return nil, errors.New("invalid UTF-8 in JSON")
	}
	stream := json.NewDecoder(bytes.NewReader(data))
	stream.UseNumber()
	root, err := d.jsonValue(stream, path, depth, 0)
	if err != nil {
		return nil, err
	}
	if _, err = stream.Token(); err != io.EOF {
		return nil, errors.New("unexpected data after JSON value")
	}
	return []Layer{root}, nil
}

func (d *decoder) jsonValue(stream *json.Decoder, path string, depth, nesting int) (Layer, error) {
	if nesting > 64 {
		return Layer{}, errBudget
	}
	token, err := stream.Token()
	if err != nil {
		return Layer{}, err
	}
	if s, ok := token.(string); ok {
		return d.stringLayer(path, s, depth)
	}
	node, err := d.node(path, "null")
	if err != nil {
		return Layer{}, err
	}
	switch v := token.(type) {
	case json.Number:
		node.Kind, node.Value = "number", v
	case bool:
		node.Kind, node.Value = "boolean", v
	case json.Delim:
		node.Kind = "array"
		if v == '{' {
			node.Kind = "object"
		}
		for stream.More() {
			var childPath string
			if v == '{' {
				key, err := stream.Token()
				if err != nil {
					return Layer{}, err
				}
				name, ok := key.(string)
				if !ok {
					return Layer{}, fmt.Errorf("invalid object key at %s", path)
				}
				childPath = propertyPath(path, name)
			} else {
				childPath = indexPath(path, len(node.Children))
			}
			child, err := d.jsonValue(stream, childPath, depth, nesting+1)
			if err != nil {
				return Layer{}, err
			}
			node.Children = append(node.Children, child)
		}
		_, err = stream.Token()
	}
	return node, err
}
