// Package protocol inspects serialized messages without a schema.
package protocol

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	maxPayload = 4 << 20
	maxNodes   = 16384
	depthLimit = 32
)

var errBudget = errors.New("protocol decode exceeds size or complexity limit")

type Layer struct {
	Path        string  `json:"path"`
	Kind        string  `json:"kind"`
	Value       any     `json:"value,omitempty"`
	FieldNumber uint32  `json:"field_number,omitempty"`
	WireType    *int    `json:"wire_type,omitempty"`
	Children    []Layer `json:"children,omitempty"`
	Raw         []byte  `json:"-"`
}

type Varint struct {
	Path  string `json:"path"`
	Value uint64 `json:"value"`
}

type View struct {
	DetectedFormat string   `json:"detected_format"`
	Layers         []Layer  `json:"layers"`
	Strings        []string `json:"strings"`
	Varints        []Varint `json:"varints"`
}

type decoder struct {
	depth       int
	nodesLeft   int
	pathBytes   int
	inflateLeft int
}

func newDecoder(size, depth int) (*decoder, error) {
	if size > maxPayload {
		return nil, errBudget
	}
	if depth < 0 || depth > depthLimit {
		return nil, fmt.Errorf("max_depth must be between 0 and %d", depthLimit)
	}
	return &decoder{depth: depth, nodesLeft: maxNodes, pathBytes: maxPayload, inflateLeft: maxPayload}, nil
}

func (d *decoder) node(path, kind string) (Layer, error) {
	if d.nodesLeft == 0 || len(path) > d.pathBytes || len(path) > 8192 {
		return Layer{}, errBudget
	}
	d.nodesLeft--
	d.pathBytes -= len(path)
	return Layer{Path: path, Kind: kind}, nil
}

func join(parent, name string) string {
	if parent == "" {
		return name
	}
	return parent + "." + name
}

func indexPath(path string, index int) string {
	return path + "[" + strconv.Itoa(index) + "]"
}

func printable(data []byte, multiline bool) bool {
	if !utf8.Valid(data) {
		return false
	}
	for len(data) > 0 {
		r, n := utf8.DecodeRune(data)
		if !unicode.IsPrint(r) && !(multiline && (r == '\n' || r == '\t' || r == '\r')) {
			return false
		}
		data = data[n:]
	}
	return true
}

func summarize(format string, layers []Layer) *View {
	view := &View{DetectedFormat: format, Layers: layers, Strings: []string{}, Varints: []Varint{}}
	seen := make(map[string]bool)
	var walk func([]Layer)
	walk = func(nodes []Layer) {
		for _, node := range nodes {
			switch node.Kind {
			case "string", "text":
				if len(node.Children) != 0 {
					break
				}
				value := node.Value.(string)
				if utf8.RuneCountInString(value) >= 3 && !seen[value] && printable([]byte(value), true) {
					view.Strings = append(view.Strings, value)
					seen[value] = true
				}
			case "varint":
				view.Varints = append(view.Varints, Varint{Path: node.Path, Value: node.Value.(uint64)})
			}
			walk(node.Children)
		}
	}
	walk(layers)
	return view
}

func (d *decoder) leaf(data []byte, parent string) ([]Layer, error) {
	kind := "bytes"
	var value any = len(data)
	if printable(data, true) {
		kind, value = "text", string(data)
	}
	node, err := d.node(join(parent, kind), kind)
	if err != nil {
		return nil, err
	}
	node.Value, node.Raw = value, data
	return []Layer{node}, nil
}

func (d *decoder) inflate(data []byte, kind string) ([]byte, error) {
	input := bytes.NewReader(data)
	var r io.ReadCloser
	var err error
	switch kind {
	case "gzip":
		r, err = gzip.NewReader(input)
	case "zlib":
		r, err = zlib.NewReader(input)
	default:
		r = flate.NewReader(input)
	}
	if err != nil {
		return nil, err
	}
	defer r.Close()
	out, err := io.ReadAll(io.LimitReader(r, int64(d.inflateLeft)+1))
	if err != nil {
		return nil, err
	}
	if len(out) > d.inflateLeft {
		return nil, errBudget
	}
	d.inflateLeft -= len(out)
	return out, nil
}

func compression(data []byte) string {
	if len(data) >= 2 {
		if data[0] == 0x1f && data[1] == 0x8b {
			return "gzip"
		}
		if data[0]&15 == 8 && data[0]>>4 <= 7 && (uint16(data[0])<<8|uint16(data[1]))%31 == 0 {
			return "zlib"
		}
	}
	return ""
}

// Decode inspects data in memory. Depth counts embedded envelopes and messages.
func Decode(data []byte, contentType string, maxDepth int) (*View, error) {
	d, err := newDecoder(len(data), maxDepth)
	if err != nil {
		return nil, err
	}
	media, _, _ := strings.Cut(contentType, ";")
	format, layers, err := d.decode(data, strings.ToLower(strings.TrimSpace(media)), "", maxDepth)
	if err != nil {
		return nil, err
	}
	return summarize(format, layers), nil
}

// ExtractSearchableStrings collects up to 64 KiB, ending at a UTF-8 boundary.
func ExtractSearchableStrings(data []byte, contentType string) string {
	view, err := Decode(data, contentType, 6)
	if err != nil {
		return ""
	}
	var output strings.Builder
	for _, value := range view.Strings {
		room := (64 << 10) - output.Len()
		if output.Len() > 0 {
			room--
		}
		if room <= 0 {
			break
		}
		if len(value) > room {
			for room > 0 && !utf8.RuneStart(value[room]) {
				room--
			}
			value = value[:room]
		}
		if value == "" {
			break
		}
		if output.Len() > 0 {
			output.WriteByte('\n')
		}
		output.WriteString(value)
	}
	return output.String()
}
