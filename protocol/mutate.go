package protocol

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Replacement describes one search-and-replace mutation.
type Replacement struct {
	From string `json:"from"`
	To   string `json:"to"`
	Mode string `json:"mode,omitempty"` // auto | literal | regex | protobuf | nested
}

// PathMutation sets the value at a decoded field path (as reported by Decode).
type PathMutation struct {
	Path  string `json:"path"`
	Value any    `json:"value"`
}

// MutateResult summarizes a stateless or in-flight payload mutation.
type MutateResult struct {
	Changed         bool     `json:"changed"`
	HitCount        int      `json:"hit_count"`
	OriginalByteLen int      `json:"original_byte_len"`
	MutatedByteLen  int      `json:"mutated_byte_len"`
	Output          string   `json:"output"`
	OutputEncoding  string   `json:"output_encoding"`
	Summary         string   `json:"summary"`
	UnmatchedPaths  []string `json:"unmatched_paths,omitempty"`
	MutatedBytes    []byte   `json:"-"`
}

type compiledReplacement struct {
	Replacement
	re *regexp.Regexp
}

func compileReplacements(reps []Replacement) ([]compiledReplacement, error) {
	out := make([]compiledReplacement, 0, len(reps))
	for i, r := range reps {
		mode := strings.ToLower(strings.TrimSpace(r.Mode))
		if mode == "" {
			mode = "auto"
		}
		switch mode {
		case "auto", "literal", "regex", "protobuf", "nested":
		default:
			return nil, fmt.Errorf("replacement[%d]: unsupported mode %q", i, r.Mode)
		}
		if r.From == "" {
			return nil, fmt.Errorf("replacement[%d]: from is required", i)
		}
		cr := compiledReplacement{Replacement: Replacement{From: r.From, To: r.To, Mode: mode}}
		if mode == "regex" {
			re, err := regexp.Compile(r.From)
			if err != nil {
				return nil, fmt.Errorf("replacement[%d]: invalid regex %q: %w", i, r.From, err)
			}
			cr.re = re
		}
		out = append(out, cr)
	}
	return out, nil
}

// ValidateMutations verifies replacement regexes/modes and path mutation inputs.
func ValidateMutations(reps []Replacement, paths []PathMutation) error {
	if _, err := compileReplacements(reps); err != nil {
		return err
	}
	for i, pm := range paths {
		if strings.TrimSpace(pm.Path) == "" {
			return fmt.Errorf("path_mutations[%d]: path is required", i)
		}
	}
	return nil
}

// Mutate applies replacements and path-targeted mutations to data while preserving
// outer/inner wire integrity (gRPC 5-byte frames, Protobuf varint lengths, nested
// JSON-in-string envelopes, Base64 segments, and URL/form encodings).
func Mutate(data []byte, contentType string, replacements []Replacement, pathMutations []PathMutation, maxDepth int) (*MutateResult, error) {
	if len(data) > maxPayload {
		return nil, errBudget
	}
	if maxDepth < 0 || maxDepth > depthLimit {
		return nil, fmt.Errorf("max_depth must be between 0 and %d", depthLimit)
	}
	reps, err := compileReplacements(replacements)
	if err != nil {
		return nil, err
	}
	if err := ValidateMutations(nil, pathMutations); err != nil {
		return nil, err
	}
	pathMap := make(map[string]any, len(pathMutations))
	matchedPaths := make(map[string]bool, len(pathMutations))
	for _, pm := range pathMutations {
		pathMap[strings.TrimSpace(pm.Path)] = pm.Value
	}

	media, _, _ := strings.Cut(contentType, ";")
	media = strings.ToLower(strings.TrimSpace(media))

	mutated, hits, format, err := mutateDispatch(data, media, "", reps, pathMap, matchedPaths, maxDepth)
	if err != nil {
		return nil, err
	}
	var unmatched []string
	for _, pm := range pathMutations {
		k := strings.TrimSpace(pm.Path)
		if !matchedPaths[k] {
			unmatched = append(unmatched, k)
		}
	}
	changed := hits > 0 && !bytes.Equal(data, mutated)
	if !changed {
		mutated = append([]byte(nil), data...)
	}
	summary := fmt.Sprintf("format=%s hits=%d bytes=%d->%d", format, hits, len(data), len(mutated))
	return &MutateResult{
		Changed:         changed,
		HitCount:        hits,
		OriginalByteLen: len(data),
		MutatedByteLen:  len(mutated),
		Summary:         summary,
		UnmatchedPaths:  unmatched,
		MutatedBytes:    mutated,
	}, nil
}

func wantsOnlyMode(reps []compiledReplacement, paths map[string]any, mode string) bool {
	if len(paths) > 0 || len(reps) == 0 {
		return false
	}
	for _, r := range reps {
		if r.Mode != mode {
			return false
		}
	}
	return true
}

func hasMode(reps []compiledReplacement, modes ...string) bool {
	for _, r := range reps {
		for _, m := range modes {
			if r.Mode == m {
				return true
			}
		}
	}
	return false
}

func recompress(data []byte, kind string) ([]byte, error) {
	var buf bytes.Buffer
	switch kind {
	case "gzip":
		zw := gzip.NewWriter(&buf)
		if _, err := zw.Write(data); err != nil {
			return nil, err
		}
		if err := zw.Close(); err != nil {
			return nil, err
		}
		return buf.Bytes(), nil
	case "zlib":
		zw := zlib.NewWriter(&buf)
		if _, err := zw.Write(data); err != nil {
			return nil, err
		}
		if err := zw.Close(); err != nil {
			return nil, err
		}
		return buf.Bytes(), nil
	default:
		return nil, fmt.Errorf("unsupported compression kind %q", kind)
	}
}

func mutateDispatch(data []byte, media, parent string, reps []compiledReplacement, paths map[string]any, matched map[string]bool, depth int) ([]byte, int, string, error) {
	// 0. Check compressed envelope first (mirrors decode(): genuine gzip/zlib payloads
	//    must be decompressed -> mutated -> recompressed rather than raw-replaced in place;
	//    a protobuf message whose first two bytes merely resemble a zlib header fails inflate
	//    and proceeds cleanly into protobuf wire detection below).
	compKind := compression(data)
	explicitComp := false
	if media == "application/gzip" || media == "application/x-gzip" {
		explicitComp = true
		compKind, media = "gzip", ""
	}
	if compKind != "" && depth > 0 && !(protobufMedia(media) && validWire(data, depth)) {
		dec, err := newDecoder(len(data), depth)
		if err != nil {
			return nil, 0, compKind, err
		}
		plain, infErr := dec.inflate(data, compKind)
		if infErr == nil {
			innerOut, hits, _, merr := mutateDispatch(plain, media, join(parent, compKind), reps, paths, matched, depth-1)
			if merr != nil {
				return nil, 0, compKind, merr
			}
			if hits == 0 {
				return data, 0, compKind, nil
			}
			repacked, rerr := recompress(innerOut, compKind)
			if rerr != nil {
				return nil, 0, compKind, rerr
			}
			return repacked, hits, compKind, nil
		}
		if explicitComp || errors.Is(infErr, errBudget) {
			return nil, 0, compKind, infErr
		}
	}

	// Pure literal/regex mode on non-compressed payload when caller explicitly requested it.
	if wantsOnlyMode(reps, paths, "literal") || wantsOnlyMode(reps, paths, "regex") {
		out, hits := applyRawReplacements(data, reps)
		return out, hits, "raw", nil
	}

	// 1. gRPC 5-byte framed streams.
	isGRPCMedia := media == "application/grpc" || strings.HasPrefix(media, "application/grpc+")
	if isGRPCMedia || ((media == "" || media == "application/octet-stream") && IsGRPC(data) && !isJSON(data)) {
		prevMatched := len(matched)
		out, hits, err := mutateGRPC(data, media, parent, reps, paths, matched, depth)
		if err == nil {
			return out, hits, "grpc", nil
		}
		if isGRPCMedia || len(matched) > prevMatched {
			return nil, 0, "grpc", err
		}
	}

	// 2. Raw Protobuf messages.
	isPBMedia := protobufMedia(media)
	if isPBMedia || (hasMode(reps, "protobuf") && validWire(data, depth)) || (!printable(data, false) && validWire(data, depth)) {
		pbPrefix := join(parent, "pb")
		prevMatched := len(matched)
		out, hits, err := mutateProtobuf(data, pbPrefix, reps, paths, matched, depth)
		if err == nil {
			return out, hits, "protobuf", nil
		}
		if isPBMedia || wantsOnlyMode(reps, paths, "protobuf") || len(matched) > prevMatched {
			return nil, 0, "protobuf", err
		}
	}

	// 3. JSON / nested JSON-in-string / embedded Base64.
	if media == "application/json" || strings.HasSuffix(media, "+json") || isJSON(data) {
		prevMatched := len(matched)
		out, hits, err := mutateJSONBytes(data, join(parent, "json"), reps, paths, matched, depth)
		if err == nil {
			return out, hits, "json", nil
		}
		if media == "application/json" || strings.HasSuffix(media, "+json") || len(matched) > prevMatched {
			return nil, 0, "json", err
		}
	}

	// 4. Form URL-encoded body.
	if media == "application/x-www-form-urlencoded" {
		out, hits, err := mutateFormBytes(data, join(parent, "form"), reps, paths, matched, depth)
		if err == nil {
			return out, hits, "form", nil
		}
		return nil, 0, "form", err
	}

	// 5. Standalone Base64 wrapping structured content.
	if depth > 0 && len(data) >= 2 && printable(data, false) {
		if b64Out, hits, ok, err := tryMutateBase64String(string(data), parent, reps, paths, matched, depth); err != nil {
			return nil, 0, "base64", err
		} else if ok {
			return []byte(b64Out), hits, "base64", nil
		}
	}

	// 6. URL / query string.
	if printable(data, true) {
		s := string(data)
		if _, ok := queryPart(s); ok {
			out, hits, err := mutateURLOrQuery(s, parent, reps, paths, matched, depth)
			if err == nil {
				return []byte(out), hits, "query", nil
			}
		}
	}

	// 7. Plain text / HTML / raw fallback.
	out, hits := applyRawReplacements(data, reps)
	return out, hits, "text", nil
}

// MutateProtobuf replaces matching string/bytes fields or path-addressed fields
// inside a schema-less Protobuf message, cascade-recomputing every enclosing
// wire_type=2 varint length prefix from leaf to root.
func MutateProtobuf(data []byte, replacements []Replacement, pathMutations []PathMutation, maxDepth int) ([]byte, int, error) {
	if len(data) > maxPayload {
		return nil, 0, errBudget
	}
	if maxDepth < 0 || maxDepth > depthLimit {
		return nil, 0, fmt.Errorf("max_depth must be between 0 and %d", depthLimit)
	}
	reps, err := compileReplacements(replacements)
	if err != nil {
		return nil, 0, err
	}
	if err := ValidateMutations(nil, pathMutations); err != nil {
		return nil, 0, err
	}
	pathMap := make(map[string]any, len(pathMutations))
	for _, pm := range pathMutations {
		pathMap[strings.TrimSpace(pm.Path)] = pm.Value
	}
	return mutateProtobuf(data, "", reps, pathMap, map[string]bool{}, maxDepth)
}

func mutateGRPC(data []byte, media, parent string, reps []compiledReplacement, paths map[string]any, matched map[string]bool, depth int) ([]byte, int, error) {
	dec, err := newDecoder(len(data), depth)
	if err != nil {
		return nil, 0, err
	}
	var out bytes.Buffer
	totalHits := 0
	frameIdx := 0
	rem := data
	for len(rem) > 0 {
		compressed, payload, rest, err := grpcFrame(rem)
		if err != nil {
			return nil, 0, fmt.Errorf("frame %d: %w", frameIdx, err)
		}
		rawFrame := rem[:len(rem)-len(rest)]
		framePath := indexPath(join(parent, "grpc"), frameIdx)
		workPayload := payload
		if compressed {
			workPayload, err = dec.inflate(payload, "gzip")
			if err != nil {
				return nil, 0, fmt.Errorf("compressed frame %d: %w", frameIdx, err)
			}
		}

		var mutatedPayload []byte
		var hits int
		switch {
		case media == "application/grpc+json":
			mutatedPayload, hits, err = mutateJSONBytes(workPayload, join(framePath, "json"), reps, paths, matched, depth)
		case len(workPayload) == 0:
			mutatedPayload, hits, err = workPayload, 0, nil
		case validWire(workPayload, depth):
			mutatedPayload, hits, err = mutateProtobuf(workPayload, join(framePath, "pb"), reps, paths, matched, depth)
		case media == "application/grpc+proto":
			return nil, 0, fmt.Errorf("frame %d contains invalid protobuf", frameIdx)
		default:
			mutatedPayload, hits = applyRawReplacements(workPayload, reps)
		}
		if err != nil {
			return nil, 0, err
		}
		if hits > 0 {
			totalHits += hits
			if len(mutatedPayload) > maxPayload {
				return nil, 0, errBudget
			}
			var hdr [5]byte
			hdr[0] = 0 // uncompressed after mutation
			binary.BigEndian.PutUint32(hdr[1:5], uint32(len(mutatedPayload)))
			out.Write(hdr[:])
			out.Write(mutatedPayload)
		} else {
			out.Write(rawFrame)
		}
		frameIdx++
		rem = rest
	}
	return out.Bytes(), totalHits, nil
}

func hasPathDescendant(paths map[string]any, prefix string) bool {
	if len(paths) == 0 || prefix == "" {
		return false
	}
	dotPrefix := prefix + "."
	for k := range paths {
		if strings.HasPrefix(k, dotPrefix) {
			return true
		}
	}
	return false
}

func lookupPath(paths map[string]any, matched map[string]bool, candidates ...string) (any, bool) {
	if len(paths) == 0 {
		return nil, false
	}
	for _, c := range candidates {
		if c == "" {
			continue
		}
		if v, ok := paths[c]; ok {
			if matched != nil {
				matched[c] = true
			}
			return v, true
		}
	}
	return nil, false
}

func mutateProtobuf(buf []byte, parent string, reps []compiledReplacement, paths map[string]any, matched map[string]bool, depth int) ([]byte, int, error) {
	var fields []wireField
	counts := make(map[uint32]int)
	rem := buf
	for len(rem) > 0 {
		f, err := readField(rem, depth)
		if err != nil {
			return nil, 0, err
		}
		if f.wire == 4 {
			return nil, 0, errors.New("unexpected protobuf end group")
		}
		fields = append(fields, f)
		counts[f.number]++
		rem = rem[len(f.raw):]
	}

	var out bytes.Buffer
	totalHits := 0
	seen := make(map[uint32]int)
	for _, f := range fields {
		baseNum := strconv.FormatUint(uint64(f.number), 10)
		fullPath := join(parent, baseNum)
		if counts[f.number] > 1 {
			idx := seen[f.number]
			fullPath = indexPath(fullPath, idx)
			seen[f.number]++
		}
		// Only strip leading "pb." for standalone protobuf messages so gRPC paths
		// (grpc[0].pb.1.3) never collide with a bare field number like "3".
		barePath := ""
		if strings.HasPrefix(fullPath, "pb.") {
			barePath = strings.TrimPrefix(fullPath, "pb.")
		}

		// Check direct path mutation first.
		if val, ok := lookupPath(paths, matched, fullPath, barePath); ok {
			if f.wire == 2 && !printable(f.data, false) && validWire(f.data, depth) {
				switch val.(type) {
				case map[string]any, []any:
					return nil, 0, fmt.Errorf("path %s: cannot replace nested protobuf message with raw JSON object/array; mutate child field paths instead", fullPath)
				}
			}
			encoded, err := encodeProtobufFieldValue(f.number, f.wire, val)
			if err != nil {
				return nil, 0, fmt.Errorf("path %s: %w", fullPath, err)
			}
			out.Write(encoded)
			totalHits++
			continue
		}

		switch f.wire {
		case 2:
			mutatedData, hits, err := mutateProtobufLengthDelimited(f.data, fullPath, barePath, reps, paths, matched, depth)
			if err != nil {
				return nil, 0, err
			}
			if hits > 0 {
				var tagAndLen []byte
				tagAndLen = binary.AppendUvarint(tagAndLen, uint64(f.number)<<3|2)
				tagAndLen = binary.AppendUvarint(tagAndLen, uint64(len(mutatedData)))
				out.Write(tagAndLen)
				out.Write(mutatedData)
				totalHits += hits
			} else {
				out.Write(f.raw)
			}
		case 3:
			if depth <= 0 {
				out.Write(f.raw)
				continue
			}
			mutatedData, hits, err := mutateProtobuf(f.data, fullPath, reps, paths, matched, depth-1)
			if err != nil {
				return nil, 0, err
			}
			if hits > 0 {
				var startTag, endTag []byte
				startTag = binary.AppendUvarint(startTag, uint64(f.number)<<3|3)
				endTag = binary.AppendUvarint(endTag, uint64(f.number)<<3|4)
				out.Write(startTag)
				out.Write(mutatedData)
				out.Write(endTag)
				totalHits += hits
			} else {
				out.Write(f.raw)
			}
		default:
			out.Write(f.raw)
		}
	}
	return out.Bytes(), totalHits, nil
}

func mutateProtobufLengthDelimited(data []byte, fullPath, barePath string, reps []compiledReplacement, paths map[string]any, matched map[string]bool, depth int) ([]byte, int, error) {
	// 1. Direct string/bytes match on a printable leaf (matches DecodeProtobuf's printable precedence).
	if printable(data, false) && !hasPathDescendant(paths, fullPath) && !hasPathDescendant(paths, barePath) {
		if b64Out, hits, ok, err := tryMutateBase64String(string(data), fullPath, reps, paths, matched, depth); err != nil {
			return nil, 0, err
		} else if ok && hits > 0 {
			return []byte(b64Out), hits, nil
		}
		if isJSON(data) && depth > 0 {
			if jOut, hits, err := mutateJSONBytes(data, join(fullPath, "json"), reps, paths, matched, depth-1); err == nil && hits > 0 {
				return jOut, hits, nil
			}
		}
		out, hits := applyProtobufLeafReplacements(data, reps)
		if hits > 0 {
			return out, hits, nil
		}
		// Still check if a printable byte slice is actually a nested protobuf containing a target.
		if depth > 0 && validWire(data, depth-1) {
			if childOut, childHits, err := mutateProtobuf(data, fullPath, reps, paths, matched, depth-1); err == nil && childHits > 0 {
				return childOut, childHits, nil
			}
		}
		return data, 0, nil
	}

	// 2. Nested Protobuf message: recurse and cascade varint lengths upward.
	if depth > 0 && validWire(data, depth-1) {
		childOut, childHits, err := mutateProtobuf(data, fullPath, reps, paths, matched, depth-1)
		if err == nil && childHits > 0 {
			return childOut, childHits, nil
		}
	}

	// 3. Printable multiline string leaf (e.g. HTML/JSON embedded in protobuf field).
	if printable(data, true) {
		if isJSON(data) && depth > 0 {
			if jOut, hits, err := mutateJSONBytes(data, join(fullPath, "json"), reps, paths, matched, depth-1); err == nil && hits > 0 {
				return jOut, hits, nil
			}
		}
		out, hits := applyProtobufLeafReplacements(data, reps)
		return out, hits, nil
	}

	// 4. Opaque raw binary blob: only mutate if an exact byte replacement matches the entire leaf.
	for _, r := range reps {
		if bytes.Equal(data, []byte(r.From)) {
			return []byte(r.To), 1, nil
		}
	}
	return data, 0, nil
}

func applyProtobufLeafReplacements(data []byte, reps []compiledReplacement) ([]byte, int) {
	cur := string(data)
	hits := 0
	for _, r := range reps {
		switch r.Mode {
		case "regex":
			if r.re != nil && r.re.MatchString(cur) {
				matches := r.re.FindAllStringIndex(cur, -1)
				cur = r.re.ReplaceAllString(cur, r.To)
				hits += len(matches)
			}
		default:
			if n := strings.Count(cur, r.From); n > 0 {
				cur = strings.ReplaceAll(cur, r.From, r.To)
				hits += n
			}
		}
	}
	if hits == 0 {
		return data, 0
	}
	return []byte(cur), hits
}

func encodeProtobufFieldValue(number uint32, wire int, val any) ([]byte, error) {
	var out []byte
	out = binary.AppendUvarint(out, uint64(number)<<3|uint64(wire))
	switch wire {
	case 0:
		u, err := toUint64(val)
		if err != nil {
			return nil, err
		}
		return binary.AppendUvarint(out, u), nil
	case 1:
		u, err := toUint64(val)
		if err != nil {
			return nil, err
		}
		var b [8]byte
		binary.LittleEndian.PutUint64(b[:], u)
		return append(out, b[:]...), nil
	case 5:
		u, err := toUint64(val)
		if err != nil {
			return nil, err
		}
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], uint32(u))
		return append(out, b[:]...), nil
	case 2:
		payload, err := toBytes(val)
		if err != nil {
			return nil, err
		}
		out = binary.AppendUvarint(out, uint64(len(payload)))
		return append(out, payload...), nil
	default:
		return nil, fmt.Errorf("path mutation unsupported on wire type %d", wire)
	}
}

func toUint64(val any) (uint64, error) {
	switch v := val.(type) {
	case uint64:
		return v, nil
	case int64:
		if v < 0 {
			return uint64(v), nil
		}
		return uint64(v), nil
	case int:
		return uint64(v), nil
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) || math.Trunc(v) != v {
			return 0, fmt.Errorf("non-integral float value %v for integer wire field", v)
		}
		if v < math.MinInt64 || v >= 18446744073709551616.0 {
			return 0, fmt.Errorf("out-of-range numeric value %v for 64-bit integer field", v)
		}
		if v < 0 {
			return uint64(int64(v)), nil
		}
		return uint64(v), nil
	case json.Number:
		if u, err := strconv.ParseUint(v.String(), 10, 64); err == nil {
			return u, nil
		}
		if i, err := strconv.ParseInt(v.String(), 10, 64); err == nil {
			return uint64(i), nil
		}
		return 0, fmt.Errorf("invalid integer value %q", v.String())
	case bool:
		if v {
			return 1, nil
		}
		return 0, nil
	case string:
		if u, err := strconv.ParseUint(strings.TrimSpace(v), 10, 64); err == nil {
			return u, nil
		}
		if i, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err == nil {
			return uint64(i), nil
		}
		return 0, fmt.Errorf("invalid integer value %q", v)
	default:
		return 0, fmt.Errorf("cannot convert %T to integer", val)
	}
}

func toBytes(val any) ([]byte, error) {
	switch v := val.(type) {
	case string:
		if strings.HasPrefix(v, "hex:") {
			return hex.DecodeString(strings.TrimPrefix(v, "hex:"))
		}
		if strings.HasPrefix(v, "b64:") {
			return base64Bytes(strings.TrimPrefix(v, "b64:"))
		}
		return []byte(v), nil
	case []byte:
		return v, nil
	default:
		return json.Marshal(v)
	}
}

// --- Nested Envelope (JSON, Base64, Form, URL Query) Mutation ---

func marshalJSONNoEscape(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func mutateJSONBytes(data []byte, path string, reps []compiledReplacement, paths map[string]any, matched map[string]bool, depth int) ([]byte, int, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var root any
	if err := dec.Decode(&root); err != nil {
		return nil, 0, err
	}
	mutated, hits, err := mutateJSONNode(root, path, reps, paths, matched, depth)
	if err != nil {
		return nil, 0, err
	}
	if hits == 0 {
		return data, 0, nil
	}
	out, err := marshalJSONNoEscape(mutated)
	if err != nil {
		return nil, 0, err
	}
	return out, hits, nil
}

func mutateJSONNode(node any, path string, reps []compiledReplacement, paths map[string]any, matched map[string]bool, depth int) (any, int, error) {
	if val, ok := lookupPath(paths, matched, path, strings.TrimPrefix(path, "json.")); ok {
		return val, 1, nil
	}
	switch v := node.(type) {
	case map[string]any:
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		hits := 0
		for _, k := range keys {
			childPath := propertyPath(path, k)
			nv, ch, err := mutateJSONNode(v[k], childPath, reps, paths, matched, depth)
			if err != nil {
				return nil, 0, err
			}
			if ch > 0 {
				v[k] = nv
				hits += ch
			}
		}
		return v, hits, nil
	case []any:
		hits := 0
		for i := range v {
			childPath := indexPath(path, i)
			nv, ch, err := mutateJSONNode(v[i], childPath, reps, paths, matched, depth)
			if err != nil {
				return nil, 0, err
			}
			if ch > 0 {
				v[i] = nv
				hits += ch
			}
		}
		return v, hits, nil
	case string:
		nv, hits, err := mutateNestedString(v, path, reps, paths, matched, depth)
		if err != nil {
			return nil, 0, err
		}
		return nv, hits, nil
	default:
		return node, 0, nil
	}
}

func mutateNestedString(s, path string, reps []compiledReplacement, paths map[string]any, matched map[string]bool, depth int) (string, int, error) {
	if depth > 0 {
		if isJSON([]byte(s)) {
			out, hits, err := mutateJSONBytes([]byte(s), join(path, "json"), reps, paths, matched, depth-1)
			if err == nil && hits > 0 {
				return string(out), hits, nil
			}
		} else if b64Out, hits, ok, err := tryMutateBase64String(s, path, reps, paths, matched, depth); err != nil {
			return "", 0, err
		} else if ok && hits > 0 {
			return b64Out, hits, nil
		}
	}
	out, hits := applyStringReplacements(s, reps)
	return out, hits, nil
}

func base64CodecFor(s string) *base64.Encoding {
	codec := base64.StdEncoding
	if strings.ContainsAny(s, "-_") {
		codec = base64.URLEncoding
	}
	if !strings.HasSuffix(s, "=") {
		codec = codec.WithPadding(base64.NoPadding)
	}
	return codec
}

func tryMutateBase64String(s, parent string, reps []compiledReplacement, paths map[string]any, matched map[string]bool, depth int) (string, int, bool, error) {
	if depth <= 0 || len(s) < 2 {
		return "", 0, false, nil
	}
	decoded, err := base64Bytes(s)
	if err != nil || !structured(decoded) {
		return "", 0, false, nil
	}
	mutated, hits, _, err := mutateDispatch(decoded, "", join(parent, "b64"), reps, paths, matched, depth-1)
	if err != nil {
		return "", 0, false, err
	}
	if hits == 0 {
		return s, 0, true, nil
	}
	codec := base64CodecFor(s)
	return codec.EncodeToString(mutated), hits, true, nil
}

func mutateFormBytes(data []byte, parent string, reps []compiledReplacement, paths map[string]any, matched map[string]bool, depth int) ([]byte, int, error) {
	raw := string(data)
	out, hits, err := mutateQueryString(raw, parent, reps, paths, matched, depth)
	if err != nil {
		return nil, 0, err
	}
	return []byte(out), hits, nil
}

func mutateURLOrQuery(raw, parent string, reps []compiledReplacement, paths map[string]any, matched map[string]bool, depth int) (string, int, error) {
	switch {
	case strings.HasPrefix(raw, "?"):
		q, frag, hasFrag := strings.Cut(raw[1:], "#")
		mutQ, hits, err := mutateQueryString(q, join(parent, "query"), reps, paths, matched, depth)
		if err != nil || hits == 0 {
			return raw, 0, err
		}
		res := "?" + mutQ
		if hasFrag {
			res += "#" + frag
		}
		return res, hits, nil
	case strings.HasPrefix(raw, "/"), strings.HasPrefix(raw, "http://"), strings.HasPrefix(raw, "https://"):
		u, err := url.Parse(raw)
		if err != nil || u.RawQuery == "" {
			out, hits := applyStringReplacements(raw, reps)
			return out, hits, nil
		}
		mutQ, hits, err := mutateQueryString(u.RawQuery, join(parent, "query"), reps, paths, matched, depth)
		if err != nil || hits == 0 {
			return raw, 0, err
		}
		u.RawQuery = mutQ
		return u.String(), hits, nil
	default:
		return mutateQueryString(raw, join(parent, "query"), reps, paths, matched, depth)
	}
}

func mutateQueryString(raw, parent string, reps []compiledReplacement, paths map[string]any, matched map[string]bool, depth int) (string, int, error) {
	type kv struct {
		key      string
		val      string
		rawPair  string
		hasEqual bool
	}
	parts := strings.Split(raw, "&")
	entries := make([]kv, 0, len(parts))
	counts := make(map[string]int)
	for _, part := range parts {
		if part == "" {
			entries = append(entries, kv{rawPair: part})
			continue
		}
		rk, rv, hasEq := strings.Cut(part, "=")
		k, err1 := url.QueryUnescape(rk)
		v, err2 := url.QueryUnescape(rv)
		if err1 != nil || err2 != nil {
			return "", 0, errors.New("invalid url-encoded query")
		}
		entries = append(entries, kv{key: k, val: v, rawPair: part, hasEqual: hasEq})
		counts[k]++
	}

	seen := make(map[string]int)
	outParts := make([]string, len(entries))
	totalHits := 0
	for i, e := range entries {
		if e.rawPair == "" {
			outParts[i] = ""
			continue
		}
		fieldPath := propertyPath(parent, e.key)
		if counts[e.key] > 1 {
			fieldPath = indexPath(fieldPath, seen[e.key])
			seen[e.key]++
		}
		if directVal, ok := lookupPath(paths, matched, fieldPath); ok {
			var strVal string
			switch dv := directVal.(type) {
			case string:
				strVal = dv
			default:
				b, _ := marshalJSONNoEscape(dv)
				strVal = string(b)
			}
			outParts[i] = url.QueryEscape(e.key) + "=" + url.QueryEscape(strVal)
			totalHits++
			continue
		}
		nv, hits, err := mutateNestedString(e.val, fieldPath, reps, paths, matched, depth)
		if err != nil {
			return "", 0, err
		}
		if hits > 0 {
			totalHits += hits
			if e.hasEqual {
				outParts[i] = url.QueryEscape(e.key) + "=" + url.QueryEscape(nv)
			} else {
				outParts[i] = url.QueryEscape(e.key)
			}
		} else {
			outParts[i] = e.rawPair
		}
	}
	if totalHits == 0 {
		return raw, 0, nil
	}
	return strings.Join(outParts, "&"), totalHits, nil
}

func applyStringReplacements(s string, reps []compiledReplacement) (string, int) {
	cur := s
	hits := 0
	for _, r := range reps {
		switch r.Mode {
		case "regex":
			if r.re != nil && r.re.MatchString(cur) {
				matches := r.re.FindAllStringIndex(cur, -1)
				cur = r.re.ReplaceAllString(cur, r.To)
				hits += len(matches)
			}
		default:
			if n := strings.Count(cur, r.From); n > 0 {
				cur = strings.ReplaceAll(cur, r.From, r.To)
				hits += n
			}
		}
	}
	return cur, hits
}

func applyRawReplacements(data []byte, reps []compiledReplacement) ([]byte, int) {
	cur := data
	hits := 0
	for _, r := range reps {
		switch r.Mode {
		case "regex":
			if r.re != nil && r.re.Match(cur) {
				matches := r.re.FindAllIndex(cur, -1)
				cur = r.re.ReplaceAll(cur, []byte(r.To))
				hits += len(matches)
			}
		default:
			from := []byte(r.From)
			if n := bytes.Count(cur, from); n > 0 {
				cur = bytes.ReplaceAll(cur, from, []byte(r.To))
				hits += n
			}
		}
	}
	return cur, hits
}

// MutateInput accepts the JSON request shared by the protocol_mutate tool and HTTP API.
func MutateInput(input json.RawMessage) (*MutateResult, error) {
	var req struct {
		Data           *string        `json:"data"`
		InputEncoding  string         `json:"input_encoding"`
		OutputEncoding string         `json:"output_encoding"`
		ContentType    string         `json:"content_type"`
		MaxDepth       *int           `json:"max_depth"`
		Replacements   []Replacement  `json:"replacements"`
		PathMutations  []PathMutation `json:"path_mutations"`
	}
	dec := json.NewDecoder(bytes.NewReader(input))
	dec.UseNumber()
	if err := dec.Decode(&req); err != nil {
		return nil, err
	}
	if req.Data == nil {
		return nil, errors.New("data is required")
	}
	if len(req.Replacements) == 0 && len(req.PathMutations) == 0 {
		return nil, errors.New("at least one replacement or path_mutation is required")
	}
	s := *req.Data
	if len(s) > 3*maxPayload {
		return nil, errBudget
	}
	var data []byte
	var detectedInEnc string
	var err error
	switch strings.ToLower(strings.TrimSpace(req.InputEncoding)) {
	case "", "auto":
		data = []byte(s)
		detectedInEnc = "utf8"
		trim := strings.TrimSpace(s)
		if decoded, e := hex.DecodeString(trim); e == nil && structured(decoded) {
			data = decoded
			detectedInEnc = "hex"
		} else if decoded, e := base64Bytes(trim); e == nil && structured(decoded) {
			data = decoded
			detectedInEnc = "base64"
		}
	case "utf8":
		if !utf8.ValidString(s) {
			return nil, errors.New("data is invalid UTF-8")
		}
		data = []byte(s)
		detectedInEnc = "utf8"
	case "hex":
		data, err = hex.DecodeString(strings.TrimSpace(s))
		detectedInEnc = "hex"
	case "base64":
		data, err = base64Bytes(strings.TrimSpace(s))
		detectedInEnc = "base64"
	default:
		return nil, fmt.Errorf("unknown input_encoding %q", req.InputEncoding)
	}
	if err != nil {
		return nil, err
	}
	depth := 6
	if req.MaxDepth != nil {
		depth = *req.MaxDepth
	}
	res, err := Mutate(data, req.ContentType, req.Replacements, req.PathMutations, depth)
	if err != nil {
		return nil, err
	}

	outEnc := strings.ToLower(strings.TrimSpace(req.OutputEncoding))
	if outEnc == "" || outEnc == "same" {
		outEnc = detectedInEnc
	}
	switch outEnc {
	case "utf8":
		if utf8.Valid(res.MutatedBytes) {
			res.Output = string(res.MutatedBytes)
		} else {
			outEnc = "base64"
			res.Output = base64.StdEncoding.EncodeToString(res.MutatedBytes)
		}
	case "base64":
		res.Output = base64.StdEncoding.EncodeToString(res.MutatedBytes)
	case "hex":
		res.Output = hex.EncodeToString(res.MutatedBytes)
	default:
		return nil, fmt.Errorf("unknown output_encoding %q", req.OutputEncoding)
	}
	res.OutputEncoding = outEnc
	return res, nil
}
