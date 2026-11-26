package protocol

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"unicode/utf8"

	actool "github.com/Autumn-27/norma/tool"
)

// DecodeInput accepts the JSON request shared by the offline tool and HTTP API.
func DecodeInput(input json.RawMessage) (*View, error) {
	var req struct {
		Data          *string `json:"data"`
		InputEncoding string  `json:"input_encoding"`
		ContentType   string  `json:"content_type"`
		MaxDepth      *int    `json:"max_depth"`
	}
	if err := json.Unmarshal(input, &req); err != nil {
		return nil, err
	}
	if req.Data == nil {
		return nil, errors.New("data is required")
	}
	s := *req.Data
	if len(s) > 3*maxPayload {
		return nil, errBudget
	}
	var data []byte
	var err error
	switch strings.ToLower(strings.TrimSpace(req.InputEncoding)) {
	case "", "auto":
		data = []byte(s)
		trim := strings.TrimSpace(s)
		if decoded, e := hex.DecodeString(trim); e == nil && structured(decoded) {
			data = decoded
		} else if decoded, e := base64Bytes(trim); e == nil && structured(decoded) {
			data = decoded
		}
	case "utf8":
		if !utf8.ValidString(s) {
			return nil, errors.New("data is invalid UTF-8")
		}
		data = []byte(s)
	case "hex":
		data, err = hex.DecodeString(strings.TrimSpace(s))
	case "base64":
		data, err = base64Bytes(strings.TrimSpace(s))
	case "url":
		// Already-delimited URLs and forms must retain escaped separators.
		// Each parameter value receives exactly one unescape in params.
		if _, ok := queryPart(s); ok {
			data = []byte(s)
		} else {
			var decoded string
			decoded, err = url.QueryUnescape(s)
			data = []byte(decoded)
		}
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
	return Decode(data, req.ContentType, depth)
}

func Tools() []actool.CoreTool {
	readonly := func(json.RawMessage) bool { return true }
	decodeTool := actool.Build(actool.Spec{
		Name:        "protocol_decode",
		Description: "递归解码原始或嵌套编码报文（URL/表单、嵌套 JSON 字符串、Base64、gzip/deflate、5 字节 gRPC 帧、无 .proto 的二进制 Protobuf Wire Tree），返回带稳定路径的字段树、提取字符串及整数/枚举槽位。",
		Schema: map[string]any{
			"type":     "object",
			"required": []string{"data"},
			"properties": map[string]any{
				"data":           map[string]any{"type": "string", "description": "待解码报文（原始文本/URL/JSON、Base64 或 hex）"},
				"input_encoding": map[string]any{"type": "string", "enum": []string{"auto", "utf8", "base64", "hex", "url"}, "default": "auto"},
				"content_type":   map[string]any{"type": "string", "description": "可选格式提示，如 application/grpc+proto、application/x-protobuf、application/x-www-form-urlencoded、application/json"},
				"max_depth":      map[string]any{"type": "integer", "default": 6},
			},
		},
		ReadOnly: readonly, Concurrent: readonly,
		Run: func(_ context.Context, input json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			view, err := DecodeInput(input)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			out, err := json.Marshal(view)
			if err != nil {
				return actool.Result{}, err
			}
			return actool.Text(string(out)), nil
		},
	})
	mutateTool := actool.Build(actool.Spec{
		Name:        "protocol_mutate",
		Description: "离线预演报文改写（字符串替换或按 protocol_decode 返回的 path 修改字段），自动级联重算嵌套 JSON 字符串、Base64、Protobuf wire_type=2 Varint 长度及 gRPC 5 字节帧长，上线实时代理规则前可先用它校验结构完整性。",
		Schema: map[string]any{
			"type":     "object",
			"required": []string{"data"},
			"properties": map[string]any{
				"data":            map[string]any{"type": "string", "description": "原始报文（文本、Base64 或 hex）"},
				"input_encoding":  map[string]any{"type": "string", "enum": []string{"auto", "utf8", "base64", "hex"}, "default": "auto"},
				"output_encoding": map[string]any{"type": "string", "enum": []string{"same", "utf8", "base64", "hex"}, "default": "same"},
				"content_type":    map[string]any{"type": "string", "description": "可选格式提示，如 application/grpc+proto"},
				"max_depth":       map[string]any{"type": "integer", "default": 6},
				"replacements": map[string]any{
					"type": "array",
					"items": map[string]any{
						"type":     "object",
						"required": []string{"from", "to"},
						"properties": map[string]any{
							"from": map[string]any{"type": "string"},
							"to":   map[string]any{"type": "string"},
							"mode": map[string]any{"type": "string", "enum": []string{"auto", "literal", "regex", "protobuf", "nested"}, "default": "auto"},
						},
					},
				},
				"path_mutations": map[string]any{
					"type": "array",
					"items": map[string]any{
						"type":     "object",
						"required": []string{"path", "value"},
						"properties": map[string]any{
							"path":  map[string]any{"type": "string", "description": "来自 protocol_decode 的字段路径"},
							"value": map[string]any{"description": "目标新值（字符串/数字/布尔/null/数组/对象）"},
						},
					},
				},
			},
		},
		ReadOnly: readonly, Concurrent: readonly,
		Run: func(_ context.Context, input json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			res, err := MutateInput(input)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			out, err := json.Marshal(res)
			if err != nil {
				return actool.Result{}, err
			}
			return actool.Text(string(out)), nil
		},
	})
	return []actool.CoreTool{decodeTool, mutateTool}
}

func SeedToolMetas() []actool.CoreTool { return Tools() }
