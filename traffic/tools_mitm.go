package traffic

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/Autumn-27/artex/protocol"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// DecodedExchange is the structured decoded view of a captured exchange (and its
// pre-mutation snapshot if a MITM rewrite rule modified the flow).
type DecodedExchange struct {
	ID              string         `json:"id"`
	URL             string         `json:"url"`
	Method          string         `json:"method"`
	Status          int            `json:"status"`
	ClientIP        string         `json:"client_ip,omitempty"`
	Mutated         bool           `json:"mutated"`
	AppliedRules    []string       `json:"applied_rules,omitempty"`
	RequestHead     string         `json:"request_head,omitempty"`
	OrigRequestHead string         `json:"orig_request_head,omitempty"`
	ResponseHead    string         `json:"response_head,omitempty"`
	OrigRespHead    string         `json:"orig_response_head,omitempty"`
	RequestQuery    *protocol.View `json:"request_query,omitempty"`
	RequestBody     *protocol.View `json:"request_body,omitempty"`
	OrigRequestBody *protocol.View `json:"orig_request_body,omitempty"`
	ResponseBody    *protocol.View `json:"response_body,omitempty"`
	OrigResponse    *protocol.View `json:"orig_response_body,omitempty"`
}

func (t *Traffic) readStoredBytes(inline []byte, blob sql.NullString) ([]byte, error) {
	if blob.Valid && blob.String != "" {
		data, _, err := t.BlobRange(blob.String, 0, maxIndexBody)
		if err != nil {
			return nil, err
		}
		return data, nil
	}
	return inline, nil
}

func headerValueFromHead(head, name string) string {
	want := strings.ToLower(name) + ":"
	for _, line := range strings.Split(head, "\n") {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(line)), want) {
			_, v, _ := strings.Cut(line, ":")
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// DecodeExchange loads a captured exchange and decodes its request/response
// layers via protocol.Decode (auto-decompressing gzip/deflate bodies).
func (t *Traffic) DecodeExchange(id, part string, maxDepth int) (*DecodedExchange, error) {
	if t == nil || t.db == nil {
		return nil, errors.New("traffic store is not initialized")
	}
	if maxDepth <= 0 {
		maxDepth = 6
	}
	part = strings.ToLower(strings.TrimSpace(part))
	if part == "" {
		part = "both"
	}
	switch part {
	case "both", "request", "response":
	default:
		return nil, fmt.Errorf("invalid part %q (use both, request, or response)", part)
	}

	var (
		method, rawURL, ct, clientIP, appliedRaw string
		status, mutatedInt                       int
		reqHead, respHead                        string
		reqBody, respBody                        []byte
		reqBlob, respBlob                        sql.NullString
		origReqHead, origRespHead                string
		origReqBody, origRespBody                []byte
		origReqBlob, origRespBlob                sql.NullString
	)
	err := t.db.QueryRow(`SELECT
		e.method, e.url, e.status, e.content_type, e.client_ip, e.mutated, e.applied_rules,
		b.req_head, b.req_body, b.req_blob, b.resp_head, b.resp_body, b.resp_blob,
		b.orig_req_head, b.orig_req_body, b.orig_req_blob, b.orig_resp_head, b.orig_resp_body, b.orig_resp_blob
		FROM exchanges e JOIN exchange_bodies b ON b.id = e.id WHERE e.id = ?`, id).Scan(
		&method, &rawURL, &status, &ct, &clientIP, &mutatedInt, &appliedRaw,
		&reqHead, &reqBody, &reqBlob, &respHead, &respBody, &respBlob,
		&origReqHead, &origReqBody, &origReqBlob, &origRespHead, &origRespBody, &origRespBlob,
	)
	if err != nil {
		return nil, err
	}

	out := &DecodedExchange{
		ID:       id,
		URL:      rawURL,
		Method:   method,
		Status:   status,
		ClientIP: clientIP,
		Mutated:  mutatedInt != 0,
	}
	if strings.TrimSpace(appliedRaw) != "" {
		for _, r := range strings.Split(appliedRaw, ",") {
			if r = strings.TrimSpace(r); r != "" {
				out.AppliedRules = append(out.AppliedRules, r)
			}
		}
	}

	decodeSide := func(head string, inline []byte, blob sql.NullString, fallbackCT string) *protocol.View {
		raw, rerr := t.readStoredBytes(inline, blob)
		if rerr != nil || len(raw) == 0 {
			return nil
		}
		if ce := headerValueFromHead(head, "Content-Encoding"); ce != "" && !strings.EqualFold(ce, "identity") {
			if dec, derr := decompressBodyBytes(raw, ce); derr == nil {
				raw = dec
			}
		}
		sideCT := headerValueFromHead(head, "Content-Type")
		if sideCT == "" {
			sideCT = fallbackCT
		}
		v, derr := protocol.Decode(raw, sideCT, maxDepth)
		if derr != nil {
			return nil
		}
		return v
	}

	if part == "both" || part == "request" {
		if out.Mutated && origReqHead != "" {
			out.RequestHead = reqHead
			out.OrigRequestHead = origReqHead
		}
		if u, uerr := url.Parse(rawURL); uerr == nil && u.RawQuery != "" {
			if qv, qerr := protocol.Decode([]byte(rawURL), "", maxDepth); qerr == nil {
				out.RequestQuery = qv
			}
		}
		out.RequestBody = decodeSide(reqHead, reqBody, reqBlob, "")
		if out.Mutated && (len(origReqBody) > 0 || (origReqBlob.Valid && origReqBlob.String != "")) {
			out.OrigRequestBody = decodeSide(origReqHead, origReqBody, origReqBlob, "")
		}
	}
	if part == "both" || part == "response" {
		if out.Mutated && origRespHead != "" {
			out.ResponseHead = respHead
			out.OrigRespHead = origRespHead
		}
		out.ResponseBody = decodeSide(respHead, respBody, respBlob, ct)
		if out.Mutated && (len(origRespBody) > 0 || (origRespBlob.Valid && origRespBlob.String != "")) {
			out.OrigResponse = decodeSide(origRespHead, origRespBody, origRespBlob, ct)
		}
	}
	return out, nil
}

func (t *Traffic) mitmTools() []actool.CoreTool {
	allow := func(context.Context, json.RawMessage, permission.Context) permission.Decision {
		return permission.Allowed()
	}
	ro := func(json.RawMessage) bool { return true }

	decodeTool := actool.Build(actool.Spec{
		Name:        "traffic_decode",
		Description: "按流量 id 自动解压（gzip/br/zstd/deflate，含压缩 HTML/JSON）并递归解码已抓请求/响应（支持 gRPC 5 字节帧、无 .proto 二进制 Protobuf、嵌套 JSON/Base64 RPC 与 URL 参数）；若该流量命中过代理改写规则，同时展示改写前后结构与 Header 对比。",
		Schema: map[string]any{
			"type":     "object",
			"required": []any{"id"},
			"properties": map[string]any{
				"id":        map[string]any{"type": "string", "description": "traffic_search 返回的完整流量 ID"},
				"part":      map[string]any{"type": "string", "enum": []string{"both", "request", "response"}, "default": "both"},
				"max_depth": map[string]any{"type": "integer", "default": 6},
			},
		},
		ReadOnly: ro, Concurrent: ro, Permissions: allow,
		Run: func(_ context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var a struct {
				ID       string `json:"id"`
				Part     string `json:"part"`
				MaxDepth int    `json:"max_depth"`
			}
			jdec := json.NewDecoder(strings.NewReader(string(in)))
			jdec.UseNumber()
			if err := jdec.Decode(&a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			if strings.TrimSpace(a.ID) == "" {
				return actool.Errorf("id is required"), nil
			}
			dec, err := t.DecodeExchange(a.ID, a.Part, a.MaxDepth)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			b, err := json.Marshal(dec)
			if err != nil {
				return actool.Result{}, err
			}
			return actool.Text(clip(string(b), 12000)), nil
		},
	})

	upsertTool := actool.Build(actool.Spec{
		Name:        "mitm_rule_upsert",
		Description: "在记录代理上创建或更新一条实时请求/响应双向改写规则（无需重启代理或手写客户端脚本，下一条匹配流量即生效）。既支持 direction=response 改写服务端下发的 HTML/JSON/二进制 gRPC Protobuf 响应以反向驱动真实客户端，也支持 direction=request/both 改写上行报文；默认开启 force_identity_encoding 降级压缩头，自动重算嵌套 JSON/Base64、Protobuf Varint 长度与 gRPC 帧头。",
		Schema: map[string]any{
			"type":     "object",
			"required": []any{"name", "host", "direction"},
			"properties": map[string]any{
				"id":                      map[string]any{"type": "string", "description": "已有规则 ID（留空则新建）"},
				"name":                    map[string]any{"type": "string", "description": "规则名称"},
				"enabled":                 map[string]any{"type": "boolean", "default": true},
				"host":                    map[string]any{"type": "string", "description": "目标主机名或通配后缀，如 api.example.test 或 *.example.test"},
				"url_regex":               map[string]any{"type": "string", "description": "可选：匹配完整 URL 的 Go 正则"},
				"method":                  map[string]any{"type": "string", "description": "可选：HTTP 方法过滤（如 GET/POST）"},
				"client_ip":               map[string]any{"type": "string", "description": "可选：仅对该来源设备 IP 生效"},
				"direction":               map[string]any{"type": "string", "enum": []string{"response", "request", "both"}},
				"force_identity_encoding": map[string]any{"type": "boolean", "default": true, "description": "自动将匹配请求头 Accept-Encoding 与 grpc-accept-encoding 改写为 identity，避免上游压缩阻碍响应改写"},
				"request_headers_set":     map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}},
				"request_headers_delete":  map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
				"response_headers_set":    map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}},
				"response_headers_delete": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
				"replacements": map[string]any{
					"type":        "array",
					"description": "仅作用于请求/响应正文(Body)的替换规则（修改 HTTP Header 请用 request_headers_set / response_headers_set）",
					"items": map[string]any{
						"type":     "object",
						"required": []any{"from", "to"},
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
						"required": []any{"path", "value"},
						"properties": map[string]any{
							"path":  map[string]any{"type": "string"},
							"value": map[string]any{},
						},
					},
				},
			},
		},
		Permissions: allow,
		Run: func(_ context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var a struct {
				ID                    string                  `json:"id"`
				Name                  string                  `json:"name"`
				Enabled               *bool                   `json:"enabled"`
				Host                  string                  `json:"host"`
				URLRegex              string                  `json:"url_regex"`
				Method                string                  `json:"method"`
				ClientIP              string                  `json:"client_ip"`
				Direction             string                  `json:"direction"`
				ForceIdentityEncoding *bool                   `json:"force_identity_encoding"`
				RequestHeadersSet     map[string]string       `json:"request_headers_set"`
				RequestHeadersDelete  []string                `json:"request_headers_delete"`
				ResponseHeadersSet    map[string]string       `json:"response_headers_set"`
				ResponseHeadersDelete []string                `json:"response_headers_delete"`
				Replacements          []protocol.Replacement  `json:"replacements"`
				PathMutations         []protocol.PathMutation `json:"path_mutations"`
			}
			jdec := json.NewDecoder(strings.NewReader(string(in)))
			jdec.UseNumber()
			if err := jdec.Decode(&a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			enabled := true
			if a.Enabled != nil {
				enabled = *a.Enabled
			}
			forceID := true
			if a.ForceIdentityEncoding != nil {
				forceID = *a.ForceIdentityEncoding
			}
			rule, status, err := t.UpsertRule(RewriteRule{
				ID:                    a.ID,
				Name:                  a.Name,
				Enabled:               enabled,
				Host:                  a.Host,
				URLRegex:              a.URLRegex,
				Method:                a.Method,
				ClientIP:              a.ClientIP,
				Direction:             a.Direction,
				ForceIdentityEncoding: forceID,
				RequestHeadersSet:     a.RequestHeadersSet,
				RequestHeadersDelete:  a.RequestHeadersDelete,
				ResponseHeadersSet:    a.ResponseHeadersSet,
				ResponseHeadersDelete: a.ResponseHeadersDelete,
				Replacements:          a.Replacements,
				PathMutations:         a.PathMutations,
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			b, _ := json.Marshal(map[string]any{"rule": rule, "status": status})
			return actool.Text(string(b)), nil
		},
	})

	listTool := actool.Build(actool.Spec{
		Name:        "mitm_rule_list",
		Description: "列出当前记录代理上所有 MITM 改写规则及其命中次数(hit_count)与最后命中时间，以及代理地址和 CA 路径。",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"enabled_only": map[string]any{"type": "boolean", "default": false},
			},
		},
		ReadOnly: ro, Concurrent: ro, Permissions: allow,
		Run: func(_ context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var a struct {
				EnabledOnly bool `json:"enabled_only"`
			}
			_ = json.Unmarshal(in, &a)
			b, _ := json.Marshal(map[string]any{
				"rules":         t.ListRules(a.EnabledOnly),
				"proxy_addr":    t.ProxyAddr(),
				"listen_addr":   t.ListenAddr(),
				"lan_addresses": t.LANAddresses(),
				"ca_cert_path":  t.CACertPath(),
			})
			return actool.Text(string(b)), nil
		},
	})

	deleteTool := actool.Build(actool.Spec{
		Name:        "mitm_rule_delete",
		Description: "按 id 删除一条 MITM 改写规则，或设 all=true 清空全部临时规则。测试完成后务必清理不再需要的临时规则。",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"id":  map[string]any{"type": "string", "description": "要删除的规则 ID"},
				"all": map[string]any{"type": "boolean", "default": false, "description": "设为 true 清空全部规则"},
			},
		},
		Permissions: allow,
		Run: func(_ context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var a struct {
				ID  string `json:"id"`
				All bool   `json:"all"`
			}
			jdec := json.NewDecoder(strings.NewReader(string(in)))
			jdec.UseNumber()
			if err := jdec.Decode(&a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			var n int64
			var err error
			if a.All {
				n, err = t.ClearRules()
			} else if strings.TrimSpace(a.ID) != "" {
				n, err = t.DeleteRule(a.ID)
			} else {
				return actool.Errorf("provide either id or all=true"), nil
			}
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			b, _ := json.Marshal(map[string]any{"deleted": n})
			return actool.Text(string(b)), nil
		},
	})

	exportTool := actool.Build(actool.Spec{
		Name:        "mitm_rule_export",
		Description: "将当前启用的（或指定 rule_ids 的）MITM 改写规则导出为可独立复现的移动端/桌面端代理配置：sgmodule（Shadowrocket/Surge）、stoverride（Stash 内联脚本覆写）或 mitmdump（Python 网关脚本）。",
		Schema: map[string]any{
			"type":     "object",
			"required": []any{"format"},
			"properties": map[string]any{
				"format":      map[string]any{"type": "string", "enum": []string{"sgmodule", "stoverride", "mitmdump"}},
				"rule_ids":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "可选：指定导出的规则 ID；留空导出全部已启用规则"},
				"output_file": map[string]any{"type": "string", "description": "可选：保存到当前工作目录内的相对文件路径"},
			},
		},
		Permissions: allow,
		Run: func(_ context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			var a struct {
				Format     string   `json:"format"`
				RuleIDs    []string `json:"rule_ids"`
				OutputFile string   `json:"output_file"`
			}
			jdec := json.NewDecoder(strings.NewReader(string(in)))
			jdec.UseNumber()
			if err := jdec.Decode(&a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			content, count, warnings, err := t.ExportRules(a.Format, a.RuleIDs)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			savedPath := ""
			if outRel := strings.TrimSpace(a.OutputFile); outRel != "" {
				if !filepath.IsLocal(outRel) {
					return actool.Errorf("output_file must be a safe relative path within the working directory"), nil
				}
				if tc == nil || strings.TrimSpace(tc.WorkingDir) == "" {
					return actool.Errorf("output_file requires an active working directory"), nil
				}
				root, err := os.OpenRoot(tc.WorkingDir)
				if err != nil {
					return actool.Errorf("open working directory: " + err.Error()), nil
				}
				defer root.Close()
				cleanRel := filepath.Clean(outRel)
				if dir := filepath.Dir(cleanRel); dir != "." && dir != "" {
					if err := root.MkdirAll(dir, 0o755); err != nil {
						return actool.Errorf("create output directory: " + err.Error()), nil
					}
				}
				f, err := root.OpenFile(cleanRel, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
				if err != nil {
					return actool.Errorf("write output_file (refusing overwrite/symlink escape): " + err.Error()), nil
				}
				_, werr := f.Write([]byte(content))
				cerr := f.Close()
				if werr != nil {
					return actool.Errorf("write output_file: " + werr.Error()), nil
				}
				if cerr != nil {
					return actool.Errorf("close output_file: " + cerr.Error()), nil
				}
				savedPath = cleanRel
			}
			resp := map[string]any{
				"format":     a.Format,
				"rule_count": count,
				"saved_path": savedPath,
				"content":    content,
			}
			if len(warnings) > 0 {
				resp["warnings"] = warnings
			}
			b, _ := json.Marshal(resp)
			return actool.Text(string(b)), nil
		},
	})

	return []actool.CoreTool{decodeTool, upsertTool, listTool, deleteTool, exportTool}
}
