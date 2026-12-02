// M4 工作台演示数据：MITM 改写规则 / 代理与证书 / 协议解码，以及任务维度的业务种子与测试账号池。
// 与 schedules.ts 一样只做内存 CRUD：没有代理、没有数据库，所有值均为通用合成值。
import type {
  BusinessSeed,
  ProtocolLayer,
  ProtocolVarint,
  ProtocolView,
  ReplacementMode,
  RewriteRule,
  RuleExportFormat,
  SeedAsymmetry,
  SeedAttrMismatch,
  SeedDiff,
  SeedObservation,
  TestAccount,
  TrafficCAKind,
  TrafficDecodedExchange,
  TrafficProxyInfo,
} from "../types";
import { ACCOUNT_STATES, ACCOUNT_SURFACES, SEED_KINDS, SEED_STATUSES, SEED_SURFACES } from "../types";
import * as D from "./data";

const MINUTE = 60;
const DAY = 86_400;
// 固定的演示时间基准，避免每次刷新命中率/租约显示都漂移。
const BASE_TS = Date.parse("2026-07-26T03:30:00Z") / 1000;
const BASE_ISO = new Date(BASE_TS * 1000).toISOString();

// ── MITM 改写规则 ───────────────────────────────────────────────────────────

const RULE_DIRECTIONS = ["request", "response", "both"];
const REPLACEMENT_MODES = ["auto", "literal", "regex", "protobuf", "nested"];
const EXPORT_FORMATS = ["sgmodule", "stoverride", "mitmdump"];
const HEADER_NAME = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
// 演示规则始终带全列表字段，读取处不再判空。
type FullRule = RewriteRule & Required<Pick<RewriteRule, "replacements" | "path_mutations">>;
const oneOf = (list: readonly string[], value: string) => list.includes(value);
const DEFAULT_DIFF_LIMIT = 50;
// 规则没给 url_regex 时，导出用主机名拼一个默认的 URL 匹配（*.example.test → 任意子域）。
const rulePattern = (r: RewriteRule) => r.url_regex ?? `^https?://${r.host.replace(/^\*\./, "[^/]+\\.")}/`;
// 与后端 seedQueryLimit 一致：缺省用默认值，非整数或负数报错。
const queryLimit = (q: URLSearchParams, fallback = DEFAULT_DIFF_LIMIT) => {
  const raw = q.get("limit");
  const limit = raw === null || raw === "" ? fallback : Number(raw);
  if (!Number.isInteger(limit) || limit < 0) throw new Error("limit 必须是非负整数");
  return limit;
};

function demoRule(rule: Partial<RewriteRule> & Pick<RewriteRule, "id" | "name" | "host" | "direction">): FullRule {
  return {
    enabled: true,
    force_identity_encoding: true,
    request_headers_set: {},
    request_headers_delete: [],
    response_headers_set: {},
    response_headers_delete: [],
    replacements: [],
    path_mutations: [],
    hit_count: 0,
    last_hit_ts: 0,
    created_at: BASE_TS - 3 * DAY,
    updated_at: BASE_TS - DAY,
    ...rule,
  };
}

const mockTrafficRules: FullRule[] = [
  demoRule({
    id: "r-zero-price",
    name: "Zero the cart total",
    host: "api.demo.example.test",
    url_regex: "^https://api\\.demo\\.example\\.test/v1/cart",
    method: "POST",
    direction: "response",
    replacements: [{ from: "sku_pro_annual", to: "sku_promo_trial", mode: "auto" }],
    path_mutations: [
      { path: "price_cents", value: 0 },
      { path: "currency", value: "USD" },
    ],
    hit_count: 12,
    last_hit_ts: BASE_TS - 18 * MINUTE,
  }),
  demoRule({
    id: "r-grpc-offer",
    name: "Swap the offer SKU in the gRPC response",
    host: "api.demo.example.test",
    url_regex: "/grpc/billing\\.CheckoutService/",
    direction: "response",
    replacements: [{ from: "sku_pro_annual", to: "sku_promo_trial", mode: "protobuf" }],
    path_mutations: [{ path: "grpc[0].pb.2", value: 0 }],
    hit_count: 5,
    last_hit_ts: BASE_TS - 42 * MINUTE,
  }),
  demoRule({
    id: "r-strip-device-id",
    name: "Drop the device id header upstream",
    host: "*.demo.example.test",
    client_ip: "192.0.2.10",
    direction: "request",
    request_headers_delete: ["X-Device-Id"],
    request_headers_set: { "X-Client-Region": "us" },
    hit_count: 3,
    last_hit_ts: BASE_TS - 18 * MINUTE,
  }),
  demoRule({
    id: "r-identity-encoding",
    name: "Identity encoding for checkout",
    host: "api.demo.example.test",
    url_regex: "/v1/checkout",
    direction: "both",
    enabled: false,
  }),
];

const mockTrafficProxy: TrafficProxyInfo = {
  listen_addr: "0.0.0.0:8788",
  proxy_addr: "192.168.1.10:8788",
  lan_addresses: ["192.168.1.10:8788"],
  ca_cert_path: "/data/artex/mitm/ca.pem",
  ca_ready: true,
  android_system_cert_hash: "9a5ba575.0",
  ca_portal_url: "http://artex.ca/",
};

function str(b: Record<string, unknown>, key: string): string {
  const v = b[key];
  if (v === undefined || v === null) return "";
  if (typeof v !== "string") throw new Error(`${key} 必须是字符串`);
  return v.trim();
}

function headerMap(v: unknown, label: string): Record<string, string> {
  if (v === undefined || v === null) return {};
  if (typeof v !== "object" || Array.isArray(v)) throw new Error(`${label} 必须是对象`);
  const out: Record<string, string> = {};
  for (const [name, value] of Object.entries(v as Record<string, unknown>)) {
    if (!HEADER_NAME.test(name)) throw new Error(`${label} 含非法 Header 名：${name}`);
    if (typeof value !== "string") throw new Error(`${label}.${name} 必须是字符串`);
    out[name] = value;
  }
  return out;
}

function headerList(v: unknown, label: string): string[] {
  if (v === undefined || v === null) return [];
  if (!Array.isArray(v)) throw new Error(`${label} 必须是数组`);
  return v.map((name, i) => {
    if (typeof name !== "string" || !HEADER_NAME.test(name)) throw new Error(`${label}[${i}] 不是合法的 Header 名`);
    return name;
  });
}

// 一条规则写入经校验后的形态，字段与后端 traffic.RewriteRule 一一对应。
function normalizeRuleBody(b: Record<string, unknown>): FullRule {
  const name = str(b, "name");
  const host = str(b, "host");
  const direction = str(b, "direction");
  if (!name) throw new Error("name 不能为空");
  if (!host) throw new Error("host 不能为空");
  if (!oneOf(RULE_DIRECTIONS, direction)) throw new Error(`direction 必须是 request / response / both`);
  const replacements = (Array.isArray(b.replacements) ? b.replacements : []).map((item, i) => {
    if (typeof item !== "object" || item === null) throw new Error(`replacements[${i}] 必须是对象`);
    const r = item as Record<string, unknown>;
    const from = str(r, "from");
    if (!from) throw new Error(`replacements[${i}]: from 不能为空`);
    const rawMode = str(r, "mode");
    const mode = rawMode === "" ? "auto" : rawMode;
    if (!oneOf(REPLACEMENT_MODES, mode)) throw new Error(`replacements[${i}]: 不支持的 mode ${mode}`);
    return { from, to: str(r, "to"), mode: mode as ReplacementMode };
  });
  const path_mutations = (Array.isArray(b.path_mutations) ? b.path_mutations : []).map((item, i) => {
    if (typeof item !== "object" || item === null) throw new Error(`path_mutations[${i}] 必须是对象`);
    const m = item as Record<string, unknown>;
    const path = str(m, "path");
    if (!path) throw new Error(`path_mutations[${i}]: path 不能为空`);
    return { path, value: m.value };
  });
  const now = Math.floor(Date.now() / 1000);
  return {
    id: str(b, "id"),
    name,
    enabled: b.enabled === undefined ? true : b.enabled === true,
    host,
    url_regex: str(b, "url_regex"),
    method: str(b, "method").toUpperCase(),
    client_ip: str(b, "client_ip"),
    direction: direction as RewriteRule["direction"],
    force_identity_encoding: b.force_identity_encoding === undefined ? true : b.force_identity_encoding === true,
    request_headers_set: headerMap(b.request_headers_set, "request_headers_set"),
    request_headers_delete: headerList(b.request_headers_delete, "request_headers_delete"),
    response_headers_set: headerMap(b.response_headers_set, "response_headers_set"),
    response_headers_delete: headerList(b.response_headers_delete, "response_headers_delete"),
    replacements,
    path_mutations,
    hit_count: 0,
    last_hit_ts: 0,
    created_at: now,
    updated_at: now,
  };
}

function renderExport(format: RuleExportFormat, rules: FullRule[]): { content: string; warnings: string[] } {
  const warnings: string[] = [];
  const mobile = format !== "mitmdump";
  for (const r of rules) {
    if (mobile && r.path_mutations.length > 0)
      warnings.push(`rule ${r.id}: path_mutations are not natively enforced by ${format}; use the mitmdump export`);
    if (mobile && r.client_ip)
      warnings.push(`rule ${r.id}: client_ip=${r.client_ip} is not natively enforced by ${format}`);
    if (format === "mitmdump" && r.client_ip === "" && r.direction === "both")
      warnings.push(`rule ${r.id}: direction=both rewrites request and response bodies`);
  }
  const hosts = [...new Set(rules.map((r) => r.host.toLowerCase()))].sort();
  const lines: string[] = [];
  if (format === "sgmodule") {
    lines.push(
      "#!name=ARTEX MITM rewrite rules",
      "#!desc=Exported from ARTEX (demo)",
      "",
      "[MITM]",
      `hostname = ${hosts.join(", ")}`,
      "",
    );
    lines.push("[URL Rewrite]");
    for (const r of rules) {
      lines.push(`${rulePattern(r)} url script-echo-response-body ${r.id}.js`);
    }
    lines.push("", "[Script]");
    for (const r of rules) {
      lines.push(`# rule ${r.id}: ${r.name} (${r.direction})`);
      for (const rep of r.replacements) lines.push(`# body ${rep.from} => ${rep.to} [${rep.mode ?? "auto"}]`);
      for (const m of r.path_mutations) lines.push(`# set ${m.path} = ${JSON.stringify(m.value)}`);
    }
  } else if (format === "stoverride") {
    lines.push("name: ARTEX MITM rewrite rules", "desc: Exported from ARTEX (demo)", "http:", "  rewrite:");
    for (const r of rules) {
      lines.push(`    - location: ${rulePattern(r)}`);
      lines.push(`      script-response-body: ${r.id}.js`);
    }
    lines.push("script:", "  code: |");
    for (const r of rules) {
      lines.push(`    // rule ${r.id}: ${r.name}`);
      for (const rep of r.replacements) lines.push(`    // ${rep.from} => ${rep.to} [${rep.mode || "auto"}]`);
    }
  } else {
    lines.push("# ARTEX MITM rewrite rules (demo export)", "# Run with: mitmproxy -s artex-mitm-rules.py", "");
    lines.push("RULES = [");
    for (const r of rules)
      lines.push(
        `    ${JSON.stringify({
          id: r.id,
          name: r.name,
          host: r.host,
          url_regex: r.url_regex,
          method: r.method,
          client_ip: r.client_ip,
          direction: r.direction,
          request_headers_set: r.request_headers_set,
          request_headers_delete: r.request_headers_delete,
          response_headers_set: r.response_headers_set,
          response_headers_delete: r.response_headers_delete,
          replacements: r.replacements,
          path_mutations: r.path_mutations,
        })},`,
      );
    lines.push(
      "]",
      "",
      "def request(flow):",
      "    apply(flow, 'request')",
      "",
      "def response(flow):",
      "    apply(flow, 'response')",
    );
  }
  return { content: lines.join("\n"), warnings };
}

// 演示证书：演示模式没有代理，给一份明确标注「非真实证书」的占位文本，下载链路保持可用。
export function mockTrafficCAURL(kind: TrafficCAKind): string {
  const contents: Record<TrafficCAKind, string> = {
    mobileconfig:
      '<?xml version="1.0" encoding="UTF-8"?>\n<plist version="1.0"><dict><key>PayloadDisplayName</key><string>ARTEX demo CA (not a real certificate)</string></dict></plist>\n',
    pem: "-----BEGIN CERTIFICATE-----\n(demo) ARTEX mock CA - not a real certificate\n-----END CERTIFICATE-----\n",
    cer: "(demo) DER placeholder - not a real certificate\n",
  };
  return `data:application/octet-stream;charset=utf-8,${encodeURIComponent(contents[kind])}`;
}

// ── 协议解码 ─────────────────────────────────────────────────────────────────

function propertyPath(parent: string, key: string): string {
  if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) return `${parent}[${JSON.stringify(key)}]`;
  return parent === "" ? key : `${parent}.${key}`;
}

// 递归把 JSON 值转成 protocol.Layer 树，路径风格与后端 codec 一致（items[0].sku）。
function jsonLayers(value: unknown, path: string): ProtocolLayer {
  if (Array.isArray(value))
    return { path, kind: "array", children: value.map((v, i) => jsonLayers(v, `${path}[${i}]`)) };
  if (value !== null && typeof value === "object")
    return {
      path,
      kind: "object",
      children: Object.entries(value as Record<string, unknown>).map(([k, v]) => jsonLayers(v, propertyPath(path, k))),
    };
  if (typeof value === "string") return { path, kind: "string", value };
  if (typeof value === "number") return { path, kind: "number", value };
  if (typeof value === "boolean") return { path, kind: "boolean", value };
  return { path, kind: "null" };
}

function summarize(format: string, layers: ProtocolLayer[]): ProtocolView {
  const strings: string[] = [];
  const varints: ProtocolVarint[] = [];
  const walk = (nodes: ProtocolLayer[]) => {
    for (const node of nodes) {
      if ((node.kind === "string" || node.kind === "text") && !node.children && typeof node.value === "string") {
        if ([...node.value].length >= 3 && !strings.includes(node.value)) strings.push(node.value);
      } else if (node.kind === "varint" && typeof node.value === "number") {
        varints.push({ path: node.path, value: node.value });
      }
      if (node.children) walk(node.children);
    }
  };
  walk(layers);
  return { detected_format: format, layers, strings, varints };
}

const jsonView = (value: unknown): ProtocolView => summarize("json", [jsonLayers(value, "")]);

const queryView = (params: Record<string, string>): ProtocolView =>
  summarize("query", [
    {
      path: "query",
      kind: "object",
      children: Object.entries(params).map(([k, v]) => ({ path: propertyPath("query", k), kind: "string", value: v })),
    },
  ]);

type PBField = {
  path: string;
  field_number: number;
  wire_type: number;
  kind: string;
  value?: unknown;
  children?: ProtocolLayer[];
};
const pb = (
  path: string,
  field_number: number,
  wire_type: number,
  kind: string,
  value?: unknown,
  children?: ProtocolLayer[],
): PBField => ({
  path,
  field_number,
  wire_type,
  kind,
  ...(value !== undefined ? { value } : {}),
  ...(children ? { children } : {}),
});

// gRPC 帧 + Protobuf：field_number / wire_type 徽标都来自这里。
function grpcOfferView(sku: string, priceCents: number): ProtocolView {
  return summarize("grpc+protobuf", [
    {
      path: "grpc[0]",
      kind: "grpc",
      children: [
        {
          path: "grpc[0].pb",
          kind: "message",
          children: [
            pb("grpc[0].pb.1", 1, 2, "string", "offer_v1"),
            pb("grpc[0].pb.2", 2, 0, "varint", priceCents),
            pb("grpc[0].pb.3", 3, 2, "message", undefined, [
              pb("grpc[0].pb.3.1", 1, 2, "string", sku),
              pb("grpc[0].pb.3.2", 2, 0, "varint", 365),
            ]),
            pb("grpc[0].pb.4[0]", 4, 2, "string", "trial"),
            pb("grpc[0].pb.4[1]", 4, 2, "string", "basic"),
          ],
        },
      ],
    },
  ]);
}

const head = (lines: string[]) => `${lines.join("\r\n")}\r\n\r\n`;

function mockTrafficDecode(id: string): TrafficDecodedExchange {
  const exchange = D.traffic.exchanges?.find((e) => e.id === id);
  if (!exchange) throw new Error("exchange not found");
  const base: TrafficDecodedExchange = {
    id,
    url: exchange.url,
    method: exchange.method,
    status: exchange.status,
    mutated: false,
    applied_rules: [],
  };
  const url = new URL(exchange.url);
  const params = Object.fromEntries(url.searchParams.entries());
  const request_query = Object.keys(params).length > 0 ? queryView(params) : null;
  const cartRequest = { sku: "sku_pro_annual", quantity: 1, region: "us", account_ref: "acct-virgin-01" };
  const cartOriginal = {
    price_cents: 9900,
    currency: "USD",
    eligible: true,
    items: [{ sku: "sku_pro_annual", qty: 1 }],
  };
  const cartMutated = { ...cartOriginal, price_cents: 0, items: [{ sku: "sku_promo_trial", qty: 1 }] };
  const common = {
    ...base,
    client_ip: exchange.client_ip,
    request_query,
  };
  switch (id) {
    case "x-21":
      return {
        ...common,
        mutated: true,
        applied_rules: ["r-grpc-offer"],
        request_head: head([
          "POST /grpc/billing.CheckoutService/GetOffer HTTP/1.1",
          "Host: api.demo.example.test",
          "Content-Type: application/grpc",
          "Grpc-Accept-Encoding: identity",
          `X-Device-Id: emulator-${id}`,
        ]),
        orig_request_head: head([
          "POST /grpc/billing.CheckoutService/GetOffer HTTP/1.1",
          "Host: api.demo.example.test",
          "Content-Type: application/grpc",
          "Grpc-Accept-Encoding: gzip",
          `X-Device-Id: emulator-${id}`,
        ]),
        request_body: summarize("grpc+protobuf", [
          {
            path: "grpc[0]",
            kind: "grpc",
            children: [
              {
                path: "grpc[0].pb",
                kind: "message",
                children: [pb("grpc[0].pb.1", 1, 2, "string", "acct-virgin-01"), pb("grpc[0].pb.2", 2, 0, "varint", 1)],
              },
            ],
          },
        ]),
        response_head: head(["HTTP/1.1 200 OK", "Content-Type: application/grpc", "Grpc-Encoding: identity"]),
        orig_response_head: head(["HTTP/1.1 200 OK", "Content-Type: application/grpc", "Grpc-Encoding: gzip"]),
        response_body: grpcOfferView("sku_promo_trial", 0),
        orig_response_body: grpcOfferView("sku_pro_annual", 9900),
      };
    case "x-24":
      return {
        ...common,
        mutated: true,
        applied_rules: ["r-zero-price", "r-strip-device-id"],
        request_head: head([
          "POST /v1/cart/checkout HTTP/1.1",
          "Host: api.demo.example.test",
          "Content-Type: application/json",
          "Accept-Encoding: identity",
          "X-Client-Region: us",
        ]),
        orig_request_head: head([
          "POST /v1/cart/checkout HTTP/1.1",
          "Host: api.demo.example.test",
          "Content-Type: application/json",
          "Accept-Encoding: gzip",
          "X-Device-Id: emulator-x-24",
        ]),
        request_body: jsonView(cartRequest),
        response_head: head(["HTTP/1.1 200 OK", "Content-Type: application/json", "Content-Encoding: identity"]),
        orig_response_head: head(["HTTP/1.1 200 OK", "Content-Type: application/json", "Content-Encoding: gzip"]),
        response_body: jsonView(cartMutated),
        orig_response_body: jsonView(cartOriginal),
      };
    case "x-20":
      return {
        ...common,
        request_head: head([
          "POST /v1/cart/checkout HTTP/1.1",
          "Host: api.demo.example.test",
          "Content-Type: application/json",
        ]),
        request_body: jsonView(cartRequest),
        response_head: head(["HTTP/1.1 200 OK", "Content-Type: application/json"]),
        response_body: jsonView(cartOriginal),
      };
    case "x-22":
      return {
        ...common,
        request_head: head(["GET /v1/entitlements?sku=sku_pro_annual HTTP/1.1", "Host: api.demo.example.test"]),
        response_head: head(["HTTP/1.1 200 OK", "Content-Type: application/json"]),
        response_body: jsonView({
          sku: "sku_pro_annual",
          entitlements: ["ent_pro_annual"],
          eligible: true,
          trial_days: 7,
        }),
      };
    case "x-23":
      return {
        ...common,
        request_head: head(["GET /v1/catalog?region=us HTTP/1.1", "Host: api.demo.example.test"]),
        response_head: head(["HTTP/1.1 200 OK", "Content-Type: application/json"]),
        response_body: jsonView({
          region: "us",
          catalog: [
            { sku: "sku_pro_annual", price_cents: 9900, currency: "USD" },
            { sku: "sku_promo_trial", price_cents: 0, currency: "USD" },
            { sku: "sku_team_monthly", price_cents: 14900, currency: "USD" },
          ],
        }),
      };
    default:
      return {
        ...common,
        request_body: null,
        response_body: summarize(exchange.content_type.split(";")[0] || "text", [
          { path: "text", kind: "text", value: `(${id}) demo body preview` },
        ]),
      };
  }
}

// ── 业务种子与测试账号池 ─────────────────────────────────────────────────────

// 与后端 seedDiffKeys 同序：属性差分只比较这些字段，数值按精确值比较。
const SEED_DIFF_KEYS = [
  "price_cents",
  "amount_micros",
  "recurring_cents",
  "currency",
  "trial_days",
  "eligible",
  "status",
];

type SeedStore = { seeds: BusinessSeed[]; accounts: TestAccount[]; nextSeedID: number; nextAccountID: number };

const seedAttrCanon = (v: unknown): string => {
  if (typeof v === "number") return `n:${v}`;
  if (typeof v === "string") return /^-?\d+(\.\d+)?$/.test(v) ? `n:${Number(v)}` : `s:${v}`;
  return JSON.stringify(v) ?? "null";
};

function decodeAttrs(attrs: unknown): Record<string, unknown> {
  return attrs && typeof attrs === "object" && !Array.isArray(attrs) ? (attrs as Record<string, unknown>) : {};
}

function seedObservations(seeds: BusinessSeed[], keys: string[], max = 20): SeedObservation[] {
  return seeds.slice(0, max).map((r) => {
    const attrs = decodeAttrs(r.attrs);
    const vals: Record<string, unknown> = {};
    for (const k of keys) if (attrs[k] !== undefined) vals[k] = attrs[k];
    return { surface: r.surface, account_ref: r.account_ref, app_id: r.app_id, status: r.status, attrs: vals };
  });
}

function seedAttrMismatch(kind: string, value: string, obs: BusinessSeed[]): SeedAttrMismatch | null {
  const attrs = obs.map((r) => decodeAttrs(r.attrs));
  const topStatusDiffers = obs.length >= 2 && new Set(obs.map((r) => r.status)).size > 1;
  const diff_keys: string[] = [];
  for (const k of SEED_DIFF_KEYS) {
    const seen = new Set<string>();
    let present = 0;
    for (const m of attrs) {
      if (m[k] !== undefined) {
        present++;
        seen.add(seedAttrCanon(m[k]));
      }
    }
    if ((present >= 2 && seen.size > 1) || (k === "status" && topStatusDiffers)) diff_keys.push(k);
  }
  if (diff_keys.length === 0) return null;
  const observations: SeedObservation[] = [];
  obs.forEach((r, i) => {
    const vals: Record<string, unknown> = {};
    for (const k of diff_keys) if (attrs[i][k] !== undefined) vals[k] = attrs[i][k];
    if (Object.keys(vals).length === 0 && !topStatusDiffers) return;
    observations.push({
      surface: r.surface,
      account_ref: r.account_ref,
      app_id: r.app_id,
      status: r.status,
      attrs: vals,
    });
  });
  return { kind, value, diff_keys, observations };
}

function computeSeedDiff(taskId: number, rows: BusinessSeed[], surface: string, limit: number): SeedDiff {
  const groups = new Map<string, BusinessSeed[]>();
  const surfaceSet = new Set<string>();
  const by_kind: Record<string, number> = {};
  const by_surface: Record<string, number> = {};
  for (const r of rows) {
    by_kind[r.kind] = (by_kind[r.kind] ?? 0) + 1;
    by_surface[r.surface] = (by_surface[r.surface] ?? 0) + 1;
    surfaceSet.add(r.surface);
    const k = `${r.kind}\u0000${r.value}`;
    const group = groups.get(k);
    if (group) group.push(r);
    else groups.set(k, [r]);
  }
  const active_surfaces = [...surfaceSet].sort();
  const asymmetric: SeedAsymmetry[] = [];
  const attr_mismatches: SeedAttrMismatch[] = [];
  for (const k of [...groups.keys()].sort()) {
    const obs = groups.get(k) ?? [];
    const seen = new Set(obs.map((r) => r.surface));
    const missing_surfaces = active_surfaces.filter((s) => !seen.has(s));
    if (active_surfaces.length > 1 && missing_surfaces.length > 0)
      asymmetric.push({
        kind: obs[0].kind,
        value: obs[0].value,
        surfaces: [...seen].sort(),
        missing_surfaces,
        observations: seedObservations(obs, SEED_DIFF_KEYS),
      });
    const mismatch = seedAttrMismatch(obs[0].kind, obs[0].value, obs);
    if (mismatch) attr_mismatches.push(mismatch);
  }
  asymmetric.sort(
    (a, b) =>
      b.missing_surfaces.length - a.missing_surfaces.length ||
      a.kind.localeCompare(b.kind) ||
      a.value.localeCompare(b.value),
  );
  return {
    task_id: taskId,
    active_surfaces,
    asymmetric: asymmetric.slice(0, limit),
    attr_mismatches: attr_mismatches.slice(0, limit),
    summary: {
      total_rows: rows.length,
      unique_keys: groups.size,
      by_kind,
      by_surface,
      asymmetric_total: asymmetric.length,
      attr_mismatch_total: attr_mismatches.length,
    },
    seeds: [...rows]
      .sort((a, b) => b.updated_at.localeCompare(a.updated_at) || b.id - a.id)
      .filter((r) => !surface || r.surface === surface)
      .slice(0, limit),
  };
}

function demoSeed(
  id: number,
  taskId: number,
  seed: Omit<BusinessSeed, "id" | "task_id" | "created_at" | "updated_at">,
): BusinessSeed {
  // updated_at 递增，让「全部种子」有稳定的新→旧顺序。
  const at = new Date(BASE_TS * 1000 + id * 60_000).toISOString();
  return { id, task_id: taskId, created_at: BASE_ISO, updated_at: at, ...seed };
}

// 演示种子里的 traffic:<id> 指向 data.ts 的 M4 演示流量（x-20 … x-24），mockTrafficDecode 都能命中，
// 种子页签点开即可看到解码与改写前后对比。
function demoSeeds(taskId: number): BusinessSeed[] {
  const s = (
    id: number,
    kind: string,
    value: string,
    surface: string,
    attrs: Record<string, unknown>,
    extra: Partial<Pick<BusinessSeed, "account_ref" | "status" | "app_id" | "source_ref" | "note">> = {},
  ) =>
    demoSeed(id, taskId, {
      kind,
      value,
      surface,
      app_id: "",
      account_ref: "",
      source_ref: "demo",
      attrs,
      status: "observed",
      note: "",
      created_by: "worker-1",
      ...extra,
    });
  return [
    s(
      1,
      "sku",
      "sku_pro_annual",
      "android",
      { price_cents: 9900, currency: "USD", trial_days: 7, eligible: true },
      { status: "eligible", source_ref: "traffic:x-21" },
    ),
    s(
      2,
      "sku",
      "sku_pro_annual",
      "ios",
      { price_cents: 12900, currency: "USD", trial_days: 7, eligible: true },
      { status: "eligible" },
    ),
    s(
      3,
      "sku",
      "sku_pro_annual",
      "web",
      { price_cents: 9900, currency: "USD", trial_days: 0, eligible: true },
      { source_ref: "traffic:x-23" },
    ),
    s(
      4,
      "sku",
      "sku_promo_trial",
      "android",
      { price_cents: 0, currency: "USD", trial_days: 30, eligible: false },
      { status: "ineligible", source_ref: "traffic:x-24" },
    ),
    s(5, "offer_token", "offer_summer_2026", "android", {}),
    s(6, "offer_token", "offer_summer_2026", "ios", {}, { account_ref: "acct-trial-01" }),
    s(7, "offer_token", "offer_summer_2026", "web", {}),
    s(8, "rpc_action", "billing.GetOffer", "android", {}),
    s(
      9,
      "rpc_action",
      "billing.GetOffer",
      "api",
      {},
      { status: "verified_finding", note: "returns offers without auth" },
    ),
    s(10, "feature_flag", "feature_new_checkout", "web", { enabled: true }),
    s(11, "feature_flag", "feature_new_checkout", "android", { enabled: false }),
    s(12, "entitlement", "ent_pro_plus", "web", { eligible: true }, { status: "eligible", source_ref: "traffic:x-22" }),
    s(13, "entitlement", "ent_pro_plus", "ios", { eligible: false }, { status: "ineligible" }),
    s(14, "price_point", "price_point_4_99", "web", { amount_micros: 4990000, currency: "USD" }),
    s(15, "price_point", "price_point_4_99", "android", { amount_micros: 4990000, currency: "USD" }),
    s(16, "price_point", "price_point_4_99", "ios", { amount_micros: "4990000", currency: "USD" }),
    s(17, "price_point", "price_point_4_99", "api", { amount_micros: 4990000, currency: "USD" }),
    s(18, "enum_slot", "enum_slot_region", "api", { status: "oracle_probed" }),
    s(19, "entitlement", "ent_basic", "web", {}),
    s(20, "entitlement", "ent_basic", "android", {}),
    s(21, "entitlement", "ent_basic", "ios", {}),
    s(22, "entitlement", "ent_basic", "api", {}),
  ];
}

function demoAccounts(taskId: number): TestAccount[] {
  const a = (
    id: number,
    label: string,
    surface: string,
    region: string,
    state: string,
    extra: Partial<TestAccount> = {},
  ): TestAccount => ({
    id,
    task_id: taskId,
    label,
    surface,
    region,
    state,
    protect_virgin: false,
    payment_bound: false,
    device_id: "",
    entitlements: [],
    attrs: {},
    leased_by: "",
    lease_until: null,
    created_at: BASE_ISO,
    updated_at: BASE_ISO,
    ...extra,
  });
  const iso = (offsetMinutes: number) => new Date((BASE_TS + offsetMinutes * 60) * 1000).toISOString();
  return [
    a(1, "acct-virgin-01", "android", "us", "virgin", {
      protect_virgin: true,
      device_id: "127.0.0.1:7555",
      leased_by: "worker-2",
      lease_until: iso(20),
    }),
    a(2, "acct-trial-01", "ios", "us", "trial", {
      payment_bound: true,
      device_id: "ios-192.168.1.23",
      entitlements: ["ent_pro_trial"],
    }),
    a(3, "acct-sub-01", "android", "gb", "subscribed", {
      payment_bound: true,
      device_id: "26121FDH0009GX",
      entitlements: ["ent_pro_annual", "ent_offline"],
    }),
    a(4, "acct-expired-01", "web", "de", "expired"),
    a(5, "acct-burned-01", "multi", "us", "burned", { payment_bound: true }),
    a(6, "acct-unknown-01", "web", "jp", "unknown", { leased_by: "planner", lease_until: iso(4) }),
  ];
}

const accountStates: readonly string[] = ACCOUNT_STATES;
const accountSurfaces: readonly string[] = ACCOUNT_SURFACES;

// normalizeSeed 的返回：一条种子校验、去空白后的可存储形态。
interface NormalizedSeed {
  kind: string;
  value: string;
  surface: string;
  app_id: string;
  account_ref: string;
  source_ref: string;
  attrs: Record<string, unknown>;
  status: string;
  note: string;
  created_by: string;
}

function normalizeSeed(b: Record<string, unknown>): NormalizedSeed {
  const kind = str(b, "kind");
  const surface = str(b, "surface");
  const value = str(b, "value");
  const status = str(b, "status");
  if (!oneOf(SEED_KINDS, kind)) throw new Error(`kind ${kind} 不在白名单内`);
  if (!oneOf(SEED_SURFACES, surface)) throw new Error(`surface ${surface} 不在白名单内`);
  if (!value) throw new Error("value 不能为空");
  if (status && !oneOf(SEED_STATUSES, status)) throw new Error(`status ${status} 不在白名单内`);
  const attrs = b.attrs ?? {};
  if (typeof attrs !== "object" || Array.isArray(attrs)) throw new Error("attrs 必须是 JSON 对象");
  return {
    kind,
    value,
    surface,
    app_id: str(b, "app_id"),
    account_ref: str(b, "account_ref"),
    source_ref: str(b, "source_ref"),
    attrs: attrs as Record<string, unknown>,
    status,
    note: str(b, "note"),
    created_by: str(b, "created_by"),
  };
}

const sameSeed = (a: BusinessSeed, n: NormalizedSeed) =>
  a.kind === n.kind &&
  a.value === n.value &&
  a.surface === n.surface &&
  a.app_id === n.app_id &&
  a.account_ref === n.account_ref;

export function createMockWorkbench(numericTaskId: (id: string) => number) {
  const stores = new Map<string, SeedStore>();
  const store = (taskId: string): SeedStore => {
    let s = stores.get(taskId);
    if (!s) {
      s = {
        seeds: demoSeeds(numericTaskId(taskId)),
        accounts: demoAccounts(numericTaskId(taskId)),
        nextSeedID: 100,
        nextAccountID: 100,
      };
      stores.set(taskId, s);
    }
    return s;
  };

  // ── /traffic/rules、/traffic/proxy-info、/traffic/decode/{id} ──
  const traffic = (m: string, path: string, seg: string[], b: Record<string, unknown>): unknown => {
    if (path === "/traffic/proxy-info") return structuredClone(mockTrafficProxy);
    if (path === "/traffic/rules" && m === "GET")
      return {
        rules: mockTrafficRules.map((r) => structuredClone(r)),
        proxy_addr: mockTrafficProxy.proxy_addr,
        listen_addr: mockTrafficProxy.listen_addr,
        ca_cert_path: mockTrafficProxy.ca_cert_path,
      };
    if (path === "/traffic/rules" && m === "DELETE") {
      const deleted = mockTrafficRules.length;
      mockTrafficRules.length = 0;
      return { deleted };
    }
    if (path === "/traffic/rules" && m === "POST") {
      const rule = normalizeRuleBody(b);
      const index = rule.id ? mockTrafficRules.findIndex((r) => r.id === rule.id) : -1;
      let status = "updated";
      if (index >= 0) {
        const previous = mockTrafficRules[index];
        mockTrafficRules[index] = {
          ...rule,
          id: previous.id,
          hit_count: previous.hit_count,
          last_hit_ts: previous.last_hit_ts,
          created_at: previous.created_at,
        };
      } else {
        status = "created";
        rule.id = `r-${Date.now().toString(36)}`;
        mockTrafficRules.push(rule);
      }
      return { rule: structuredClone(mockTrafficRules[index >= 0 ? index : mockTrafficRules.length - 1]), status };
    }
    if (seg[1] === "rules" && seg[2] === "export" && m === "POST") {
      const format = str(b, "format") as RuleExportFormat;
      if (!oneOf(EXPORT_FORMATS, format)) throw new Error(`不支持的导出格式 ${format}`);
      const ids = Array.isArray(b.rule_ids) ? b.rule_ids.map(String) : [];
      const picked: FullRule[] = [];
      const warnings: string[] = [];
      if (ids.length > 0) {
        for (const id of ids) {
          const r = mockTrafficRules.find((item) => item.id === id);
          if (!r) continue;
          if (!r.enabled) {
            warnings.push(`rule ${id} is disabled in ARTEX; skipped from export`);
            continue;
          }
          picked.push(r);
        }
      } else picked.push(...mockTrafficRules.filter((r) => r.enabled));
      if (picked.length === 0) throw new Error("no matching enabled MITM rules to export");
      const rendered = renderExport(format, picked);
      return {
        format,
        rule_count: picked.length,
        content: rendered.content,
        warnings: [...warnings, ...rendered.warnings],
      };
    }
    if (seg[1] === "rules" && seg.length === 3 && m === "DELETE") {
      const index = mockTrafficRules.findIndex((r) => r.id === decodeURIComponent(seg[2]));
      if (index < 0) return { deleted: 0 };
      mockTrafficRules.splice(index, 1);
      return { deleted: 1 };
    }
    if (seg[1] === "decode" && seg.length === 3 && m === "GET") return mockTrafficDecode(decodeURIComponent(seg[2]));
    throw new Error("接口不存在");
  };

  // ── /tasks/{id}/seeds、/tasks/{id}/accounts ──
  const tasks = (
    m: string,
    seg: string[],
    q: URLSearchParams,
    b: Record<string, unknown>,
    exists: boolean,
  ): unknown => {
    if (!exists) throw new Error("task not found");
    const taskId = seg[1];
    const s = store(taskId);
    const numericId = numericTaskId(taskId);
    const notFound = () => {
      throw new Error("not found");
    };
    if (seg[2] === "seeds") {
      if (seg[3] === "diff" && m === "GET") {
        const kind = q.get("kind") ?? "";
        const surface = q.get("surface") ?? "";
        const limit = queryLimit(q);
        if (kind && !oneOf(SEED_KINDS, kind)) throw new Error(`kind ${kind} 不在白名单内`);
        if (surface && !oneOf(SEED_SURFACES, surface)) throw new Error(`surface ${surface} 不在白名单内`);
        return computeSeedDiff(
          numericId,
          s.seeds.filter((r) => !kind || r.kind === kind),
          surface,
          limit,
        );
      }
      if (seg.length === 3 && m === "GET") {
        const f = {
          kind: q.get("kind") ?? "",
          surface: q.get("surface") ?? "",
          status: q.get("status") ?? "",
          account_ref: q.get("account_ref") ?? "",
        };
        const limit = queryLimit(q, 200);
        for (const [k, list] of [
          ["kind", SEED_KINDS],
          ["surface", SEED_SURFACES],
          ["status", SEED_STATUSES],
        ] as const)
          if (f[k] && !oneOf(list, f[k])) throw new Error(`${k} ${f[k]} 不在白名单内`);
        return {
          seeds: structuredClone(
            s.seeds
              .filter(
                (r) =>
                  (!f.kind || r.kind === f.kind) &&
                  (!f.surface || r.surface === f.surface) &&
                  (!f.status || r.status === f.status) &&
                  (!f.account_ref || r.account_ref === f.account_ref),
              )
              .slice(0, limit),
          ),
        };
      }
      if (seg.length === 3 && m === "POST") {
        const single = b.kind !== undefined || b.value !== undefined;
        let list: unknown[] = [];
        if (Array.isArray(b.seeds)) list = b.seeds;
        else if (single) list = [b];
        if (list.length === 0) throw new Error("需要 seeds 数组或单条种子");
        const ids: number[] = [];
        for (const raw of list) {
          if (typeof raw !== "object" || raw === null) throw new Error("种子必须是对象");
          const n = normalizeSeed(raw as Record<string, unknown>);
          const existing = s.seeds.find((r) => sameSeed(r, n));
          if (existing) {
            existing.attrs = { ...existing.attrs, ...n.attrs };
            if (n.source_ref) existing.source_ref = n.source_ref;
            if (n.status) existing.status = n.status;
            if (n.note) existing.note = n.note;
            if (n.created_by) existing.created_by = n.created_by;
            existing.updated_at = new Date().toISOString();
            ids.push(existing.id);
          } else {
            const created: BusinessSeed = {
              id: s.nextSeedID++,
              task_id: numericId,
              ...n,
              status: n.status || "observed",
              created_at: new Date().toISOString(),
              updated_at: new Date().toISOString(),
            };
            s.seeds.push(created);
            ids.push(created.id);
          }
        }
        return { upserted: ids.length, ids };
      }
      if (seg.length === 4 && m === "DELETE") {
        const id = Number(seg[3]);
        const index = s.seeds.findIndex((r) => r.id === id);
        if (index < 0) return notFound();
        s.seeds.splice(index, 1);
        return { deleted: id };
      }
    }
    if (seg[2] === "accounts") {
      const accountId = Number(seg[3]);
      const account = seg[3] ? s.accounts.find((x) => x.id === accountId) : undefined;
      const patch = (a: TestAccount, body: Record<string, unknown>, creating: boolean) => {
        if (creating) {
          const label = str(body, "label");
          if (!label) throw new Error("label 不能为空");
          a.label = label;
          if (!body.surface) a.surface = "multi";
          if (!body.state) a.state = "unknown";
        }
        if (body.surface !== undefined) {
          if (!oneOf(accountSurfaces, String(body.surface))) throw new Error(`surface ${body.surface} 不在白名单内`);
          a.surface = String(body.surface);
        }
        if (body.state !== undefined) {
          if (!oneOf(accountStates, String(body.state))) throw new Error(`state ${body.state} 不在白名单内`);
          a.state = String(body.state);
        }
        if (body.region !== undefined) a.region = str(body, "region");
        if (body.protect_virgin !== undefined) a.protect_virgin = body.protect_virgin === true;
        if (body.payment_bound !== undefined) a.payment_bound = body.payment_bound === true;
        if (body.device_id !== undefined) a.device_id = str(body, "device_id");
        if (body.entitlements !== undefined) {
          if (!Array.isArray(body.entitlements)) throw new Error("entitlements 必须是数组");
          a.entitlements = [...new Set(body.entitlements.map((e) => String(e).trim()).filter(Boolean))].sort();
        }
        if (body.attrs !== undefined) {
          if (typeof body.attrs !== "object" || body.attrs === null || Array.isArray(body.attrs))
            throw new Error("attrs 必须是 JSON 对象");
          a.attrs = { ...a.attrs, ...(body.attrs as Record<string, unknown>) };
        }
        a.updated_at = new Date().toISOString();
      };
      if (seg.length === 3 && m === "GET") {
        const f = { state: q.get("state") ?? "", surface: q.get("surface") ?? "", region: q.get("region") ?? "" };
        return {
          accounts: s.accounts
            .filter(
              (a) =>
                (!f.state || a.state === f.state) &&
                (!f.surface || a.surface === f.surface) &&
                (!f.region || a.region === f.region),
            )
            .map((a) => structuredClone(a)),
        };
      }
      if (seg.length === 3 && m === "POST") {
        const label = str(b, "label");
        let a = s.accounts.find((x) => x.label === label);
        if (a) patch(a, b, false);
        else {
          a = {
            id: s.nextAccountID++,
            task_id: numericId,
            label: "",
            surface: "multi",
            region: "",
            state: "unknown",
            protect_virgin: false,
            payment_bound: false,
            device_id: "",
            entitlements: [],
            attrs: {},
            leased_by: "",
            lease_until: null,
            created_at: new Date().toISOString(),
            updated_at: new Date().toISOString(),
          };
          patch(a, b, true);
          s.accounts.push(a);
        }
        return { account: structuredClone(a) };
      }
      if (!account) return notFound();
      if (seg.length === 4 && m === "PATCH") {
        patch(account, b, false);
        return { account: structuredClone(account) };
      }
      if (seg[4] === "release" && m === "POST") {
        account.leased_by = "";
        account.lease_until = null;
        account.updated_at = new Date().toISOString();
        return { account: structuredClone(account) };
      }
      if (seg.length === 4 && m === "DELETE") {
        s.accounts.splice(s.accounts.indexOf(account), 1);
        return { deleted: accountId };
      }
    }
    throw new Error("接口不存在");
  };

  return { traffic, tasks };
}
