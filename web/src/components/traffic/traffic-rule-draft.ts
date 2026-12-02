// MITM 规则弹窗的表单草稿：把 RewriteRule / 一条流量拆成可编辑的行，保存时再拼回 RewriteRuleInput。
// 行都带稳定的 id，增删行时 React 不会靠数组下标复用错误的输入框。
import type { ReplacementMode, RewriteDirection, RewriteRule, RewriteRuleInput, TrafficExchange } from "@/lib/types";

export type HeaderSetRow = { id: string; name: string; value: string };
export type HeaderDeleteRow = { id: string; name: string };
export type ReplacementRow = { id: string; from: string; to: string; mode: ReplacementMode };
export type PathMutationRow = { id: string; path: string; value: string };

export type RuleDraft = {
  id: string; // "" = 新建
  name: string;
  enabled: boolean;
  host: string;
  url_regex: string;
  method: string; // "" = 任意方法
  client_ip: string;
  direction: RewriteDirection;
  force_identity_encoding: boolean;
  request_headers_set: HeaderSetRow[];
  request_headers_delete: HeaderDeleteRow[];
  response_headers_set: HeaderSetRow[];
  response_headers_delete: HeaderDeleteRow[];
  replacements: ReplacementRow[];
  path_mutations: PathMutationRow[];
};

let rowSeq = 0;
export const newRowId = () => `row-${++rowSeq}`;

const setRows = (map?: Record<string, string>): HeaderSetRow[] =>
  Object.entries(map ?? {}).map(([name, value]) => ({ id: newRowId(), name, value }));
const deleteRows = (list?: string[]): HeaderDeleteRow[] => (list ?? []).map((name) => ({ id: newRowId(), name }));
const replacements = (list?: RewriteRule["replacements"]): ReplacementRow[] =>
  (list ?? []).map((r) => ({ id: newRowId(), from: r.from, to: r.to, mode: r.mode ?? "auto" }));
const pathMutations = (list?: RewriteRule["path_mutations"]): PathMutationRow[] =>
  (list ?? []).map((m) => ({ id: newRowId(), path: m.path, value: valueLiteral(m.value) }));

export function emptyRuleDraft(): RuleDraft {
  return {
    id: "",
    name: "",
    enabled: true,
    host: "",
    url_regex: "",
    method: "",
    client_ip: "",
    direction: "response",
    force_identity_encoding: true,
    request_headers_set: [],
    request_headers_delete: [],
    response_headers_set: [],
    response_headers_delete: [],
    replacements: [],
    path_mutations: [],
  };
}

export function ruleDraftFrom(rule: RewriteRule): RuleDraft {
  return {
    id: rule.id,
    name: rule.name,
    enabled: rule.enabled,
    host: rule.host,
    url_regex: rule.url_regex ?? "",
    method: rule.method ?? "",
    client_ip: rule.client_ip ?? "",
    direction: rule.direction,
    force_identity_encoding: rule.force_identity_encoding,
    request_headers_set: setRows(rule.request_headers_set),
    request_headers_delete: deleteRows(rule.request_headers_delete),
    response_headers_set: setRows(rule.response_headers_set),
    response_headers_delete: deleteRows(rule.response_headers_delete),
    replacements: replacements(rule.replacements),
    path_mutations: pathMutations(rule.path_mutations),
  };
}

const escapeRegExp = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

// 「基于此流量创建规则」的预填：主机、方法与只到路径的 URL 正则（去掉查询串，避免参数变化后失配）。
export function ruleDraftFromExchange(exchange: TrafficExchange, name: string): RuleDraft {
  let urlRegex = "";
  try {
    const u = new URL(exchange.url);
    urlRegex = `^${escapeRegExp(`${u.protocol}//${u.host}${u.pathname}`)}`;
  } catch {
    urlRegex = "";
  }
  return {
    ...emptyRuleDraft(),
    name,
    host: exchange.host,
    method: exchange.method,
    url_regex: urlRegex,
    client_ip: exchange.client_ip ?? "",
  };
}

// 把已存的值写成可编辑文本。字符串本身长得像 JSON 字面量（"0" / "true" / "null"…）时加引号回写，
// 否则打开编辑再保存一次就会被 parseValueLiteral 静默改型。
export function valueLiteral(value: unknown): string {
  if (value === undefined) return "";
  if (typeof value === "string") return parseValueLiteral(value) === value ? value : JSON.stringify(value);
  return JSON.stringify(value);
}

// JSON 字面量（数字 / 布尔 / null / 对象 / 数组 / 带引号字符串）按原样解析，其余一律当字符串。
export function parseValueLiteral(text: string): unknown {
  const trimmed = text.trim();
  if (trimmed === "") return "";
  try {
    return JSON.parse(trimmed) as unknown;
  } catch {
    return text;
  }
}

// 把草稿拼成 POST /api/traffic/rules 的请求体；空的替换 / 路径行与空名字的 Header 行被丢弃。
export function ruleInputFrom(draft: RuleDraft): RewriteRuleInput {
  const headerMap = (rows: HeaderSetRow[]) =>
    Object.fromEntries(rows.filter((r) => r.name.trim()).map((r) => [r.name.trim(), r.value]));
  const headerNames = (rows: HeaderDeleteRow[]) => rows.map((r) => r.name.trim()).filter(Boolean);
  return {
    id: draft.id,
    name: draft.name.trim(),
    enabled: draft.enabled,
    host: draft.host.trim(),
    url_regex: draft.url_regex.trim(),
    method: draft.method.trim().toUpperCase(),
    client_ip: draft.client_ip.trim(),
    direction: draft.direction,
    force_identity_encoding: draft.force_identity_encoding,
    request_headers_set: headerMap(draft.request_headers_set),
    request_headers_delete: headerNames(draft.request_headers_delete),
    response_headers_set: headerMap(draft.response_headers_set),
    response_headers_delete: headerNames(draft.response_headers_delete),
    replacements: draft.replacements
      .filter((r) => r.from.trim())
      .map((r) => ({ from: r.from, to: r.to, ...(r.mode ? { mode: r.mode } : {}) })),
    path_mutations: draft.path_mutations
      .filter((m) => m.path.trim())
      .map((m) => ({ path: m.path.trim(), value: parseValueLiteral(m.value) })),
  };
}
