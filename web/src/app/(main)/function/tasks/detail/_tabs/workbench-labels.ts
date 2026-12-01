// 种子 / 账号枚举的显示名：已知值走 i18n，未知值（后端将来新增的枚举）原样显示。
import type { UITranslate } from "@/i18n/use-ui-translation";

const seedKindKeys: Record<string, string> = {
  sku: "wb.seeds.kind.sku",
  offer_token: "wb.seeds.kind.offer_token",
  rpc_action: "wb.seeds.kind.rpc_action",
  feature_flag: "wb.seeds.kind.feature_flag",
  entitlement: "wb.seeds.kind.entitlement",
  enum_slot: "wb.seeds.kind.enum_slot",
  price_point: "wb.seeds.kind.price_point",
};
const seedStatusKeys: Record<string, string> = {
  observed: "wb.seeds.status.observed",
  oracle_probed: "wb.seeds.status.oracle_probed",
  eligible: "wb.seeds.status.eligible",
  ineligible: "wb.seeds.status.ineligible",
  verified_finding: "wb.seeds.status.verified_finding",
  rejected: "wb.seeds.status.rejected",
};
const surfaceKeys: Record<string, string> = {
  web: "wb.surface.web",
  android: "wb.surface.android",
  ios: "wb.surface.ios",
  api: "wb.surface.api",
  apk_static: "wb.surface.apk_static",
  local_db: "wb.surface.local_db",
  frida_runtime: "wb.surface.frida_runtime",
  other: "wb.surface.other",
  multi: "wb.surface.multi",
};
const accountStateKeys: Record<string, string> = {
  virgin: "wb.accounts.state.virgin",
  trial: "wb.accounts.state.trial",
  subscribed: "wb.accounts.state.subscribed",
  expired: "wb.accounts.state.expired",
  burned: "wb.accounts.state.burned",
  unknown: "wb.accounts.state.unknown",
};

const label = (keys: Record<string, string>, value: string, ui: UITranslate) => {
  const key = keys[value];
  return key ? ui(key) : value;
};

export const seedKindLabel = (kind: string, ui: UITranslate) => label(seedKindKeys, kind, ui);
export const seedStatusLabel = (status: string, ui: UITranslate) => label(seedStatusKeys, status, ui);
export const surfaceLabel = (surface: string, ui: UITranslate) => label(surfaceKeys, surface, ui);
export const accountStateLabel = (state: string, ui: UITranslate) => label(accountStateKeys, state, ui);

// 属性值：字符串原样，其余 JSON 序列化（数字保持精确字面量）。
export function attrValueText(value: unknown): string {
  if (typeof value === "string") return value;
  const text = JSON.stringify(value);
  return text ?? "";
}

export function attrsText(attrs: Record<string, unknown> | undefined): string {
  const entries = Object.entries(attrs ?? {});
  if (entries.length === 0) return "";
  return entries.map(([k, v]) => `${k}=${attrValueText(v)}`).join(" ");
}
