"use client";
import * as React from "react";

import {
  AlertTriangleIcon,
  ExternalLinkIcon,
  LayersIcon,
  Loader2Icon,
  PlusIcon,
  RefreshCwIcon,
  ScaleIcon,
  Trash2Icon,
} from "lucide-react";
import { toast } from "sonner";

import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardAction, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Field, FieldGroup, FieldLabel } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Textarea } from "@/components/ui/textarea";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { localizedErrorUI } from "@/i18n/errors";
import { useDateLocale } from "@/i18n/use-date-locale";
import { type UITranslate, useUITranslation } from "@/i18n/use-ui-translation";
import { api } from "@/lib/api";
import {
  type BusinessSeed,
  type BusinessSeedInput,
  SEED_KINDS,
  SEED_STATUSES,
  SEED_SURFACES,
  type SeedAsymmetry,
  type SeedAttrMismatch,
  type SeedDiff,
  type SeedObservation,
} from "@/lib/types";
import { cn } from "@/lib/utils";

import { SeedTrafficSheet } from "./seed-traffic-sheet";
import { attrsText, attrValueText, seedKindLabel, seedStatusLabel, surfaceLabel } from "./workbench-labels";

const POLL_MS = 5000;
const LIST_LIMIT = 1000;
// 与后端上限一致：diff 的 asymmetric / attr_mismatches / seeds 各最多 200 条，列表最多 1000 条。
const DIFF_LIMIT = 200;
type SeedsView = "diff" | "all";

// 差分列里 status 既可能来自 attrs.status，也可能是种子自身的 status 列（两者任一不一致都算 status 差异）。
function observationValue(o: SeedObservation | undefined, key: string): unknown {
  if (!o) return undefined;
  const attr = o.attrs?.[key];
  if (attr !== undefined) return attr;
  return key === "status" ? o.status : undefined;
}

function SurfaceBadges({ surfaces, ui, tone }: { surfaces: string[]; ui: UITranslate; tone?: "amber" | "neutral" }) {
  return (
    <span className="inline-flex flex-wrap gap-1">
      {surfaces.map((s) => (
        <Badge
          key={s}
          variant="outline"
          className={tone === "amber" ? "border-amber-500/40 bg-amber-500/15 text-amber-600 dark:text-amber-400" : ""}
        >
          {surfaceLabel(s, ui)}
        </Badge>
      ))}
    </span>
  );
}

function StatCard({
  label,
  value,
  sub,
  tone,
  icon: Icon,
}: {
  label: string;
  value: React.ReactNode;
  sub?: React.ReactNode;
  tone?: "amber" | "red";
  icon: React.ElementType;
}) {
  return (
    <Card className="gap-1.5">
      <CardHeader className="pb-0">
        <CardDescription className="flex items-center gap-1.5">
          <Icon className={cn("size-3.5", tone === "amber" && "text-amber-500", tone === "red" && "text-red-500")} />
          {label}
        </CardDescription>
        <CardTitle
          className={cn(
            "text-2xl tabular-nums",
            tone === "amber" && "text-amber-600 dark:text-amber-400",
            tone === "red" && "text-red-600 dark:text-red-400",
          )}
        >
          {value}
        </CardTitle>
      </CardHeader>
      {sub && <CardContent className="text-muted-foreground text-xs">{sub}</CardContent>}
    </Card>
  );
}

function ObservationTable({
  observations,
  highlightKeys,
  ui,
}: {
  observations: SeedObservation[];
  // 给出时只展示这些属性列，并高亮取值不一致的单元格（属性差分矩阵）。
  highlightKeys?: string[];
  ui: UITranslate;
}) {
  const keys = highlightKeys ?? [...new Set(observations.flatMap((o) => Object.keys(o.attrs ?? {})))];
  const columnDiffers = new Map(
    keys.map((k) => {
      const values = observations.map((o) => attrValueText(observationValue(o, k)));
      const present = values.filter((v) => v !== "");
      return [k, new Set(present).size > 1] as const;
    }),
  );
  // 对比基线取每列第一个非空值：首行缺这个键时，不能把其余有值的行全标成差异。
  const baselineByColumn = new Map<string, string>();
  for (const k of keys) {
    const first = observations.map((o) => attrValueText(observationValue(o, k))).find((v) => v !== "");
    if (first !== undefined) baselineByColumn.set(k, first);
  }
  return (
    <Table>
      <TableHeader>
        <TableRow className="hover:bg-transparent">
          <TableHead>{ui("wb.seeds.colSurface")}</TableHead>
          <TableHead>{ui("wb.seeds.accountRefLabel")}</TableHead>
          <TableHead>App ID</TableHead>
          <TableHead>{ui("wb.seeds.colStatus")}</TableHead>
          {keys.map((k) => (
            <TableHead key={k} className={cn("font-mono", columnDiffers.get(k) && "text-red-600 dark:text-red-400")}>
              {k}
            </TableHead>
          ))}
        </TableRow>
      </TableHeader>
      <TableBody>
        {observations.map((o, index) => {
          return (
            // biome-ignore lint/suspicious/noArrayIndexKey: 观测没有稳定 id，端 + 账号 + App ID + 序号共同定位一行
            <TableRow key={`${o.surface}-${o.account_ref}-${o.app_id}-${index}`}>
              <TableCell>
                <Badge variant="outline">{surfaceLabel(o.surface, ui)}</Badge>
              </TableCell>
              <TableCell className="font-mono text-xs">{o.account_ref || "—"}</TableCell>
              <TableCell className="font-mono text-xs">{o.app_id || "—"}</TableCell>
              <TableCell>
                <Badge variant="secondary">{seedStatusLabel(o.status, ui)}</Badge>
              </TableCell>
              {keys.map((k) => {
                const text = attrValueText(observationValue(o, k));
                const differs = columnDiffers.get(k) === true && text !== "" && text !== baselineByColumn.get(k);
                return (
                  <TableCell
                    key={k}
                    className={cn("font-mono text-xs", differs && "bg-amber-500/15 text-amber-700 dark:text-amber-400")}
                  >
                    {text === "" ? "—" : text}
                  </TableCell>
                );
              })}
            </TableRow>
          );
        })}
      </TableBody>
    </Table>
  );
}

function AsymmetryList({ items, ui }: { items: SeedAsymmetry[]; ui: UITranslate }) {
  return (
    <div className="space-y-2">
      {items.map((item) => (
        <div key={`${item.kind}-${item.value}`} className="space-y-2 rounded-lg border p-3">
          <div className="flex flex-wrap items-center gap-2">
            <Badge variant="secondary">{seedKindLabel(item.kind, ui)}</Badge>
            <code className="min-w-0 break-all font-mono text-sm [overflow-wrap:anywhere]">{item.value}</code>
            <span className="ml-auto flex flex-wrap items-center gap-1 text-amber-600 text-xs dark:text-amber-400">
              {ui("wb.seeds.missing")}
              {ui("punctuation.f114611cd6")}
              <SurfaceBadges surfaces={item.missing_surfaces} ui={ui} tone="amber" />
            </span>
          </div>
          <div className="flex flex-wrap items-center gap-1 text-muted-foreground text-xs">
            {ui("wb.seeds.seenOn")}
            {ui("punctuation.f114611cd6")}
            <SurfaceBadges surfaces={item.surfaces} ui={ui} />
          </div>
          {item.observations.length > 0 && (
            <div className="overflow-x-auto rounded-md border">
              <ObservationTable observations={item.observations} ui={ui} />
            </div>
          )}
        </div>
      ))}
    </div>
  );
}

// 价格 / 权益 / 状态差分矩阵：同一个 (kind, value) 的各端观测并列，差异字段整列标红、不一致的单元格标琥珀。
function MismatchMatrix({ items, ui }: { items: SeedAttrMismatch[]; ui: UITranslate }) {
  return (
    <div className="space-y-3">
      {items.map((item) => (
        <div key={`${item.kind}-${item.value}`} className="space-y-2 rounded-lg border border-red-500/30 p-3">
          <div className="flex flex-wrap items-center gap-2">
            <Badge variant="secondary">{seedKindLabel(item.kind, ui)}</Badge>
            <code className="min-w-0 break-all font-mono text-sm [overflow-wrap:anywhere]">{item.value}</code>
            <span className="ml-auto flex flex-wrap items-center gap-1 text-muted-foreground text-xs">
              {ui("wb.seeds.diffKeys")}
              {ui("punctuation.f114611cd6")}
              {item.diff_keys.map((k) => (
                <Badge key={k} variant="destructive" className="font-mono">
                  {k}
                </Badge>
              ))}
            </span>
          </div>
          <div className="overflow-x-auto rounded-md border">
            <ObservationTable observations={item.observations} highlightKeys={item.diff_keys} ui={ui} />
          </div>
        </div>
      ))}
    </div>
  );
}

function SeedsTable({
  seeds,
  busyId,
  loading,
  onDelete,
  onOpenTraffic,
  ui,
  locale,
}: {
  seeds: BusinessSeed[];
  busyId: number | null;
  loading: boolean;
  onDelete: (seed: BusinessSeed) => void;
  onOpenTraffic: (id: string) => void;
  ui: UITranslate;
  locale: string;
}) {
  return (
    <Table>
      <TableHeader>
        <TableRow className="hover:bg-transparent">
          <TableHead>{ui("wb.seeds.colKind")}</TableHead>
          <TableHead>{ui("wb.seeds.colValue")}</TableHead>
          <TableHead>{ui("wb.seeds.colSurface")}</TableHead>
          <TableHead>{ui("wb.seeds.colStatus")}</TableHead>
          <TableHead>{ui("wb.seeds.accountRefLabel")}</TableHead>
          <TableHead>{ui("wb.seeds.colAttrs")}</TableHead>
          <TableHead>{ui("wb.seeds.colSource")}</TableHead>
          <TableHead>{ui("wb.seeds.colUpdated")}</TableHead>
          <TableHead className="text-right">{ui("wb.seeds.colOps")}</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {seeds.map((seed) => {
          const attrs = attrsText(seed.attrs);
          const count = Object.keys(seed.attrs ?? {}).length;
          // traffic:<id> 来源可直接回看那条流量的解码与原始报文。
          const trafficRef = seed.source_ref.startsWith("traffic:") ? seed.source_ref.slice("traffic:".length) : "";
          return (
            <TableRow key={seed.id}>
              <TableCell>
                <Badge variant="secondary">{seedKindLabel(seed.kind, ui)}</Badge>
              </TableCell>
              <TableCell className="max-w-72">
                <code className="block truncate font-mono text-xs" title={seed.value}>
                  {seed.value}
                </code>
              </TableCell>
              <TableCell>
                <Badge variant="outline">{surfaceLabel(seed.surface, ui)}</Badge>
              </TableCell>
              <TableCell>
                <Badge variant="outline">{seedStatusLabel(seed.status, ui)}</Badge>
              </TableCell>
              <TableCell className="font-mono text-xs">{seed.account_ref || "—"}</TableCell>
              <TableCell className="text-xs">
                <Tooltip>
                  <TooltipTrigger asChild>
                    <span className={cn("cursor-default", count === 0 && "text-muted-foreground")}>
                      {count === 0 ? ui("wb.seeds.noAttrs") : ui("wb.seeds.attrCount", { count })}
                    </span>
                  </TooltipTrigger>
                  {attrs && (
                    <TooltipContent className="max-w-md font-mono text-xs [overflow-wrap:anywhere]">
                      {attrs}
                    </TooltipContent>
                  )}
                </Tooltip>
              </TableCell>
              <TableCell className="max-w-48 truncate font-mono text-muted-foreground text-xs" title={seed.source_ref}>
                {trafficRef ? (
                  <Button
                    variant="ghost"
                    size="sm"
                    className="h-7 max-w-full px-1 font-mono text-xs"
                    title={ui("wb.seeds.traffic.view")}
                    onClick={() => onOpenTraffic(trafficRef)}
                  >
                    <span className="truncate">{seed.source_ref}</span>
                    <ExternalLinkIcon className="size-3 shrink-0" />
                  </Button>
                ) : (
                  seed.source_ref || "—"
                )}
              </TableCell>
              <TableCell className="text-muted-foreground text-xs tabular-nums">
                {new Date(seed.updated_at).toLocaleString(locale)}
              </TableCell>
              <TableCell className="text-right">
                <Button
                  size="icon-sm"
                  variant="ghost"
                  disabled={busyId !== null}
                  aria-label={ui("wb.rules.delete")}
                  title={ui("wb.rules.delete")}
                  onClick={() => onDelete(seed)}
                >
                  {busyId === seed.id ? (
                    <Loader2Icon className="animate-spin" />
                  ) : (
                    <Trash2Icon className="text-muted-foreground" />
                  )}
                </Button>
              </TableCell>
            </TableRow>
          );
        })}
        {seeds.length === 0 && (
          <TableRow>
            <TableCell colSpan={9} className="py-10 text-center text-muted-foreground text-sm">
              {loading ? (
                <>
                  <Loader2Icon className="mr-2 inline size-4 animate-spin" />
                  {ui("common.loading")}
                </>
              ) : (
                ui("wb.seeds.empty")
              )}
            </TableCell>
          </TableRow>
        )}
      </TableBody>
    </Table>
  );
}

function RegisterSeedDialog({
  onSubmit,
  onClose,
}: {
  onSubmit: (input: BusinessSeedInput) => Promise<void>;
  onClose: () => void;
}) {
  const { ui, liveUI } = useUITranslation();
  const [form, setForm] = React.useState({
    kind: "sku",
    value: "",
    surface: "android",
    status: "",
    app_id: "",
    account_ref: "",
    source_ref: "",
    note: "",
    attrs: "",
  });
  const [saving, setSaving] = React.useState(false);
  const set = (patch: Partial<typeof form>) => setForm((f) => ({ ...f, ...patch }));

  const submit = async () => {
    if (!form.value.trim()) {
      toast.error(liveUI("wb.seeds.fields.valueRequired"));
      return;
    }
    let attrs: Record<string, unknown> = {};
    if (form.attrs.trim()) {
      try {
        const parsed: unknown = JSON.parse(form.attrs);
        if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) throw new Error("not an object");
        attrs = parsed as Record<string, unknown>;
      } catch {
        toast.error(liveUI("wb.seeds.fields.attrsInvalid"));
        return;
      }
    }
    setSaving(true);
    try {
      await onSubmit({
        kind: form.kind,
        value: form.value.trim(),
        surface: form.surface,
        ...(form.status ? { status: form.status } : {}),
        ...(form.app_id.trim() ? { app_id: form.app_id.trim() } : {}),
        ...(form.account_ref.trim() ? { account_ref: form.account_ref.trim() } : {}),
        ...(form.source_ref.trim() ? { source_ref: form.source_ref.trim() } : {}),
        ...(form.note.trim() ? { note: form.note.trim() } : {}),
        attrs,
      });
      onClose();
    } catch (e) {
      toast.error(localizedErrorUI(e, liveUI));
    } finally {
      setSaving(false);
    }
  };

  return (
    <Dialog open onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>{ui("wb.seeds.registerTitle")}</DialogTitle>
          <DialogDescription>{ui("wb.seeds.registerDescription")}</DialogDescription>
        </DialogHeader>
        <FieldGroup>
          <div className="grid gap-4 sm:grid-cols-3">
            <Field>
              <FieldLabel htmlFor="seed-kind">{ui("wb.seeds.fields.kind")}</FieldLabel>
              <NativeSelect
                id="seed-kind"
                className="w-full"
                value={form.kind}
                onChange={(e) => set({ kind: e.target.value })}
              >
                {SEED_KINDS.map((k) => (
                  <NativeSelectOption key={k} value={k}>
                    {seedKindLabel(k, ui)}
                  </NativeSelectOption>
                ))}
              </NativeSelect>
            </Field>
            <Field className="sm:col-span-2">
              <FieldLabel htmlFor="seed-value">{ui("wb.seeds.fields.value")}</FieldLabel>
              <Input
                id="seed-value"
                className="font-mono"
                spellCheck={false}
                placeholder={ui("wb.seeds.fields.valuePlaceholder")}
                value={form.value}
                onChange={(e) => set({ value: e.target.value })}
              />
            </Field>
          </div>
          <div className="grid gap-4 sm:grid-cols-3">
            <Field>
              <FieldLabel htmlFor="seed-surface">{ui("wb.seeds.fields.surface")}</FieldLabel>
              <NativeSelect
                id="seed-surface"
                className="w-full"
                value={form.surface}
                onChange={(e) => set({ surface: e.target.value })}
              >
                {SEED_SURFACES.map((s) => (
                  <NativeSelectOption key={s} value={s}>
                    {surfaceLabel(s, ui)}
                  </NativeSelectOption>
                ))}
              </NativeSelect>
            </Field>
            <Field>
              <FieldLabel htmlFor="seed-status">{ui("wb.seeds.fields.status")}</FieldLabel>
              <NativeSelect
                id="seed-status"
                className="w-full"
                value={form.status}
                onChange={(e) => set({ status: e.target.value })}
              >
                <NativeSelectOption value="">{ui("wb.seeds.fields.statusKeep")}</NativeSelectOption>
                {SEED_STATUSES.map((s) => (
                  <NativeSelectOption key={s} value={s}>
                    {seedStatusLabel(s, ui)}
                  </NativeSelectOption>
                ))}
              </NativeSelect>
            </Field>
            <Field>
              <FieldLabel htmlFor="seed-app-id">{ui("wb.seeds.fields.appId")}</FieldLabel>
              <Input
                id="seed-app-id"
                className="font-mono"
                spellCheck={false}
                value={form.app_id}
                onChange={(e) => set({ app_id: e.target.value })}
              />
            </Field>
          </div>
          <div className="grid gap-4 sm:grid-cols-2">
            <Field>
              <FieldLabel htmlFor="seed-account">{ui("wb.seeds.fields.accountRef")}</FieldLabel>
              <Input
                id="seed-account"
                className="font-mono"
                spellCheck={false}
                placeholder="acct-virgin-01"
                value={form.account_ref}
                onChange={(e) => set({ account_ref: e.target.value })}
              />
            </Field>
            <Field>
              <FieldLabel htmlFor="seed-source">{ui("wb.seeds.fields.sourceRef")}</FieldLabel>
              <Input
                id="seed-source"
                className="font-mono"
                spellCheck={false}
                value={form.source_ref}
                onChange={(e) => set({ source_ref: e.target.value })}
              />
            </Field>
          </div>
          <Field>
            <FieldLabel htmlFor="seed-attrs">{ui("wb.seeds.fields.attrs")}</FieldLabel>
            <Textarea
              id="seed-attrs"
              rows={3}
              className="font-mono"
              spellCheck={false}
              placeholder={ui("wb.seeds.fields.attrsPlaceholder")}
              value={form.attrs}
              onChange={(e) => set({ attrs: e.target.value })}
            />
          </Field>
          <Field>
            <FieldLabel htmlFor="seed-note">{ui("wb.seeds.fields.note")}</FieldLabel>
            <Textarea id="seed-note" rows={2} value={form.note} onChange={(e) => set({ note: e.target.value })} />
          </Field>
        </FieldGroup>
        <DialogFooter>
          <Button variant="outline" onClick={onClose}>
            {ui("common.cancel")}
          </Button>
          <Button onClick={() => void submit()} disabled={saving}>
            {saving ? ui("wb.seeds.saving") : ui("wb.seeds.submit")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

export function SeedsTab({ taskId }: { taskId: string }) {
  const { ui, liveUI } = useUITranslation();
  const { locale } = useDateLocale();
  const [view, setView] = React.useState<SeedsView>("diff");
  const [kind, setKind] = React.useState("");
  const [surface, setSurface] = React.useState("");
  const [status, setStatus] = React.useState("");
  const [keyword, setKeyword] = React.useState("");
  const [keywordQ, setKeywordQ] = React.useState("");
  const [diff, setDiff] = React.useState<SeedDiff | null>(null);
  const [seeds, setSeeds] = React.useState<BusinessSeed[]>([]);
  // 列表只在「全部种子」视图拉取；首次切过去时先显示加载态，避免闪一下「还没有业务种子」。
  const [listLoading, setListLoading] = React.useState(false);
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState("");
  const [registerOpen, setRegisterOpen] = React.useState(false);
  const [deleting, setDeleting] = React.useState<BusinessSeed | null>(null);
  const [busyId, setBusyId] = React.useState<number | null>(null);
  // 正在回看来源流量的种子：值为 traffic:<id> 里的流量 id。
  const [trafficID, setTrafficID] = React.useState<string | null>(null);

  // epoch 在每次刷新 / 变更写回时 +1：请求发出后又有新请求或变更时，旧响应直接丢弃。
  // inFlight 防止后端变慢时轮询请求堆叠。
  const epoch = React.useRef(0);
  const inFlight = React.useRef(false);
  const refresh = React.useCallback(async () => {
    const at = ++epoch.current;
    inFlight.current = true;
    if (view === "all") setListLoading(true);
    try {
      const [nextDiff, list] = await Promise.all([
        api.taskSeedDiff(taskId, { kind, limit: DIFF_LIMIT }),
        view === "all" ? api.taskSeeds(taskId, { kind, surface, status, limit: LIST_LIMIT }) : Promise.resolve(null),
      ]);
      if (epoch.current !== at) return;
      setDiff(nextDiff);
      if (list) setSeeds(list.seeds);
      setError("");
    } catch (e) {
      if (epoch.current === at) setError(localizedErrorUI(e, liveUI));
    } finally {
      if (epoch.current === at) {
        inFlight.current = false;
        setLoading(false);
        setListLoading(false);
      }
    }
  }, [taskId, kind, surface, status, view, liveUI]);

  React.useEffect(() => {
    void refresh();
  }, [refresh]);

  React.useEffect(() => {
    const timer = setInterval(() => {
      if (document.visibilityState === "visible" && !inFlight.current) void refresh();
    }, POLL_MS);
    return () => clearInterval(timer);
  }, [refresh]);

  React.useEffect(() => {
    const t = setTimeout(() => setKeywordQ(keyword.trim().toLowerCase()), 300);
    return () => clearTimeout(t);
  }, [keyword]);

  const afterMutation = () => {
    void refresh();
  };

  const register = async (input: BusinessSeedInput) => {
    const r = await api.taskSeedUpsert(taskId, [input]);
    toast.success(liveUI("wb.seeds.registered", { count: r.upserted }));
    afterMutation();
  };

  const confirmDelete = async () => {
    if (!deleting) return;
    const target = deleting;
    setDeleting(null);
    setBusyId(target.id);
    try {
      await api.taskSeedDelete(taskId, target.id);
      toast.success(liveUI("wb.seeds.deleted"));
      setSeeds((prev) => prev.filter((s) => s.id !== target.id));
      afterMutation();
    } catch (e) {
      toast.error(localizedErrorUI(e, liveUI));
    } finally {
      setBusyId(null);
    }
  };

  const visibleSeeds = keywordQ
    ? seeds.filter((s) =>
        [s.value, s.account_ref, s.source_ref, s.note].some((f) => f.toLowerCase().includes(keywordQ)),
      )
    : seeds;
  const summary = diff?.summary;
  const asymmetric = diff?.asymmetric ?? [];
  const mismatches = diff?.attr_mismatches ?? [];
  const truncated = summary
    ? summary.asymmetric_total > asymmetric.length || summary.attr_mismatch_total > mismatches.length
    : false;

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <StatCard
          label={ui("wb.seeds.statTotal")}
          value={summary?.total_rows ?? "—"}
          sub={summary ? ui("wb.seeds.uniqueKeys", { count: summary.unique_keys }) : undefined}
          icon={PlusIcon}
        />
        <StatCard
          label={ui("wb.seeds.statSurfaces")}
          value={<SurfaceBadges surfaces={diff?.active_surfaces ?? []} ui={ui} />}
          icon={LayersIcon}
        />
        <StatCard
          label={ui("wb.seeds.statAsymmetric")}
          value={summary?.asymmetric_total ?? "—"}
          tone={(summary?.asymmetric_total ?? 0) > 0 ? "amber" : undefined}
          sub={summary ? ui("wb.seeds.asymmetricCount", { count: asymmetric.length }) : undefined}
          icon={AlertTriangleIcon}
        />
        <StatCard
          label={ui("wb.seeds.statMismatch")}
          value={summary?.attr_mismatch_total ?? "—"}
          tone={(summary?.attr_mismatch_total ?? 0) > 0 ? "red" : undefined}
          sub={summary ? ui("wb.seeds.asymmetricCount", { count: mismatches.length }) : undefined}
          icon={ScaleIcon}
        />
      </div>

      <Card>
        <CardHeader>
          <CardTitle className="flex flex-wrap items-center gap-2 text-base">
            {ui(view === "diff" ? "wb.seeds.viewDiff" : "wb.seeds.viewAll")}
          </CardTitle>
          <CardDescription>
            {ui(view === "diff" ? "wb.seeds.asymHelp" : "wb.seeds.registerDescription")}
          </CardDescription>
          <CardAction className="flex flex-wrap items-center gap-2">
            <ToggleGroup
              type="single"
              variant="outline"
              size="sm"
              value={view}
              onValueChange={(v) => {
                if (v === "diff" || v === "all") setView(v);
              }}
            >
              <ToggleGroupItem value="diff">{ui("wb.seeds.viewDiff")}</ToggleGroupItem>
              <ToggleGroupItem value="all">{ui("wb.seeds.viewAll")}</ToggleGroupItem>
            </ToggleGroup>
            <Button size="sm" onClick={() => setRegisterOpen(true)}>
              <PlusIcon data-icon="inline-start" />
              {ui("wb.seeds.register")}
            </Button>
            <Button
              size="icon-sm"
              variant="ghost"
              onClick={afterMutation}
              disabled={loading}
              aria-label={ui("wb.rules.reload")}
            >
              <RefreshCwIcon className={loading ? "animate-spin" : undefined} />
            </Button>
          </CardAction>
        </CardHeader>
        <CardContent className="space-y-4">
          {error && (
            <p
              role="alert"
              className="rounded-lg border border-amber-400/60 bg-amber-50/50 px-4 py-2.5 text-amber-700 text-sm dark:bg-amber-950/20 dark:text-amber-500"
            >
              {ui("wb.seeds.loadFailed", { message: error })}
            </p>
          )}
          {truncated && (
            <p className="text-muted-foreground text-xs">{ui("wb.seeds.limitHint", { limit: DIFF_LIMIT })}</p>
          )}

          {/* 类型筛选对两个视图都生效，放在共享位置：切回差分高亮时依然可见，不会出现无提示的隐式过滤。 */}
          <div className="flex flex-wrap items-center gap-2">
            <NativeSelect
              size="sm"
              aria-label={ui("wb.seeds.filterKind")}
              value={kind}
              onChange={(e) => setKind(e.target.value)}
            >
              <NativeSelectOption value="">{ui("wb.seeds.allKinds")}</NativeSelectOption>
              {SEED_KINDS.map((k) => (
                <NativeSelectOption key={k} value={k}>
                  {seedKindLabel(k, ui)}
                </NativeSelectOption>
              ))}
            </NativeSelect>
          </div>

          {view === "diff" && (
            <div className="space-y-4">
              {loading && !diff ? (
                <div className="flex items-center justify-center gap-2 py-10 text-muted-foreground text-xs">
                  <Loader2Icon className="size-4 animate-spin" />
                  {ui("common.loading")}
                </div>
              ) : (
                <>
                  <section className="space-y-2">
                    <h3 className="flex items-center gap-2 font-medium text-sm">
                      {ui("wb.seeds.asymTitle")}
                      <Badge
                        variant="secondary"
                        className={cn(
                          (summary?.asymmetric_total ?? 0) > 0 && "bg-amber-500/15 text-amber-600 dark:text-amber-400",
                        )}
                      >
                        {summary?.asymmetric_total ?? 0}
                      </Badge>
                    </h3>
                    {asymmetric.length > 0 ? (
                      <AsymmetryList items={asymmetric} ui={ui} />
                    ) : (
                      <p className="text-muted-foreground text-sm">{ui("wb.seeds.emptyDiff")}</p>
                    )}
                  </section>
                  <section className="space-y-2">
                    <h3 className="flex items-center gap-2 font-medium text-sm">
                      {ui("wb.seeds.attrMismatchTitle")}
                      <Badge
                        variant="secondary"
                        className={cn(
                          (summary?.attr_mismatch_total ?? 0) > 0 && "bg-red-500/15 text-red-600 dark:text-red-400",
                        )}
                      >
                        {summary?.attr_mismatch_total ?? 0}
                      </Badge>
                    </h3>
                    <p className="text-muted-foreground text-xs">{ui("wb.seeds.attrMismatchHelp")}</p>
                    {mismatches.length > 0 ? (
                      <MismatchMatrix items={mismatches} ui={ui} />
                    ) : (
                      <p className="text-muted-foreground text-sm">{ui("wb.seeds.emptyDiff")}</p>
                    )}
                  </section>
                </>
              )}
            </div>
          )}

          {view === "all" && (
            <div className="space-y-3">
              <div className="flex flex-wrap items-center gap-2">
                <NativeSelect
                  size="sm"
                  aria-label={ui("wb.seeds.filterSurface")}
                  value={surface}
                  onChange={(e) => setSurface(e.target.value)}
                >
                  <NativeSelectOption value="">{ui("wb.seeds.allSurfaces")}</NativeSelectOption>
                  {SEED_SURFACES.map((s) => (
                    <NativeSelectOption key={s} value={s}>
                      {surfaceLabel(s, ui)}
                    </NativeSelectOption>
                  ))}
                </NativeSelect>
                <NativeSelect
                  size="sm"
                  aria-label={ui("wb.seeds.filterStatus")}
                  value={status}
                  onChange={(e) => setStatus(e.target.value)}
                >
                  <NativeSelectOption value="">{ui("wb.seeds.allStatuses")}</NativeSelectOption>
                  {SEED_STATUSES.map((s) => (
                    <NativeSelectOption key={s} value={s}>
                      {seedStatusLabel(s, ui)}
                    </NativeSelectOption>
                  ))}
                </NativeSelect>
                <Input
                  className="h-8 w-56"
                  placeholder={ui("wb.seeds.filterKeyword")}
                  value={keyword}
                  onChange={(e) => setKeyword(e.target.value)}
                />
              </div>
              <div className="overflow-x-auto rounded-md border">
                <SeedsTable
                  seeds={visibleSeeds}
                  loading={listLoading}
                  busyId={busyId}
                  onDelete={setDeleting}
                  onOpenTraffic={setTrafficID}
                  ui={ui}
                  locale={locale}
                />
              </div>
            </div>
          )}
        </CardContent>
      </Card>

      {registerOpen && (
        <RegisterSeedDialog
          onSubmit={register}
          onClose={() => {
            setRegisterOpen(false);
            // 登记后切到全部种子，新登记的条目直接可见。
            setView("all");
          }}
        />
      )}
      {trafficID && <SeedTrafficSheet key={trafficID} id={trafficID} onClose={() => setTrafficID(null)} />}
      <AlertDialog open={deleting !== null} onOpenChange={(open) => !open && setDeleting(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{ui("wb.seeds.deleteTitle")}</AlertDialogTitle>
            <AlertDialogDescription>
              {deleting
                ? ui("wb.seeds.deleteDescription", {
                    kind: seedKindLabel(deleting.kind, ui),
                    value: deleting.value,
                    surface: surfaceLabel(deleting.surface, ui),
                  })
                : ""}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{ui("common.cancel")}</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              onClick={(e) => {
                e.preventDefault();
                void confirmDelete();
              }}
            >
              {ui("wb.rules.delete")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
