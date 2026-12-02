"use client";
import * as React from "react";

import Link from "next/link";

import { CameraIcon, Loader2Icon, PencilIcon, PlusIcon, Trash2Icon, UnplugIcon } from "lucide-react";
import { toast } from "sonner";

import { DeviceScreenshotDialog, useDevicesSnapshot } from "@/components/task-leased-devices-card";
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
import { Label } from "@/components/ui/label";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Textarea } from "@/components/ui/textarea";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { localizedErrorUI } from "@/i18n/errors";
import { useDateLocale } from "@/i18n/use-date-locale";
import { useLiveTranslation } from "@/i18n/use-live-translation";
import { type UITranslate, useUITranslation } from "@/i18n/use-ui-translation";
import { type AccountFilter, api } from "@/lib/api";
import { ACCOUNT_STATES, ACCOUNT_SURFACES, type Device, type TestAccount, type TestAccountInput } from "@/lib/types";
import { cn } from "@/lib/utils";

import { accountStateLabel, surfaceLabel } from "./workbench-labels";

const POLL_MS = 5000;

const stateText: Record<string, string> = {
  virgin: "text-emerald-600 dark:text-emerald-400",
  trial: "text-blue-600 dark:text-blue-400",
  subscribed: "text-violet-600 dark:text-violet-400",
  expired: "text-amber-600 dark:text-amber-400",
  burned: "text-red-600 dark:text-red-400",
  unknown: "text-muted-foreground",
};

function StateBadge({ state, ui }: { state: string; ui: UITranslate }) {
  return (
    <Badge variant="outline" className={cn("font-medium", stateText[state] ?? "")}>
      {accountStateLabel(state, ui)}
    </Badge>
  );
}

function StatTile({ label, value, tone }: { label: string; value: number; tone?: string }) {
  return (
    <div className="rounded-lg border bg-muted/20 p-3">
      <div className={cn("font-semibold text-2xl tabular-nums", tone)}>{value}</div>
      <div className="text-muted-foreground text-xs">{label}</div>
    </div>
  );
}

type AccountForm = {
  surface: string;
  region: string;
  state: string;
  device_id: string;
  protect_virgin: boolean;
  payment_bound: boolean;
  entitlements: string;
  attrs: string;
};

function accountForm(account?: TestAccount): AccountForm {
  return {
    surface: account?.surface ?? "multi",
    region: account?.region ?? "",
    state: account?.state ?? "unknown",
    device_id: account?.device_id ?? "",
    protect_virgin: account?.protect_virgin ?? false,
    payment_bound: account?.payment_bound ?? false,
    entitlements: (account?.entitlements ?? []).join("\n"),
    attrs: Object.keys(account?.attrs ?? {}).length > 0 ? JSON.stringify(account?.attrs, null, 2) : "",
  };
}

function AccountDialog({
  account,
  devices,
  onSubmit,
  onClose,
}: {
  // 新建时为空；编辑时标签只读（标签是 upsert 键，PATCH 不改它）。
  account?: TestAccount;
  devices: { id: string; name: string }[];
  onSubmit: (label: string, fields: AccountForm) => Promise<void>;
  onClose: () => void;
}) {
  const { ui, liveUI } = useUITranslation();
  const [name, setName] = React.useState(account?.label ?? "");
  const [form, setForm] = React.useState<AccountForm>(() => accountForm(account));
  const [saving, setSaving] = React.useState(false);
  const editing = account !== undefined;
  const set = (patch: Partial<AccountForm>) => setForm((f) => ({ ...f, ...patch }));

  const submit = async () => {
    const trimmed = name.trim();
    if (!editing && !trimmed) {
      toast.error(liveUI("wb.accounts.fields.labelRequired"));
      return;
    }
    if (form.attrs.trim()) {
      try {
        const parsed: unknown = JSON.parse(form.attrs);
        if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) throw new Error("not an object");
      } catch {
        toast.error(liveUI("wb.accounts.fields.attrsInvalid"));
        return;
      }
    }
    setSaving(true);
    try {
      await onSubmit(trimmed, form);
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
          <DialogTitle>{ui(editing ? "wb.accounts.dialogEdit" : "wb.accounts.dialogCreate")}</DialogTitle>
          <DialogDescription>{ui("wb.accounts.dialogDescription")}</DialogDescription>
        </DialogHeader>
        <FieldGroup>
          <Field>
            <FieldLabel htmlFor="account-label">{ui("wb.accounts.fields.label")}</FieldLabel>
            <Input
              id="account-label"
              className="font-mono"
              spellCheck={false}
              disabled={editing}
              placeholder={ui("wb.accounts.fields.labelPlaceholder")}
              value={name}
              onChange={(e) => setName(e.target.value)}
            />
          </Field>
          <div className="grid gap-4 sm:grid-cols-3">
            <Field>
              <FieldLabel htmlFor="account-surface">{ui("wb.accounts.fields.surface")}</FieldLabel>
              <NativeSelect
                id="account-surface"
                className="w-full"
                value={form.surface}
                onChange={(e) => set({ surface: e.target.value })}
              >
                {ACCOUNT_SURFACES.map((s) => (
                  <NativeSelectOption key={s} value={s}>
                    {surfaceLabel(s, ui)}
                  </NativeSelectOption>
                ))}
              </NativeSelect>
            </Field>
            <Field>
              <FieldLabel htmlFor="account-state">{ui("wb.accounts.fields.state")}</FieldLabel>
              <NativeSelect
                id="account-state"
                className="w-full"
                value={form.state}
                onChange={(e) => set({ state: e.target.value })}
              >
                {ACCOUNT_STATES.map((s) => (
                  <NativeSelectOption key={s} value={s}>
                    {accountStateLabel(s, ui)}
                  </NativeSelectOption>
                ))}
              </NativeSelect>
            </Field>
            <Field>
              <FieldLabel htmlFor="account-region">{ui("wb.accounts.fields.region")}</FieldLabel>
              <Input
                id="account-region"
                className="font-mono"
                spellCheck={false}
                placeholder={ui("wb.accounts.fields.regionPlaceholder")}
                value={form.region}
                onChange={(e) => set({ region: e.target.value })}
              />
            </Field>
          </div>
          <Field>
            <FieldLabel htmlFor="account-device">{ui("wb.accounts.fields.device")}</FieldLabel>
            <NativeSelect
              id="account-device"
              className="w-full"
              value={form.device_id}
              onChange={(e) => set({ device_id: e.target.value })}
            >
              <NativeSelectOption value="">{ui("wb.accounts.fields.deviceNone")}</NativeSelectOption>
              {/* 账号关联的设备可能已不在设备中心列表里，保留为可选项以免保存时被清空。 */}
              {form.device_id && !devices.some((d) => d.id === form.device_id) && (
                <NativeSelectOption value={form.device_id}>{form.device_id}</NativeSelectOption>
              )}
              {devices.map((d) => (
                <NativeSelectOption key={d.id} value={d.id}>
                  {d.name} ({d.id})
                </NativeSelectOption>
              ))}
            </NativeSelect>
          </Field>
          <div className="grid gap-3 sm:grid-cols-2">
            <Tooltip>
              <TooltipTrigger asChild>
                <div className="flex items-center justify-between gap-4 rounded-lg border p-3">
                  <Label htmlFor="account-protect">{ui("wb.accounts.protectVirgin")}</Label>
                  <Switch
                    id="account-protect"
                    checked={form.protect_virgin}
                    onCheckedChange={(v) => set({ protect_virgin: v })}
                  />
                </div>
              </TooltipTrigger>
              <TooltipContent className="max-w-xs">{ui("wb.accounts.protectVirginHint")}</TooltipContent>
            </Tooltip>
            <div className="flex items-center justify-between gap-4 rounded-lg border p-3">
              <Label htmlFor="account-payment">{ui("wb.accounts.paymentBound")}</Label>
              <Switch
                id="account-payment"
                checked={form.payment_bound}
                onCheckedChange={(v) => set({ payment_bound: v })}
              />
            </div>
          </div>
          <Field>
            <FieldLabel htmlFor="account-entitlements">{ui("wb.accounts.fields.entitlements")}</FieldLabel>
            <Textarea
              id="account-entitlements"
              rows={3}
              className="font-mono"
              spellCheck={false}
              placeholder={ui("wb.accounts.fields.entitlementsPlaceholder")}
              value={form.entitlements}
              onChange={(e) => set({ entitlements: e.target.value })}
            />
          </Field>
          <Field>
            <FieldLabel htmlFor="account-attrs">{ui("wb.accounts.fields.attrs")}</FieldLabel>
            <Textarea
              id="account-attrs"
              rows={3}
              className="font-mono"
              spellCheck={false}
              placeholder={ui("wb.seeds.fields.attrsPlaceholder")}
              value={form.attrs}
              onChange={(e) => set({ attrs: e.target.value })}
            />
          </Field>
        </FieldGroup>
        <DialogFooter>
          <Button variant="outline" onClick={onClose}>
            {ui("common.cancel")}
          </Button>
          <Button onClick={() => void submit()} disabled={saving}>
            {saving ? ui("wb.accounts.saving") : ui("wb.accounts.submit")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

// 表单 → 请求体：entitlements 按行拆分，attrs 非空时解析成对象。
function accountInput(form: AccountForm): TestAccountInput {
  const input: TestAccountInput = {
    surface: form.surface,
    region: form.region.trim(),
    state: form.state,
    device_id: form.device_id,
    protect_virgin: form.protect_virgin,
    payment_bound: form.payment_bound,
    entitlements: form.entitlements
      .split("\n")
      .map((s) => s.trim())
      .filter(Boolean),
  };
  if (form.attrs.trim()) input.attrs = JSON.parse(form.attrs) as Record<string, unknown>;
  return input;
}

// 账号关联的设备：未关联 / 设备中心里有（在线且为 Android 时可截图）/ 设备中心里没有。
function AccountDeviceCell({
  accountId,
  device,
  onScreenshot,
  ui,
}: {
  accountId: string;
  device: Device | undefined;
  onScreenshot: (target: { id: string; name: string }) => void;
  ui: UITranslate;
}) {
  const { t } = useLiveTranslation();
  if (accountId === "") return <span className="text-muted-foreground text-xs">{ui("wb.accounts.noDevice")}</span>;
  if (!device) {
    return (
      <Tooltip>
        <TooltipTrigger asChild>
          <span className="cursor-default font-mono text-xs underline decoration-dotted">{accountId}</span>
        </TooltipTrigger>
        <TooltipContent>{ui("wb.accounts.deviceMissing")}</TooltipContent>
      </Tooltip>
    );
  }
  const online = device.state === "online";
  const canScreenshot = online && device.kind === "android";
  return (
    <div className="space-y-1">
      <div className="font-medium">{device.name}</div>
      <div className="font-mono text-muted-foreground text-xs">{device.id}</div>
      <div className="flex items-center gap-1">
        <Badge variant="secondary">{t(`device.source.${device.source}`)}</Badge>
        <Badge
          variant="outline"
          className={online ? "text-emerald-600 dark:text-emerald-400" : "text-muted-foreground"}
        >
          {ui(online ? "wb.accounts.deviceOnline" : "wb.accounts.deviceOffline")}
        </Badge>
        {canScreenshot && (
          <Button
            size="xs"
            variant="ghost"
            className="h-6 px-1.5"
            onClick={() => onScreenshot({ id: device.id, name: device.name })}
          >
            <CameraIcon data-icon="inline-start" />
            {ui("wb.accounts.viewScreenshot")}
          </Button>
        )}
      </div>
    </div>
  );
}

export function AccountsTab({ taskId }: { taskId: string }) {
  const { ui, liveUI } = useUITranslation();
  const { locale } = useDateLocale();
  const { devices } = useDevicesSnapshot();
  const [accounts, setAccounts] = React.useState<TestAccount[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState("");
  const [filter, setFilter] = React.useState<AccountFilter>({});
  const [dialog, setDialog] = React.useState<{ key: string; account?: TestAccount } | null>(null);
  const [releasing, setReleasing] = React.useState<TestAccount | null>(null);
  const [deleting, setDeleting] = React.useState<TestAccount | null>(null);
  const [screenshot, setScreenshot] = React.useState<{ target: { id: string; name: string }; nonce: number } | null>(
    null,
  );
  const [busyId, setBusyId] = React.useState<number | null>(null);

  // epoch + inFlight：变更写回后在途的旧轮询结果作废，后端变慢时请求不堆叠。
  const epoch = React.useRef(0);
  const inFlight = React.useRef(false);
  const refresh = React.useCallback(async () => {
    const at = ++epoch.current;
    inFlight.current = true;
    try {
      const r = await api.taskAccounts(taskId);
      if (epoch.current !== at) return;
      setAccounts(r.accounts);
      setError("");
    } catch (e) {
      if (epoch.current === at) setError(localizedErrorUI(e, liveUI));
    } finally {
      if (epoch.current === at) {
        inFlight.current = false;
        setLoading(false);
      }
    }
  }, [taskId, liveUI]);

  React.useEffect(() => {
    void refresh();
  }, [refresh]);
  React.useEffect(() => {
    const timer = setInterval(() => {
      if (document.visibilityState === "visible" && !inFlight.current) void refresh();
    }, POLL_MS);
    return () => clearInterval(timer);
  }, [refresh]);

  // 变更的响应直接写回列表（已存在则替换，不存在则追加），再重拉一次让租约 / 状态与后端对齐。
  const upsert = (account: TestAccount) => {
    setAccounts((prev) => {
      const exists = prev.some((a) => a.id === account.id);
      return exists ? prev.map((a) => (a.id === account.id ? account : a)) : [...prev, account];
    });
    void refresh();
  };

  const run = async (account: TestAccount, action: () => Promise<void>) => {
    setBusyId(account.id);
    try {
      await action();
    } catch (e) {
      toast.error(localizedErrorUI(e, liveUI));
    } finally {
      setBusyId(null);
    }
  };

  // 关窗由 AccountDialog.submit 在 onSubmit 成功后调用 onClose 完成，这里只写回结果。
  const save = async (label: string, form: AccountForm) => {
    const editing = dialog?.account;
    const r = editing
      ? await api.taskAccountPatch(taskId, editing.id, accountInput(form))
      : await api.taskAccountUpsert(taskId, { label, ...accountInput(form) });
    upsert(r.account);
    toast.success(liveUI("wb.accounts.saved"));
  };

  const confirmRelease = () => {
    if (!releasing) return;
    const target = releasing;
    setReleasing(null);
    void run(target, async () => {
      const r = await api.taskAccountRelease(taskId, target.id);
      upsert(r.account);
      toast.success(liveUI("wb.accounts.released", { label: target.label }));
    });
  };

  const confirmDelete = () => {
    if (!deleting) return;
    const target = deleting;
    setDeleting(null);
    void run(target, async () => {
      await api.taskAccountDelete(taskId, target.id);
      setAccounts((prev) => prev.filter((a) => a.id !== target.id));
      toast.success(liveUI("wb.accounts.deleted"));
    });
  };

  const regions = [...new Set(accounts.map((a) => a.region).filter(Boolean))].sort();
  // 租约已到期的账号不计入「租用中」；行内仍保留释放按钮，便于清理残留的 leased_by。
  const now = Date.now();
  const leasedNow = accounts.filter((a) => a.leased_by && (!a.lease_until || Date.parse(a.lease_until) > now)).length;
  const visible = accounts.filter(
    (a) =>
      (!filter.state || a.state === filter.state) &&
      (!filter.surface || a.surface === filter.surface) &&
      (!filter.region || a.region === filter.region),
  );
  const deviceById = new Map(devices.map((d) => [d.id, d]));
  const deviceOptions = devices.map((d) => ({ id: d.id, name: d.name }));

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex flex-wrap items-center gap-2 text-base">
          {ui("wb.tab.accounts")}
          <Badge variant="secondary" className="tabular-nums">
            {accounts.length}
          </Badge>
        </CardTitle>
        <CardDescription>{ui("wb.accounts.devicesHint")}</CardDescription>
        <CardAction className="flex flex-wrap items-center gap-2">
          <Button size="sm" onClick={() => setDialog({ key: `new-${Date.now()}` })}>
            <PlusIcon data-icon="inline-start" />
            {ui("wb.accounts.create")}
          </Button>
          <Button asChild size="sm" variant="outline">
            <Link href="/function/devices">{ui("wb.accounts.openDevices")}</Link>
          </Button>
        </CardAction>
      </CardHeader>
      <CardContent className="space-y-4">
        {error && (
          <p
            role="alert"
            className="rounded-lg border border-amber-400/60 bg-amber-50/50 px-4 py-2.5 text-amber-700 text-sm dark:bg-amber-950/20 dark:text-amber-500"
          >
            {ui("wb.accounts.loadFailed", { message: error })}
          </p>
        )}
        <div className="grid grid-cols-3 gap-3">
          <StatTile label={ui("wb.accounts.statTotal")} value={accounts.length} />
          <StatTile
            label={ui("wb.accounts.statVirgin")}
            value={accounts.filter((a) => a.state === "virgin").length}
            tone="text-emerald-600 dark:text-emerald-400"
          />
          <StatTile
            label={ui("wb.accounts.statLeased")}
            value={leasedNow}
            tone="text-violet-600 dark:text-violet-400"
          />
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <NativeSelect
            size="sm"
            aria-label={ui("wb.accounts.filterState")}
            value={filter.state ?? ""}
            onChange={(e) => setFilter((f) => ({ ...f, state: e.target.value }))}
          >
            <NativeSelectOption value="">{ui("wb.accounts.allStates")}</NativeSelectOption>
            {ACCOUNT_STATES.map((s) => (
              <NativeSelectOption key={s} value={s}>
                {accountStateLabel(s, ui)}
              </NativeSelectOption>
            ))}
          </NativeSelect>
          <NativeSelect
            size="sm"
            aria-label={ui("wb.accounts.filterSurface")}
            value={filter.surface ?? ""}
            onChange={(e) => setFilter((f) => ({ ...f, surface: e.target.value }))}
          >
            <NativeSelectOption value="">{ui("wb.accounts.allSurfaces")}</NativeSelectOption>
            {ACCOUNT_SURFACES.map((s) => (
              <NativeSelectOption key={s} value={s}>
                {surfaceLabel(s, ui)}
              </NativeSelectOption>
            ))}
          </NativeSelect>
          <NativeSelect
            size="sm"
            aria-label={ui("wb.accounts.filterRegion")}
            value={filter.region ?? ""}
            onChange={(e) => setFilter((f) => ({ ...f, region: e.target.value }))}
          >
            <NativeSelectOption value="">{ui("wb.accounts.allRegions")}</NativeSelectOption>
            {regions.map((r) => (
              <NativeSelectOption key={r} value={r}>
                {r}
              </NativeSelectOption>
            ))}
          </NativeSelect>
        </div>

        {loading ? (
          <div className="flex items-center justify-center gap-2 py-10 text-muted-foreground text-xs">
            <Loader2Icon className="size-4 animate-spin" />
            {ui("common.loading")}
          </div>
        ) : (
          <div className="overflow-x-auto rounded-md border">
            <Table>
              <TableHeader>
                <TableRow className="hover:bg-transparent">
                  <TableHead>{ui("wb.accounts.colLabel")}</TableHead>
                  <TableHead>{ui("wb.accounts.colSurface")}</TableHead>
                  <TableHead>{ui("wb.accounts.colState")}</TableHead>
                  <TableHead>{ui("wb.accounts.colFlags")}</TableHead>
                  <TableHead>{ui("wb.accounts.colEntitlements")}</TableHead>
                  <TableHead>{ui("wb.accounts.colDevice")}</TableHead>
                  <TableHead>{ui("wb.accounts.colLease")}</TableHead>
                  <TableHead className="text-right">{ui("wb.accounts.colOps")}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {visible.map((account) => {
                  const busy = busyId === account.id;
                  const device = account.device_id ? deviceById.get(account.device_id) : undefined;
                  return (
                    <TableRow key={account.id}>
                      <TableCell>
                        <div className="font-medium">{account.label}</div>
                        {account.region && <div className="text-muted-foreground text-xs">{account.region}</div>}
                      </TableCell>
                      <TableCell>
                        <Badge variant="outline">{surfaceLabel(account.surface, ui)}</Badge>
                      </TableCell>
                      <TableCell>
                        <StateBadge state={account.state} ui={ui} />
                      </TableCell>
                      <TableCell>
                        <div className="flex flex-wrap gap-1">
                          {account.protect_virgin && (
                            <Tooltip>
                              <TooltipTrigger asChild>
                                <Badge variant="secondary" className="text-emerald-600 dark:text-emerald-400">
                                  {ui("wb.accounts.protectVirgin")}
                                </Badge>
                              </TooltipTrigger>
                              <TooltipContent className="max-w-xs">
                                {ui("wb.accounts.protectVirginHint")}
                              </TooltipContent>
                            </Tooltip>
                          )}
                          {account.payment_bound && <Badge variant="secondary">{ui("wb.accounts.paymentBound")}</Badge>}
                        </div>
                      </TableCell>
                      <TableCell>
                        {account.entitlements.length === 0 ? (
                          <span className="text-muted-foreground text-xs">{ui("wb.accounts.noEntitlements")}</span>
                        ) : (
                          <div className="flex max-w-56 flex-wrap gap-1">
                            {account.entitlements.map((e) => (
                              <Badge key={e} variant="outline" className="max-w-56 truncate font-mono" title={e}>
                                {e}
                              </Badge>
                            ))}
                          </div>
                        )}
                      </TableCell>
                      <TableCell>
                        <AccountDeviceCell
                          accountId={account.device_id}
                          device={device}
                          onScreenshot={(target) => setScreenshot({ target, nonce: Date.now() })}
                          ui={ui}
                        />
                      </TableCell>
                      <TableCell>
                        {account.leased_by ? (
                          <div className="space-y-0.5 text-xs">
                            <div className="font-medium">
                              {ui("wb.accounts.leasedBy", { holder: account.leased_by })}
                            </div>
                            {account.lease_until && (
                              <div className="text-muted-foreground">
                                {ui("wb.accounts.leaseUntil", {
                                  time: new Date(account.lease_until).toLocaleString(locale),
                                })}
                              </div>
                            )}
                          </div>
                        ) : (
                          <span className="text-muted-foreground text-xs">{ui("wb.accounts.free")}</span>
                        )}
                      </TableCell>
                      <TableCell>
                        <div className="flex items-center justify-end gap-0.5">
                          {account.leased_by && (
                            <Button
                              size="icon-sm"
                              variant="ghost"
                              disabled={busy}
                              aria-label={ui("wb.accounts.release")}
                              title={ui("wb.accounts.release")}
                              onClick={() => setReleasing(account)}
                            >
                              {busy ? <Loader2Icon className="animate-spin" /> : <UnplugIcon />}
                            </Button>
                          )}
                          <Button
                            size="icon-sm"
                            variant="ghost"
                            disabled={busy}
                            aria-label={ui("wb.accounts.edit")}
                            title={ui("wb.accounts.edit")}
                            onClick={() => setDialog({ key: `edit-${account.id}`, account })}
                          >
                            <PencilIcon />
                          </Button>
                          <Button
                            size="icon-sm"
                            variant="ghost"
                            disabled={busy}
                            aria-label={ui("wb.rules.delete")}
                            title={ui("wb.rules.delete")}
                            onClick={() => setDeleting(account)}
                          >
                            <Trash2Icon className="text-muted-foreground" />
                          </Button>
                        </div>
                      </TableCell>
                    </TableRow>
                  );
                })}
                {visible.length === 0 && (
                  <TableRow>
                    <TableCell colSpan={8} className="py-10 text-center text-muted-foreground text-sm">
                      {ui("wb.accounts.empty")}
                    </TableCell>
                  </TableRow>
                )}
              </TableBody>
            </Table>
          </div>
        )}
      </CardContent>

      {dialog && (
        <AccountDialog
          key={dialog.key}
          account={dialog.account}
          devices={deviceOptions}
          onSubmit={save}
          onClose={() => setDialog(null)}
        />
      )}
      {screenshot && (
        <DeviceScreenshotDialog
          key={screenshot.nonce}
          target={screenshot.target}
          nonce={screenshot.nonce}
          onClose={() => setScreenshot(null)}
        />
      )}
      <AlertDialog open={releasing !== null} onOpenChange={(open) => !open && setReleasing(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{ui("wb.accounts.releaseTitle")}</AlertDialogTitle>
            <AlertDialogDescription>
              {releasing
                ? ui("wb.accounts.releaseDescription", { label: releasing.label, holder: releasing.leased_by })
                : ""}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{ui("common.cancel")}</AlertDialogCancel>
            <AlertDialogAction
              onClick={(e) => {
                e.preventDefault();
                confirmRelease();
              }}
            >
              {ui("wb.accounts.release")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
      <AlertDialog open={deleting !== null} onOpenChange={(open) => !open && setDeleting(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{ui("wb.accounts.deleteTitle")}</AlertDialogTitle>
            <AlertDialogDescription>
              {deleting ? ui("wb.accounts.deleteDescription", { label: deleting.label }) : ""}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{ui("common.cancel")}</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              onClick={(e) => {
                e.preventDefault();
                confirmDelete();
              }}
            >
              {ui("wb.rules.delete")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </Card>
  );
}
