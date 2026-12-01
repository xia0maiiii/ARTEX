"use client";

import * as React from "react";

import {
  BookOpenIcon,
  CameraIcon,
  ChevronDownIcon,
  CircleCheckIcon,
  CircleXIcon,
  EllipsisVerticalIcon,
  ExternalLinkIcon,
  Loader2Icon,
  PencilIcon,
  RadarIcon,
  RefreshCwIcon,
  Settings2Icon,
  SmartphoneIcon,
  StickyNoteIcon,
  TerminalIcon,
  Trash2Icon,
  UnplugIcon,
} from "lucide-react";
import { toast } from "sonner";

import { CopyButton } from "@/components/copy-button";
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
import { Card, CardAction, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { FieldGroup, FieldLabel, Field as FormField } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Skeleton } from "@/components/ui/skeleton";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Textarea } from "@/components/ui/textarea";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { localizedError } from "@/i18n/errors";
import { useDateLocale } from "@/i18n/use-date-locale";
import { useLiveTranslation } from "@/i18n/use-live-translation";
import { api } from "@/lib/api";
import { toneClasses } from "@/lib/status";
import type {
  AdbStatus,
  Device,
  DeviceCapabilities,
  DeviceCheck,
  DeviceCheckStatus,
  DeviceInitStep,
  DeviceProxyInfo,
  DeviceSettings,
  DevicesResponse,
  FridaStatus,
} from "@/lib/types";
import { cn } from "@/lib/utils";

type CheckResult = { kind: "probe" | "init"; name: string; checks: DeviceCheck[] };
// 对话框只在打开时读一次设备快照，之后的轮询刷新不会改写它。
type RenameTarget = Pick<Device, "id" | "name" | "note">;
type ForgetTarget = Pick<Device, "id" | "name" | "kind">;
type GuideTarget = { name: string; proxyAddr: string };
type IosRegisterInput = Parameters<typeof api.devices.registerIos>[0];

const POLL_MS = 5000;
const CA_PORTAL_FALLBACK = "http://artex.ca/";

const ANDROID_CAPABILITIES: readonly (keyof DeviceCapabilities)[] = [
  "su_root",
  "frida",
  "system_ca",
  "proxy",
  "quic_blocked",
  "uiautomator",
];
const IOS_CAPABILITIES: readonly (keyof DeviceCapabilities)[] = ["proxy", "storekit_ios", "jailbreak"];
const INIT_STEPS: readonly DeviceInitStep[] = ["proxy", "ca", "frida", "quic"];

export default function DevicesPage() {
  const { t, liveT } = useLiveTranslation();
  const { locale } = useDateLocale();

  const [data, setData] = React.useState<DevicesResponse | null>(null);
  const [refreshing, setRefreshing] = React.useState(false);
  const [scanning, setScanning] = React.useState(false);
  const [loadError, setLoadError] = React.useState("");
  const [busyIds, setBusyIds] = React.useState<ReadonlySet<string>>(() => new Set());
  const [settingsOpen, setSettingsOpen] = React.useState(false);
  const [iosOpen, setIosOpen] = React.useState(false);
  const [result, setResult] = React.useState<CheckResult | null>(null);
  const [rename, setRename] = React.useState<RenameTarget | null>(null);
  const [forget, setForget] = React.useState<ForgetTarget | null>(null);
  const [forgetting, setForgetting] = React.useState(false);
  const [screenshot, setScreenshot] = React.useState<{ target: RenameTarget; nonce: number } | null>(null);
  const [guide, setGuide] = React.useState<GuideTarget | null>(null);

  // epoch 在每次变更操作写回时 +1：请求发出后有过变更的轮询结果直接丢弃，不覆盖更新的状态。
  // inFlight 防止后端变慢时轮询请求堆叠、乱序返回。
  const epoch = React.useRef(0);
  const inFlight = React.useRef(false);

  const refresh = React.useCallback(
    async (spin: boolean) => {
      if (inFlight.current) return;
      inFlight.current = true;
      if (spin) setRefreshing(true);
      const at = epoch.current;
      try {
        const next = await api.devices.list();
        if (epoch.current === at) {
          setData(next);
          setLoadError("");
        }
      } catch (e) {
        if (epoch.current === at) setLoadError(localizedError(e, liveT));
      } finally {
        inFlight.current = false;
        if (spin) setRefreshing(false);
      }
    },
    [liveT],
  );

  React.useEffect(() => {
    void refresh(false);
  }, [refresh]);

  // 没有推送通道：页面可见时每 5 秒轮询一次；卸载时停止。
  React.useEffect(() => {
    const timer = setInterval(() => {
      if (document.visibilityState === "visible") void refresh(false);
    }, POLL_MS);
    return () => clearInterval(timer);
  }, [refresh]);

  // 变更操作的响应只替换列表里的对应设备，不触碰任何已打开的对话框或表单。
  const upsertDevice = (device: Device) => {
    epoch.current++;
    setData((prev) => {
      if (!prev) return prev;
      const exists = prev.devices.some((item) => item.id === device.id);
      return {
        ...prev,
        devices: exists
          ? prev.devices.map((item) => (item.id === device.id ? device : item))
          : [...prev.devices, device],
      };
    });
  };

  const run = async (device: Pick<Device, "id">, action: () => Promise<void>) => {
    setBusyIds((prev) => new Set(prev).add(device.id));
    try {
      await action();
    } catch (e) {
      toast.error(localizedError(e, liveT));
    } finally {
      setBusyIds((prev) => {
        const next = new Set(prev);
        next.delete(device.id);
        return next;
      });
    }
  };

  const probe = (device: Device) =>
    run(device, async () => {
      const r = await api.devices.probe(device.id);
      upsertDevice(r.device);
      setResult({ kind: "probe", name: device.name, checks: r.checks });
    });

  const init = (device: Device, steps?: DeviceInitStep[]) =>
    run(device, async () => {
      const r = await api.devices.init(device.id, steps);
      upsertDevice(r.device);
      setResult({ kind: "init", name: device.name, checks: r.steps });
    });

  const release = (device: Device) =>
    run(device, async () => {
      const r = await api.devices.release(device.id);
      upsertDevice(r.device);
      toast.success(liveT("device.released", { name: device.name }));
    });

  const scan = async () => {
    setScanning(true);
    const at = epoch.current;
    try {
      const r = await api.devices.scan();
      // 扫描期间有变更操作写回时，这份列表可能已经过期，改为重新拉取。
      if (epoch.current === at) {
        epoch.current++;
        setData((prev) => (prev ? { ...prev, devices: r.devices } : prev));
      } else {
        void refresh(false);
      }
      if (r.errors.length > 0) {
        toast.error(liveT("device.scanErrors", { count: r.errors.length, errors: r.errors.join("; ") }));
      }
      if (r.added.length > 0) toast.success(liveT("device.scanAdded", { count: r.added.length }));
      else if (r.errors.length === 0) toast.info(liveT("device.scanNoNew"));
    } catch (e) {
      toast.error(localizedError(e, liveT));
    } finally {
      setScanning(false);
    }
  };

  const confirmForget = async () => {
    if (!forget) return;
    setForgetting(true);
    try {
      await api.devices.remove(forget.id);
      epoch.current++;
      setData((prev) => (prev ? { ...prev, devices: prev.devices.filter((item) => item.id !== forget.id) } : prev));
      setForget(null);
      toast.success(liveT("device.forgotten", { name: forget.name }));
    } catch (e) {
      toast.error(localizedError(e, liveT));
    } finally {
      setForgetting(false);
    }
  };

  const saveSettings = async (fields: DeviceSettings) => {
    const r = await api.devices.putSettings(fields);
    epoch.current++;
    setData((prev) => (prev ? { ...prev, settings: r.settings, adb: r.adb, frida: r.frida } : prev));
    toast.success(liveT("device.settingsSaved"));
  };

  const saveRename = async (id: string, name: string, note: string) => {
    const r = await api.devices.update(id, { name, note });
    upsertDevice(r.device);
    toast.success(liveT("device.saved"));
  };

  const registerIos = async (input: IosRegisterInput) => {
    const r = await api.devices.registerIos(input);
    upsertDevice(r.device);
    toast.success(liveT("device.iosRegistered", { name: r.device.name || input.name }));
  };

  const proxy = data?.proxy;
  const caPortalUrl = proxy?.ca_portal_url || CA_PORTAL_FALLBACK;

  let proxyLine = t("common.loading");
  if (proxy) {
    if (!proxy.configured) proxyLine = t("device.proxyLineOff");
    else if (proxy.proxy_addr) proxyLine = t("device.proxyLineOn", { addr: proxy.proxy_addr, url: caPortalUrl });
    else proxyLine = t("device.proxyLineLocal", { addr: proxy.listen_addr });
  }

  return (
    <div className="p-4 md:p-6">
      <div className="mb-4 flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <h1 className="font-semibold text-xl">{t("device.title")}</h1>
          <p className="mt-0.5 text-muted-foreground text-sm">{proxyLine}</p>
        </div>
        <div className="flex shrink-0 items-center gap-2">
          <Button variant="outline" onClick={() => setIosOpen(true)} disabled={!data}>
            <SmartphoneIcon />
            {t("device.registerIos")}
          </Button>
          <Button onClick={() => void scan()} disabled={scanning || !data}>
            {scanning ? <Loader2Icon className="animate-spin" /> : <RadarIcon />}
            {scanning ? t("device.scanning") : t("device.scan")}
          </Button>
          <Button
            variant="ghost"
            size="icon-sm"
            onClick={() => void refresh(true)}
            disabled={refreshing}
            aria-label={t("device.refresh")}
          >
            <RefreshCwIcon className={refreshing ? "animate-spin" : undefined} />
          </Button>
        </div>
      </div>

      {!data && !loadError && (
        <div className="space-y-4">
          <Skeleton className="h-40 w-full" />
          <Skeleton className="h-40 w-full" />
        </div>
      )}

      {!data && loadError && (
        <Card>
          <CardContent className="flex flex-col items-center gap-3 py-10 text-center">
            <p role="alert" className="text-destructive text-sm">
              {t("device.loadFailed", { message: loadError })}
            </p>
            <Button variant="outline" size="sm" onClick={() => void refresh(true)}>
              {t("common.retry")}
            </Button>
          </CardContent>
        </Card>
      )}

      {data && (
        <div className="space-y-4">
          {loadError && (
            <p
              role="alert"
              className="rounded-lg border border-amber-400/60 bg-amber-50/50 px-4 py-2.5 text-amber-700 text-sm dark:bg-amber-950/20 dark:text-amber-500"
            >
              {t("device.loadFailed", { message: loadError })}
            </p>
          )}

          <EnvironmentStrip
            adb={data.adb}
            frida={data.frida}
            proxy={data.proxy}
            onSettings={() => setSettingsOpen(true)}
          />

          <Card>
            <CardContent className="p-0">
              {data.devices.length === 0 ? (
                <div className="flex flex-col items-center justify-center gap-3 py-16 text-center">
                  <SmartphoneIcon className="size-8 text-muted-foreground/40" />
                  <p className="max-w-md text-muted-foreground text-sm">{t("device.empty")}</p>
                  <div className="flex gap-2">
                    <Button size="sm" variant="outline" onClick={() => setIosOpen(true)}>
                      <SmartphoneIcon />
                      {t("device.registerIos")}
                    </Button>
                    <Button size="sm" onClick={() => void scan()} disabled={scanning}>
                      <RadarIcon />
                      {t("device.scan")}
                    </Button>
                  </div>
                </div>
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow className="hover:bg-transparent">
                      <TableHead>{t("device.colDevice")}</TableHead>
                      <TableHead>{t("device.colSystem")}</TableHead>
                      <TableHead>{t("device.colSource")}</TableHead>
                      <TableHead>{t("device.colState")}</TableHead>
                      <TableHead>{t("device.colCapabilities")}</TableHead>
                      <TableHead>{t("device.colLease")}</TableHead>
                      <TableHead className="text-right">{t("device.colActions")}</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {data.devices.map((device) => {
                      const android = device.kind === "android";
                      const online = device.state === "online";
                      const busy = busyIds.has(device.id);
                      // 离线设备可改名、忘记、释放；探测 / 初始化 / 截图需要设备在线。
                      const offlineHint = online ? undefined : t("device.offlineHint");
                      return (
                        <TableRow key={device.id} className={cn(!online && "opacity-60")}>
                          <TableCell>
                            <div className="flex items-center gap-1.5">
                              <span className="font-medium">{device.name}</span>
                              {device.note && (
                                <Tooltip>
                                  <TooltipTrigger asChild>
                                    <button
                                      type="button"
                                      aria-label={t("device.note")}
                                      className="inline-flex rounded-sm text-muted-foreground hover:text-foreground"
                                      onClick={() => setRename({ id: device.id, name: device.name, note: device.note })}
                                    >
                                      <StickyNoteIcon className="size-3.5" />
                                    </button>
                                  </TooltipTrigger>
                                  <TooltipContent className="max-w-xs whitespace-pre-wrap [overflow-wrap:anywhere]">
                                    {device.note}
                                  </TooltipContent>
                                </Tooltip>
                              )}
                            </div>
                            <div className="font-mono text-muted-foreground text-xs">
                              {device.serial || (device.port ? `${device.host}:${device.port}` : device.host) || "—"}
                            </div>
                          </TableCell>
                          <TableCell>
                            <div className="font-medium">{device.model || "—"}</div>
                            <div className="text-muted-foreground text-xs">
                              {android
                                ? [device.android_version && `Android ${device.android_version}`, device.abi]
                                    .filter(Boolean)
                                    .join(" · ") || "—"
                                : t("device.source.ios")}
                            </div>
                          </TableCell>
                          <TableCell>
                            <Badge variant="secondary">{t(`device.source.${device.source}`)}</Badge>
                          </TableCell>
                          <TableCell>
                            <Badge variant="outline" className={online ? toneClasses.green : toneClasses.neutral}>
                              {t(online ? "device.state.online" : "device.state.offline")}
                            </Badge>
                          </TableCell>
                          <TableCell>
                            <CapabilityBadges device={device} />
                          </TableCell>
                          <TableCell>
                            {device.lease ? (
                              <div
                                className="space-y-0.5"
                                title={t(device.lease.kind === "run" ? "device.leaseRun" : "device.leaseCall", {
                                  name: device.lease.task_name,
                                })}
                              >
                                <div className="max-w-48 truncate font-medium">{device.lease.task_name}</div>
                                <div className="text-muted-foreground text-xs">
                                  {t("device.since", { time: new Date(device.lease.since).toLocaleString(locale) })}
                                </div>
                              </div>
                            ) : (
                              <span className="text-muted-foreground">{t("device.idle")}</span>
                            )}
                          </TableCell>
                          <TableCell>
                            <div className="flex items-center justify-end gap-0.5">
                              {android && (
                                <>
                                  <span className="inline-flex" title={offlineHint}>
                                    <Button
                                      size="sm"
                                      variant="ghost"
                                      disabled={busy || !online}
                                      onClick={() => void probe(device)}
                                    >
                                      {busy ? <Loader2Icon className="animate-spin" /> : <RadarIcon />}
                                      {t("device.probe")}
                                    </Button>
                                  </span>
                                  <span className="inline-flex" title={offlineHint}>
                                    <DropdownMenu>
                                      <DropdownMenuTrigger asChild>
                                        <Button size="sm" variant="ghost" disabled={busy || !online}>
                                          {t("device.init")}
                                          <ChevronDownIcon />
                                        </Button>
                                      </DropdownMenuTrigger>
                                      <DropdownMenuContent align="end" className="w-44">
                                        <DropdownMenuLabel>{t("device.initHint")}</DropdownMenuLabel>
                                        <DropdownMenuItem onSelect={() => void init(device)}>
                                          {t("common.all")}
                                        </DropdownMenuItem>
                                        <DropdownMenuSeparator />
                                        {INIT_STEPS.map((step) => (
                                          <DropdownMenuItem key={step} onSelect={() => void init(device, [step])}>
                                            {t(`device.initStep.${step}`)}
                                          </DropdownMenuItem>
                                        ))}
                                      </DropdownMenuContent>
                                    </DropdownMenu>
                                  </span>
                                  <span className="inline-flex" title={offlineHint}>
                                    <Button
                                      size="sm"
                                      variant="ghost"
                                      disabled={busy || !online}
                                      onClick={() =>
                                        setScreenshot({
                                          target: { id: device.id, name: device.name, note: device.note },
                                          nonce: Date.now(),
                                        })
                                      }
                                    >
                                      <CameraIcon />
                                      {t("device.screenshot")}
                                    </Button>
                                  </span>
                                </>
                              )}
                              {!android && (
                                <Button
                                  size="sm"
                                  variant="ghost"
                                  onClick={() =>
                                    setGuide({
                                      name: device.name,
                                      proxyAddr: device.proxy_addr || data.proxy.proxy_addr,
                                    })
                                  }
                                >
                                  <BookOpenIcon />
                                  {t("device.iosGuide")}
                                </Button>
                              )}
                              <DropdownMenu>
                                <DropdownMenuTrigger asChild>
                                  <Button
                                    size="icon-sm"
                                    variant="ghost"
                                    disabled={busy}
                                    aria-label={t("device.moreActions")}
                                  >
                                    <EllipsisVerticalIcon />
                                  </Button>
                                </DropdownMenuTrigger>
                                <DropdownMenuContent align="end" className="w-44">
                                  <DropdownMenuItem
                                    onSelect={() => setRename({ id: device.id, name: device.name, note: device.note })}
                                  >
                                    <PencilIcon />
                                    {t("device.renameNote")}
                                  </DropdownMenuItem>
                                  {device.lease && (
                                    <DropdownMenuItem onSelect={() => void release(device)}>
                                      <UnplugIcon />
                                      {t("device.release")}
                                    </DropdownMenuItem>
                                  )}
                                  <DropdownMenuSeparator />
                                  <DropdownMenuItem
                                    variant="destructive"
                                    onSelect={() => setForget({ id: device.id, name: device.name, kind: device.kind })}
                                  >
                                    <Trash2Icon />
                                    {t("device.forget")}
                                  </DropdownMenuItem>
                                </DropdownMenuContent>
                              </DropdownMenu>
                            </div>
                          </TableCell>
                        </TableRow>
                      );
                    })}
                  </TableBody>
                </Table>
              )}
            </CardContent>
          </Card>
        </div>
      )}

      {settingsOpen && data && (
        <SettingsDialog settings={data.settings} onSave={saveSettings} onClose={() => setSettingsOpen(false)} />
      )}
      {iosOpen && (
        <IosRegisterDialog
          proxyAddr={data?.proxy.proxy_addr ?? ""}
          caPortalUrl={caPortalUrl}
          onRegister={registerIos}
          onClose={() => setIosOpen(false)}
        />
      )}
      {result && <ResultDialog result={result} onClose={() => setResult(null)} />}
      {rename && <RenameDialog key={rename.id} target={rename} onSave={saveRename} onClose={() => setRename(null)} />}
      {screenshot && (
        <ScreenshotDialog
          key={screenshot.nonce}
          target={screenshot.target}
          nonce={screenshot.nonce}
          onClose={() => setScreenshot(null)}
        />
      )}
      {guide && <IosGuideDialog target={guide} caPortalUrl={caPortalUrl} onClose={() => setGuide(null)} />}

      <AlertDialog
        open={forget !== null}
        onOpenChange={(open) => {
          if (!open) setForget(null);
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t("device.forgetTitle")}</AlertDialogTitle>
            <AlertDialogDescription>
              {forget?.kind === "ios"
                ? t("device.forgetDescriptionIos", { name: forget.name })
                : t("device.forgetDescription", { name: forget?.name ?? "" })}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={forgetting}>{t("common.cancel")}</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              disabled={forgetting}
              onClick={(e) => {
                e.preventDefault();
                void confirmForget();
              }}
            >
              {forgetting ? t("device.forgetting") : t("device.forget")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}

// ── 环境状态条 ───────────────────────────────────────────────────────────────

function AvailabilityBadge({ ok }: { ok: boolean }) {
  const { t } = useLiveTranslation();
  return ok ? (
    <Badge variant="outline" className={toneClasses.green}>
      {t("device.available")}
    </Badge>
  ) : (
    <Badge variant="destructive">{t("device.unavailable")}</Badge>
  );
}

function EnvironmentStrip({
  adb,
  frida,
  proxy,
  onSettings,
}: {
  adb: AdbStatus;
  frida: FridaStatus;
  proxy: DeviceProxyInfo;
  onSettings: () => void;
}) {
  const { t } = useLiveTranslation();
  const caPortalUrl = proxy.ca_portal_url || CA_PORTAL_FALLBACK;
  return (
    <Card size="sm">
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <TerminalIcon className="size-4" />
          {t("device.environment")}
        </CardTitle>
        <CardAction>
          <Button variant="ghost" size="sm" onClick={onSettings}>
            <Settings2Icon />
            {t("device.settings")}
          </Button>
        </CardAction>
      </CardHeader>
      <CardContent className="grid gap-3 md:grid-cols-3">
        <section className="space-y-2 rounded-lg border bg-muted/20 p-3">
          <h3 className="flex items-center gap-2 font-medium text-sm">
            {t("device.adb")}
            <AvailabilityBadge ok={adb.available} />
          </h3>
          <code className="block truncate font-mono text-xs" title={adb.path}>
            {adb.path || "—"}
          </code>
          {!adb.available && <p className="break-all text-destructive text-xs">{adb.error}</p>}
        </section>

        <section className="space-y-2 rounded-lg border bg-muted/20 p-3">
          <h3 className="flex items-center gap-2 font-medium text-sm">
            {t("device.proxy")}
            {proxy.configured ? <AvailabilityBadge ok /> : <Badge variant="outline">{t("device.proxyOff")}</Badge>}
          </h3>
          {proxy.configured && (
            <>
              <p className="font-mono text-xs">{t("device.listenAddress", { addr: proxy.listen_addr })}</p>
              <div className="space-y-1">
                <p className="text-muted-foreground text-xs">{t("device.lanAddresses")}</p>
                {proxy.lan_addresses.length > 0 ? (
                  <div className="flex flex-wrap gap-1.5">
                    {proxy.lan_addresses.map((addr) => (
                      <CopyButton
                        key={addr}
                        text={addr}
                        label={addr}
                        size="xs"
                        variant="outline"
                        className="font-mono"
                      />
                    ))}
                  </div>
                ) : (
                  <p className="text-amber-600 text-xs dark:text-amber-500">{t("device.noLanAddresses")}</p>
                )}
              </div>
              <p className="text-xs">
                <span className="text-muted-foreground">{t("device.caPortal")}</span>{" "}
                <a
                  href={caPortalUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-1 font-mono underline underline-offset-4"
                >
                  {caPortalUrl}
                  <ExternalLinkIcon className="size-3" />
                </a>
              </p>
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="text-muted-foreground text-xs">{t("device.androidCert")}</span>
                {proxy.android_system_cert_hash ? (
                  <CopyButton
                    text={proxy.android_system_cert_hash}
                    label={proxy.android_system_cert_hash}
                    size="xs"
                    variant="outline"
                    className="font-mono"
                  />
                ) : (
                  <span className="text-xs">—</span>
                )}
              </div>
            </>
          )}
        </section>

        <section className="space-y-2 rounded-lg border bg-muted/20 p-3">
          <h3 className="flex items-center gap-2 font-medium text-sm">
            {t("device.frida")}
            <AvailabilityBadge ok={frida.python_available && frida.module_available} />
          </h3>
          <ul className="space-y-1 text-xs">
            <li className="flex items-center gap-1.5">
              {frida.python_available ? (
                <CircleCheckIcon className="size-3.5 text-emerald-600 dark:text-emerald-400" />
              ) : (
                <CircleXIcon className="size-3.5 text-destructive" />
              )}
              {t(frida.python_available ? "device.pythonReady" : "device.pythonMissing")}
            </li>
            <li className="flex items-center gap-1.5">
              {frida.module_available ? (
                <CircleCheckIcon className="size-3.5 text-emerald-600 dark:text-emerald-400" />
              ) : (
                <CircleXIcon className="size-3.5 text-destructive" />
              )}
              {t(frida.module_available ? "device.fridaModuleReady" : "device.fridaModuleMissing")}
            </li>
          </ul>
          {frida.error && <p className="break-all text-destructive text-xs">{frida.error}</p>}
        </section>
      </CardContent>
    </Card>
  );
}

// ── 表格内的展示组件 ─────────────────────────────────────────────────────────

function CapabilityBadges({ device }: { device: Device }) {
  const { t } = useLiveTranslation();
  const keys = device.kind === "ios" ? IOS_CAPABILITIES : ANDROID_CAPABILITIES;
  return (
    <div className="flex flex-wrap gap-1">
      {keys.map((key) => {
        const label = t(`device.cap.${key}`);
        const on = device.capabilities[key];
        return (
          <Badge
            key={key}
            variant="outline"
            title={t(on ? "device.capOn" : "device.capOff", { name: label })}
            className={on ? toneClasses.green : "text-muted-foreground"}
          >
            {label}
          </Badge>
        );
      })}
    </div>
  );
}

function CheckBadge({ status }: { status: DeviceCheckStatus }) {
  const { t } = useLiveTranslation();
  if (status === "ok")
    return (
      <Badge variant="outline" className={toneClasses.green}>
        {t("device.check.ok")}
      </Badge>
    );
  if (status === "fail") return <Badge variant="destructive">{t("device.check.fail")}</Badge>;
  return <Badge variant="outline">{t("device.check.skip")}</Badge>;
}

// ── 对话框 ───────────────────────────────────────────────────────────────────

function SettingsDialog({
  settings,
  onSave,
  onClose,
}: {
  settings: DeviceSettings;
  onSave: (fields: DeviceSettings) => Promise<void>;
  onClose: () => void;
}) {
  const { t, liveT } = useLiveTranslation();
  // 表单在打开时从当前设置初始化一次；之后轮询刷新不会覆盖正在编辑的内容。
  const [form, setForm] = React.useState<DeviceSettings>(settings);
  const [saving, setSaving] = React.useState(false);

  const save = async () => {
    setSaving(true);
    try {
      await onSave({
        adb_path: form.adb_path.trim(),
        frida_server_path: form.frida_server_path.trim(),
        python_path: form.python_path.trim(),
        mumu_scan: form.mumu_scan,
      });
      onClose();
    } catch (e) {
      toast.error(localizedError(e, liveT));
    } finally {
      setSaving(false);
    }
  };

  return (
    <Dialog open onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>{t("device.settingsTitle")}</DialogTitle>
          <DialogDescription>{t("device.settingsDescription")}</DialogDescription>
        </DialogHeader>
        <FieldGroup>
          <FormField>
            <FieldLabel htmlFor="device-adb-path">{t("device.adbPath")}</FieldLabel>
            <Input
              id="device-adb-path"
              className="font-mono"
              spellCheck={false}
              placeholder={t("device.adbPathPlaceholder")}
              value={form.adb_path}
              onChange={(e) => setForm((f) => ({ ...f, adb_path: e.target.value }))}
            />
          </FormField>
          <FormField>
            <FieldLabel htmlFor="device-frida-server-path">{t("device.fridaServerPath")}</FieldLabel>
            <Input
              id="device-frida-server-path"
              className="font-mono"
              spellCheck={false}
              placeholder={t("device.fridaServerPathPlaceholder")}
              value={form.frida_server_path}
              onChange={(e) => setForm((f) => ({ ...f, frida_server_path: e.target.value }))}
            />
          </FormField>
          <FormField>
            <FieldLabel htmlFor="device-python-path">{t("device.pythonPath")}</FieldLabel>
            <Input
              id="device-python-path"
              className="font-mono"
              spellCheck={false}
              value={form.python_path}
              onChange={(e) => setForm((f) => ({ ...f, python_path: e.target.value }))}
            />
          </FormField>
          <div className="flex items-start justify-between gap-4 rounded-lg border p-3">
            <div className="space-y-0.5">
              <Label htmlFor="device-mumu-scan">{t("device.mumuScan")}</Label>
              <p className="text-muted-foreground text-xs">{t("device.mumuScanHelp")}</p>
            </div>
            <Switch
              id="device-mumu-scan"
              checked={form.mumu_scan}
              onCheckedChange={(v) => setForm((f) => ({ ...f, mumu_scan: v }))}
            />
          </div>
        </FieldGroup>
        <DialogFooter>
          <Button variant="outline" onClick={onClose}>
            {t("common.cancel")}
          </Button>
          <Button onClick={() => void save()} disabled={saving}>
            {saving ? t("device.saving") : t("device.save")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

function IosGuide({ proxyAddr, caPortalUrl }: { proxyAddr: string; caPortalUrl: string }) {
  const { t } = useLiveTranslation();
  return (
    <div className="space-y-3 rounded-lg border bg-muted/20 p-3">
      <p className="text-muted-foreground text-xs leading-relaxed">{t("device.iosGuideSteps")}</p>
      <ol className="space-y-2.5">
        <li className="flex items-start gap-2.5">
          <span className="flex size-5 shrink-0 items-center justify-center rounded-full bg-primary font-medium text-primary-foreground text-xs">
            1
          </span>
          <div className="min-w-0 flex-1 space-y-1">
            <p className="font-medium text-xs">{t("device.wifiProxy")}</p>
            {proxyAddr ? (
              <CopyButton text={proxyAddr} label={proxyAddr} size="xs" variant="outline" className="font-mono" />
            ) : (
              <p className="text-amber-600 text-xs dark:text-amber-500">{t("device.iosGuideNoProxy")}</p>
            )}
          </div>
        </li>
        <li className="flex items-start gap-2.5">
          <span className="flex size-5 shrink-0 items-center justify-center rounded-full bg-primary font-medium text-primary-foreground text-xs">
            2
          </span>
          <div className="min-w-0 flex-1 space-y-1">
            <p className="font-medium text-xs">{t("device.caPortal")}</p>
            <a
              href={caPortalUrl}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1 font-mono text-sm underline underline-offset-4"
            >
              {caPortalUrl}
              <ExternalLinkIcon className="size-3" />
            </a>
          </div>
        </li>
      </ol>
    </div>
  );
}

function IosRegisterDialog({
  proxyAddr,
  caPortalUrl,
  onRegister,
  onClose,
}: {
  proxyAddr: string;
  caPortalUrl: string;
  onRegister: (input: IosRegisterInput) => Promise<void>;
  onClose: () => void;
}) {
  const { t, liveT } = useLiveTranslation();
  const [name, setName] = React.useState("");
  const [host, setHost] = React.useState("");
  const [port, setPort] = React.useState("");
  const [jailbroken, setJailbroken] = React.useState(false);
  const [note, setNote] = React.useState("");
  const [saving, setSaving] = React.useState(false);

  const submit = async () => {
    const trimmedHost = host.trim();
    const trimmedPort = port.trim();
    if (!name.trim()) return toast.error(t("device.nameRequired"));
    if (!trimmedHost) return toast.error(t("device.hostRequired"));
    const portNumber = Number(trimmedPort);
    if (trimmedPort && (!Number.isInteger(portNumber) || portNumber < 1 || portNumber > 65535)) {
      return toast.error(t("device.portInvalid"));
    }
    setSaving(true);
    try {
      await onRegister({
        name: name.trim(),
        host: trimmedHost,
        ...(trimmedPort ? { port: portNumber } : {}),
        jailbroken,
        note: note.trim(),
      });
      onClose();
    } catch (e) {
      toast.error(localizedError(e, liveT));
    } finally {
      setSaving(false);
    }
  };

  return (
    <Dialog open onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>{t("device.registerIos")}</DialogTitle>
          <DialogDescription>{t("device.registerIosDescription")}</DialogDescription>
        </DialogHeader>
        <FieldGroup>
          <FormField>
            <FieldLabel htmlFor="device-ios-name">{t("device.name")}</FieldLabel>
            <Input
              id="device-ios-name"
              placeholder={t("device.iosNamePlaceholder")}
              value={name}
              onChange={(e) => setName(e.target.value)}
            />
          </FormField>
          <div className="grid gap-4 sm:grid-cols-[1fr_7rem]">
            <FormField>
              <FieldLabel htmlFor="device-ios-host">{t("device.host")}</FieldLabel>
              <Input
                id="device-ios-host"
                className="font-mono"
                spellCheck={false}
                placeholder={t("device.hostPlaceholder")}
                value={host}
                onChange={(e) => setHost(e.target.value)}
              />
            </FormField>
            <FormField>
              <FieldLabel htmlFor="device-ios-port">{t("device.port")}</FieldLabel>
              <Input
                id="device-ios-port"
                type="number"
                min={1}
                max={65535}
                inputMode="numeric"
                className="font-mono"
                value={port}
                onChange={(e) => setPort(e.target.value)}
              />
            </FormField>
          </div>
          <div className="flex items-center justify-between gap-4 rounded-lg border p-3">
            <Label htmlFor="device-ios-jailbroken">{t("device.jailbroken")}</Label>
            <Switch id="device-ios-jailbroken" checked={jailbroken} onCheckedChange={setJailbroken} />
          </div>
          <FormField>
            <FieldLabel htmlFor="device-ios-note">{t("device.note")}</FieldLabel>
            <Textarea
              id="device-ios-note"
              rows={2}
              placeholder={t("device.notePlaceholder")}
              value={note}
              onChange={(e) => setNote(e.target.value)}
            />
          </FormField>
        </FieldGroup>
        <IosGuide proxyAddr={proxyAddr} caPortalUrl={caPortalUrl} />
        <DialogFooter>
          <Button variant="outline" onClick={onClose}>
            {t("common.cancel")}
          </Button>
          <Button onClick={() => void submit()} disabled={saving}>
            {saving ? t("device.registering") : t("device.registerIos")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

function IosGuideDialog({
  target,
  caPortalUrl,
  onClose,
}: {
  target: GuideTarget;
  caPortalUrl: string;
  onClose: () => void;
}) {
  const { t } = useLiveTranslation();
  return (
    <Dialog open onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>{t("device.iosGuide")}</DialogTitle>
          <DialogDescription>{t("device.iosGuideDescription", { name: target.name })}</DialogDescription>
        </DialogHeader>
        <IosGuide proxyAddr={target.proxyAddr} caPortalUrl={caPortalUrl} />
        <DialogFooter>
          <Button variant="outline" onClick={onClose}>
            {t("common.close")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

function ResultDialog({ result, onClose }: { result: CheckResult; onClose: () => void }) {
  const { t } = useLiveTranslation();
  return (
    <Dialog open onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle>
            {result.kind === "probe"
              ? t("device.probeResult", { name: result.name })
              : t("device.initResult", { name: result.name })}
          </DialogTitle>
          <DialogDescription>{t("device.resultDescription")}</DialogDescription>
        </DialogHeader>
        {result.checks.length === 0 ? (
          <p className="text-muted-foreground text-sm">{t("device.noChecks")}</p>
        ) : (
          <div className="max-h-[60vh] overflow-auto rounded-lg border">
            <Table>
              <TableHeader>
                <TableRow className="hover:bg-transparent">
                  <TableHead>{t("device.colCheck")}</TableHead>
                  <TableHead>{t("device.colStatus")}</TableHead>
                  <TableHead>{t("device.colDetail")}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {result.checks.map((check, idx) => (
                  <TableRow key={`${check.name}-${idx}`}>
                    <TableCell className="font-mono text-xs">{check.name}</TableCell>
                    <TableCell>
                      <CheckBadge status={check.status} />
                    </TableCell>
                    <TableCell className="whitespace-pre-wrap font-mono text-xs [overflow-wrap:anywhere]">
                      {check.detail || "—"}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        )}
        <DialogFooter>
          <Button variant="outline" onClick={onClose}>
            {t("common.close")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

function RenameDialog({
  target,
  onSave,
  onClose,
}: {
  target: RenameTarget;
  onSave: (id: string, name: string, note: string) => Promise<void>;
  onClose: () => void;
}) {
  const { t, liveT } = useLiveTranslation();
  const [name, setName] = React.useState(target.name);
  const [note, setNote] = React.useState(target.note);
  const [saving, setSaving] = React.useState(false);

  const save = async () => {
    if (!name.trim()) return toast.error(t("device.nameRequired"));
    setSaving(true);
    try {
      await onSave(target.id, name.trim(), note.trim());
      onClose();
    } catch (e) {
      toast.error(localizedError(e, liveT));
    } finally {
      setSaving(false);
    }
  };

  return (
    <Dialog open onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>{t("device.renameNote")}</DialogTitle>
          <DialogDescription>{t("device.renameDescription")}</DialogDescription>
        </DialogHeader>
        <FieldGroup>
          <FormField>
            <FieldLabel htmlFor="device-rename-name">{t("device.name")}</FieldLabel>
            <Input id="device-rename-name" value={name} onChange={(e) => setName(e.target.value)} />
          </FormField>
          <FormField>
            <FieldLabel htmlFor="device-rename-note">{t("device.note")}</FieldLabel>
            <Textarea
              id="device-rename-note"
              rows={3}
              placeholder={t("device.notePlaceholder")}
              value={note}
              onChange={(e) => setNote(e.target.value)}
            />
          </FormField>
        </FieldGroup>
        <DialogFooter>
          <Button variant="outline" onClick={onClose}>
            {t("common.cancel")}
          </Button>
          <Button onClick={() => void save()} disabled={saving}>
            {saving ? t("device.saving") : t("device.save")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

// nonce 让每次截图都是新的 URL：绕过浏览器缓存，也会重新触发 <img> 的加载事件。
function ScreenshotDialog({
  target,
  nonce: initialNonce,
  onClose,
}: {
  target: RenameTarget;
  nonce: number;
  onClose: () => void;
}) {
  const { t } = useLiveTranslation();
  const [nonce, setNonce] = React.useState(initialNonce);
  const [failed, setFailed] = React.useState(false);
  const [loaded, setLoaded] = React.useState("");
  const src = api.devices.screenshotUrl(target.id, nonce);
  const loading = !failed && loaded !== src;
  return (
    <Dialog open onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle>{t("device.screenshotTitle", { name: target.name })}</DialogTitle>
          <DialogDescription>{target.id}</DialogDescription>
        </DialogHeader>
        <div className="relative flex min-h-64 items-center justify-center overflow-hidden rounded-lg bg-muted/40">
          {(loading || failed) && (
            <p
              role={failed ? "alert" : "status"}
              className={cn("text-sm", failed ? "text-destructive" : "text-muted-foreground")}
            >
              {t(failed ? "device.screenshotFailed" : "device.screenshotLoading")}
            </p>
          )}
          {/* biome-ignore lint/performance/noImgElement: authenticated raster preview */}
          <img
            key={nonce}
            src={src}
            alt={t("device.screenshotAlt", { name: target.name })}
            className={cn("max-h-[65vh] w-auto object-contain", (loading || failed) && "hidden")}
            onLoad={() => setLoaded(src)}
            onError={() => setFailed(true)}
          />
        </div>
        <DialogFooter>
          <Button variant="outline" onClick={onClose}>
            {t("common.close")}
          </Button>
          <Button
            onClick={() => {
              setFailed(false);
              setNonce(Date.now());
            }}
          >
            <CameraIcon />
            {t("device.screenshotAgain")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
