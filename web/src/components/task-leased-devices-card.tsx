"use client";
import * as React from "react";

import Link from "next/link";

import { CameraIcon, Loader2Icon, SmartphoneIcon, UnplugIcon } from "lucide-react";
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
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { localizedError, localizedErrorUI } from "@/i18n/errors";
import { useDateLocale } from "@/i18n/use-date-locale";
import { useLiveTranslation } from "@/i18n/use-live-translation";
import { useUITranslation } from "@/i18n/use-ui-translation";
import { api } from "@/lib/api";
import { toneClasses } from "@/lib/status";
import type { Device, DeviceCapabilities } from "@/lib/types";
import { cn } from "@/lib/utils";

const POLL_MS = 5000;

const ANDROID_CAPABILITIES: readonly (keyof DeviceCapabilities)[] = [
  "su_root",
  "frida",
  "system_ca",
  "proxy",
  "quic_blocked",
  "uiautomator",
];
const IOS_CAPABILITIES: readonly (keyof DeviceCapabilities)[] = ["proxy", "storekit_ios", "jailbreak"];

// 设备列表快照：页面可见时每 5 秒轮询；epoch 让变更写回后在途的旧响应作废，inFlight 防堆叠。
// 设备中心、总览的租用卡片、账号池共用同一套语义。
export function useDevicesSnapshot(): { devices: Device[]; error: string; release: (device: Device) => Promise<void> } {
  const { liveT } = useLiveTranslation();
  const [devices, setDevices] = React.useState<Device[]>([]);
  const [error, setError] = React.useState("");
  const epoch = React.useRef(0);
  const inFlight = React.useRef(false);

  const refresh = React.useCallback(async () => {
    if (inFlight.current) return;
    inFlight.current = true;
    const at = epoch.current;
    try {
      const next = await api.devices.list();
      if (epoch.current === at) {
        setDevices(next.devices);
        setError("");
      }
    } catch (e) {
      if (epoch.current === at) setError(localizedError(e, liveT));
    } finally {
      inFlight.current = false;
    }
  }, [liveT]);

  React.useEffect(() => {
    void refresh();
    const timer = setInterval(() => {
      if (document.visibilityState === "visible") void refresh();
    }, POLL_MS);
    return () => clearInterval(timer);
  }, [refresh]);

  // 变更写回：只替换列表里的这台设备，并让在途的轮询结果作废。
  const upsert = React.useCallback((device: Device) => {
    epoch.current++;
    setDevices((prev) => prev.map((item) => (item.id === device.id ? device : item)));
  }, []);

  const release = React.useCallback(
    async (device: Device) => {
      const r = await api.devices.release(device.id);
      upsert(r.device);
    },
    [upsert],
  );

  return { devices, error, release };
}

export function DeviceCapabilityBadges({ device, compact }: { device: Device; compact?: boolean }) {
  const { t } = useLiveTranslation();
  const keys = device.kind === "ios" ? IOS_CAPABILITIES : ANDROID_CAPABILITIES;
  return (
    <div className="flex max-w-64 flex-wrap gap-1">
      {keys.map((key) => {
        const label = t(`device.cap.${key}`);
        const on = device.capabilities[key];
        if (compact && !on) return null;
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

export function DeviceStateBadge({ online }: { online: boolean }) {
  const { t } = useLiveTranslation();
  return (
    <Badge variant="outline" className={online ? toneClasses.green : toneClasses.neutral}>
      {t(online ? "device.state.online" : "device.state.offline")}
    </Badge>
  );
}

// nonce 让每次截图都是新的 URL：绕过浏览器缓存，也会重新触发 <img> 的加载事件。
export function DeviceScreenshotDialog({
  target,
  nonce: initialNonce,
  onClose,
}: {
  target: Pick<Device, "id" | "name">;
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
          <DialogDescription className="font-mono">{target.id}</DialogDescription>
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
            <CameraIcon data-icon="inline-start" />
            {t("device.screenshotAgain")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

// 「释放」的二次确认，租用卡片与账号池共用。
export function DeviceReleaseDialog({
  device,
  busy,
  onConfirm,
  onClose,
}: {
  device: Pick<Device, "id" | "name"> | null;
  busy: boolean;
  onConfirm: () => void;
  onClose: () => void;
}) {
  const { ui } = useUITranslation();
  return (
    <AlertDialog open={device !== null} onOpenChange={(open) => !open && onClose()}>
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>{ui("wb.leased.releaseTitle")}</AlertDialogTitle>
          <AlertDialogDescription>
            {device ? ui("wb.leased.releaseDescription", { name: device.name }) : ""}
          </AlertDialogDescription>
        </AlertDialogHeader>
        <AlertDialogFooter>
          <AlertDialogCancel disabled={busy}>{ui("common.cancel")}</AlertDialogCancel>
          <AlertDialogAction
            variant="destructive"
            disabled={busy}
            onClick={(e) => {
              e.preventDefault();
              onConfirm();
            }}
          >
            {busy ? ui("common.loading") : ui("wb.leased.release")}
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}

export function DeviceCell({ device }: { device: Device }) {
  const { t } = useLiveTranslation();
  return (
    <div className="space-y-0.5">
      <div className="font-medium">{device.name}</div>
      <div className="font-mono text-muted-foreground text-xs">
        {device.serial || (device.port ? `${device.host}:${device.port}` : device.host) || device.id}
      </div>
      <div className="flex items-center gap-1">
        <Badge variant="secondary">{t(`device.source.${device.source}`)}</Badge>
        <DeviceStateBadge online={device.state === "online"} />
      </div>
    </div>
  );
}

// 当前任务租用的设备快照：只展示 lease.task_id 等于本任务的设备，没有租用时整张卡片不渲染。
export function TaskLeasedDevicesCard({ taskId }: { taskId: string }) {
  const { ui, liveUI } = useUITranslation();
  const { locale } = useDateLocale();
  const { devices, error, release } = useDevicesSnapshot();
  const [releasing, setReleasing] = React.useState<Device | null>(null);
  const [busy, setBusy] = React.useState(false);
  const [screenshot, setScreenshot] = React.useState<{ target: Pick<Device, "id" | "name">; nonce: number } | null>(
    null,
  );
  const leased = devices.filter((d) => d.lease?.task_id === taskId);

  const confirmRelease = async () => {
    if (!releasing) return;
    const target = releasing;
    setBusy(true);
    try {
      await release(target);
      setReleasing(null);
      toast.success(liveUI("wb.leased.released", { name: target.name }));
    } catch (e) {
      toast.error(localizedErrorUI(e, liveUI));
    } finally {
      setBusy(false);
    }
  };

  if (leased.length === 0) return null;

  return (
    <>
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <SmartphoneIcon className="size-4 text-primary" /> {ui("wb.leased.title")}
            <Badge variant="secondary" className="tabular-nums">
              {leased.length}
            </Badge>
          </CardTitle>
          <CardDescription>{ui("wb.leased.description")}</CardDescription>
          <CardAction>
            <Button asChild variant="ghost" size="sm">
              <Link href="/function/devices">{ui("wb.leased.openDevices")}</Link>
            </Button>
          </CardAction>
        </CardHeader>
        <CardContent className="space-y-2">
          {error && <p className="text-destructive text-xs">{ui("wb.leased.loadFailed", { message: error })}</p>}
          <div className="overflow-x-auto rounded-md border">
            <Table>
              <TableHeader>
                <TableRow className="hover:bg-transparent">
                  <TableHead>{ui("wb.leased.colDevice")}</TableHead>
                  <TableHead>{ui("wb.leased.colCapabilities")}</TableHead>
                  <TableHead>{ui("wb.leased.colLease")}</TableHead>
                  <TableHead className="text-right">{ui("wb.leased.colOps")}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {leased.map((device) => {
                  const online = device.state === "online";
                  const android = device.kind === "android";
                  return (
                    <TableRow key={device.id} className={cn(!online && "opacity-60")}>
                      <TableCell>
                        <DeviceCell device={device} />
                      </TableCell>
                      <TableCell>
                        <DeviceCapabilityBadges device={device} compact />
                      </TableCell>
                      <TableCell>
                        {device.lease && (
                          <div className="space-y-0.5 text-xs">
                            <Badge
                              variant="outline"
                              className={
                                device.lease.kind === "run"
                                  ? "text-violet-600 dark:text-violet-400"
                                  : "text-blue-600 dark:text-blue-400"
                              }
                            >
                              {ui(device.lease.kind === "run" ? "wb.leased.leaseRun" : "wb.leased.leaseCall")}
                            </Badge>
                            <div className="text-muted-foreground">
                              {ui("wb.leased.since", { time: new Date(device.lease.since).toLocaleString(locale) })}
                            </div>
                          </div>
                        )}
                      </TableCell>
                      <TableCell>
                        <div className="flex items-center justify-end gap-1">
                          <Button
                            size="sm"
                            variant="ghost"
                            disabled={!online || !android}
                            title={!online || !android ? ui("wb.leased.offline") : undefined}
                            onClick={() =>
                              setScreenshot({ target: { id: device.id, name: device.name }, nonce: Date.now() })
                            }
                          >
                            <CameraIcon />
                            {ui("wb.leased.screenshot")}
                          </Button>
                          <Button size="sm" variant="ghost" onClick={() => setReleasing(device)}>
                            {busy && releasing?.id === device.id ? (
                              <Loader2Icon className="animate-spin" />
                            ) : (
                              <UnplugIcon />
                            )}
                            {ui("wb.leased.release")}
                          </Button>
                        </div>
                      </TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          </div>
        </CardContent>
      </Card>
      {screenshot && (
        <DeviceScreenshotDialog
          key={screenshot.nonce}
          target={screenshot.target}
          nonce={screenshot.nonce}
          onClose={() => setScreenshot(null)}
        />
      )}
      <DeviceReleaseDialog
        device={releasing}
        busy={busy}
        onConfirm={() => void confirmRelease()}
        onClose={() => setReleasing(null)}
      />
    </>
  );
}
