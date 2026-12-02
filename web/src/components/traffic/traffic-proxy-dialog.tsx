"use client";
import * as React from "react";

import { CircleCheckIcon, CircleXIcon, DownloadIcon, ExternalLinkIcon, Loader2Icon } from "lucide-react";

import { CopyButton } from "@/components/copy-button";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { localizedErrorUI } from "@/i18n/errors";
import { useUITranslation } from "@/i18n/use-ui-translation";
import { api } from "@/lib/api";
import type { TrafficCAKind, TrafficProxyInfo } from "@/lib/types";

const CA_PORTAL_FALLBACK = "http://artex.ca/";
const CA_KINDS: TrafficCAKind[] = ["pem", "cer", "mobileconfig"];

function InfoRow({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="grid gap-1 sm:grid-cols-[10rem_1fr] sm:items-start sm:gap-3">
      <span className="text-muted-foreground text-xs leading-6">{label}</span>
      <div className="min-w-0 space-y-1.5">{children}</div>
    </div>
  );
}

export function TrafficProxyDialog({ onClose }: { onClose: () => void }) {
  const { ui, liveUI } = useUITranslation();
  const [info, setInfo] = React.useState<TrafficProxyInfo | null>(null);
  const [error, setError] = React.useState("");

  // 弹窗打开时读一次；代理未配置时后端返回 503，这里原样展示原因。
  React.useEffect(() => {
    let alive = true;
    api
      .trafficProxyInfo()
      .then((r) => {
        if (alive) setInfo(r);
      })
      .catch((e: unknown) => {
        if (alive) setError(localizedErrorUI(e, liveUI));
      });
    return () => {
      alive = false;
    };
  }, [liveUI]);

  const caPortalUrl = info?.ca_portal_url || CA_PORTAL_FALLBACK;
  const lanAddresses = info?.lan_addresses ?? [];

  return (
    <Dialog open onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>{ui("wb.proxy.title")}</DialogTitle>
          <DialogDescription>{ui("wb.proxy.description")}</DialogDescription>
        </DialogHeader>
        {!info && !error && (
          <div className="flex items-center justify-center gap-2 py-8 text-muted-foreground text-xs">
            <Loader2Icon className="size-4 animate-spin" />
            {ui("common.loading")}
          </div>
        )}
        {error && <p className="text-destructive text-sm">{error}</p>}
        {info && (
          <div className="space-y-3">
            <InfoRow label={ui("wb.proxy.listen")}>
              <code className="font-mono text-xs">{info.listen_addr || "—"}</code>
            </InfoRow>
            <InfoRow label={ui("wb.proxy.proxyAddr")}>
              {lanAddresses.length > 0 ? (
                <div className="flex flex-wrap gap-1.5">
                  {lanAddresses.map((addr) => (
                    <CopyButton key={addr} text={addr} label={addr} size="xs" variant="outline" className="font-mono" />
                  ))}
                </div>
              ) : (
                <p className="text-amber-600 text-xs dark:text-amber-500">{ui("wb.proxy.noLan")}</p>
              )}
            </InfoRow>
            <InfoRow label={ui("wb.proxy.caPortal")}>
              <a
                href={caPortalUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1 font-mono text-xs underline underline-offset-4"
              >
                {caPortalUrl}
                <ExternalLinkIcon className="size-3" />
              </a>
            </InfoRow>
            <InfoRow label={ui("wb.proxy.androidHash")}>
              {info.android_system_cert_hash ? (
                <CopyButton
                  text={info.android_system_cert_hash}
                  label={info.android_system_cert_hash}
                  size="xs"
                  variant="outline"
                  className="font-mono"
                />
              ) : (
                <span className="text-xs">—</span>
              )}
            </InfoRow>
            <InfoRow label={ui("wb.proxy.caStatus")}>
              <Badge
                variant="outline"
                className={
                  info.ca_ready ? "text-emerald-600 dark:text-emerald-400" : "text-amber-600 dark:text-amber-400"
                }
              >
                {info.ca_ready ? <CircleCheckIcon /> : <CircleXIcon />}
                {ui(info.ca_ready ? "wb.proxy.caReady" : "wb.proxy.caMissing")}
              </Badge>
              {info.ca_cert_path && <code className="block truncate font-mono text-xs">{info.ca_cert_path}</code>}
            </InfoRow>
            <div className="space-y-1.5 rounded-lg border bg-muted/20 p-3">
              <div className="font-medium text-xs">{ui("wb.proxy.download")}</div>
              <p className="text-muted-foreground text-xs">{ui("wb.proxy.downloadHelp")}</p>
              <div className="flex flex-wrap gap-1.5">
                {CA_KINDS.map((kind) =>
                  // CA 未就绪时不渲染 <a>：asChild 的 disabled 只落在 <a> 上，拦不住点击下载到 503 的 JSON。
                  info.ca_ready ? (
                    <Button key={kind} asChild size="sm" variant="outline">
                      <a href={api.trafficCAUrl(kind)} download={`artex-mitm-ca.${kind}`}>
                        <DownloadIcon data-icon="inline-start" />.{kind}
                      </a>
                    </Button>
                  ) : (
                    <Button key={kind} size="sm" variant="outline" disabled>
                      <DownloadIcon data-icon="inline-start" />.{kind}
                    </Button>
                  ),
                )}
              </div>
            </div>
          </div>
        )}
        <DialogFooter>
          <Button variant="outline" onClick={onClose}>
            {ui("common.close")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
