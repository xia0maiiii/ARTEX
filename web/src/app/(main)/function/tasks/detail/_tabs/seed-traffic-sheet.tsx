"use client";
import * as React from "react";

import { Loader2Icon } from "lucide-react";

import { HttpCodeBlock } from "@/components/http-code-block";
import { TrafficDecodePanel } from "@/components/traffic/traffic-decode-panel";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { localizedErrorUI } from "@/i18n/errors";
import { type UITranslate, useUITranslation } from "@/i18n/use-ui-translation";
import { api } from "@/lib/api";
import type { TrafficDecodedExchange, TrafficDetail } from "@/lib/types";

// 抽屉内容：按需拉取的协议解码树，或原始 HTTP 报文。
type Mode = "decode" | "raw";

// 「原始报文」视图：请求 / 响应两栏；加载中与失败各自整体占位，失败可重试。
function RawMessage({
  detail,
  loading,
  error,
  onRetry,
  ui,
}: {
  detail: TrafficDetail | null;
  loading: boolean;
  error: string;
  onRetry: () => void;
  ui: UITranslate;
}) {
  if (loading) {
    return (
      <div className="flex flex-1 items-center justify-center gap-2 text-muted-foreground text-xs">
        <Loader2Icon className="size-3.5 animate-spin" />
        {ui("screen.8382563d05503e")}
      </div>
    );
  }
  if (error) {
    return (
      <div className="flex flex-1 flex-col items-center justify-center gap-2 py-10 text-xs">
        <p className="text-destructive">{error}</p>
        <Button variant="outline" size="sm" onClick={onRetry}>
          {ui("common.retry")}
        </Button>
      </div>
    );
  }
  if (!detail) return null;
  return (
    <div className="grid min-h-0 flex-1 grid-cols-1 gap-2 overflow-hidden sm:grid-cols-2">
      {[
        ["request", ui("screen.719dd828ca88c8"), detail.req],
        ["response", ui("screen.946902266aa212"), detail.resp],
      ].map(([key, label, raw]) => (
        <div key={key} className="flex min-h-0 min-w-0 flex-col gap-1 overflow-hidden">
          <span className="px-1 text-[11px] font-medium text-muted-foreground">{label}</span>
          <HttpCodeBlock raw={raw} />
        </div>
      ))}
    </div>
  );
}

// 种子来源为 traffic:<id> 时的快捷查看：复用流量页的协议解码面板（含改写前后对比），
// 也可切到原始报文；解码按需请求，失败可重试。父组件按 id 作 key 挂载，切换种子即重置。
export function SeedTrafficSheet({ id, onClose }: { id: string; onClose: () => void }) {
  const { ui, liveUI } = useUITranslation();
  const [mode, setMode] = React.useState<Mode>("decode");
  const [decoded, setDecoded] = React.useState<TrafficDecodedExchange | null>(null);
  const [decodeLoading, setDecodeLoading] = React.useState(true);
  const [decodeError, setDecodeError] = React.useState("");
  const [decodeTick, setDecodeTick] = React.useState(0);
  const [detail, setDetail] = React.useState<TrafficDetail | null>(null);
  const [detailLoading, setDetailLoading] = React.useState(false);
  const [detailError, setDetailError] = React.useState("");
  const [detailTick, setDetailTick] = React.useState(0);

  // 解码在抽屉打开时拉取一次，重试时重新请求。
  // biome-ignore lint/correctness/useExhaustiveDependencies: decodeTick is an explicit retry trigger.
  React.useEffect(() => {
    let alive = true;
    setDecodeLoading(true);
    setDecodeError("");
    setDecoded(null);
    api
      .trafficDecode(id)
      .then((d) => {
        if (alive) setDecoded(d);
      })
      .catch((e: unknown) => {
        if (alive) setDecodeError(localizedErrorUI(e, liveUI));
      })
      .finally(() => {
        if (alive) setDecodeLoading(false);
      });
    return () => {
      alive = false;
    };
  }, [id, decodeTick, liveUI]);

  // 原始报文只在切到「原始报文」时才请求。
  // biome-ignore lint/correctness/useExhaustiveDependencies: detailTick is an explicit retry trigger.
  React.useEffect(() => {
    if (mode !== "raw") return;
    let alive = true;
    setDetailLoading(true);
    setDetailError("");
    api
      .trafficExchange(id)
      .then((d) => {
        if (alive) setDetail(d);
      })
      .catch((e: unknown) => {
        if (alive) setDetailError(localizedErrorUI(e, liveUI));
      })
      .finally(() => {
        if (alive) setDetailLoading(false);
      });
    return () => {
      alive = false;
    };
  }, [id, mode, detailTick, liveUI]);

  return (
    <Sheet open onOpenChange={(open) => !open && onClose()}>
      <SheetContent className="w-full! max-w-none! gap-0 p-0 sm:w-[72rem]! sm:max-w-[72rem]!">
        <SheetHeader className="border-b px-5 py-4">
          <div className="flex flex-wrap items-center gap-2 pr-8">
            <Badge variant="secondary">{ui("wb.seeds.traffic.source")}</Badge>
            <code className="font-mono text-xs">traffic:{id}</code>
            {decoded?.mutated && (
              <Badge variant="secondary" className="bg-violet-500/15 text-violet-600 dark:text-violet-400">
                MITM
              </Badge>
            )}
            {decoded?.client_ip && (
              <span className="text-muted-foreground text-xs">
                {ui("wb.list.clientIp")}
                <code className="ml-1 font-mono">{decoded.client_ip}</code>
              </span>
            )}
          </div>
          <SheetTitle className="break-all font-mono">{decoded?.url ?? `traffic:${id}`}</SheetTitle>
          <SheetDescription className="break-all font-mono">
            {decoded ? `${decoded.method} · ${decoded.status}` : `traffic:${id}`}
          </SheetDescription>
        </SheetHeader>
        <div className="flex min-h-0 flex-1 flex-col gap-2 p-2">
          <ToggleGroup
            type="single"
            variant="outline"
            size="sm"
            value={mode}
            onValueChange={(v) => {
              if (v === "decode" || v === "raw") setMode(v);
            }}
          >
            <ToggleGroupItem value="decode">{ui("wb.detail.decode")}</ToggleGroupItem>
            <ToggleGroupItem value="raw">{ui("wb.detail.raw")}</ToggleGroupItem>
          </ToggleGroup>
          {mode === "decode" ? (
            <TrafficDecodePanel
              decoded={decoded}
              loading={decodeLoading}
              error={decodeError}
              onRetry={() => setDecodeTick((t) => t + 1)}
            />
          ) : (
            <RawMessage
              detail={detail}
              loading={detailLoading}
              error={detailError}
              onRetry={() => setDetailTick((t) => t + 1)}
              ui={ui}
            />
          )}
        </div>
      </SheetContent>
    </Sheet>
  );
}
