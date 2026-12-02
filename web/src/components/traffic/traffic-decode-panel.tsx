"use client";
import * as React from "react";

import { ChevronRightIcon, CopyIcon, Loader2Icon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { type UITranslate, useUITranslation } from "@/i18n/use-ui-translation";
import type { ProtocolLayer, ProtocolView, TrafficDecodedExchange } from "@/lib/types";
import { cn, copyText } from "@/lib/utils";

// 超过这个深度的节点默认折叠，避免大 JSON 一次铺满抽屉。
const AUTO_OPEN_DEPTH = 3;
const MAX_VALUE_CHARS = 240;
// Protobuf wire type 编号表（与 protocol/protobuf.go 一致），只用于 Tooltip 说明。
const WIRE_TYPES = ["varint", "fixed64", "length-delimited", "group start", "fixed32", "group end"];

type Change = "added" | "changed" | "removed";
type ViewComparison = {
  current: ReadonlyMap<string, Exclude<Change, "removed">>;
  orig: ReadonlyMap<string, Exclude<Change, "added">>;
  differs: boolean;
};

// path → 叶子值的 JSON 文本；对象 / 数组节点没有值，不参与比较。
function leafValues(layers: ProtocolLayer[], into: Map<string, string>): Map<string, string> {
  for (const layer of layers) {
    if (layer.value !== undefined) into.set(layer.path, JSON.stringify(layer.value) ?? "");
    if (layer.children) leafValues(layer.children, into);
  }
  return into;
}

// 标出改写后相对改写前新增 / 变化的节点，以及改写前被移除的节点。
function compareViews(current: ProtocolView | null | undefined, orig: ProtocolView | null | undefined): ViewComparison {
  const cur = leafValues(current?.layers ?? [], new Map());
  const old = leafValues(orig?.layers ?? [], new Map());
  const next = new Map<string, Exclude<Change, "removed">>();
  const previous = new Map<string, Exclude<Change, "added">>();
  for (const [path, value] of cur) {
    if (!old.has(path)) next.set(path, "added");
    else if (old.get(path) !== value) next.set(path, "changed");
  }
  for (const [path, value] of old) {
    if (!cur.has(path)) previous.set(path, "removed");
    else if (cur.get(path) !== value) previous.set(path, "changed");
  }
  return { current: next, orig: previous, differs: next.size > 0 || previous.size > 0 };
}

function formatValue(value: unknown): string {
  if (typeof value === "string") return value.length > MAX_VALUE_CHARS ? `${value.slice(0, MAX_VALUE_CHARS)}…` : value;
  return JSON.stringify(value) ?? "";
}

const changeClass: Record<Change, string> = {
  added: "border-l-2 border-l-emerald-500 bg-emerald-500/10",
  changed: "border-l-2 border-l-amber-500 bg-amber-500/10",
  removed: "text-muted-foreground line-through",
};
const changeText: Record<Change, string> = {
  added: "text-emerald-600 dark:text-emerald-400",
  changed: "text-amber-600 dark:text-amber-400",
  removed: "text-red-600 dark:text-red-400",
};

function CopyPathButton({ path, ui }: { path: string; ui: UITranslate }) {
  const label = ui("wb.decode.copyPath");
  return (
    <Button
      type="button"
      size="icon-xs"
      variant="ghost"
      className="size-5 shrink-0"
      aria-label={label}
      title={label}
      onClick={() => {
        void copyText(path).then((ok) => {
          if (ok) toast.success(ui("wb.decode.pathCopied"));
          else toast.error(ui("wb.decode.copyFailed"));
        });
      }}
    >
      <CopyIcon />
    </Button>
  );
}

function LayerNode({
  layer,
  depth,
  changes,
  ui,
}: {
  layer: ProtocolLayer;
  depth: number;
  changes?: ReadonlyMap<string, Change>;
  ui: UITranslate;
}) {
  const children = layer.children ?? [];
  const change = changes?.get(layer.path);
  // 复制按钮、徽标与取值放在展开触发器外面：复制时不会冒泡触发展开 / 折叠，也不会出现 button 嵌套 button。
  const details = (
    <>
      <CopyPathButton path={layer.path} ui={ui} />
      <Badge variant="outline" className="font-mono">
        {layer.kind}
      </Badge>
      {layer.field_number !== undefined && (
        <Badge variant="secondary" className="font-mono" title={ui("wb.decode.fieldHint")}>
          #{layer.field_number}
        </Badge>
      )}
      {layer.wire_type !== undefined && (
        <Badge
          variant="secondary"
          className="font-mono"
          title={`${ui("wb.decode.wireHint")}: ${WIRE_TYPES[layer.wire_type] ?? layer.wire_type}`}
        >
          wire {layer.wire_type}
        </Badge>
      )}
      {layer.value !== undefined && (
        <span className="min-w-0 flex-1 truncate font-mono text-xs" title={formatValue(layer.value)}>
          {formatValue(layer.value)}
        </span>
      )}
      {change && (
        <Badge variant="outline" className={cn("shrink-0", changeText[change])}>
          {ui(`wb.decode.change.${change}`)}
        </Badge>
      )}
    </>
  );
  const rowClass = cn("rounded px-1.5 py-1", change && changeClass[change]);
  if (children.length === 0) {
    return (
      <div className={cn(rowClass, "flex items-center gap-1.5")}>
        <code className="min-w-0 truncate font-mono text-xs" title={layer.path}>
          {layer.path || ui("wb.decode.root")}
        </code>
        {details}
      </div>
    );
  }
  return (
    <Collapsible defaultOpen={depth < AUTO_OPEN_DEPTH}>
      <div className={cn(rowClass, "flex items-center gap-1.5")}>
        <CollapsibleTrigger asChild>
          <button
            type="button"
            className="group flex min-w-0 cursor-pointer items-center gap-1.5 rounded text-left hover:bg-accent"
          >
            <ChevronRightIcon className="size-3.5 shrink-0 transition-transform group-data-[state=open]:rotate-90" />
            <code className="min-w-0 truncate font-mono text-xs" title={layer.path}>
              {layer.path || ui("wb.decode.root")}
            </code>
          </button>
        </CollapsibleTrigger>
        {details}
      </div>
      <CollapsibleContent className="ml-2 border-l pl-2">
        {children.map((child, index) => (
          // biome-ignore lint/suspicious/noArrayIndexKey: Protobuf 重复字段共用同一 path，序号保证 key 唯一
          <LayerNode key={`${child.path}-${index}`} layer={child} depth={depth + 1} changes={changes} ui={ui} />
        ))}
      </CollapsibleContent>
    </Collapsible>
  );
}

function ViewTree({
  view,
  changes,
  emptyText,
  ui,
}: {
  view: ProtocolView | null | undefined;
  changes?: ReadonlyMap<string, Change>;
  emptyText: string;
  ui: UITranslate;
}) {
  if (!view) return <div className="text-muted-foreground text-xs">{emptyText}</div>;
  const layers = view.layers ?? [];
  return (
    <div className="space-y-0.5">
      {view.detected_format && (
        <div className="text-muted-foreground text-xs">
          {ui("wb.decode.detected")}
          <code className="ml-1 font-mono">{view.detected_format}</code>
        </div>
      )}
      {layers.map((layer, index) => (
        // biome-ignore lint/suspicious/noArrayIndexKey: Protobuf 重复字段共用同一 path，序号保证 key 唯一
        <LayerNode key={`${layer.path}-${index}`} layer={layer} depth={0} changes={changes} ui={ui} />
      ))}
    </div>
  );
}

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <section className="flex min-h-0 flex-col gap-1">
      <h4 className="font-medium text-[11px] text-muted-foreground">{title}</h4>
      {children}
    </section>
  );
}

function HeadBlock({ title, head, highlight }: { title: string; head?: string; highlight: boolean }) {
  return (
    <div className="min-w-0 flex-1">
      <div className="mb-1 text-[11px] text-muted-foreground">{title}</div>
      <pre
        className={cn(
          "max-h-40 overflow-auto whitespace-pre-wrap rounded-md border p-2 font-mono text-[11px] [overflow-wrap:anywhere]",
          highlight && "border-amber-400/60 bg-amber-500/10",
        )}
      >
        {head ?? "—"}
      </pre>
    </div>
  );
}

// 一段解码结果的「改写前 | 改写后」对照；没改写过时只展示一列。
function ComparedView({
  title,
  current,
  orig,
  compare,
  ui,
}: {
  title: string;
  current: ProtocolView | null | undefined;
  orig: ProtocolView | null | undefined;
  compare: boolean;
  ui: UITranslate;
}) {
  // 后端只在正文真的被改写时才保存改写前快照；没有快照说明这一段没变，左列直接沿用当前树。
  const previous = orig ?? current;
  const { current: currentChange, orig: origChange } = compareViews(current, previous);
  if (!compare) {
    return (
      <Section title={title}>
        <ViewTree view={current} emptyText={ui("wb.decode.noBody")} ui={ui} />
      </Section>
    );
  }
  return (
    <section className="flex flex-col gap-1">
      <h4 className="font-medium text-[11px] text-muted-foreground">{title}</h4>
      <div className="grid min-w-0 grid-cols-2 gap-2">
        <div className={cn("min-w-0 rounded-md border p-1.5", "opacity-80")}>
          <div className="mb-1 text-[10px] text-muted-foreground">{ui("wb.decode.original")}</div>
          <ViewTree view={previous} changes={origChange} emptyText={ui("wb.decode.noBody")} ui={ui} />
        </div>
        <div className="min-w-0 rounded-md border p-1.5">
          <div className="mb-1 text-[10px] text-muted-foreground">{ui("wb.decode.current")}</div>
          <ViewTree view={current} changes={currentChange} emptyText={ui("wb.decode.noBody")} ui={ui} />
        </div>
      </div>
    </section>
  );
}

export function TrafficDecodePanel({
  decoded,
  loading,
  error,
  onRetry,
}: {
  decoded: TrafficDecodedExchange | null;
  loading: boolean;
  error: string;
  onRetry: () => void;
}) {
  const { ui } = useUITranslation();
  const [compare, setCompare] = React.useState(true);
  const mutated = decoded?.mutated === true;

  if (loading) {
    return (
      <div className="flex flex-1 items-center justify-center gap-2 text-muted-foreground text-xs">
        <Loader2Icon className="size-4 animate-spin" />
        {ui("wb.decode.loading")}
      </div>
    );
  }
  if (error) {
    return (
      <div className="flex flex-1 flex-col items-center justify-center gap-2 text-xs">
        <p className="text-destructive">{error}</p>
        <Button variant="outline" size="sm" onClick={onRetry}>
          {ui("common.retry")}
        </Button>
      </div>
    );
  }
  if (!decoded) return null;

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-3 overflow-y-auto p-1">
      <div className="flex flex-wrap items-center gap-3 text-xs">
        {decoded.client_ip && (
          <span className="text-muted-foreground">
            {ui("wb.decode.clientIp")}
            <code className="ml-1 font-mono">{decoded.client_ip}</code>
          </span>
        )}
        {mutated && (
          <span className="text-muted-foreground">
            {ui("wb.decode.appliedRules")}
            <code className="ml-1 font-mono">{decoded.applied_rules.join(", ")}</code>
          </span>
        )}
        {mutated && (
          <div className="ml-auto flex items-center gap-2">
            <Switch id="mitm-decode-compare" checked={compare} onCheckedChange={setCompare} />
            <Label htmlFor="mitm-decode-compare">{ui("wb.decode.compare")}</Label>
          </div>
        )}
      </div>
      {compare && mutated && decoded.orig_request_head !== undefined && (
        <div className="grid grid-cols-2 gap-2">
          <HeadBlock
            title={ui("wb.decode.original")}
            head={decoded.orig_request_head}
            highlight={decoded.orig_request_head !== decoded.request_head}
          />
          <HeadBlock
            title={ui("wb.decode.current")}
            head={decoded.request_head}
            highlight={decoded.orig_request_head !== decoded.request_head}
          />
        </div>
      )}
      {decoded.request_query && (
        <Section title={ui("wb.decode.title.query")}>
          <ViewTree view={decoded.request_query} emptyText={ui("wb.decode.noBody")} ui={ui} />
        </Section>
      )}
      <ComparedView
        title={ui("wb.decode.title.requestBody")}
        current={decoded.request_body}
        orig={decoded.orig_request_body}
        compare={compare && mutated}
        ui={ui}
      />
      {compare && mutated && decoded.orig_response_head !== undefined && (
        <div className="grid grid-cols-2 gap-2">
          <HeadBlock
            title={ui("wb.decode.original")}
            head={decoded.orig_response_head}
            highlight={decoded.orig_response_head !== decoded.response_head}
          />
          <HeadBlock
            title={ui("wb.decode.current")}
            head={decoded.response_head}
            highlight={decoded.orig_response_head !== decoded.response_head}
          />
        </div>
      )}
      <ComparedView
        title={ui("wb.decode.title.responseBody")}
        current={decoded.response_body}
        orig={decoded.orig_response_body}
        compare={compare && mutated}
        ui={ui}
      />
      <p className="text-[10px] text-muted-foreground">{ui("wb.decode.depthHint")}</p>
    </div>
  );
}
