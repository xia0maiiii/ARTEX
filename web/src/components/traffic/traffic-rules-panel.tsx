"use client";
import * as React from "react";

import { DownloadIcon, Loader2Icon, PencilIcon, PlusIcon, RefreshCwIcon, Trash2Icon } from "lucide-react";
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
import { Card, CardContent } from "@/components/ui/card";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { localizedErrorUI } from "@/i18n/errors";
import { useDateLocale } from "@/i18n/use-date-locale";
import { type UITranslate, useUITranslation } from "@/i18n/use-ui-translation";
import { api } from "@/lib/api";
import type { RewriteRule } from "@/lib/types";
import { cn } from "@/lib/utils";

import { TrafficRuleDialog } from "./traffic-rule-dialog";
import { ruleDraftFrom } from "./traffic-rule-draft";
import { TrafficRulesExportDialog } from "./traffic-rules-export-dialog";

// 动作摘要：每类改动一行「名称 ×数量」，没有动作时给出提示。
const directionText: Record<RewriteRule["direction"], string> = {
  both: "text-violet-600 dark:text-violet-400",
  request: "text-blue-600 dark:text-blue-400",
  response: "text-emerald-600 dark:text-emerald-400",
};
const len = (list?: unknown[]) => (list ? list.length : 0);

function actionSummary(rule: RewriteRule, ui: UITranslate): string[] {
  const parts: [string, number][] = [
    [ui("wb.rules.action.replacements"), len(rule.replacements)],
    [ui("wb.rules.action.pathMutations"), len(rule.path_mutations)],
    [
      ui("wb.rules.action.headersSet"),
      Object.keys(rule.request_headers_set ?? {}).length + Object.keys(rule.response_headers_set ?? {}).length,
    ],
    [ui("wb.rules.action.headersDelete"), len(rule.request_headers_delete) + len(rule.response_headers_delete)],
  ];
  return parts.filter(([, n]) => n > 0).map(([label, n]) => `${label} ×${n}`);
}

function MatchCell({ rule }: { rule: RewriteRule }) {
  return (
    <div className="flex min-w-0 flex-wrap items-center gap-1">
      <code className="max-w-48 truncate rounded bg-muted px-1.5 py-0.5 font-mono text-xs" title={rule.host}>
        {rule.host}
      </code>
      {rule.method && (
        <Badge variant="secondary" className="font-mono">
          {rule.method}
        </Badge>
      )}
      {rule.url_regex && (
        <Tooltip>
          <TooltipTrigger asChild>
            <code className="max-w-56 truncate rounded bg-muted px-1.5 py-0.5 font-mono text-xs">{rule.url_regex}</code>
          </TooltipTrigger>
          <TooltipContent className="max-w-md font-mono text-xs [overflow-wrap:anywhere]">
            {rule.url_regex}
          </TooltipContent>
        </Tooltip>
      )}
      {rule.client_ip && (
        <Badge variant="outline" className="font-mono">
          {rule.client_ip}
        </Badge>
      )}
    </div>
  );
}

function DirectionCell({ rule, ui }: { rule: RewriteRule; ui: UITranslate }) {
  return (
    <div className="flex flex-wrap items-center gap-1">
      <Badge variant="outline" className={cn(directionText[rule.direction])}>
        {ui(`wb.rule.direction.${rule.direction}`)}
      </Badge>
      {rule.force_identity_encoding && <Badge variant="secondary">{ui("wb.rules.identityTag")}</Badge>}
    </div>
  );
}

function HitCell({ rule, ui, locale }: { rule: RewriteRule; ui: UITranslate; locale: string }) {
  return (
    <div className="space-y-0.5 text-xs">
      <div className="font-mono tabular-nums">{rule.hit_count}×</div>
      <div className="text-muted-foreground">
        {rule.last_hit_ts > 0
          ? ui("wb.rules.lastHit", { time: new Date(rule.last_hit_ts * 1000).toLocaleString(locale) })
          : ui("wb.rules.neverHit")}
      </div>
    </div>
  );
}

export function TrafficRulesPanel({
  rules,
  loading,
  error,
  onReload,
}: {
  rules: RewriteRule[];
  loading: boolean;
  error: string;
  // 变更写回后立即重拉；父组件据此递增 epoch，旧的轮询结果不会覆盖新状态。
  onReload: () => void;
}) {
  const { ui, liveUI } = useUITranslation();
  const { locale } = useDateLocale();
  const [editing, setEditing] = React.useState<{ key: string; rule?: RewriteRule } | null>(null);
  const [exporting, setExporting] = React.useState<{ key: string; preselected?: string } | null>(null);
  const [deleting, setDeleting] = React.useState<RewriteRule | null>(null);
  const [clearOpen, setClearOpen] = React.useState(false);
  const [busyIds, setBusyIds] = React.useState<ReadonlySet<string>>(() => new Set());
  const [clearing, setClearing] = React.useState(false);

  const run = async (id: string, action: () => Promise<void>) => {
    setBusyIds((prev) => new Set(prev).add(id));
    try {
      await action();
    } catch (e) {
      toast.error(localizedErrorUI(e, liveUI));
    } finally {
      setBusyIds((prev) => {
        const next = new Set(prev);
        next.delete(id);
        return next;
      });
    }
  };

  const toggle = (rule: RewriteRule) =>
    run(rule.id, async () => {
      await api.trafficRuleUpsert({ ...rule, enabled: !rule.enabled });
      toast.success(liveUI(rule.enabled ? "wb.rules.toggledOff" : "wb.rules.toggledOn"));
      onReload();
    });

  const confirmDelete = () => {
    if (!deleting) return;
    const target = deleting;
    setDeleting(null);
    void run(target.id, async () => {
      await api.trafficRuleDelete(target.id);
      toast.success(liveUI("wb.rules.deleted"));
      onReload();
    });
  };

  const confirmClear = async () => {
    setClearing(true);
    try {
      const r = await api.trafficRulesClear();
      setClearOpen(false);
      toast.success(liveUI("wb.rules.cleared", { count: r.deleted }));
      onReload();
    } catch (e) {
      toast.error(localizedErrorUI(e, liveUI));
    } finally {
      setClearing(false);
    }
  };

  const saved = (created: boolean) => {
    setEditing(null);
    toast.success(liveUI(created ? "wb.rule.created" : "wb.rule.updated"));
    onReload();
  };

  let emptyText = ui("wb.rules.empty");
  if (loading) emptyText = ui("wb.rules.loading");
  else if (error) emptyText = "";

  return (
    <Card className="gap-4 py-4">
      <CardContent className="space-y-3 px-4">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0">
            <h2 className="font-medium text-sm">{ui("wb.rules.title")}</h2>
            <p className="mt-0.5 text-muted-foreground text-xs">{ui("wb.rules.description")}</p>
          </div>
          <div className="flex shrink-0 flex-wrap items-center gap-2">
            <Button size="sm" onClick={() => setEditing({ key: `new-${Date.now()}` })}>
              <PlusIcon data-icon="inline-start" />
              {ui("wb.rules.create")}
            </Button>
            <Button
              size="sm"
              variant="outline"
              disabled={rules.length === 0}
              onClick={() => setExporting({ key: `all-${Date.now()}` })}
            >
              <DownloadIcon data-icon="inline-start" />
              {ui("wb.rules.export")}
            </Button>
            <Button
              size="sm"
              variant="outline"
              className="text-destructive hover:bg-destructive/10 hover:text-destructive"
              disabled={rules.length === 0}
              onClick={() => setClearOpen(true)}
            >
              <Trash2Icon data-icon="inline-start" />
              {ui("wb.rules.clear")}
            </Button>
            <Button
              size="icon-sm"
              variant="ghost"
              onClick={onReload}
              disabled={loading}
              aria-label={ui("wb.rules.reload")}
            >
              <RefreshCwIcon className={loading ? "animate-spin" : undefined} />
            </Button>
          </div>
        </div>

        {error && (
          <p
            role="alert"
            className="rounded-lg border border-amber-400/60 bg-amber-50/50 px-4 py-2.5 text-amber-700 text-sm dark:bg-amber-950/20 dark:text-amber-500"
          >
            {ui("wb.rules.loadFailed", { message: error })}
          </p>
        )}

        {rules.length === 0 ? (
          <div className="flex flex-col items-center justify-center gap-2 rounded-lg border border-dashed py-10 text-center">
            <p className="max-w-md text-muted-foreground text-sm">{emptyText}</p>
          </div>
        ) : (
          <Table>
            <TableHeader>
              <TableRow className="hover:bg-transparent">
                <TableHead className="w-16">{ui("wb.rules.colEnabled")}</TableHead>
                <TableHead>{ui("wb.rules.colRule")}</TableHead>
                <TableHead>{ui("wb.rules.colMatch")}</TableHead>
                <TableHead>{ui("wb.rules.colDirection")}</TableHead>
                <TableHead>{ui("wb.rules.colActions")}</TableHead>
                <TableHead>{ui("wb.rules.colHits")}</TableHead>
                <TableHead className="text-right">{ui("wb.rules.colOps")}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {rules.map((rule) => {
                const busy = busyIds.has(rule.id);
                const actions = actionSummary(rule, ui);
                return (
                  <TableRow key={rule.id} className={cn(!rule.enabled && "opacity-60")}>
                    <TableCell>
                      <Switch
                        checked={rule.enabled}
                        disabled={busy}
                        onCheckedChange={() => void toggle(rule)}
                        aria-label={ui("wb.rules.colEnabled")}
                      />
                    </TableCell>
                    <TableCell>
                      <Tooltip>
                        <TooltipTrigger asChild>
                          <span className="min-w-0">
                            <div className="max-w-64 truncate font-medium">{rule.name}</div>
                            <code className="text-[10px] text-muted-foreground">{rule.id}</code>
                          </span>
                        </TooltipTrigger>
                        <TooltipContent className="max-w-sm [overflow-wrap:anywhere]">
                          {rule.name}
                          <br />
                          <code>{rule.id}</code>
                        </TooltipContent>
                      </Tooltip>
                    </TableCell>
                    <TableCell>
                      <MatchCell rule={rule} />
                    </TableCell>
                    <TableCell>
                      <DirectionCell rule={rule} ui={ui} />
                    </TableCell>
                    <TableCell>
                      {actions.length === 0 ? (
                        <span className="text-muted-foreground text-xs">{ui("wb.rules.action.none")}</span>
                      ) : (
                        <div className="flex flex-wrap gap-1">
                          {actions.map((a) => (
                            <Badge key={a} variant="secondary" className="font-normal">
                              {a}
                            </Badge>
                          ))}
                        </div>
                      )}
                    </TableCell>
                    <TableCell>
                      <HitCell rule={rule} ui={ui} locale={locale} />
                    </TableCell>
                    <TableCell>
                      <div className="flex items-center justify-end gap-0.5">
                        <Button
                          size="sm"
                          variant="ghost"
                          disabled={busy}
                          onClick={() => setEditing({ key: rule.id, rule })}
                        >
                          <PencilIcon />
                          {ui("wb.rules.edit")}
                        </Button>
                        <Button
                          size="sm"
                          variant="ghost"
                          onClick={() => setExporting({ key: rule.id, preselected: rule.id })}
                        >
                          <DownloadIcon />
                          {ui("wb.rules.exportOne")}
                        </Button>
                        <Button
                          size="icon-sm"
                          variant="ghost"
                          disabled={busy}
                          aria-label={ui("wb.rules.delete")}
                          title={ui("wb.rules.delete")}
                          onClick={() => setDeleting(rule)}
                        >
                          {busy ? (
                            <Loader2Icon className="animate-spin" />
                          ) : (
                            <Trash2Icon className="text-muted-foreground" />
                          )}
                        </Button>
                      </div>
                    </TableCell>
                  </TableRow>
                );
              })}
            </TableBody>
          </Table>
        )}
      </CardContent>

      {editing && (
        <TrafficRuleDialog
          key={editing.key}
          initialDraft={editing.rule ? ruleDraftFrom(editing.rule) : undefined}
          onSaved={(_rule, created) => saved(created)}
          onClose={() => setEditing(null)}
        />
      )}
      {exporting && (
        <TrafficRulesExportDialog
          key={exporting.key}
          rules={rules}
          preselected={exporting.preselected}
          onClose={() => setExporting(null)}
        />
      )}

      <AlertDialog open={deleting !== null} onOpenChange={(open) => !open && setDeleting(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{ui("wb.rules.deleteTitle")}</AlertDialogTitle>
            <AlertDialogDescription>
              {ui("wb.rules.deleteDescription", { name: deleting?.name ?? "" })}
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

      <AlertDialog open={clearOpen} onOpenChange={setClearOpen}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{ui("wb.rules.clearTitle")}</AlertDialogTitle>
            <AlertDialogDescription>{ui("wb.rules.clearDescription", { count: rules.length })}</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={clearing}>{ui("common.cancel")}</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              disabled={clearing}
              onClick={(e) => {
                e.preventDefault();
                void confirmClear();
              }}
            >
              {clearing ? ui("wb.rules.clearing") : ui("wb.rules.clear")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </Card>
  );
}
