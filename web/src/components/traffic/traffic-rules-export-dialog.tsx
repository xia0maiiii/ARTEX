"use client";
import * as React from "react";

import { DownloadIcon, Loader2Icon } from "lucide-react";
import { toast } from "sonner";

import { CopyButton } from "@/components/copy-button";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Field, FieldLabel } from "@/components/ui/field";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { localizedErrorUI } from "@/i18n/errors";
import { useUITranslation } from "@/i18n/use-ui-translation";
import { api } from "@/lib/api";
import type { RewriteRule, RuleExportFormat, RuleExportResp } from "@/lib/types";

const FORMATS: { value: RuleExportFormat; ext: string }[] = [
  { value: "sgmodule", ext: "sgmodule" },
  { value: "stoverride", ext: "stoverride" },
  { value: "mitmdump", ext: "py" },
];

// 预选一条（单条导出）；否则默认勾选全部已启用规则——停用的规则后端导出时会跳过。
function initialSelection(rules: RewriteRule[], preselected?: string): ReadonlySet<string> {
  if (preselected) return new Set([preselected]);
  return new Set(rules.filter((r) => r.enabled).map((r) => r.id));
}

export function TrafficRulesExportDialog({
  rules,
  preselected,
  onClose,
}: {
  rules: RewriteRule[];
  preselected?: string;
  onClose: () => void;
}) {
  const { ui, liveUI } = useUITranslation();
  const [format, setFormat] = React.useState<RuleExportFormat>("sgmodule");
  const [selected, setSelected] = React.useState<ReadonlySet<string>>(() => initialSelection(rules, preselected));
  const [result, setResult] = React.useState<RuleExportResp | null>(null);
  const [loading, setLoading] = React.useState(false);
  const [error, setError] = React.useState("");
  const ext = FORMATS.find((f) => f.value === format)?.ext ?? "txt";

  const toastSelection = () => toast.info(liveUI("wb.export.noneSelected"));

  const generate = async () => {
    if (selected.size === 0) {
      toastSelection();
      return;
    }
    setLoading(true);
    setError("");
    setResult(null);
    try {
      setResult(await api.trafficRulesExport(format, [...selected]));
    } catch (e) {
      setError(localizedErrorUI(e, liveUI));
    } finally {
      setLoading(false);
    }
  };

  const download = () => {
    if (!result) return;
    const url = URL.createObjectURL(new Blob([result.content], { type: "text/plain;charset=utf-8" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = `artex-mitm-rules.${ext}`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  return (
    <Dialog open onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle>{ui("wb.export.title")}</DialogTitle>
          <DialogDescription>{ui("wb.export.description")}</DialogDescription>
        </DialogHeader>
        <div className="space-y-3">
          <Field>
            <FieldLabel htmlFor="mitm-export-format">{ui("wb.export.format")}</FieldLabel>
            <NativeSelect
              id="mitm-export-format"
              className="w-full"
              value={format}
              onChange={(e) => {
                setFormat(e.target.value as RuleExportFormat);
                setResult(null);
              }}
            >
              {FORMATS.map((f) => (
                <NativeSelectOption key={f.value} value={f.value}>
                  {ui(`wb.export.format.${f.value}`)}
                </NativeSelectOption>
              ))}
            </NativeSelect>
          </Field>
          <div className="space-y-1.5">
            <div className="flex items-center justify-between">
              <span className="font-medium text-sm">{ui("wb.export.scope")}</span>
              <span className="text-muted-foreground text-xs">
                {ui("wb.export.selectedCount", { count: selected.size })}
              </span>
            </div>
            <div className="max-h-48 space-y-1 overflow-y-auto rounded-md border p-2">
              {rules.map((rule) => {
                const checked = selected.has(rule.id);
                return (
                  <label
                    key={rule.id}
                    htmlFor={`mitm-export-${rule.id}`}
                    className="flex cursor-pointer items-center gap-2 rounded px-1 py-1 text-sm hover:bg-accent"
                  >
                    <Checkbox
                      id={`mitm-export-${rule.id}`}
                      checked={checked}
                      onCheckedChange={() =>
                        setSelected((prev) => {
                          const next = new Set(prev);
                          if (checked) next.delete(rule.id);
                          else next.add(rule.id);
                          return next;
                        })
                      }
                    />
                    <span className="min-w-0 flex-1 truncate">{rule.name}</span>
                    {!rule.enabled && (
                      <span className="text-muted-foreground text-xs">{ui("wb.export.disabledHint")}</span>
                    )}
                  </label>
                );
              })}
              {rules.length === 0 && (
                <div className="py-4 text-center text-muted-foreground text-xs">{ui("wb.rules.empty")}</div>
              )}
            </div>
          </div>
          {error && <p className="text-destructive text-xs">{error}</p>}
          {result && (
            <div className="space-y-2">
              <div className="flex flex-wrap items-center gap-2">
                <Badge variant="secondary">{ui("wb.export.result", { count: result.rule_count })}</Badge>
                <CopyButton text={result.content} label={ui("wb.export.copy")} size="xs" />
                <Button size="xs" variant="outline" onClick={download}>
                  <DownloadIcon data-icon="inline-start" />
                  {ui("wb.export.download")}
                </Button>
              </div>
              {result.warnings.length > 0 && (
                <div className="rounded-md border border-amber-400/60 bg-amber-50/50 px-3 py-2 text-amber-700 text-xs dark:bg-amber-950/20 dark:text-amber-500">
                  <div className="font-medium">{ui("wb.export.warnings")}</div>
                  <ul className="list-disc space-y-0.5 pl-4">
                    {result.warnings.map((w) => (
                      <li key={w}>{w}</li>
                    ))}
                  </ul>
                </div>
              )}
              <pre className="max-h-80 overflow-auto whitespace-pre rounded-md border bg-muted/30 p-3 font-mono text-xs">
                {result.content}
              </pre>
            </div>
          )}
        </div>
        <DialogFooter>
          <Button variant="outline" onClick={onClose}>
            {ui("common.close")}
          </Button>
          <Button onClick={() => void generate()} disabled={loading || rules.length === 0}>
            {loading ? <Loader2Icon data-icon="inline-start" className="animate-spin" /> : undefined}
            {loading ? ui("wb.export.generating") : ui("wb.export.generate")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
