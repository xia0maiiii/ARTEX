"use client";
import * as React from "react";

import { ChevronDownIcon, PlusIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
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
import { Switch } from "@/components/ui/switch";
import { localizedErrorUI } from "@/i18n/errors";
import { type UITranslate, useUITranslation } from "@/i18n/use-ui-translation";
import { api } from "@/lib/api";
import type { ReplacementMode, RewriteDirection, RewriteRule } from "@/lib/types";

import {
  emptyRuleDraft,
  type HeaderDeleteRow,
  type HeaderSetRow,
  newRowId,
  type PathMutationRow,
  type ReplacementRow,
  type RuleDraft,
  ruleInputFrom,
} from "./traffic-rule-draft";

const METHODS = ["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"];
const DIRECTIONS: RewriteDirection[] = ["response", "request", "both"];
const MODES: ReplacementMode[] = ["auto", "literal", "regex", "protobuf", "nested"];

const toggleRow = <T extends { id: string }>(rows: T[], id: string, patch: Partial<T>) =>
  rows.map((row) => (row.id === id ? { ...row, ...patch } : row));

function RowRemoveButton({ onClick, label }: { onClick: () => void; label: string }) {
  return (
    <Button type="button" size="icon-sm" variant="ghost" onClick={onClick} aria-label={label} title={label}>
      <Trash2Icon className="text-muted-foreground" />
    </Button>
  );
}

function SectionTitle({ title, help }: { title: string; help?: string }) {
  return (
    <div className="space-y-0.5">
      <div className="font-medium text-sm">{title}</div>
      {help && <div className="text-muted-foreground text-xs">{help}</div>}
    </div>
  );
}

function ReplacementEditor({
  rows,
  onChange,
  ui,
}: {
  rows: ReplacementRow[];
  onChange: (rows: ReplacementRow[]) => void;
  ui: UITranslate;
}) {
  return (
    <div className="space-y-2">
      <SectionTitle title={ui("wb.rule.replacements")} help={ui("wb.rule.replacementsHelp")} />
      {rows.length === 0 && <div className="text-muted-foreground text-xs">{ui("wb.rule.emptySection")}</div>}
      {rows.map((row) => (
        <div key={row.id} className="grid grid-cols-[1fr_1fr_7rem_auto] gap-2">
          <Input
            className="font-mono"
            spellCheck={false}
            placeholder={ui("wb.rule.colFrom")}
            aria-label={ui("wb.rule.colFrom")}
            value={row.from}
            onChange={(e) => onChange(toggleRow(rows, row.id, { from: e.target.value }))}
          />
          <Input
            className="font-mono"
            spellCheck={false}
            placeholder={ui("wb.rule.colTo")}
            aria-label={ui("wb.rule.colTo")}
            value={row.to}
            onChange={(e) => onChange(toggleRow(rows, row.id, { to: e.target.value }))}
          />
          <NativeSelect
            aria-label={ui("wb.rule.colMode")}
            value={row.mode}
            onChange={(e) => onChange(toggleRow(rows, row.id, { mode: e.target.value as ReplacementMode }))}
          >
            {MODES.map((mode) => (
              <NativeSelectOption key={mode} value={mode}>
                {ui(`wb.rule.mode.${mode}`)}
              </NativeSelectOption>
            ))}
          </NativeSelect>
          <RowRemoveButton
            label={ui("wb.rule.removeRow")}
            onClick={() => onChange(rows.filter((r) => r.id !== row.id))}
          />
        </div>
      ))}
      <Button
        type="button"
        size="sm"
        variant="outline"
        onClick={() => onChange([...rows, { id: newRowId(), from: "", to: "", mode: "auto" }])}
      >
        <PlusIcon data-icon="inline-start" />
        {ui("wb.rule.addReplacement")}
      </Button>
    </div>
  );
}

function PathMutationEditor({
  rows,
  onChange,
  ui,
}: {
  rows: PathMutationRow[];
  onChange: (rows: PathMutationRow[]) => void;
  ui: UITranslate;
}) {
  return (
    <div className="space-y-2">
      <SectionTitle title={ui("wb.rule.pathMutations")} help={ui("wb.rule.pathMutationsHelp")} />
      {rows.length === 0 && <div className="text-muted-foreground text-xs">{ui("wb.rule.emptySection")}</div>}
      {rows.map((row) => (
        <div key={row.id} className="grid grid-cols-[1fr_1fr_auto] gap-2">
          <Input
            className="font-mono"
            spellCheck={false}
            placeholder="response.price_cents"
            aria-label={ui("wb.rule.colPath")}
            value={row.path}
            onChange={(e) => onChange(toggleRow(rows, row.id, { path: e.target.value }))}
          />
          <Input
            className="font-mono"
            spellCheck={false}
            placeholder="0"
            aria-label={ui("wb.rule.colValue")}
            value={row.value}
            onChange={(e) => onChange(toggleRow(rows, row.id, { value: e.target.value }))}
          />
          <RowRemoveButton
            label={ui("wb.rule.removeRow")}
            onClick={() => onChange(rows.filter((r) => r.id !== row.id))}
          />
        </div>
      ))}
      <Button
        type="button"
        size="sm"
        variant="outline"
        onClick={() => onChange([...rows, { id: newRowId(), path: "", value: "" }])}
      >
        <PlusIcon data-icon="inline-start" />
        {ui("wb.rule.addPathMutation")}
      </Button>
    </div>
  );
}

function HeaderSetEditor({
  rows,
  onChange,
  ui,
}: {
  rows: HeaderSetRow[];
  onChange: (rows: HeaderSetRow[]) => void;
  ui: UITranslate;
}) {
  return (
    <div className="space-y-2">
      <div className="font-medium text-xs">{ui("wb.rule.headersSet")}</div>
      {rows.map((row) => (
        <div key={row.id} className="grid grid-cols-[1fr_1fr_auto] gap-2">
          <Input
            className="font-mono"
            spellCheck={false}
            placeholder={ui("wb.rule.colHeaderName")}
            aria-label={ui("wb.rule.colHeaderName")}
            value={row.name}
            onChange={(e) => onChange(toggleRow(rows, row.id, { name: e.target.value }))}
          />
          <Input
            className="font-mono"
            spellCheck={false}
            placeholder={ui("wb.rule.colHeaderValue")}
            aria-label={ui("wb.rule.colHeaderValue")}
            value={row.value}
            onChange={(e) => onChange(toggleRow(rows, row.id, { value: e.target.value }))}
          />
          <RowRemoveButton
            label={ui("wb.rule.removeRow")}
            onClick={() => onChange(rows.filter((r) => r.id !== row.id))}
          />
        </div>
      ))}
      <Button
        type="button"
        size="xs"
        variant="ghost"
        onClick={() => onChange([...rows, { id: newRowId(), name: "", value: "" }])}
      >
        <PlusIcon data-icon="inline-start" />
        {ui("wb.rule.addHeader")}
      </Button>
    </div>
  );
}

function HeaderDeleteEditor({
  rows,
  onChange,
  ui,
}: {
  rows: HeaderDeleteRow[];
  onChange: (rows: HeaderDeleteRow[]) => void;
  ui: UITranslate;
}) {
  return (
    <div className="space-y-2">
      <div className="font-medium text-xs">{ui("wb.rule.headersDelete")}</div>
      {rows.map((row) => (
        <div key={row.id} className="grid grid-cols-[1fr_auto] gap-2">
          <Input
            className="font-mono"
            spellCheck={false}
            placeholder={ui("wb.rule.colHeaderName")}
            aria-label={ui("wb.rule.colHeaderName")}
            value={row.name}
            onChange={(e) => onChange(toggleRow(rows, row.id, { name: e.target.value }))}
          />
          <RowRemoveButton
            label={ui("wb.rule.removeRow")}
            onClick={() => onChange(rows.filter((r) => r.id !== row.id))}
          />
        </div>
      ))}
      <Button type="button" size="xs" variant="ghost" onClick={() => onChange([...rows, { id: newRowId(), name: "" }])}>
        <PlusIcon data-icon="inline-start" />
        {ui("wb.rule.addHeader")}
      </Button>
    </div>
  );
}

// 请求 / 响应 Header 编辑器默认折叠：大多数规则只改正文。
function HeaderSection({
  title,
  setRows,
  deleteRows,
  onSetChange,
  onDeleteChange,
  ui,
}: {
  title: string;
  setRows: HeaderSetRow[];
  deleteRows: HeaderDeleteRow[];
  onSetChange: (rows: HeaderSetRow[]) => void;
  onDeleteChange: (rows: HeaderDeleteRow[]) => void;
  ui: UITranslate;
}) {
  // 已有 Header 改动的规则打开编辑时直接展开，空白的保持折叠。
  const [open, setOpen] = React.useState(setRows.length + deleteRows.length > 0);
  const count = setRows.length + deleteRows.length;
  return (
    <Collapsible open={open} onOpenChange={setOpen}>
      <CollapsibleTrigger asChild>
        <Button type="button" variant="ghost" size="sm" className="w-full justify-between">
          <span>
            {title}
            {count > 0 && <span className="ml-2 text-muted-foreground text-xs">({count})</span>}
          </span>
          <ChevronDownIcon className={open ? "rotate-180 transition-transform" : "transition-transform"} />
        </Button>
      </CollapsibleTrigger>
      <CollapsibleContent className="space-y-3 pt-2 pl-2">
        <HeaderSetEditor rows={setRows} onChange={onSetChange} ui={ui} />
        <HeaderDeleteEditor rows={deleteRows} onChange={onDeleteChange} ui={ui} />
      </CollapsibleContent>
    </Collapsible>
  );
}

export function TrafficRuleDialog({
  initialDraft,
  onSaved,
  onClose,
}: {
  initialDraft?: RuleDraft;
  onSaved: (rule: RewriteRule, created: boolean) => void;
  onClose: () => void;
}) {
  const { ui, liveUI } = useUITranslation();
  // 表单只在打开时从草稿初始化一次。
  const [draft, setDraft] = React.useState<RuleDraft>(() => initialDraft ?? emptyRuleDraft());
  const [saving, setSaving] = React.useState(false);
  const created = draft.id === "";
  const set = (patch: Partial<RuleDraft>) => setDraft((d) => ({ ...d, ...patch }));

  const save = async () => {
    if (!draft.name.trim()) {
      toast.error(liveUI("wb.rule.nameRequired"));
      return;
    }
    if (!draft.host.trim()) {
      toast.error(liveUI("wb.rule.hostRequired"));
      return;
    }
    setSaving(true);
    try {
      const r = await api.trafficRuleUpsert(ruleInputFrom(draft));
      onSaved(r.rule, created);
    } catch (e) {
      toast.error(localizedErrorUI(e, liveUI));
    } finally {
      setSaving(false);
    }
  };

  return (
    <Dialog open onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-3xl">
        <DialogHeader>
          <DialogTitle>{ui(created ? "wb.rule.dialogCreate" : "wb.rule.dialogEdit")}</DialogTitle>
          <DialogDescription>{ui("wb.rule.dialogDescription")}</DialogDescription>
        </DialogHeader>
        <FieldGroup className="gap-4">
          <div className="grid gap-4 sm:grid-cols-2">
            <Field>
              <FieldLabel htmlFor="mitm-rule-name">{ui("wb.rule.name")}</FieldLabel>
              <Input
                id="mitm-rule-name"
                placeholder={ui("wb.rule.namePlaceholder")}
                value={draft.name}
                onChange={(e) => set({ name: e.target.value })}
              />
            </Field>
            <Field>
              <FieldLabel htmlFor="mitm-rule-host">{ui("wb.rule.host")}</FieldLabel>
              <Input
                id="mitm-rule-host"
                className="font-mono"
                spellCheck={false}
                placeholder={ui("wb.rule.hostPlaceholder")}
                value={draft.host}
                onChange={(e) => set({ host: e.target.value })}
              />
            </Field>
          </div>
          <div className="grid gap-4 sm:grid-cols-2">
            <Field>
              <FieldLabel htmlFor="mitm-rule-url">{ui("wb.rule.urlRegex")}</FieldLabel>
              <Input
                id="mitm-rule-url"
                className="font-mono"
                spellCheck={false}
                value={draft.url_regex}
                onChange={(e) => set({ url_regex: e.target.value })}
              />
            </Field>
            <Field>
              <FieldLabel htmlFor="mitm-rule-method">{ui("wb.rule.method")}</FieldLabel>
              <NativeSelect
                id="mitm-rule-method"
                className="w-full"
                value={draft.method}
                onChange={(e) => set({ method: e.target.value })}
              >
                <NativeSelectOption value="">{ui("wb.rule.anyMethod")}</NativeSelectOption>
                {METHODS.map((m) => (
                  <NativeSelectOption key={m} value={m}>
                    {m}
                  </NativeSelectOption>
                ))}
              </NativeSelect>
            </Field>
          </div>
          <div className="grid gap-4 sm:grid-cols-2">
            <Field>
              <FieldLabel htmlFor="mitm-rule-client-ip">{ui("wb.rule.clientIp")}</FieldLabel>
              <Input
                id="mitm-rule-client-ip"
                className="font-mono"
                spellCheck={false}
                placeholder={ui("wb.rule.clientIpPlaceholder")}
                value={draft.client_ip}
                onChange={(e) => set({ client_ip: e.target.value })}
              />
            </Field>
            <Field>
              <FieldLabel htmlFor="mitm-rule-direction">{ui("wb.rule.direction")}</FieldLabel>
              <NativeSelect
                id="mitm-rule-direction"
                className="w-full"
                value={draft.direction}
                onChange={(e) => set({ direction: e.target.value as RewriteDirection })}
              >
                {DIRECTIONS.map((d) => (
                  <NativeSelectOption key={d} value={d}>
                    {ui(`wb.rule.direction.${d}`)}
                  </NativeSelectOption>
                ))}
              </NativeSelect>
            </Field>
          </div>
          <div className="grid gap-3 sm:grid-cols-2">
            <div className="flex items-center justify-between gap-4 rounded-lg border p-3">
              <FieldLabel htmlFor="mitm-rule-enabled">{ui("wb.rule.enabled")}</FieldLabel>
              <Switch id="mitm-rule-enabled" checked={draft.enabled} onCheckedChange={(v) => set({ enabled: v })} />
            </div>
            <div className="flex items-start justify-between gap-4 rounded-lg border p-3">
              <div className="space-y-0.5">
                <FieldLabel htmlFor="mitm-rule-identity">{ui("wb.rule.forceIdentity")}</FieldLabel>
                <div className="text-muted-foreground text-xs">{ui("wb.rule.forceIdentityHelp")}</div>
              </div>
              <Switch
                id="mitm-rule-identity"
                checked={draft.force_identity_encoding}
                onCheckedChange={(v) => set({ force_identity_encoding: v })}
              />
            </div>
          </div>
          <ReplacementEditor rows={draft.replacements} onChange={(replacements) => set({ replacements })} ui={ui} />
          <PathMutationEditor
            rows={draft.path_mutations}
            onChange={(path_mutations) => set({ path_mutations })}
            ui={ui}
          />
          <div className="space-y-1 rounded-lg border p-2">
            <HeaderSection
              title={ui("wb.rule.requestHeaders")}
              setRows={draft.request_headers_set}
              deleteRows={draft.request_headers_delete}
              onSetChange={(request_headers_set) => set({ request_headers_set })}
              onDeleteChange={(request_headers_delete) => set({ request_headers_delete })}
              ui={ui}
            />
            <HeaderSection
              title={ui("wb.rule.responseHeaders")}
              setRows={draft.response_headers_set}
              deleteRows={draft.response_headers_delete}
              onSetChange={(response_headers_set) => set({ response_headers_set })}
              onDeleteChange={(response_headers_delete) => set({ response_headers_delete })}
              ui={ui}
            />
          </div>
        </FieldGroup>
        <DialogFooter>
          <Button variant="outline" onClick={onClose}>
            {ui("common.cancel")}
          </Button>
          <Button onClick={() => void save()} disabled={saving}>
            {saving ? ui("wb.rule.saving") : ui("wb.rule.save")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
