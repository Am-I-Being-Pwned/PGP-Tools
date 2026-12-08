import {
  ArchiveIcon,
  LockIcon,
  PenLineIcon,
  RefreshCwIcon,
  ShieldAlertIcon,
  TriangleAlertIcon,
  type LucideIcon,
} from "lucide-react";

import { BlockLabel, BlockStack, cn } from "@amibeingpwned/ui";

import { FitSegmented } from "~/components/shared/FitSegmented";
import { t } from "~/lib/i18n";
import type { SubkeyEdit } from "~/lib/keys/subkey-edit";
import type { SubkeyDetail } from "~/lib/pgp/types";
import { formatAlgorithm } from "~/lib/utils/formatting";
import { SubkeyRow } from "./KeyPreviewBody";
import type {
  AlgorithmChoice,
  NewAlgorithm,
  SubkeyPurpose,
} from "./subkey-rules";

const CALLOUT_TONE = {
  danger: { box: "bg-destructive/10", accent: "text-destructive" },
  warn: { box: "bg-warn/10", accent: "text-warn" },
  info: { box: "bg-secondary/60", accent: "" },
} as const;

/** A tinted note on an edit page: icon, optional title, body, extras. */
export function Callout({
  tone,
  icon: Icon = TriangleAlertIcon,
  title,
  body,
  children,
}: {
  tone: keyof typeof CALLOUT_TONE;
  icon?: LucideIcon;
  title?: string;
  body: string;
  children?: React.ReactNode;
}) {
  const { box, accent } = CALLOUT_TONE[tone];
  return (
    <div className={cn("flex gap-2.5 rounded-xl px-3.5 py-3", box)} role="note">
      <Icon
        className={cn(
          "mt-0.5 h-4 w-4 shrink-0",
          accent || "text-muted-foreground",
        )}
      />
      <div className="space-y-1">
        {title && <p className={cn("text-xs font-medium", accent)}>{title}</p>}
        <p className="text-muted-foreground text-[11px]">{body}</p>
        {children}
      </div>
    </div>
  );
}

export function PurposePicker({
  value,
  onChange,
}: {
  value: SubkeyPurpose;
  onChange: (purpose: SubkeyPurpose) => void;
}) {
  return (
    <div className="space-y-1.5">
      <BlockLabel>{t("subkeys_purpose_label")}</BlockLabel>
      <FitSegmented
        activation="manual"
        ariaLabel={t("subkeys_purpose_label")}
        value={value}
        onValueChange={onChange}
        options={[
          {
            value: "encrypt",
            label: t("subkeys_purpose_encrypt"),
            icon: LockIcon,
          },
          {
            value: "sign",
            label: t("subkeys_purpose_sign"),
            icon: PenLineIcon,
          },
        ]}
      />
    </div>
  );
}

export type RevokeReason = Extract<SubkeyEdit, { op: "revoke" }>["reason"];

const REASON_HINT = {
  superseded: "subkeys_reason_hint_soft",
  retired: "subkeys_reason_hint_soft",
  compromised: "subkeys_reason_hint_compromised",
} as const satisfies Record<RevokeReason, string>;

export function RevokeReasonPicker({
  value,
  onChange,
}: {
  value: RevokeReason;
  onChange: (next: RevokeReason) => void;
}) {
  return (
    <div className="space-y-1.5">
      <BlockLabel>{t("subkeys_reason_label")}</BlockLabel>
      <FitSegmented
        activation="manual"
        ariaLabel={t("subkeys_reason_label")}
        value={value}
        onValueChange={onChange}
        options={[
          {
            value: "superseded",
            label: t("subkeys_reason_superseded"),
            icon: RefreshCwIcon,
          },
          {
            value: "compromised",
            label: t("subkeys_reason_compromised"),
            icon: ShieldAlertIcon,
          },
          {
            value: "retired",
            label: t("subkeys_reason_retired"),
            icon: ArchiveIcon,
          },
        ]}
      />
      <p className="text-muted-foreground px-1 text-[11px]">
        {t(REASON_HINT[value])}
      </p>
    </div>
  );
}

/** Same look as the security preset picker: the selected row fills. */
export function AlgorithmPicker({
  choices,
  value,
  onChange,
}: {
  choices: readonly AlgorithmChoice[];
  value: NewAlgorithm;
  onChange: (next: NewAlgorithm) => void;
}) {
  return (
    <div className="space-y-1.5">
      <BlockLabel>{t("subkeys_algorithm_label")}</BlockLabel>
      <BlockStack role="radiogroup" aria-label={t("subkeys_algorithm_label")}>
        {choices.map((a, i) => {
          const selected = value === a.value;
          return (
            <button
              key={a.value}
              type="button"
              role="radio"
              aria-checked={selected}
              onClick={() => onChange(a.value)}
              className={cn(
                "focus-visible:ring-ring/50 w-full rounded-[3px] px-3.5 py-2.5 text-left transition-colors focus-visible:ring-2 focus-visible:outline-none focus-visible:ring-inset",
                selected ? "bg-on" : "bg-card hover:bg-accent",
              )}
            >
              <span className="flex items-center gap-1.5">
                <span
                  className={cn(
                    "text-xs font-medium",
                    selected && "text-on-foreground",
                  )}
                >
                  {a.name}
                </span>
                {i === 0 && (
                  <span className="bg-good/12 text-good rounded px-1.5 py-px text-[10px] font-medium">
                    {t("subkeys_recommended")}
                  </span>
                )}
              </span>
              <span className="text-muted-foreground mt-0.5 block text-[11px]">
                {t(a.hint)}
              </span>
            </button>
          );
        })}
      </BlockStack>
    </div>
  );
}

/** The deletable subkeys as a checklist, with what deleting costs. */
export function DeleteSubkeys({
  rows,
  selected,
  onToggle,
  revocationUnshared,
}: {
  rows: readonly SubkeyDetail[];
  selected: ReadonlySet<string>;
  onToggle: (fingerprint: string, on: boolean) => void;
  revocationUnshared: boolean;
}) {
  const count = rows.filter((r) => selected.has(r.fingerprint)).length;
  return (
    <>
      <div className="space-y-1.5">
        <div className="flex items-center justify-between px-1">
          <BlockLabel>{t("subkeys_delete_pick_label")}</BlockLabel>
          {rows.length > 1 && (
            <button
              type="button"
              onClick={() => {
                const all = count < rows.length;
                for (const r of rows) onToggle(r.fingerprint, all);
              }}
              className="text-muted-foreground hover:text-foreground text-[11px] font-medium transition-colors"
            >
              {count < rows.length
                ? t("subkeys_delete_select_all")
                : t("subkeys_delete_select_none")}
            </button>
          )}
        </div>
        <BlockStack>
          {rows.map((r) => (
            <SubkeyRow
              key={r.fingerprint}
              row={r}
              action={
                <input
                  type="checkbox"
                  aria-label={t("subkeys_delete_pick_aria", {
                    algorithm: formatAlgorithm(r.algorithm),
                    id: r.fingerprint.slice(-4),
                  })}
                  checked={selected.has(r.fingerprint)}
                  onChange={(e) => onToggle(r.fingerprint, e.target.checked)}
                  className="accent-destructive mt-0.5 size-4"
                />
              }
            />
          ))}
        </BlockStack>
      </div>
      <Callout
        tone="danger"
        title={t("subkeys_delete_warning_title")}
        body={t("subkeys_delete_warning_body")}
      />
      {revocationUnshared && (
        <p className="text-warn px-1 text-[11px]" role="status">
          {t("subkeys_delete_share_first")}
        </p>
      )}
    </>
  );
}
