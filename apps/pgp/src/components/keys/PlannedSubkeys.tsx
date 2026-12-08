import { useState } from "react";
import {
  LockIcon,
  PencilIcon,
  PenLineIcon,
  PlusIcon,
  Trash2Icon,
} from "lucide-react";

import { Block, BlockLabel, BlockStack } from "@amibeingpwned/ui";

import { FitSegmented } from "~/components/shared/FitSegmented";
import { SubPage } from "~/components/shared/SubPage";
import { t } from "~/lib/i18n";
import type { ComponentKeyRow } from "./key-facts";
import { SubkeyRow } from "./KeyPreviewBody";
import {
  effectiveExpiry,
  MAX_PLANNED_SUBKEYS,
  missingPurpose,
  plannedSubkey,
  type PlannedSubkey,
} from "./subkey-plan";
import { algorithmChoices, type SubkeyPurpose } from "./subkey-rules";
import { AlgorithmPicker } from "./SubkeyEditParts";
import { SubkeyExpiryField } from "./SubkeyExpiryField";

/** The row a subkey will have once made: same component as the details
 *  page, minus what doesn't exist yet (fingerprint, creation date). */
function previewRow(
  p: PlannedSubkey,
  v6: boolean,
  keyExpiresAt: number | null | undefined,
): ComponentKeyRow {
  const choice = algorithmChoices(v6, p.purpose).find(
    (c) => c.value === p.algorithm,
  );
  return {
    fingerprint: "",
    algorithm: choice?.name ?? p.algorithm,
    isPrimary: false,
    canSign: p.purpose === "sign",
    canEncrypt: p.purpose === "encrypt",
    canCertify: false,
    canAuthenticate: false,
    status: "active",
    // Unknown (a custom date still to pick): say nothing rather than guess.
    expiresAt: ((e) => (e === "key" ? keyExpiresAt : (e?.getTime() ?? null)))(
      effectiveExpiry(p, keyExpiresAt),
    ),
  };
}

/**
 * The subkeys a new key will be made with, each editable in place with the
 * same controls as adding a subkey to an existing key.
 */
export function PlannedSubkeys({
  plan,
  onChange,
  v6,
  keyExpiresAt,
  notice,
}: {
  plan: readonly PlannedSubkey[];
  onChange: (plan: PlannedSubkey[]) => void;
  /** A post-quantum (v6) key: offers ML-DSA, not RSA. */
  v6: boolean;
  /** The key's own end: null never, undefined not known yet. */
  keyExpiresAt: number | null | undefined;
  /** Shown above the list, e.g. that a type switch replaced it. */
  notice?: string;
}) {
  // The subkey being edited, as a draft: nothing changes until Done. A
  // new one isn't in the plan until then either.
  const [editing, setEditing] = useState<{
    draft: PlannedSubkey;
    isNew: boolean;
  } | null>(null);
  const missing = missingPurpose(plan);

  const add = () => {
    // Most often what's missing; else another encryption subkey.
    const purpose: SubkeyPurpose = missing ?? "encrypt";
    setEditing({
      draft: plannedSubkey(purpose, algorithmChoices(v6, purpose)[0].value),
      isNew: true,
    });
  };
  const save = (draft: PlannedSubkey, isNew: boolean) =>
    onChange(
      isNew
        ? [...plan, draft]
        : plan.map((p) => (p.id === draft.id ? draft : p)),
    );

  return (
    <div className="space-y-1.5">
      <BlockLabel>{t("keygen_subkeys_label")}</BlockLabel>
      {notice && (
        <p className="text-muted-foreground px-1 text-[11px]" role="status">
          {notice}
        </p>
      )}
      <BlockStack>
        {plan.map((p) => (
          <SubkeyRow
            key={p.id}
            row={previewRow(p, v6, keyExpiresAt)}
            action={
              <button
                type="button"
                aria-label={t("keygen_subkey_edit_aria")}
                title={t("keygen_subkey_edit_aria")}
                onClick={() =>
                  setEditing({
                    // Opens on what it will really be: a date the key's
                    // expiry has since overtaken shows as "with the key".
                    draft: { ...p, expiry: effectiveExpiry(p, keyExpiresAt) },
                    isNew: false,
                  })
                }
                className="text-muted-foreground hover:text-foreground hover:bg-accent focus-visible:ring-ring/50 -my-1 -mr-1.5 flex h-7 w-7 items-center justify-center rounded-md transition-colors focus-visible:ring-2 focus-visible:outline-none"
              >
                <PencilIcon className="h-3.5 w-3.5" />
              </button>
            }
          />
        ))}
        {plan.length < MAX_PLANNED_SUBKEYS && (
          <Block className="p-0">
            <button
              type="button"
              onClick={add}
              className="text-muted-foreground hover:text-foreground hover:bg-accent focus-visible:ring-ring/50 flex w-full items-center justify-center gap-1.5 px-3.5 py-2.5 text-xs font-medium transition-colors focus-visible:ring-2 focus-visible:outline-none focus-visible:ring-inset"
            >
              <PlusIcon className="h-3.5 w-3.5" />
              {t("subkeys_add_row")}
            </button>
          </Block>
        )}
      </BlockStack>
      {missing ? (
        <p className="text-warn px-1 text-[11px]" role="status">
          {missing === "sign"
            ? t("keygen_subkeys_need_sign")
            : t("keygen_subkeys_need_encrypt")}
        </p>
      ) : (
        <p className="text-muted-foreground px-1 text-[11px]">
          {t("keygen_subkeys_hint")}
        </p>
      )}
      {editing && (
        <PlannedSubkeyPage
          initial={editing.draft}
          isNew={editing.isNew}
          v6={v6}
          keyExpiresAt={keyExpiresAt}
          onSave={(draft) => save(draft, editing.isNew)}
          onRemove={() =>
            onChange(plan.filter((p) => p.id !== editing.draft.id))
          }
          onClose={() => setEditing(null)}
        />
      )}
    </div>
  );
}

/** One planned subkey, edited on its own page with the same controls as
 *  adding a subkey to an existing key. */
function PlannedSubkeyPage({
  initial,
  isNew,
  v6,
  keyExpiresAt,
  onSave,
  onRemove,
  onClose,
}: {
  initial: PlannedSubkey;
  isNew: boolean;
  v6: boolean;
  keyExpiresAt: number | null | undefined;
  onSave: (draft: PlannedSubkey) => void;
  onRemove: () => void;
  onClose: () => void;
}) {
  const [draft, setDraft] = useState(initial);
  return (
    <SubPage
      title={isNew ? t("subkeys_add_title") : t("keygen_subkey_edit_aria")}
      onClose={onClose}
      actions={[
        {
          type: "primary",
          text: t("keygen_subkey_done"),
          onClick: () => onSave(draft),
          closeOnSuccess: true,
        },
        { type: "outline", text: t("common_cancel") },
      ]}
    >
      {(api) => (
        <div className="space-y-4">
          <div className="space-y-1.5">
            <BlockLabel>{t("subkeys_purpose_label")}</BlockLabel>
            <FitSegmented
              activation="manual"
              ariaLabel={t("subkeys_purpose_label")}
              value={draft.purpose}
              onValueChange={(purpose) =>
                setDraft({
                  ...draft,
                  purpose,
                  algorithm: algorithmChoices(v6, purpose)[0].value,
                })
              }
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
          <AlgorithmPicker
            choices={algorithmChoices(v6, draft.purpose)}
            value={draft.algorithm}
            onChange={(algorithm) => setDraft({ ...draft, algorithm })}
          />
          {keyExpiresAt === undefined ? (
            // The key's own date is picked on the next step, so there's
            // nothing to set a subkey's against yet.
            <div className="space-y-1.5">
              <BlockLabel>{t("subkeys_expires_label")}</BlockLabel>
              <p className="text-muted-foreground px-1 text-[11px]">
                {t("keygen_subkey_expiry_pending")}
              </p>
            </div>
          ) : (
            <SubkeyExpiryField
              value={
                draft.expiry === "key"
                  ? keyExpiresAt
                    ? new Date(keyExpiresAt)
                    : null
                  : draft.expiry
              }
              // The key's own end is "as long as the key", so it follows if
              // the key's expiry changes.
              onChange={(d) =>
                setDraft({
                  ...draft,
                  expiry:
                    d &&
                    keyExpiresAt &&
                    d.toDateString() === new Date(keyExpiresAt).toDateString()
                      ? "key"
                      : d,
                })
              }
              keyExpiresAt={keyExpiresAt}
            />
          )}
          {!isNew && (
            <button
              type="button"
              onClick={() => {
                onRemove();
                api.close();
              }}
              className="text-destructive hover:bg-destructive/10 focus-visible:ring-ring/50 flex w-full items-center justify-center gap-1.5 rounded-lg px-3 py-2 text-xs font-medium transition-colors focus-visible:ring-2 focus-visible:outline-none"
            >
              <Trash2Icon className="h-3.5 w-3.5" />
              {t("keygen_subkey_remove")}
            </button>
          )}
        </div>
      )}
    </SubPage>
  );
}
