import { useState } from "react";
import { LockIcon, PencilIcon, PenLineIcon, PlusIcon } from "lucide-react";

import { Block, BlockLabel, BlockStack, Button } from "@amibeingpwned/ui";

import { FitSegmented } from "~/components/shared/FitSegmented";
import { t } from "~/lib/i18n";
import type { ComponentKeyRow } from "./key-facts";
import { SubkeyRow } from "./KeyPreviewBody";
import {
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
    expiresAt:
      p.expiry === "key"
        ? keyExpiresAt === undefined
          ? undefined
          : keyExpiresAt
        : p.expiry === null
          ? (keyExpiresAt ?? null)
          : p.expiry.getTime(),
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
}: {
  plan: readonly PlannedSubkey[];
  onChange: (plan: PlannedSubkey[]) => void;
  /** A post-quantum (v6) key: offers ML-DSA, not RSA. */
  v6: boolean;
  /** The key's own end: null never, undefined not known yet. */
  keyExpiresAt: number | null | undefined;
}) {
  const [open, setOpen] = useState<number | null>(null);
  const missing = missingPurpose(plan);
  const update = (id: number, next: Partial<PlannedSubkey>) =>
    onChange(plan.map((p) => (p.id === id ? { ...p, ...next } : p)));

  const add = () => {
    // Most often what's missing; else another encryption subkey.
    const purpose: SubkeyPurpose = missing ?? "encrypt";
    const next = plannedSubkey(purpose, algorithmChoices(v6, purpose)[0].value);
    onChange([...plan, next]);
    setOpen(next.id);
  };

  return (
    <div className="space-y-1.5">
      <BlockLabel>{t("keygen_subkeys_label")}</BlockLabel>
      <BlockStack>
        {plan.map((p) =>
          open === p.id ? (
            <Block key={p.id} className="space-y-3 px-3.5 py-3">
              <FitSegmented
                activation="manual"
                ariaLabel={t("subkeys_purpose_label")}
                value={p.purpose}
                onValueChange={(purpose) =>
                  update(p.id, {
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
              <AlgorithmPicker
                choices={algorithmChoices(v6, p.purpose)}
                value={p.algorithm}
                onChange={(algorithm) => update(p.id, { algorithm })}
              />
              <SubkeyExpiryField
                value={
                  p.expiry === "key"
                    ? keyExpiresAt
                      ? new Date(keyExpiresAt)
                      : null
                    : p.expiry
                }
                // The key's own end is "as long as the key", so it
                // follows if the key's expiry changes.
                onChange={(d) =>
                  update(p.id, {
                    expiry:
                      d &&
                      keyExpiresAt &&
                      d.toDateString() === new Date(keyExpiresAt).toDateString()
                        ? "key"
                        : d,
                  })
                }
                keyExpiresAt={keyExpiresAt ?? null}
              />
              <div className="flex gap-2">
                <Button
                  variant="outline"
                  size="sm"
                  className="text-destructive flex-1"
                  onClick={() => {
                    onChange(plan.filter((q) => q.id !== p.id));
                    setOpen(null);
                  }}
                >
                  {t("keygen_subkey_remove")}
                </Button>
                <Button
                  size="sm"
                  className="flex-1"
                  onClick={() => setOpen(null)}
                >
                  {t("keygen_subkey_done")}
                </Button>
              </div>
            </Block>
          ) : (
            <SubkeyRow
              key={p.id}
              row={previewRow(p, v6, keyExpiresAt)}
              action={
                <button
                  type="button"
                  aria-label={t("keygen_subkey_edit_aria")}
                  title={t("keygen_subkey_edit_aria")}
                  onClick={() => setOpen(p.id)}
                  className="text-muted-foreground hover:text-foreground hover:bg-accent focus-visible:ring-ring/50 -my-1 -mr-1.5 flex h-7 w-7 items-center justify-center rounded-md transition-colors focus-visible:ring-2 focus-visible:outline-none"
                >
                  <PencilIcon className="h-3.5 w-3.5" />
                </button>
              }
            />
          ),
        )}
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
    </div>
  );
}
