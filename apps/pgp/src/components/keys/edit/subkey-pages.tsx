import { useState } from "react";

import { BlockLabel, BlockStack, SwitchRow } from "@amibeingpwned/ui";

import { usePreferences } from "~/hooks";
import { t } from "~/lib/i18n";
import { isV6Fingerprint } from "~/lib/keys/key-id";
import { hasUnsharedChanges } from "~/lib/keys/share-reminder";
import type { SubkeyDetail } from "~/lib/pgp/types";
import { formatAlgorithm } from "~/lib/utils/formatting";
import { SubkeyRow } from "../KeyPreviewBody";
import {
  algorithmChoices,
  isDeletable,
  isLiveOfPurpose,
  purposeOf,
  replacementAlgorithm,
  type NewAlgorithm,
  type SubkeyPurpose,
} from "../subkey-rules";
import {
  AlgorithmPicker,
  Callout,
  DeleteSubkeys,
  PurposePicker,
  RevokeReasonPicker,
  type RevokeReason,
} from "../SubkeyEditParts";
import {
  expiryToUnix,
  sameExpiry,
  SubkeyExpiryField,
  yearsFromNow,
  type SubkeyExpiry,
} from "../SubkeyExpiryField";
import { subkeyOf, useKeyEdit, type LoadedKey } from "./context";
import { EditFrame } from "./EditFrame";

const PURPOSE_COPY = {
  encrypt: {
    retire: "subkeys_retire_label",
    retireHint: "subkeys_retire_hint",
    lastTitle: "subkeys_last_encryption_title",
    lastBody: "subkeys_last_encryption_body",
  },
  sign: {
    retire: "subkeys_retire_sign_label",
    retireHint: "subkeys_retire_sign_hint",
    lastTitle: "subkeys_last_signing_title",
    lastBody: "subkeys_last_signing_body",
  },
} as const;

const liveOfPurpose = (key: LoadedKey, purpose: SubkeyPurpose) =>
  key.rows.filter((r) => isLiveOfPurpose(r, purpose));

function TargetRow({ row }: { row: SubkeyDetail }) {
  return (
    <BlockStack>
      <SubkeyRow row={row} />
    </BlockStack>
  );
}

/** Add a subkey, or with `replacing`, add one of the same purpose and
 *  family and retire that one as superseded. */
export function AddSubkeyPage({ replacing }: { replacing?: string }) {
  const { keyId } = useKeyEdit();
  const [addPurpose, setAddPurpose] = useState<SubkeyPurpose>("encrypt");
  // Unset until the user picks: the defaults depend on the parsed key.
  const [picked, setPicked] = useState<NewAlgorithm | undefined>();
  const [expiry, setExpiry] = useState<SubkeyExpiry | undefined>();
  const [retireOnly, setRetireOnly] = useState(false);

  const plan = (key: LoadedKey) => {
    const target = replacing ? subkeyOf(key, replacing) : undefined;
    const purpose = target ? (purposeOf(target) ?? "encrypt") : addPurpose;
    const choices = algorithmChoices(isV6Fingerprint(keyId), purpose);
    // Only ever what the page shows: a v6 key's P-384 signer is replaced
    // with the recommended choice, not an unlisted one.
    const algorithm =
      [picked, target && replacementAlgorithm(target)].find((a) =>
        choices.some((c) => c.value === a),
      ) ?? choices[0].value;
    const expiresAt =
      expiry !== undefined
        ? expiry
        : key.keyExpiresAt
          ? new Date(key.keyExpiresAt)
          : null;
    // Adding beside a key's only subkey of that purpose offers to retire
    // it; with several, retiring goes through each row's own Replace.
    const live = liveOfPurpose(key, purpose);
    const only = !target && live.length === 1 ? live[0] : undefined;
    return { target, purpose, choices, algorithm, expiresAt, only };
  };

  return (
    <EditFrame
      kind={replacing ? "replace" : "add"}
      fingerprint={replacing}
      edit={(key) => {
        const p = plan(key);
        const retire = p.target ?? (retireOnly ? p.only : undefined);
        return {
          op: "add",
          algorithm: p.algorithm,
          purpose: p.purpose,
          expiresAt: expiryToUnix(p.expiresAt),
          ...(retire ? { retire: retire.fingerprint } : {}),
        };
      }}
    >
      {(key) => {
        const p = plan(key);
        const copy = PURPOSE_COPY[p.purpose];
        return (
          <>
            {p.target ? (
              <div className="space-y-1.5">
                <BlockLabel>{t("subkeys_replacing_label")}</BlockLabel>
                <TargetRow row={p.target} />
                <p className="text-muted-foreground px-1 text-[11px]">
                  {p.purpose === "sign"
                    ? t("subkeys_replace_hint_sign")
                    : t("subkeys_replace_hint_encrypt")}
                </p>
              </div>
            ) : (
              <PurposePicker
                value={addPurpose}
                onChange={(next) => {
                  setAddPurpose(next);
                  setPicked(undefined);
                  setRetireOnly(false);
                }}
              />
            )}
            <AlgorithmPicker
              choices={p.choices}
              value={p.algorithm}
              onChange={setPicked}
            />
            <SubkeyExpiryField
              value={p.expiresAt}
              onChange={setExpiry}
              keyExpiresAt={key.keyExpiresAt}
            />
            {p.only && (
              <SwitchRow
                title={t(copy.retire)}
                description={t(copy.retireHint, {
                  algorithm: formatAlgorithm(p.only.algorithm),
                  id: p.only.fingerprint.slice(-4),
                })}
                checked={retireOnly}
                onCheckedChange={setRetireOnly}
              />
            )}
          </>
        );
      }}
    </EditFrame>
  );
}

/** Where "Change expiry" starts: the subkey's own date while it's still
 *  ahead, otherwise a year out (capped at the key's own expiry), since an
 *  expired subkey is opened to bring it back. */
function initialExpiry(row: SubkeyDetail, key: LoadedKey): SubkeyExpiry {
  if (row.expiresAt === null) return null;
  if (row.expiresAt > key.now) return new Date(row.expiresAt);
  const inAYear = yearsFromNow(1, key.now);
  return key.keyExpiresAt && key.keyExpiresAt < inAYear.getTime()
    ? new Date(key.keyExpiresAt)
    : inAYear;
}

export function SubkeyExpiryPage({ fingerprint }: { fingerprint: string }) {
  const [expiry, setExpiry] = useState<SubkeyExpiry | undefined>();
  const value = (key: LoadedKey) =>
    expiry !== undefined
      ? expiry
      : initialExpiry(subkeyOf(key, fingerprint), key);

  return (
    <EditFrame
      kind="expiry"
      fingerprint={fingerprint}
      blocked={(key) => {
        const target = subkeyOf(key, fingerprint);
        return (
          target.status === "active" && sameExpiry(value(key), target.expiresAt)
        );
      }}
      edit={(key) => ({
        op: "expiry",
        fingerprint,
        expiresAt: expiryToUnix(value(key)),
      })}
    >
      {(key) => (
        <>
          <TargetRow row={subkeyOf(key, fingerprint)} />
          <SubkeyExpiryField
            value={value(key)}
            onChange={setExpiry}
            keyExpiresAt={key.keyExpiresAt}
          />
        </>
      )}
    </EditFrame>
  );
}

export function RevokeSubkeyPage({ fingerprint }: { fingerprint: string }) {
  const { switchTo } = useKeyEdit();
  const [reason, setReason] = useState<RevokeReason>("superseded");

  return (
    <EditFrame
      kind="revoke"
      fingerprint={fingerprint}
      edit={() => ({ op: "revoke", fingerprint, reason })}
    >
      {(key, busy) => {
        const target = subkeyOf(key, fingerprint);
        const purpose = purposeOf(target) ?? "encrypt";
        const live = liveOfPurpose(key, purpose);
        // A primary that signs covers for a revoked last signing subkey.
        const primarySigns = key.allRows.some((r) => r.isPrimary && r.canSign);
        const last =
          !(purpose === "sign" && primarySigns) &&
          live.length === 1 &&
          live[0].fingerprint === fingerprint;
        const copy = PURPOSE_COPY[purpose];
        return (
          <>
            <TargetRow row={target} />
            <RevokeReasonPicker value={reason} onChange={setReason} />
            {last && (
              <Callout
                tone="warn"
                title={t(copy.lastTitle)}
                body={t(copy.lastBody)}
              >
                <button
                  type="button"
                  disabled={busy}
                  className="text-foreground text-xs font-medium underline underline-offset-2 disabled:opacity-50"
                  onClick={() => switchTo({ kind: "replace", fingerprint })}
                >
                  {t("subkeys_replace_instead")}
                </button>
              </Callout>
            )}
            <p className="text-muted-foreground px-1 text-[11px]">
              {t("subkeys_revoke_permanent")}
            </p>
          </>
        );
      }}
    </EditFrame>
  );
}

/** Delete revoked or expired subkeys: everything that can go, so one visit
 *  can clear the lot. `fingerprint` starts selected. */
export function DeleteSubkeysPage({ fingerprint }: { fingerprint: string }) {
  const { unsharedKeyChanges } = usePreferences();
  const [selected, setSelected] = useState<ReadonlySet<string>>(
    () => new Set([fingerprint]),
  );
  const toggle = (fpr: string, on: boolean) =>
    setSelected((prev) => {
      const next = new Set(prev);
      if (on) next.add(fpr);
      else next.delete(fpr);
      return next;
    });

  const deletable = (key: LoadedKey) =>
    key.rows.filter((r) => isDeletable(r, key.keyExpiresAt, key.now));
  const chosen = (key: LoadedKey) =>
    deletable(key).filter((r) => selected.has(r.fingerprint));
  // A revocation nobody has seen yet still has to reach people: deleting
  // the subkey first would drop it from the copy they'll get.
  const revocationUnshared = (key: LoadedKey) =>
    hasUnsharedChanges(unsharedKeyChanges, key.blob.keyId) &&
    chosen(key).some((r) => r.status === "revoked");

  return (
    <EditFrame
      kind="delete"
      fingerprint={fingerprint}
      blocked={(key) => revocationUnshared(key) || chosen(key).length === 0}
      edit={(key) => ({
        op: "delete",
        fingerprints: chosen(key).map((r) => r.fingerprint),
      })}
    >
      {(key) => (
        <DeleteSubkeys
          rows={deletable(key)}
          selected={selected}
          onToggle={toggle}
          revocationUnshared={revocationUnshared(key)}
        />
      )}
    </EditFrame>
  );
}
