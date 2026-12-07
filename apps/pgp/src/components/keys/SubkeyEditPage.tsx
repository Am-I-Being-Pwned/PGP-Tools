import { useEffect, useState } from "react";
import { CloudOffIcon, LoaderIcon, TriangleAlertIcon } from "lucide-react";

import {
  Block,
  BlockLabel,
  BlockStack,
  cn,
  Input,
  Segmented,
  SwitchRow,
} from "@amibeingpwned/ui";

import { SubPage } from "~/components/shared/SubPage";
import { useContacts, useKeyring, usePreferences, useVault } from "~/hooks";
import { t } from "~/lib/i18n";
import { formatDate } from "~/lib/i18n/format";
import { identityConflict } from "~/lib/identity/binding";
import { clashSentence } from "~/lib/identity/clash-copy";
import { isV6Fingerprint } from "~/lib/keys/key-id";
import { hasUnsharedChanges, markKeyChanged } from "~/lib/keys/share-reminder";
import { runSubkeyEdit, type SubkeyEdit } from "~/lib/keys/subkey-edit";
import type { KeyInfo, SubkeyDetail } from "~/lib/pgp/types";
import { parseKey, parseKeyDetails } from "~/lib/pgp/wasm";
import { replaceKeyMaterial } from "~/lib/storage/keyring";
import { toast } from "~/lib/toast";
import { formatAlgorithm } from "~/lib/utils/formatting";
import { parseUserId } from "~/lib/utils/key-naming";
import { FieldBlock } from "./KeyIdentityFields";
import { SubkeyRow } from "./KeyPreviewBody";
import {
  algorithmChoices,
  isDeletable,
  isLiveOfPurpose,
  purposeOf,
  replacementAlgorithm,
  type AlgorithmChoice,
  type NewAlgorithm,
  type SubkeyPurpose,
} from "./subkey-rules";
import {
  expiryToUnix,
  SubkeyExpiryField,
  yearsFromNow,
  type SubkeyExpiry,
} from "./SubkeyExpiryField";

export type SubkeyEditMode =
  | { kind: "add" }
  /** Add a subkey of the same purpose and family, and retire this one as
   *  superseded. */
  | { kind: "replace"; fingerprint: string }
  | { kind: "expiry"; fingerprint: string }
  | { kind: "revoke"; fingerprint: string }
  /** Delete revoked or expired subkeys; this one starts selected. */
  | { kind: "delete"; fingerprint: string }
  /** The whole key's expiry, optionally moving its subkeys along. */
  | { kind: "key-expiry" }
  /** A new name and email on the key. */
  | { kind: "add-uid" }
  /** Make this user ID (exact text) the one apps show. */
  | { kind: "primary-uid"; userId: string }
  | { kind: "revoke-uid"; userId: string }
  /** Revoke the whole key. */
  | { kind: "revoke-key" };

type RevokeReason = Extract<SubkeyEdit, { op: "revoke" }>["reason"];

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

const REASON_HINT = {
  superseded: "subkeys_reason_hint_soft",
  retired: "subkeys_reason_hint_soft",
  compromised: "subkeys_reason_hint_compromised",
} as const satisfies Record<RevokeReason, string>;

const COPY = {
  add: {
    title: "subkeys_add_title",
    action: "subkeys_add_action",
    toast: "subkeys_added_toast",
  },
  replace: {
    title: "subkeys_replace_title",
    action: "subkeys_replace_action",
    toast: "subkeys_replaced_toast",
  },
  expiry: {
    title: "subkeys_expiry_title",
    action: "subkeys_expiry_action",
    toast: "subkeys_expiry_toast",
  },
  revoke: {
    title: "subkeys_revoke_title",
    action: "subkeys_revoke_action",
    toast: "subkeys_revoked_toast",
  },
  delete: {
    title: "subkeys_delete_title",
    action: "subkeys_delete_action",
    toast: "subkeys_deleted_toast",
  },
  "add-uid": {
    title: "keyedit_add_uid_title",
    action: "keyedit_add_uid_action",
    toast: "keyedit_add_uid_toast",
  },
  "primary-uid": {
    title: "keyedit_primary_uid_title",
    action: "keyedit_primary_uid_action",
    toast: "keyedit_primary_uid_toast",
  },
  "revoke-uid": {
    title: "keyedit_revoke_uid_title",
    action: "keyedit_revoke_uid_action",
    toast: "keyedit_revoke_uid_toast",
  },
  "revoke-key": {
    title: "keyedit_revoke_key_title",
    action: "keyedit_revoke_key_action",
    toast: "keyedit_revoke_key_toast",
  },
  "key-expiry": {
    title: "subkeys_key_expiry_title",
    action: "subkeys_expiry_action",
    toast: "subkeys_key_expiry_toast",
  },
} as const satisfies Record<
  SubkeyEditMode["kind"],
  { title: string; action: string; toast: string }
>;

const DESTRUCTIVE: ReadonlySet<SubkeyEditMode["kind"]> = new Set([
  "revoke",
  "delete",
  "revoke-uid",
  "revoke-key",
]);
const SHOWS_EXPIRY: ReadonlySet<SubkeyEditMode["kind"]> = new Set([
  "add",
  "replace",
  "expiry",
  "key-expiry",
]);

const sameDay = (a: Date, b: Date) => a.toDateString() === b.toDateString();

/** Where "Change expiry" starts: the subkey's own date while it's still
 *  ahead, otherwise a year out (capped at the key's own expiry), since an
 *  expired subkey is opened to bring it back. */
function initialExpiry(
  row: SubkeyDetail,
  keyExpiresAt: number | null,
  now: number,
): SubkeyExpiry {
  if (row.expiresAt === null) return null;
  if (row.expiresAt > now) return new Date(row.expiresAt);
  const inAYear = yearsFromNow(1, now);
  return keyExpiresAt && keyExpiresAt < inAYear.getTime()
    ? new Date(keyExpiresAt)
    : inAYear;
}

/** Where "Change key expiry" starts: two years from today, the keygen
 *  default, unless the key already runs longer than that. */
function initialKeyExpiry(
  keyExpiresAt: number | null,
  now: number,
): SubkeyExpiry {
  if (keyExpiresAt === null) return null;
  const inTwoYears = yearsFromNow(2, now);
  return keyExpiresAt > inTwoYears.getTime()
    ? new Date(keyExpiresAt)
    : inTwoYears;
}

/** Rows that are new, or whose status or expiry differs, after an edit. */
function changedRows(
  before: readonly SubkeyDetail[],
  after: readonly SubkeyDetail[],
): string[] {
  const old = new Map(before.map((r) => [r.fingerprint, r]));
  return after
    .filter((r) => {
      const was = old.get(r.fingerprint);
      return was?.status !== r.status || was.expiresAt !== r.expiresAt;
    })
    .map((r) => r.fingerprint);
}

/** Add, replace, change expiry, revoke, or change the key's own expiry:
 *  one page, since all of them end in the same credential prompt and
 *  re-seal. */
export function SubkeyEditPage({
  keyId,
  mode: initialMode,
  onClose,
  onDone,
}: {
  keyId: string;
  mode: SubkeyEditMode;
  onClose: () => void;
  /** After the edit is stored: the fingerprints it changed. */
  onDone?: (changed: string[]) => void;
}) {
  const { keys } = useKeyring();
  const { contacts } = useContacts();
  const { session } = useVault();
  const blob = keys.find((k) => k.keyId === keyId);
  const armored = blob?.publicKeyArmored;

  const [mode, setMode] = useState(initialMode);
  const [info, setInfo] = useState<KeyInfo | null>(null);
  // Every component key, the primary included; `rows` are the subkeys.
  const [allRows, setAllRows] = useState<SubkeyDetail[] | null>(null);
  const rows = allRows?.filter((r) => !r.isPrimary) ?? null;
  // Unset until the user picks: the defaults depend on the parsed key.
  const [picked, setPicked] = useState<NewAlgorithm | undefined>();
  const [addPurpose, setAddPurpose] = useState<SubkeyPurpose>("encrypt");
  const [expiry, setExpiry] = useState<SubkeyExpiry | undefined>();
  const [retireOnly, setRetireOnly] = useState(false);
  const [withSubkeys, setWithSubkeys] = useState(true);
  const [reason, setReason] = useState<RevokeReason>("superseded");
  // Most often a new address under the same name: start from that name.
  const [uid, setUid] = useState(() => ({
    name: blob?.userIds[0] ? parseUserId(blob.userIds[0]).name : "",
    email: "",
    comment: "",
  }));
  const [uidPrimary, setUidPrimary] = useState(false);
  // Adding a contact's address to your own key is allowed (it may be a
  // shared inbox) but flagged: that contact would then show as clashing
  // with you. Address only: sharing a plain name is common.
  const newEmail = uid.email.trim();
  const clash =
    mode.kind === "add-uid" && blob && newEmail.includes("@")
      ? identityConflict(
          { keyId: blob.keyId, userIds: [`${uid.name.trim()} <${newEmail}>`] },
          contacts,
        )
      : null;
  const addressClash = clash?.kind === "address" ? clash : null;
  const [password, setPassword] = useState("");
  const [toDelete, setToDelete] = useState<ReadonlySet<string>>(
    () =>
      new Set(initialMode.kind === "delete" ? [initialMode.fingerprint] : []),
  );
  const { unsharedKeyChanges } = usePreferences();
  // Captured once: the page is short-lived, and render must stay pure.
  const [now] = useState(() => Date.now());

  useEffect(() => {
    if (!armored) return;
    let cancelled = false;
    void Promise.all([parseKey(armored), parseKeyDetails(armored)]).then(
      ([i, d]) => {
        if (cancelled) return;
        setInfo(i);
        setAllRows(d.keys);
      },
    );
    return () => {
      cancelled = true;
    };
  }, [armored]);

  const target =
    "fingerprint" in mode
      ? rows?.find((r) => r.fingerprint === mode.fingerprint)
      : undefined;
  // Subkeys with their own date, which "Move subkeys too" would carry.
  const datedSubkeys =
    rows?.filter((r) => r.status !== "revoked" && r.expiresAt !== null) ?? [];
  // Replace keeps the replaced subkey's purpose; revoke warns per purpose.
  const purpose: SubkeyPurpose =
    mode.kind === "add"
      ? addPurpose
      : ((target && purposeOf(target)) ?? "encrypt");
  const liveOfPurpose = rows?.filter((r) => isLiveOfPurpose(r, purpose)) ?? [];
  // Adding beside a key's only subkey of that purpose offers to retire it;
  // with several, retiring goes through each row's own Replace.
  const onlyOfPurpose =
    mode.kind === "add" && liveOfPurpose.length === 1
      ? liveOfPurpose[0]
      : undefined;
  // A primary that signs covers for a revoked last signing subkey.
  const primarySigns = !!allRows?.some((r) => r.isPrimary && r.canSign);
  const lastOfPurpose =
    mode.kind === "revoke" &&
    !(purpose === "sign" && primarySigns) &&
    liveOfPurpose.length === 1 &&
    liveOfPurpose[0].fingerprint === mode.fingerprint;
  const copy = PURPOSE_COPY[purpose];

  const choices = algorithmChoices(isV6Fingerprint(keyId), purpose);
  // Only ever what the page shows: a v6 key's P-384 signer is replaced
  // with the recommended choice, not an unlisted one.
  const algorithm: NewAlgorithm =
    [
      picked,
      mode.kind === "replace" && target
        ? replacementAlgorithm(target)
        : undefined,
    ].find((a) => choices.some((c) => c.value === a)) ?? choices[0].value;

  const keyExpiresAt = info?.expiresAt ?? null;
  const expiryValue: SubkeyExpiry =
    expiry !== undefined
      ? expiry
      : mode.kind === "expiry" && target
        ? initialExpiry(target, keyExpiresAt, now)
        : mode.kind === "key-expiry"
          ? initialKeyExpiry(keyExpiresAt, now)
          : keyExpiresAt
            ? new Date(keyExpiresAt)
            : null;
  // Saving the date it already has would only add a signature.
  const isSameExpiry = (current: number | null) =>
    expiryValue === null
      ? current === null
      : current !== null && sameDay(expiryValue, new Date(current));
  const expiryUnchanged =
    (mode.kind === "expiry" &&
      !!target &&
      target.status === "active" &&
      isSameExpiry(target.expiresAt)) ||
    (mode.kind === "key-expiry" &&
      !!info &&
      (info.expiresAt === null || info.expiresAt > now) &&
      isSameExpiry(info.expiresAt));

  // Everything that can go, so one visit can clear the lot.
  const deletable =
    rows?.filter((r) => isDeletable(r, keyExpiresAt, now)) ?? [];
  // A revocation nobody has seen yet still has to reach people: deleting
  // the subkey first would drop it from the copy they'll get.
  const revocationUnshared =
    mode.kind === "delete" &&
    hasUnsharedChanges(unsharedKeyChanges, keyId) &&
    deletable.some(
      (r) => toDelete.has(r.fingerprint) && r.status === "revoked",
    );
  const toggleDelete = (fingerprint: string, on: boolean) =>
    setToDelete((prev) => {
      const next = new Set(prev);
      if (on) next.add(fingerprint);
      else next.delete(fingerprint);
      return next;
    });

  const isPassword = blob?.protection.method === "password";
  const ready =
    !!blob && !!info && !!rows && (!("fingerprint" in mode) || !!target);

  const edit = (): SubkeyEdit => {
    switch (mode.kind) {
      case "add":
        return {
          op: "add",
          algorithm,
          purpose,
          expiresAt: expiryToUnix(expiryValue),
          ...(retireOnly && onlyOfPurpose
            ? { retire: onlyOfPurpose.fingerprint }
            : {}),
        };
      case "replace":
        return {
          op: "add",
          algorithm,
          purpose,
          expiresAt: expiryToUnix(expiryValue),
          retire: mode.fingerprint,
        };
      case "expiry":
        return {
          op: "expiry",
          fingerprint: mode.fingerprint,
          expiresAt: expiryToUnix(expiryValue),
        };
      case "revoke":
        return { op: "revoke", fingerprint: mode.fingerprint, reason };
      case "add-uid":
        return {
          op: "addUserId",
          name: uid.name.trim(),
          ...(uid.email.trim() ? { email: uid.email.trim() } : {}),
          ...(uid.comment.trim() ? { comment: uid.comment.trim() } : {}),
          primary: uidPrimary,
        };
      case "primary-uid":
        return { op: "primaryUserId", userId: mode.userId };
      case "revoke-uid":
        return { op: "revokeUserId", userId: mode.userId };
      case "revoke-key":
        return { op: "revokeKey", reason };
      case "delete":
        return {
          op: "delete",
          fingerprints: deletable
            .filter((r) => toDelete.has(r.fingerprint))
            .map((r) => r.fingerprint),
        };
      case "key-expiry":
        return {
          op: "keyExpiry",
          expiresAt: expiryToUnix(expiryValue),
          withSubkeys: withSubkeys && datedSubkeys.length > 0,
        };
    }
  };

  const submit = async () => {
    if (!blob) return;
    let updated = "";
    await runSubkeyEdit(
      blob,
      isPassword ? { method: "password", password } : { method: "passkey" },
      edit(),
      {
        persist: async (parts) => {
          updated = parts.publicKeyArmored;
          await replaceKeyMaterial(blob.keyId, blob.encryptedPrivateKey, parts);
        },
        adoptHandle: session.isUnlocked(blob.keyId)
          ? session.adoptAfterEdit(blob.keyId)
          : undefined,
      },
    );
    setPassword("");
    // Deleting changes nothing others need: a copy that still has those
    // subkeys is no less correct.
    if (mode.kind !== "delete") markKeyChanged(blob.keyId);
    // The details page now carries a lasting "send your update" reminder.
    toast.success(t(COPY[mode.kind].toast), { id: "subkey-edited" });
    if (onDone && allRows) {
      // Display only: a parse failure just means no highlight.
      const after = await parseKeyDetails(updated).catch(() => null);
      if (after) onDone(changedRows(allRows, after.keys));
    }
  };

  return (
    <SubPage
      title={t(COPY[mode.kind].title)}
      onClose={onClose}
      actions={[
        {
          type: DESTRUCTIVE.has(mode.kind) ? "destructive" : "primary",
          text: t(COPY[mode.kind].action),
          busyText: t("shared_saving"),
          disabled:
            !ready ||
            expiryUnchanged ||
            (mode.kind === "add-uid" && uid.name.trim().length === 0) ||
            (mode.kind === "delete" &&
              (revocationUnshared ||
                !deletable.some((r) => toDelete.has(r.fingerprint)))) ||
            (isPassword && password.length === 0),
          onClick: submit,
          closeOnSuccess: true,
        },
        { type: "outline", text: t("common_cancel") },
      ]}
    >
      {(api) =>
        !ready ? (
          <div className="flex flex-1 items-center justify-center py-10">
            <LoaderIcon className="text-muted-foreground h-5 w-5 animate-spin" />
          </div>
        ) : (
          <div className="space-y-4">
            {mode.kind === "delete" && (
              <DeleteSubkeys
                rows={deletable}
                selected={toDelete}
                onToggle={toggleDelete}
                revocationUnshared={revocationUnshared}
              />
            )}

            {target && mode.kind !== "delete" && (
              <div className="space-y-1.5">
                {mode.kind === "replace" && (
                  <BlockLabel>{t("subkeys_replacing_label")}</BlockLabel>
                )}
                <BlockStack>
                  <SubkeyRow row={target} />
                </BlockStack>
                {mode.kind === "replace" && (
                  <p className="text-muted-foreground px-1 text-[11px]">
                    {purpose === "sign"
                      ? t("subkeys_replace_hint_sign")
                      : t("subkeys_replace_hint_encrypt")}
                  </p>
                )}
              </div>
            )}

            {mode.kind === "add" && (
              <div className="space-y-1.5">
                <BlockLabel>{t("subkeys_purpose_label")}</BlockLabel>
                <Segmented
                  fill
                  activation="manual"
                  ariaLabel={t("subkeys_purpose_label")}
                  value={addPurpose}
                  onValueChange={(next) => {
                    setAddPurpose(next);
                    setPicked(undefined);
                    setRetireOnly(false);
                  }}
                  options={[
                    { value: "encrypt", label: t("subkeys_purpose_encrypt") },
                    { value: "sign", label: t("subkeys_purpose_sign") },
                  ]}
                />
              </div>
            )}

            {(mode.kind === "add" || mode.kind === "replace") && (
              <AlgorithmPicker
                choices={choices}
                value={algorithm}
                onChange={setPicked}
              />
            )}

            {mode.kind === "key-expiry" && (
              <p className="text-muted-foreground px-1 text-[11px]">
                {keyExpiresAt === null
                  ? t("subkeys_key_expiry_now_never")
                  : keyExpiresAt < now
                    ? t("subkeys_key_expiry_now_expired", {
                        date: formatDate(keyExpiresAt),
                      })
                    : t("subkeys_key_expiry_now", {
                        date: formatDate(keyExpiresAt),
                      })}
              </p>
            )}

            {mode.kind === "add-uid" && (
              <>
                <BlockStack>
                  <FieldBlock
                    label={t("keygen_name_label")}
                    type="text"
                    placeholder={t("keygen_name_placeholder")}
                    value={uid.name}
                    onChange={(e) => setUid({ ...uid, name: e.target.value })}
                  />
                  <FieldBlock
                    label={t("keygen_email_label")}
                    optional
                    type="email"
                    autoFocus
                    placeholder={t("keygen_email_placeholder")}
                    value={uid.email}
                    onChange={(e) => setUid({ ...uid, email: e.target.value })}
                  />
                  <FieldBlock
                    label={t("keygen_comment_label")}
                    optional
                    type="text"
                    placeholder={t("keygen_comment_placeholder")}
                    value={uid.comment}
                    onChange={(e) =>
                      setUid({ ...uid, comment: e.target.value })
                    }
                  />
                </BlockStack>
                <SwitchRow
                  title={t("keyedit_add_uid_primary")}
                  description={t("keyedit_add_uid_primary_hint")}
                  checked={uidPrimary}
                  onCheckedChange={setUidPrimary}
                />
                <p className="text-muted-foreground px-1 text-[11px]">
                  {t("keyedit_add_uid_hint")}
                </p>
                {addressClash && (
                  <div
                    className="flex gap-2.5 rounded-xl bg-amber-500/10 px-3.5 py-3"
                    role="note"
                  >
                    <TriangleAlertIcon className="mt-0.5 h-4 w-4 shrink-0 text-amber-500" />
                    <p className="text-muted-foreground text-[11px]">
                      {clashSentence(addressClash)}
                    </p>
                  </div>
                )}
              </>
            )}

            {(mode.kind === "primary-uid" || mode.kind === "revoke-uid") && (
              <>
                <BlockStack>
                  <Block className="px-3.5 py-2.5 text-xs font-medium break-all">
                    {mode.userId}
                  </Block>
                </BlockStack>
                <p className="text-muted-foreground px-1 text-[11px]">
                  {mode.kind === "primary-uid"
                    ? t("keyedit_primary_uid_hint")
                    : t("keyedit_revoke_uid_hint")}
                </p>
              </>
            )}

            {mode.kind === "revoke-key" && (
              <>
                <RevokeReasonPicker value={reason} onChange={setReason} />
                <div
                  className="bg-secondary/60 flex gap-2.5 rounded-xl px-3.5 py-3"
                  role="note"
                >
                  <CloudOffIcon className="text-muted-foreground mt-0.5 h-4 w-4 shrink-0" />
                  <div className="space-y-1">
                    <p className="text-xs font-medium">
                      {t("keyedit_revoke_key_local_title")}
                    </p>
                    <p className="text-muted-foreground text-[11px]">
                      {t("keyedit_revoke_key_local_body")}
                    </p>
                  </div>
                </div>
                <div
                  className="bg-destructive/10 flex gap-2.5 rounded-xl px-3.5 py-3"
                  role="note"
                >
                  <TriangleAlertIcon className="text-destructive mt-0.5 h-4 w-4 shrink-0" />
                  <div className="space-y-1">
                    <p className="text-destructive text-xs font-medium">
                      {t("keyedit_revoke_key_warning_title")}
                    </p>
                    <p className="text-muted-foreground text-[11px]">
                      {t("keyedit_revoke_key_warning_body")}
                    </p>
                  </div>
                </div>
              </>
            )}

            {SHOWS_EXPIRY.has(mode.kind) && (
              <SubkeyExpiryField
                value={expiryValue}
                onChange={setExpiry}
                // The key's own date is the cap for a subkey, not for itself.
                keyExpiresAt={mode.kind === "key-expiry" ? null : keyExpiresAt}
              />
            )}

            {mode.kind === "key-expiry" && datedSubkeys.length > 0 && (
              <SwitchRow
                title={t("subkeys_key_expiry_with_subkeys")}
                description={t("subkeys_key_expiry_with_subkeys_hint")}
                checked={withSubkeys}
                onCheckedChange={setWithSubkeys}
              />
            )}

            {onlyOfPurpose && (
              <SwitchRow
                title={t(copy.retire)}
                description={t(copy.retireHint, {
                  algorithm: formatAlgorithm(onlyOfPurpose.algorithm),
                  id: onlyOfPurpose.fingerprint.slice(-4),
                })}
                checked={retireOnly}
                onCheckedChange={setRetireOnly}
              />
            )}

            {mode.kind === "revoke" && (
              <>
                <RevokeReasonPicker value={reason} onChange={setReason} />
                {lastOfPurpose && (
                  <div
                    className="bg-warn/10 flex gap-2.5 rounded-xl px-3.5 py-3"
                    role="note"
                  >
                    <TriangleAlertIcon className="text-warn mt-0.5 h-4 w-4 shrink-0" />
                    <div className="space-y-1">
                      <p className="text-warn text-xs font-medium">
                        {t(copy.lastTitle)}
                      </p>
                      <p className="text-muted-foreground text-[11px]">
                        {t(copy.lastBody)}
                      </p>
                      <button
                        type="button"
                        className="text-foreground text-xs font-medium underline underline-offset-2"
                        onClick={() => {
                          setPicked(undefined);
                          setExpiry(undefined);
                          setMode({
                            kind: "replace",
                            fingerprint: mode.fingerprint,
                          });
                        }}
                      >
                        {t("subkeys_replace_instead")}
                      </button>
                    </div>
                  </div>
                )}
                <p className="text-muted-foreground px-1 text-[11px]">
                  {t("subkeys_revoke_permanent")}
                </p>
              </>
            )}

            {isPassword ? (
              <div className="space-y-1.5">
                <BlockLabel>{t("subkeys_password_label")}</BlockLabel>
                <Input
                  type="password"
                  autoComplete="current-password"
                  placeholder={t("keygen_key_password_placeholder")}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key !== "Enter") return;
                    e.preventDefault();
                    api.runAction(0);
                  }}
                />
              </div>
            ) : (
              <p className="text-muted-foreground px-1 text-[11px]">
                {t("subkeys_passkey_hint")}
              </p>
            )}
          </div>
        )
      }
    </SubPage>
  );
}

function RevokeReasonPicker({
  value,
  onChange,
}: {
  value: RevokeReason;
  onChange: (next: RevokeReason) => void;
}) {
  return (
    <div className="space-y-1.5">
      <BlockLabel>{t("subkeys_reason_label")}</BlockLabel>
      <Segmented
        fill
        activation="manual"
        ariaLabel={t("subkeys_reason_label")}
        value={value}
        onValueChange={onChange}
        options={[
          { value: "superseded", label: t("subkeys_reason_superseded") },
          { value: "compromised", label: t("subkeys_reason_compromised") },
          { value: "retired", label: t("subkeys_reason_retired") },
        ]}
      />
      <p className="text-muted-foreground px-1 text-[11px]">
        {t(REASON_HINT[value])}
      </p>
    </div>
  );
}

/** Same look as the security preset picker: the selected row fills. */
function AlgorithmPicker({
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
function DeleteSubkeys({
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
      <div
        className="bg-destructive/10 flex gap-2.5 rounded-xl px-3.5 py-3"
        role="note"
      >
        <TriangleAlertIcon className="text-destructive mt-0.5 h-4 w-4 shrink-0" />
        <div className="space-y-1">
          <p className="text-destructive text-xs font-medium">
            {t("subkeys_delete_warning_title")}
          </p>
          <p className="text-muted-foreground text-[11px]">
            {t("subkeys_delete_warning_body")}
          </p>
        </div>
      </div>
      {revocationUnshared && (
        <p className="text-warn px-1 text-[11px]" role="status">
          {t("subkeys_delete_share_first")}
        </p>
      )}
    </>
  );
}
