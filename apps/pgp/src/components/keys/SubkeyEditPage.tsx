import { useEffect, useState } from "react";
import { LoaderIcon, TriangleAlertIcon } from "lucide-react";

import {
  BlockLabel,
  BlockStack,
  cn,
  Input,
  Segmented,
  SwitchRow,
} from "@amibeingpwned/ui";

import { SubPage } from "~/components/shared/SubPage";
import { useKeyring, useVault } from "~/hooks";
import { t } from "~/lib/i18n";
import { formatDate } from "~/lib/i18n/format";
import { markKeyChanged } from "~/lib/keys/share-reminder";
import { runSubkeyEdit, type SubkeyEdit } from "~/lib/keys/subkey-edit";
import type { KeyInfo, SubkeyDetail } from "~/lib/pgp/types";
import { parseKey, parseKeyDetails } from "~/lib/pgp/wasm";
import { replaceKeyMaterial } from "~/lib/storage/keyring";
import { toast } from "~/lib/toast";
import { formatAlgorithm } from "~/lib/utils/formatting";
import { SubkeyRow } from "./KeyPreviewBody";
import { isLiveEncryptionSubkey, replacementAlgorithm } from "./subkey-rules";
import {
  expiryToUnix,
  SubkeyExpiryField,
  tomorrow,
  type SubkeyExpiry,
} from "./SubkeyExpiryField";

export type SubkeyEditMode =
  | { kind: "add" }
  /** Add a subkey of the same family and retire this one as superseded. */
  | { kind: "replace"; fingerprint: string }
  | { kind: "expiry"; fingerprint: string }
  | { kind: "revoke"; fingerprint: string }
  /** The whole key's expiry, optionally moving its subkeys along. */
  | { kind: "key-expiry" };

type NewAlgorithm = Extract<SubkeyEdit, { op: "add" }>["algorithm"];
type RevokeReason = Extract<SubkeyEdit, { op: "revoke" }>["reason"];

const ALGORITHMS: readonly {
  value: NewAlgorithm;
  name: string;
  hint:
    | "subkeys_algo_hint_mlkem"
    | "subkeys_algo_hint_p384"
    | "subkeys_algo_hint_rsa";
}[] = [
  // i18n-ignore
  {
    value: "mlkem768",
    name: "ML-KEM-768 + X25519",
    hint: "subkeys_algo_hint_mlkem",
  },
  // i18n-ignore
  { value: "p384", name: "ECC P-384", hint: "subkeys_algo_hint_p384" },
  // i18n-ignore
  { value: "rsa4096", name: "RSA 4096", hint: "subkeys_algo_hint_rsa" },
];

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
  "key-expiry": {
    title: "subkeys_key_expiry_title",
    action: "subkeys_expiry_action",
    toast: "subkeys_key_expiry_toast",
  },
} as const satisfies Record<
  SubkeyEditMode["kind"],
  { title: string; action: string; toast: string }
>;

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
  const inAYear = tomorrow(now);
  inAYear.setFullYear(inAYear.getFullYear() + 1);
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
  const inTwoYears = tomorrow(now);
  inTwoYears.setFullYear(inTwoYears.getFullYear() + 2);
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
  const [expiry, setExpiry] = useState<SubkeyExpiry | undefined>();
  const [retireOnly, setRetireOnly] = useState(false);
  const [withSubkeys, setWithSubkeys] = useState(true);
  const [reason, setReason] = useState<RevokeReason>("superseded");
  const [password, setPassword] = useState("");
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
    mode.kind === "add" || mode.kind === "key-expiry"
      ? undefined
      : rows?.find((r) => r.fingerprint === mode.fingerprint);
  // Subkeys with their own date, which "Move subkeys too" would carry.
  const datedSubkeys =
    rows?.filter((r) => r.status !== "revoked" && r.expiresAt !== null) ?? [];
  const liveEncryption = rows?.filter(isLiveEncryptionSubkey) ?? [];
  // Adding beside a key's only encryption subkey offers to retire it; with
  // several, retiring goes through each row's own Replace.
  const onlyEncryption =
    mode.kind === "add" && liveEncryption.length === 1
      ? liveEncryption[0]
      : undefined;
  const lastEncryption =
    mode.kind === "revoke" &&
    liveEncryption.length === 1 &&
    liveEncryption[0].fingerprint === mode.fingerprint;

  const algorithm: NewAlgorithm =
    picked ??
    (mode.kind === "replace" && target
      ? replacementAlgorithm(target)
      : "mlkem768");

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

  const isPassword = blob?.protection.method === "password";
  const ready =
    !!blob &&
    !!info &&
    !!rows &&
    (mode.kind === "add" || mode.kind === "key-expiry" || !!target);

  const edit = (): SubkeyEdit => {
    switch (mode.kind) {
      case "add":
        return {
          op: "add",
          algorithm,
          expiresAt: expiryToUnix(expiryValue),
          ...(retireOnly && onlyEncryption
            ? { retire: onlyEncryption.fingerprint }
            : {}),
        };
      case "replace":
        return {
          op: "add",
          algorithm,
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
          ? (handle) => session.cacheKeyHandle(blob.keyId, handle)
          : undefined,
      },
    );
    setPassword("");
    markKeyChanged(blob.keyId);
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
          type: mode.kind === "revoke" ? "destructive" : "primary",
          text: t(COPY[mode.kind].action),
          busyText: t("shared_saving"),
          disabled:
            !ready || expiryUnchanged || (isPassword && password.length === 0),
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
            {target && (
              <div className="space-y-1.5">
                {mode.kind === "replace" && (
                  <BlockLabel>{t("subkeys_replacing_label")}</BlockLabel>
                )}
                <BlockStack>
                  <SubkeyRow row={target} />
                </BlockStack>
                {mode.kind === "replace" && (
                  <p className="text-muted-foreground px-1 text-[11px]">
                    {t("subkeys_retire_hint", {
                      algorithm: formatAlgorithm(target.algorithm),
                      id: target.fingerprint.slice(-4),
                    })}
                  </p>
                )}
              </div>
            )}

            {(mode.kind === "add" || mode.kind === "replace") && (
              <AlgorithmPicker value={algorithm} onChange={setPicked} />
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

            {mode.kind !== "revoke" && (
              <SubkeyExpiryField
                value={expiryValue}
                onChange={setExpiry}
                // The key's own date is the cap for a subkey, not for itself.
                keyExpiresAt={mode.kind === "key-expiry" ? null : keyExpiresAt}
                defaultOpen={mode.kind === "expiry"}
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

            {onlyEncryption && (
              <SwitchRow
                title={t("subkeys_retire_label")}
                description={t("subkeys_retire_hint", {
                  algorithm: formatAlgorithm(onlyEncryption.algorithm),
                  id: onlyEncryption.fingerprint.slice(-4),
                })}
                checked={retireOnly}
                onCheckedChange={setRetireOnly}
              />
            )}

            {mode.kind === "revoke" && (
              <>
                <div className="space-y-1.5">
                  <BlockLabel>{t("subkeys_reason_label")}</BlockLabel>
                  <Segmented
                    fill
                    activation="manual"
                    ariaLabel={t("subkeys_reason_label")}
                    value={reason}
                    onValueChange={setReason}
                    options={[
                      {
                        value: "superseded",
                        label: t("subkeys_reason_superseded"),
                      },
                      {
                        value: "compromised",
                        label: t("subkeys_reason_compromised"),
                      },
                      { value: "retired", label: t("subkeys_reason_retired") },
                    ]}
                  />
                  <p className="text-muted-foreground px-1 text-[11px]">
                    {t(REASON_HINT[reason])}
                  </p>
                </div>
                {lastEncryption && (
                  <div
                    className="bg-warn/10 flex gap-2.5 rounded-xl px-3.5 py-3"
                    role="note"
                  >
                    <TriangleAlertIcon className="text-warn mt-0.5 h-4 w-4 shrink-0" />
                    <div className="space-y-1">
                      <p className="text-warn text-xs font-medium">
                        {t("subkeys_last_encryption_title")}
                      </p>
                      <p className="text-muted-foreground text-[11px]">
                        {t("subkeys_last_encryption_body")}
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

/** Same look as the security preset picker: the selected row fills. */
function AlgorithmPicker({
  value,
  onChange,
}: {
  value: NewAlgorithm;
  onChange: (next: NewAlgorithm) => void;
}) {
  return (
    <div className="space-y-1.5">
      <BlockLabel>{t("subkeys_algorithm_label")}</BlockLabel>
      <BlockStack role="radiogroup" aria-label={t("subkeys_algorithm_label")}>
        {ALGORITHMS.map((a) => {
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
                {a.value === "mlkem768" && (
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
