import { useEffect, useState } from "react";
import { TriangleAlertIcon } from "lucide-react";

import {
  Block,
  BlockLabel,
  BlockStack,
  cn,
  Input,
  Segmented,
} from "@amibeingpwned/ui";

import { SubPage } from "~/components/shared/SubPage";
import { useCopyToClipboard, useKeyring, useVault } from "~/hooks";
import { t } from "~/lib/i18n";
import { runSubkeyEdit, type SubkeyEdit } from "~/lib/keys/subkey-edit";
import type { KeyInfo, SubkeyDetail } from "~/lib/pgp/types";
import { parseKey, parseKeyDetails } from "~/lib/pgp/wasm";
import { replaceKeyMaterial } from "~/lib/storage/keyring";
import { toast } from "~/lib/toast";
import { formatAlgorithm } from "~/lib/utils/formatting";
import { fingerprintLines } from "./fingerprint-lines";
import { isLiveEncryptionSubkey } from "./subkey-rules";
import {
  expiryToUnix,
  SubkeyExpiryField,
  type SubkeyExpiry,
} from "./SubkeyExpiryField";

export type SubkeyEditMode =
  | { kind: "add"; retire?: string }
  | { kind: "expiry"; fingerprint: string }
  | { kind: "revoke"; fingerprint: string };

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

/** Add, change expiry, or revoke: one page, since all three end in the
 *  same credential prompt and re-seal. */
export function SubkeyEditPage({
  keyId,
  mode: initialMode,
  onClose,
}: {
  keyId: string;
  mode: SubkeyEditMode;
  onClose: () => void;
}) {
  const { keys } = useKeyring();
  const { session } = useVault();
  const { copy } = useCopyToClipboard();
  const blob = keys.find((k) => k.keyId === keyId);
  const armored = blob?.publicKeyArmored;

  const [mode, setMode] = useState(initialMode);
  const [info, setInfo] = useState<KeyInfo | null>(null);
  const [rows, setRows] = useState<SubkeyDetail[] | null>(null);
  const [algorithm, setAlgorithm] = useState<NewAlgorithm>("mlkem768");
  const [expiry, setExpiry] = useState<SubkeyExpiry | undefined>();
  const [retire, setRetire] = useState(
    initialMode.kind === "add" ? initialMode.retire : undefined,
  );
  const [reason, setReason] = useState<RevokeReason>("superseded");
  const [password, setPassword] = useState("");

  useEffect(() => {
    if (!armored) return;
    let cancelled = false;
    void Promise.all([parseKey(armored), parseKeyDetails(armored)]).then(
      ([i, d]) => {
        if (cancelled) return;
        setInfo(i);
        setRows(d.keys.filter((r) => !r.isPrimary));
      },
    );
    return () => {
      cancelled = true;
    };
  }, [armored]);

  const target =
    mode.kind === "add"
      ? undefined
      : rows?.find((r) => r.fingerprint === mode.fingerprint);
  const liveEncryption = rows?.filter(isLiveEncryptionSubkey) ?? [];
  // A key with one encryption subkey offers to retire it; with several,
  // retiring goes through each row's own Replace.
  const retireCandidate =
    mode.kind === "add"
      ? (liveEncryption.find((r) => r.fingerprint === retire) ??
        (liveEncryption.length === 1 ? liveEncryption[0] : undefined))
      : undefined;
  const lastEncryption =
    mode.kind === "revoke" &&
    liveEncryption.length === 1 &&
    liveEncryption[0].fingerprint === mode.fingerprint;

  const keyExpiresAt = info?.expiresAt ?? null;
  const expiryValue: SubkeyExpiry =
    expiry !== undefined
      ? expiry
      : mode.kind === "expiry" && target
        ? target.expiresAt
          ? new Date(target.expiresAt)
          : null
        : keyExpiresAt
          ? new Date(keyExpiresAt)
          : null;

  const isPassword = blob?.protection.method === "password";
  const ready = !!blob && !!info && !!rows && (mode.kind === "add" || !!target);

  const edit = (): SubkeyEdit => {
    switch (mode.kind) {
      case "add":
        return {
          op: "add",
          algorithm,
          expiresAt: expiryToUnix(expiryValue),
          ...(retire && retireCandidate ? { retire } : {}),
        };
      case "expiry":
        return {
          op: "expiry",
          fingerprint: mode.fingerprint,
          expiresAt: expiryToUnix(expiryValue),
        };
      case "revoke":
        return { op: "revoke", fingerprint: mode.fingerprint, reason };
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
    toast.success(
      mode.kind === "add"
        ? t("subkeys_added_toast")
        : mode.kind === "expiry"
          ? t("subkeys_expiry_toast")
          : t("subkeys_revoked_toast"),
      {
        id: "subkey-edited",
        description: t("subkeys_share_update"),
        action: {
          label: t("keys_copy_public_key"),
          onClick: () => void copy(updated, { label: t("common_public_key") }),
        },
      },
    );
  };

  const title =
    mode.kind === "add"
      ? t("subkeys_add_title")
      : mode.kind === "expiry"
        ? t("subkeys_expiry_title")
        : t("subkeys_revoke_title");
  const actionText =
    mode.kind === "add"
      ? t("subkeys_add_action")
      : mode.kind === "expiry"
        ? t("subkeys_expiry_action")
        : t("subkeys_revoke_action");

  return (
    <SubPage
      title={title}
      onClose={onClose}
      actions={[
        {
          type: mode.kind === "revoke" ? "destructive" : "primary",
          text: actionText,
          busyText: t("shared_saving"),
          disabled: !ready || (isPassword && !password),
          onClick: submit,
          closeOnSuccess: true,
        },
        { type: "outline", text: t("common_cancel") },
      ]}
    >
      {(api) => (
        <div className="space-y-4">
          {target && <SubkeySummary row={target} />}

          {mode.kind === "add" && (
            <div className="space-y-1.5">
              <BlockLabel>{t("subkeys_algorithm_label")}</BlockLabel>
              <BlockStack
                role="radiogroup"
                aria-label={t("subkeys_algorithm_label")}
              >
                {ALGORITHMS.map((a) => (
                  <Block key={a.value} className="p-0">
                    <label className="flex cursor-pointer items-start gap-3 px-3.5 py-2.5">
                      <input
                        type="radio"
                        name="subkey-algorithm"
                        className="accent-good mt-0.5"
                        checked={algorithm === a.value}
                        onChange={() => setAlgorithm(a.value)}
                      />
                      <span className="min-w-0 flex-1">
                        <span className="flex items-center gap-1.5 text-xs font-medium">
                          {a.name}
                          {a.value === "mlkem768" && (
                            <span className="text-good bg-good/10 rounded px-1.5 py-px text-[10px] font-medium">
                              {t("subkeys_recommended")}
                            </span>
                          )}
                        </span>
                        <span className="text-muted-foreground mt-0.5 block text-[11px]">
                          {t(a.hint)}
                        </span>
                      </span>
                    </label>
                  </Block>
                ))}
              </BlockStack>
            </div>
          )}

          {(mode.kind === "add" || mode.kind === "expiry") && info && (
            <SubkeyExpiryField
              value={expiryValue}
              onChange={setExpiry}
              keyExpiresAt={keyExpiresAt}
            />
          )}

          {retireCandidate && (
            <BlockStack>
              <Block className="p-0">
                <label className="flex cursor-pointer items-center gap-3 px-3.5 py-2.5">
                  <span className="min-w-0 flex-1">
                    <span className="block text-xs font-medium">
                      {t("subkeys_retire_label")}
                    </span>
                    <span className="text-muted-foreground mt-0.5 block text-[11px]">
                      {t("subkeys_retire_hint", {
                        algorithm: formatAlgorithm(retireCandidate.algorithm),
                        id: retireCandidate.fingerprint.slice(-4),
                      })}
                    </span>
                  </span>
                  <input
                    type="checkbox"
                    className="accent-good h-4 w-4"
                    checked={retire === retireCandidate.fingerprint}
                    onChange={(e) =>
                      setRetire(
                        e.target.checked
                          ? retireCandidate.fingerprint
                          : undefined,
                      )
                    }
                  />
                </label>
              </Block>
            </BlockStack>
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
                        setRetire(mode.fingerprint);
                        setMode({ kind: "add", retire: mode.fingerprint });
                      }}
                    >
                      {t("subkeys_replace_instead")}
                    </button>
                  </div>
                </div>
              )}
              <p className="bg-card text-muted-foreground rounded-xl px-3.5 py-3 text-[11px]">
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
      )}
    </SubPage>
  );
}

function SubkeySummary({ row }: { row: SubkeyDetail }) {
  return (
    <div className={cn("bg-card rounded-xl px-3.5 py-3")}>
      <p className="text-muted-foreground font-mono text-[10px] leading-relaxed">
        {fingerprintLines(row.fingerprint).map((line) => (
          <span key={line} className="block">
            {line}
          </span>
        ))}
      </p>
      <p className="text-muted-foreground mt-0.5 text-[11px]">
        {formatAlgorithm(row.algorithm)}
      </p>
    </div>
  );
}
