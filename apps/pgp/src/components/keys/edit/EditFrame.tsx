import { useState } from "react";
import { LoaderIcon } from "lucide-react";

import { BlockLabel, Input } from "@amibeingpwned/ui";

import { SubPage } from "~/components/shared/SubPage";
import { useVault } from "~/hooks";
import { t } from "~/lib/i18n";
import { markKeyChanged } from "~/lib/keys/share-reminder";
import { runSubkeyEdit, type SubkeyEdit } from "~/lib/keys/subkey-edit";
import type { SubkeyDetail } from "~/lib/pgp/types";
import { parseKeyDetails } from "~/lib/pgp/wasm";
import { replaceKeyMaterial } from "~/lib/storage/keyring";
import { toast } from "~/lib/toast";
import { useKeyEdit, type KeyEditMode, type LoadedKey } from "./context";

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
  KeyEditMode["kind"],
  { title: string; action: string; toast: string }
>;

const DESTRUCTIVE: ReadonlySet<KeyEditMode["kind"]> = new Set([
  "revoke",
  "delete",
  "revoke-uid",
  "revoke-key",
]);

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

/**
 * What every edit page shares: the slide-over, the credential prompt, and
 * the one engine call that edits and re-seals the key. A page supplies its
 * body and the edit; both see the parsed key, so neither handles loading.
 */
export function EditFrame({
  kind,
  fingerprint,
  blocked,
  edit,
  children,
}: {
  kind: KeyEditMode["kind"];
  /** The subkey the edit is about: the page waits until it's found. */
  fingerprint?: string;
  /** True while the edit can't be made as set up. */
  blocked?: (key: LoadedKey) => boolean;
  edit: (key: LoadedKey) => SubkeyEdit;
  /** `busy` while the edit is being made: nothing may switch pages then. */
  children: (key: LoadedKey, busy: boolean) => React.ReactNode;
}) {
  const { key, parseFailed, close, onDone, switched } = useKeyEdit();
  const { session } = useVault();
  const [password, setPassword] = useState("");
  const copy = COPY[kind];

  const loaded =
    key &&
    (fingerprint === undefined ||
      key.rows.some((r) => r.fingerprint === fingerprint))
      ? key
      : null;
  const isPassword = key?.blob.protection.method === "password";

  const submit = async () => {
    if (!loaded) return;
    const { blob } = loaded;
    let updated = "";
    await runSubkeyEdit(
      blob,
      isPassword ? { method: "password", password } : { method: "passkey" },
      edit(loaded),
      {
        persist: async (parts) => {
          updated = parts.publicKeyArmored;
          await replaceKeyMaterial(blob.keyId, blob.encryptedPrivateKey, parts);
        },
        reopen: session.isUnlocked(blob.keyId)
          ? session.adoptAfterEdit(blob.keyId)
          : undefined,
      },
    );
    setPassword("");
    // Deleting changes nothing others need; any other edit flags a
    // "send your update" reminder.
    if (kind !== "delete") markKeyChanged(blob.keyId);
    toast.success(t(copy.toast), { id: "subkey-edited" });
    if (onDone) {
      // Display only: a parse failure just means no highlight.
      const after = await parseKeyDetails(updated).catch(() => null);
      if (after) onDone(changedRows(loaded.allRows, after.keys));
    }
  };

  return (
    <SubPage
      title={t(copy.title)}
      onClose={close}
      alreadyOpen={switched}
      actions={[
        {
          type: DESTRUCTIVE.has(kind) ? "destructive" : "primary",
          text: t(copy.action),
          busyText: t("shared_saving"),
          disabled:
            !loaded ||
            !!blocked?.(loaded) ||
            (isPassword && password.length === 0),
          onClick: submit,
          closeOnSuccess: true,
        },
        { type: "outline", text: t("common_cancel") },
      ]}
    >
      {(api) =>
        !loaded ? (
          parseFailed ? (
            <p className="text-destructive px-1 text-xs">
              {t("keys_parse_failed")}
            </p>
          ) : (
            <div className="flex flex-1 items-center justify-center py-10">
              <LoaderIcon className="text-muted-foreground h-5 w-5 animate-spin" />
            </div>
          )
        ) : (
          <div className="space-y-4">
            {children(loaded, api.busy)}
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
