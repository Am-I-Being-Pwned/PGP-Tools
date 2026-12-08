import { useEffect, useRef, useState } from "react";
import {
  BanIcon,
  CalendarIcon,
  CopyIcon,
  DownloadIcon,
  KeyRoundIcon,
  PlusIcon,
  RefreshCwIcon,
  SendIcon,
  ShieldPlusIcon,
  Trash2Icon,
} from "lucide-react";

import {
  Block,
  BlockStack,
  Button,
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
} from "@amibeingpwned/ui";

import {
  savePreference,
  useCopyToClipboard,
  useKeyring,
  usePreferences,
} from "~/hooks";
import { t } from "~/lib/i18n";
import { downloadPublicKey } from "~/lib/keys/export-bundle";
import { hasUnsharedChanges, markKeyShared } from "~/lib/keys/share-reminder";
import { MAX_PER_KEY_LIST } from "~/lib/storage/preferences";
import { ChangeProtectionPage } from "../ChangeProtectionPage";
import type { ComponentKeyRow } from "../key-facts";
import type { KeyBodyControls } from "../KeyPreviewBody";
import {
  isDeletable,
  isLiveEncryptionSubkey,
  isLiveSigningSubkey,
  wantsPostQuantumSubkey,
} from "../subkey-rules";
import {
  Identities,
  KeyActionRow,
  MenuTrigger,
  Notice,
  NoticeAction,
} from "./controls-ui";
import { KeyEditPage, type KeyEditMode } from "./KeyEditPage";

/** How long an edit's rows stay lit: outlasts the 2.4s pulse plus the
 *  edit page's slide-out. */
const HIGHLIGHT_MS = 3000;

/**
 * Your own key's edit controls, placed by `KeyPreviewBody`: a menu on
 * each subkey row, the post-quantum offer above them, "Add subkey" below,
 * "Change" on the key's expiry, and after any edit, the rows it changed
 * plus a reminder to send people the updated public key. The edit page
 * opens over the details page, from wherever that was opened.
 */
export function useOwnKeyControls({
  keyId,
  rows,
  armored,
  fileName,
}: {
  keyId: string;
  /** `null` turns every control off. */
  rows: readonly ComponentKeyRow[] | null;
  armored: string;
  /** Download name for the public key: whose key it is. */
  fileName: string;
}) {
  const [mode, setMode] = useState<KeyEditMode | null>(null);
  const [protectionOpen, setProtectionOpen] = useState(false);
  const blob = useKeyring().keys.find((k) => k.keyId === keyId);
  const { postQuantumOfferDismissed, unsharedKeyChanges } = usePreferences();
  const { copy } = useCopyToClipboard();

  const [highlight, setHighlight] = useState<ReadonlySet<string>>();
  const highlightTimer = useRef<ReturnType<typeof setTimeout>>(undefined);
  useEffect(() => () => clearTimeout(highlightTimer.current), []);
  const showChanged = (fingerprints: string[]) => {
    setHighlight(new Set(fingerprints));
    clearTimeout(highlightTimer.current);
    highlightTimer.current = setTimeout(
      () => setHighlight(undefined),
      HIGHLIGHT_MS,
    );
  };

  const primary = rows?.find((r) => r.isPrimary);
  // An expired or revoked primary takes every subkey with it: nothing to
  // manage until the key itself is usable again.
  const editable = primary?.status === "active";
  // ...but an expired key can be brought back, which is the point.
  const expiryEditable = editable || primary?.status === "expired";

  const keyExpiresAt = primary?.expiresAt ?? null;
  const menuTrigger = <MenuTrigger label={t("subkeys_actions_aria")} />;
  const deleteItem = (row: ComponentKeyRow) => (
    <DropdownMenuItem
      variant="destructive"
      onSelect={() => setMode({ kind: "delete", fingerprint: row.fingerprint })}
    >
      <Trash2Icon />
      {t("subkeys_menu_delete")}
    </DropdownMenuItem>
  );

  const rowAction = (row: ComponentKeyRow) => {
    if (row.isPrimary || row.status === "invalid") return null;
    // Deleting needs no signature, so an expired key can drop dead subkeys.
    const deletable = expiryEditable && isDeletable(row, keyExpiresAt);
    if (!editable || row.status === "revoked") {
      return deletable ? (
        <DropdownMenu>
          {menuTrigger}
          <DropdownMenuContent align="end">
            {deleteItem(row)}
          </DropdownMenuContent>
        </DropdownMenu>
      ) : null;
    }
    return (
      <DropdownMenu>
        {menuTrigger}
        <DropdownMenuContent align="end">
          <DropdownMenuItem
            onSelect={() =>
              setMode({ kind: "expiry", fingerprint: row.fingerprint })
            }
          >
            <CalendarIcon />
            {t("subkeys_menu_expiry")}
          </DropdownMenuItem>
          {(isLiveEncryptionSubkey(row) || isLiveSigningSubkey(row)) && (
            <DropdownMenuItem
              onSelect={() =>
                setMode({ kind: "replace", fingerprint: row.fingerprint })
              }
            >
              <RefreshCwIcon />
              {t("subkeys_menu_replace")}
            </DropdownMenuItem>
          )}
          <DropdownMenuSeparator />
          <DropdownMenuItem
            variant="destructive"
            onSelect={() =>
              setMode({ kind: "revoke", fingerprint: row.fingerprint })
            }
          >
            <BanIcon />
            {t("subkeys_menu_revoke")}
          </DropdownMenuItem>
          {deletable && deleteItem(row)}
        </DropdownMenuContent>
      </DropdownMenu>
    );
  };

  const offerPostQuantum =
    editable &&
    !!rows &&
    wantsPostQuantumSubkey(rows) &&
    !postQuantumOfferDismissed.includes(keyId);

  const header = offerPostQuantum ? (
    <Notice
      icon={<ShieldPlusIcon />}
      title={t("subkeys_pq_offer_title")}
      body={t("subkeys_pq_offer_body")}
      closeLabel={t("subkeys_pq_offer_dismiss")}
      onClose={() =>
        void savePreference({
          postQuantumOfferDismissed: [
            keyId,
            ...postQuantumOfferDismissed,
          ].slice(0, MAX_PER_KEY_LIST),
        })
      }
    >
      <NoticeAction primary onClick={() => setMode({ kind: "add" })}>
        <PlusIcon />
        {t("subkeys_pq_offer_action")}
      </NoticeAction>
    </Notice>
  ) : null;

  const footer = editable ? (
    <Block className="p-0">
      <button
        type="button"
        onClick={() => setMode({ kind: "add" })}
        className="text-muted-foreground hover:text-foreground flex h-10 w-full items-center justify-center gap-1.5 text-xs font-medium transition-colors"
      >
        <PlusIcon className="h-3.5 w-3.5" />
        {t("subkeys_add_row")}
      </button>
    </Block>
  ) : null;

  const expiryAction = expiryEditable ? (
    <button
      type="button"
      onClick={() => setMode({ kind: "key-expiry" })}
      className="bg-secondary text-muted-foreground hover:text-foreground focus-visible:ring-ring/50 rounded-md px-2 py-1 text-xs font-medium transition-colors focus-visible:ring-2 focus-visible:outline-none"
    >
      {t("subkeys_expires_change")}
    </button>
  ) : null;

  const expiryBannerAction = expiryEditable ? (
    <Button size="sm" onClick={() => setMode({ kind: "key-expiry" })}>
      <CalendarIcon />
      {t("subkeys_extend_key")}
    </Button>
  ) : null;

  const shareReminder =
    rows && hasUnsharedChanges(unsharedKeyChanges, keyId) ? (
      <Notice
        icon={<SendIcon />}
        title={t("subkeys_share_title")}
        body={t("subkeys_share_body")}
        closeLabel={t("subkeys_share_dismiss")}
        onClose={() => markKeyShared(keyId)}
      >
        <NoticeAction
          primary
          onClick={() =>
            void copy(armored, { label: t("common_public_key") }).then(
              (ok) => ok && markKeyShared(keyId),
            )
          }
        >
          <CopyIcon />
          {t("keys_copy_public_key")}
        </NoticeAction>
        <NoticeAction
          onClick={() => {
            downloadPublicKey(armored, fileName, "asc");
            markKeyShared(keyId);
          }}
        >
          <DownloadIcon />
          {t("common_download")}
        </NoticeAction>
      </Notice>
    ) : null;

  const identities =
    rows && primary?.status !== "revoked" ? (
      <Identities
        userIds={blob?.userIds ?? []}
        editable={editable}
        onEdit={setMode}
      />
    ) : null;

  // Whole-key actions. Protection is about this device's copy, so it's
  // offered whatever the key's state; revoking needs a live key.
  const keyActions = rows ? (
    <BlockStack>
      <KeyActionRow
        icon={<KeyRoundIcon />}
        title={t("keyedit_protection_row")}
        description={
          blob?.protection.method === "passkey"
            ? t("keyedit_protection_now_passkey")
            : t("keyedit_protection_now_password")
        }
        onClick={() => setProtectionOpen(true)}
      />
      {primary?.status !== "revoked" && (
        <KeyActionRow
          destructive
          icon={<BanIcon />}
          title={t("keyedit_revoke_key_row")}
          description={t("keyedit_revoke_key_row_hint")}
          onClick={() => setMode({ kind: "revoke-key" })}
        />
      )}
    </BlockStack>
  ) : null;

  const page = protectionOpen ? (
    <ChangeProtectionPage
      keyId={keyId}
      onClose={() => setProtectionOpen(false)}
    />
  ) : (
    mode && (
      <KeyEditPage
        keyId={keyId}
        mode={mode}
        onClose={() => setMode(null)}
        onDone={showChanged}
      />
    )
  );

  const controls: KeyBodyControls = {
    rowAction,
    subkeysHeader: header,
    subkeysFooter: footer,
    expiryAction,
    expiryBannerAction,
    highlight,
    identities,
  };
  return { controls, shareReminder, keyActions, page };
}
