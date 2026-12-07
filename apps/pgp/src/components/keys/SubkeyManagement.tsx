import { useEffect, useRef, useState } from "react";
import {
  BanIcon,
  CalendarIcon,
  EllipsisIcon,
  PlusIcon,
  RefreshCwIcon,
  SendIcon,
  ShieldPlusIcon,
} from "lucide-react";

import {
  Block,
  Button,
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@amibeingpwned/ui";

import { savePreference, useCopyToClipboard, usePreferences } from "~/hooks";
import { t } from "~/lib/i18n";
import { downloadPublicKey } from "~/lib/keys/export-bundle";
import { hasUnsharedChanges, markKeyShared } from "~/lib/keys/share-reminder";
import { MAX_DISMISSED_OFFERS } from "~/lib/storage/preferences";
import type { ComponentKeyRow } from "./key-facts";
import { isLiveEncryptionSubkey, wantsPostQuantumSubkey } from "./subkey-rules";
import { SubkeyEditPage, type SubkeyEditMode } from "./SubkeyEditPage";

/** How long an edit's rows stay lit: outlasts the 2.4s pulse plus the
 *  edit page's slide-out. */
const HIGHLIGHT_MS = 3000;

/**
 * Your own key's edit controls, as slots for `KeyPreviewBody`: a menu on
 * each subkey row, the post-quantum offer above them, "Add subkey" below,
 * "Change" on the key's expiry, and after any edit, the rows it changed
 * plus a reminder to send people the updated public key. The edit page
 * opens over the details page, from wherever that was opened.
 */
export function useSubkeyManagement({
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
  const [mode, setMode] = useState<SubkeyEditMode | null>(null);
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

  const rowAction = (row: ComponentKeyRow) =>
    !editable ||
    row.isPrimary ||
    row.status === "revoked" ||
    row.status === "invalid" ? null : (
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <button
            type="button"
            aria-label={t("subkeys_actions_aria")}
            className="text-muted-foreground hover:text-foreground hover:bg-accent data-[state=open]:bg-accent data-[state=open]:text-foreground focus-visible:ring-ring/50 -my-1.5 -mr-1.5 flex h-7 w-7 items-center justify-center rounded-md transition-colors focus-visible:ring-2 focus-visible:outline-none"
          >
            <EllipsisIcon className="h-4 w-4" />
          </button>
        </DropdownMenuTrigger>
        <DropdownMenuContent align="end">
          <DropdownMenuItem
            onSelect={() =>
              setMode({ kind: "expiry", fingerprint: row.fingerprint })
            }
          >
            <CalendarIcon />
            {t("subkeys_menu_expiry")}
          </DropdownMenuItem>
          {isLiveEncryptionSubkey(row) && (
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
        </DropdownMenuContent>
      </DropdownMenu>
    );

  const offerPostQuantum =
    editable &&
    !!rows &&
    wantsPostQuantumSubkey(rows) &&
    !postQuantumOfferDismissed.includes(keyId);

  const header = offerPostQuantum ? (
    <Block className="flex gap-3 px-3.5 py-3">
      <ShieldPlusIcon className="text-good mt-0.5 h-4 w-4 shrink-0" />
      <div className="min-w-0 flex-1">
        <p className="text-xs font-medium">{t("subkeys_pq_offer_title")}</p>
        <p className="text-muted-foreground mt-0.5 text-[11px]">
          {t("subkeys_pq_offer_body")}
        </p>
        <div className="mt-2.5 flex flex-wrap gap-1.5">
          <Button size="sm" onClick={() => setMode({ kind: "add" })}>
            {t("subkeys_pq_offer_action")}
          </Button>
          <Button
            size="sm"
            variant="ghost"
            onClick={() =>
              void savePreference({
                postQuantumOfferDismissed: [
                  keyId,
                  ...postQuantumOfferDismissed,
                ].slice(0, MAX_DISMISSED_OFFERS),
              })
            }
          >
            {t("subkeys_pq_offer_dismiss")}
          </Button>
        </div>
      </div>
    </Block>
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
      <Block
        className="bg-good/10 flex gap-3 px-3.5 py-3"
        role="status"
        aria-label={t("subkeys_share_title")}
      >
        <SendIcon className="text-good mt-0.5 h-4 w-4 shrink-0" />
        <div className="min-w-0 flex-1">
          <p className="text-xs font-medium">{t("subkeys_share_title")}</p>
          <p className="text-muted-foreground mt-0.5 text-[11px]">
            {t("subkeys_share_body")}
          </p>
          <div className="mt-2.5 flex flex-wrap gap-1.5">
            <Button
              size="sm"
              onClick={() =>
                void copy(armored, { label: t("common_public_key") }).then(
                  (ok) => ok && markKeyShared(keyId),
                )
              }
            >
              {t("keys_copy_public_key")}
            </Button>
            <Button
              size="sm"
              variant="outline"
              onClick={() => {
                downloadPublicKey(armored, fileName, "asc");
                markKeyShared(keyId);
              }}
            >
              {t("common_download")}
            </Button>
            <Button
              size="sm"
              variant="ghost"
              onClick={() => markKeyShared(keyId)}
            >
              {t("subkeys_share_dismiss")}
            </Button>
          </div>
        </div>
      </Block>
    ) : null;

  const page = mode && (
    <SubkeyEditPage
      keyId={keyId}
      mode={mode}
      onClose={() => setMode(null)}
      onDone={showChanged}
    />
  );

  return {
    rowAction,
    header,
    footer,
    page,
    expiryAction,
    expiryBannerAction,
    shareReminder,
    highlight,
  };
}
