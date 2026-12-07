import { useEffect, useRef, useState } from "react";
import {
  BanIcon,
  CalendarIcon,
  CopyIcon,
  DownloadIcon,
  EllipsisIcon,
  PlusIcon,
  RefreshCwIcon,
  SendIcon,
  ShieldPlusIcon,
  XIcon,
} from "lucide-react";

import {
  Block,
  Button,
  cn,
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
import {
  isLiveEncryptionSubkey,
  isLiveSigningSubkey,
  wantsPostQuantumSubkey,
} from "./subkey-rules";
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
        </DropdownMenuContent>
      </DropdownMenu>
    );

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
          ].slice(0, MAX_DISMISSED_OFFERS),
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

/**
 * A dismissible note in the key's stack: icon, title, one line of body,
 * small actions, and an X. Quiet on purpose: it sits among the key's
 * facts, so it reads as one of them, not as an alert.
 */
function Notice({
  icon,
  title,
  body,
  closeLabel,
  onClose,
  children,
}: {
  icon: React.ReactNode;
  title: string;
  body: string;
  /** What closing means here ("Not now", "Already shared"). */
  closeLabel: string;
  onClose: () => void;
  children?: React.ReactNode;
}) {
  return (
    <Block role="status" aria-label={title} className="py-3 pr-2 pl-3.5">
      <div className="flex items-start gap-3">
        <span className="bg-good/12 text-good flex size-7 shrink-0 items-center justify-center rounded-full [&>svg]:size-3.5">
          {icon}
        </span>
        <div className="min-w-0 flex-1">
          <p className="text-xs font-medium">{title}</p>
          <p className="text-muted-foreground mt-0.5 text-[11px] leading-relaxed">
            {body}
          </p>
        </div>
        <button
          type="button"
          onClick={onClose}
          title={closeLabel}
          aria-label={closeLabel}
          className="text-muted-foreground hover:text-foreground hover:bg-accent focus-visible:ring-ring/50 -mt-1 flex size-6 shrink-0 items-center justify-center rounded-md transition-colors focus-visible:ring-2 focus-visible:outline-none"
        >
          <XIcon className="size-3.5" />
        </button>
      </div>
      {/* Own full-width row: beside the X, or indented, they wrap in the panel. */}
      {children && (
        <div className="mt-2.5 flex flex-wrap gap-1.5 pr-1.5">{children}</div>
      )}
    </Block>
  );
}

function NoticeAction({
  primary,
  onClick,
  children,
}: {
  primary?: boolean;
  onClick: () => void;
  children: React.ReactNode;
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      className={cn(
        "focus-visible:ring-ring/50 inline-flex h-7 items-center gap-1.5 rounded-md px-2.5 text-xs font-medium transition-colors focus-visible:ring-2 focus-visible:outline-none [&>svg]:size-3.5",
        primary
          ? "bg-good/15 text-good hover:bg-good/25"
          : "bg-secondary text-muted-foreground hover:text-foreground",
      )}
    >
      {children}
    </button>
  );
}
