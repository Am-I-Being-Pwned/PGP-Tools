import {
  BanIcon,
  CalendarIcon,
  ChevronRightIcon,
  CopyIcon,
  DownloadIcon,
  EllipsisIcon,
  KeyRoundIcon,
  PlusIcon,
  RefreshCwIcon,
  SendIcon,
  ShieldPlusIcon,
  StarIcon,
  Trash2Icon,
  XIcon,
} from "lucide-react";

import {
  Block,
  BlockStack,
  Button,
  cn,
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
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
import type { ComponentKeyRow } from "../key-facts";
import {
  isDeletable,
  isLiveEncryptionSubkey,
  isLiveSigningSubkey,
  wantsPostQuantumSubkey,
} from "../subkey-rules";
import { useOwnKey } from "./context";

/*
 * Your own key's controls, placed through its details page. Each reads
 * `OwnKeyContext` and renders nothing outside it, so the shared key body
 * places them unconditionally and the import preview stays read-only.
 */

/** A subkey row's menu: expiry, replace, revoke, delete. */
export function SubkeyMenu({ row }: { row: ComponentKeyRow }) {
  const own = useOwnKey();
  if (!own || row.isPrimary || row.status === "invalid") return null;
  const { editable, expiryEditable, edit } = own;
  // Deleting needs no signature, so an expired key can drop dead subkeys.
  const deletable =
    expiryEditable && isDeletable(row, own.primary?.expiresAt ?? null);
  const live = editable && row.status !== "revoked";
  if (!live && !deletable) return null;
  const fingerprint = row.fingerprint;
  return (
    <DropdownMenu>
      <MenuTrigger label={t("subkeys_actions_aria")} />
      <DropdownMenuContent align="end">
        {live && (
          <>
            <DropdownMenuItem
              onSelect={() => edit({ kind: "expiry", fingerprint })}
            >
              <CalendarIcon />
              {t("subkeys_menu_expiry")}
            </DropdownMenuItem>
            {(isLiveEncryptionSubkey(row) || isLiveSigningSubkey(row)) && (
              <DropdownMenuItem
                onSelect={() => edit({ kind: "replace", fingerprint })}
              >
                <RefreshCwIcon />
                {t("subkeys_menu_replace")}
              </DropdownMenuItem>
            )}
            <DropdownMenuSeparator />
            <DropdownMenuItem
              variant="destructive"
              onSelect={() => edit({ kind: "revoke", fingerprint })}
            >
              <BanIcon />
              {t("subkeys_menu_revoke")}
            </DropdownMenuItem>
          </>
        )}
        {deletable && (
          <DropdownMenuItem
            variant="destructive"
            onSelect={() => edit({ kind: "delete", fingerprint })}
          >
            <Trash2Icon />
            {t("subkeys_menu_delete")}
          </DropdownMenuItem>
        )}
      </DropdownMenuContent>
    </DropdownMenu>
  );
}

/** Above the subkeys: offer a post-quantum one to a key without. */
export function PostQuantumOffer() {
  const own = useOwnKey();
  const { postQuantumOfferDismissed } = usePreferences();
  if (
    !own?.editable ||
    !wantsPostQuantumSubkey(own.rows) ||
    postQuantumOfferDismissed.includes(own.keyId)
  )
    return null;
  return (
    <Notice
      icon={<ShieldPlusIcon />}
      title={t("subkeys_pq_offer_title")}
      body={t("subkeys_pq_offer_body")}
      closeLabel={t("subkeys_pq_offer_dismiss")}
      onClose={() =>
        void savePreference({
          postQuantumOfferDismissed: [
            own.keyId,
            ...postQuantumOfferDismissed,
          ].slice(0, MAX_PER_KEY_LIST),
        })
      }
    >
      <NoticeAction primary onClick={() => own.edit({ kind: "add" })}>
        <PlusIcon />
        {t("subkeys_pq_offer_action")}
      </NoticeAction>
    </Notice>
  );
}

/** Below the subkeys. */
export function AddSubkeyRow() {
  const own = useOwnKey();
  if (!own?.editable) return null;
  return (
    <Block className="p-0">
      <button
        type="button"
        onClick={() => own.edit({ kind: "add" })}
        className="text-muted-foreground hover:text-foreground flex h-10 w-full items-center justify-center gap-1.5 text-xs font-medium transition-colors"
      >
        <PlusIcon className="h-3.5 w-3.5" />
        {t("subkeys_add_row")}
      </button>
    </Block>
  );
}

/** "Change" on the Expires row. */
export function ChangeExpiryButton() {
  const own = useOwnKey();
  if (!own?.expiryEditable) return null;
  return (
    <span className="float-right -my-1 ml-2">
      <button
        type="button"
        onClick={() => own.edit({ kind: "key-expiry" })}
        className="bg-secondary text-muted-foreground hover:text-foreground focus-visible:ring-ring/50 rounded-md px-2 py-1 text-xs font-medium transition-colors focus-visible:ring-2 focus-visible:outline-none"
      >
        {t("subkeys_expires_change")}
      </button>
    </span>
  );
}

/** "Extend key" under an expired or expiring-soon banner. */
export function ExtendKeyButton() {
  const own = useOwnKey();
  if (!own?.expiryEditable) return null;
  return (
    <Button size="sm" onClick={() => own.edit({ kind: "key-expiry" })}>
      <CalendarIcon />
      {t("subkeys_extend_key")}
    </Button>
  );
}

/** After an edit, until the public key is copied or downloaded. */
export function ShareReminder() {
  const own = useOwnKey();
  const { unsharedKeyChanges } = usePreferences();
  const { copy } = useCopyToClipboard();
  if (!own || !hasUnsharedChanges(unsharedKeyChanges, own.keyId)) return null;
  const { keyId, armored, fileName } = own;
  return (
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
  );
}

/** Whole-key actions. Protection is about this device's copy, so it's
 *  offered whatever the key's state; revoking needs a live key. */
export function OwnKeyActions() {
  const own = useOwnKey();
  const protection = useKeyring().keys.find((k) => k.keyId === own?.keyId)
    ?.protection.method;
  if (!own) return null;
  return (
    <BlockStack>
      <KeyActionRow
        icon={<KeyRoundIcon />}
        title={t("keyedit_protection_row")}
        description={
          protection === "passkey"
            ? t("keyedit_protection_now_passkey")
            : t("keyedit_protection_now_password")
        }
        onClick={own.changeProtection}
      />
      {own.primary?.status !== "revoked" && (
        <KeyActionRow
          destructive
          icon={<BanIcon />}
          title={t("keyedit_revoke_key_row")}
          description={t("keyedit_revoke_key_row_hint")}
          onClick={() => own.edit({ kind: "revoke-key" })}
        />
      )}
    </BlockStack>
  );
}

/** Names and addresses, primary first as the engine lists them. */
export function OwnIdentities() {
  const own = useOwnKey();
  const userIds =
    useKeyring().keys.find((k) => k.keyId === own?.keyId)?.userIds ?? [];
  if (!own?.listsIdentities) return null;
  const { editable, edit: onEdit } = own;
  return (
    <div>
      <p className="text-muted-foreground mb-1.5 px-1 text-xs font-medium">
        {t("keyedit_identities_label")}
      </p>
      <BlockStack>
        {userIds.map((uid, i) => (
          <Block key={uid} className="flex items-center gap-2 px-3.5 py-2.5">
            <span className="min-w-0 flex-1 truncate text-xs">{uid}</span>
            {i === 0 && userIds.length > 1 && (
              <span className="bg-good/12 text-good rounded px-1.5 py-px text-[10px] font-medium">
                {t("keyedit_primary_badge")}
              </span>
            )}
            {editable && userIds.length > 1 && (
              <DropdownMenu>
                <MenuTrigger
                  label={t("keyedit_uid_actions_aria", { name: uid })}
                />
                <DropdownMenuContent align="end">
                  {i > 0 && (
                    <DropdownMenuItem
                      onSelect={() =>
                        onEdit({ kind: "primary-uid", userId: uid })
                      }
                    >
                      <StarIcon />
                      {t("keyedit_menu_primary")}
                    </DropdownMenuItem>
                  )}
                  <DropdownMenuItem
                    variant="destructive"
                    onSelect={() => onEdit({ kind: "revoke-uid", userId: uid })}
                  >
                    <BanIcon />
                    {t("keyedit_menu_revoke_uid")}
                  </DropdownMenuItem>
                </DropdownMenuContent>
              </DropdownMenu>
            )}
          </Block>
        ))}
        {editable && (
          <Block className="p-0">
            <button
              type="button"
              onClick={() => onEdit({ kind: "add-uid" })}
              className="text-muted-foreground hover:text-foreground flex h-10 w-full items-center justify-center gap-1.5 text-xs font-medium transition-colors"
            >
              <PlusIcon className="h-3.5 w-3.5" />
              {t("keyedit_add_uid_row")}
            </button>
          </Block>
        )}
      </BlockStack>
    </div>
  );
}

/** The "…" button that opens a row's menu. */
function MenuTrigger({ label }: { label: string }) {
  return (
    <DropdownMenuTrigger asChild>
      <button
        type="button"
        aria-label={label}
        className="text-muted-foreground hover:text-foreground hover:bg-accent data-[state=open]:bg-accent data-[state=open]:text-foreground focus-visible:ring-ring/50 -my-1.5 -mr-1.5 flex h-7 w-7 items-center justify-center rounded-md transition-colors focus-visible:ring-2 focus-visible:outline-none"
      >
        <EllipsisIcon className="h-4 w-4" />
      </button>
    </DropdownMenuTrigger>
  );
}

function KeyActionRow({
  icon,
  title,
  description,
  destructive,
  onClick,
}: {
  icon: React.ReactNode;
  title: string;
  description: string;
  destructive?: boolean;
  onClick: () => void;
}) {
  return (
    <Block className="p-0">
      <button
        type="button"
        onClick={onClick}
        className="hover:bg-accent focus-visible:ring-ring/50 flex w-full items-center gap-3 px-3.5 py-2.5 text-left transition-colors focus-visible:ring-2 focus-visible:outline-none focus-visible:ring-inset"
      >
        <span
          className={cn(
            "flex size-7 shrink-0 items-center justify-center rounded-full [&>svg]:size-3.5",
            destructive
              ? "bg-destructive/12 text-destructive"
              : "bg-secondary text-muted-foreground",
          )}
        >
          {icon}
        </span>
        <span className="min-w-0 flex-1">
          <span
            className={cn(
              "block text-xs font-medium",
              destructive && "text-destructive",
            )}
          >
            {title}
          </span>
          <span className="text-muted-foreground block text-[11px]">
            {description}
          </span>
        </span>
        <ChevronRightIcon className="text-muted-foreground size-3.5 shrink-0" />
      </button>
    </Block>
  );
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
