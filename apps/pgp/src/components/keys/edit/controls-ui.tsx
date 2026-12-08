import {
  BanIcon,
  ChevronRightIcon,
  EllipsisIcon,
  PlusIcon,
  StarIcon,
  XIcon,
} from "lucide-react";

import {
  Block,
  BlockStack,
  cn,
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "@amibeingpwned/ui";

import { t } from "~/lib/i18n";
import type { KeyEditMode } from "./context";

/** Names and addresses, primary first as the engine lists them. */
export function Identities({
  userIds,
  editable,
  onEdit,
}: {
  userIds: readonly string[];
  editable: boolean;
  onEdit: (mode: KeyEditMode) => void;
}) {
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
export function MenuTrigger({ label }: { label: string }) {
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

export function KeyActionRow({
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
export function Notice({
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

export function NoticeAction({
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
