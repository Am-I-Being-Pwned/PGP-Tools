import { useState } from "react";
import {
  BanIcon,
  CalendarIcon,
  EllipsisIcon,
  PlusIcon,
  RefreshCwIcon,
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

import { savePreference, usePreferences } from "~/hooks";
import { t } from "~/lib/i18n";
import { MAX_DISMISSED_OFFERS } from "~/lib/storage/preferences";
import type { ComponentKeyRow } from "./key-facts";
import { isLiveEncryptionSubkey, wantsPostQuantumSubkey } from "./subkey-rules";
import { SubkeyEditPage, type SubkeyEditMode } from "./SubkeyEditPage";

/**
 * Your own key's subkey controls, as slots for `KeyPreviewBody`: a menu on
 * each subkey row, the post-quantum offer above them, "Add subkey" below.
 * The edit page opens over the details page, from wherever that was opened.
 */
export function useSubkeyManagement(
  keyId: string,
  rows: readonly ComponentKeyRow[] | null,
) {
  const [mode, setMode] = useState<SubkeyEditMode | null>(null);
  const { postQuantumOfferDismissed } = usePreferences();

  const rowAction = (row: ComponentKeyRow) =>
    row.isPrimary ||
    row.status === "revoked" ||
    row.status === "invalid" ? null : (
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <button
            type="button"
            aria-label={t("subkeys_actions_aria")}
            className="text-muted-foreground hover:text-foreground -my-1 rounded px-1 transition-colors"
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
              onSelect={() => setMode({ kind: "add", retire: row.fingerprint })}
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

  const footer = (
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
  );

  const page = mode && (
    <SubkeyEditPage keyId={keyId} mode={mode} onClose={() => setMode(null)} />
  );

  return { rowAction, header, footer, page };
}
