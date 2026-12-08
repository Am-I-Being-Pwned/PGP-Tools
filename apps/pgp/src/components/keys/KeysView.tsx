import { useRef } from "react";
import { ImportIcon, PlusIcon } from "lucide-react";

import { BlockLabel, Button, cn } from "@amibeingpwned/ui";

import { useNavStack } from "~/components/shared/useNavStack";
import {
  useContacts,
  useCrxKeys,
  useFitLevel,
  useKeyring,
  useNavIntent,
  usePreferences,
} from "~/hooks";
import { t, tn } from "~/lib/i18n";
import { downloadPublicKeysBundle } from "~/lib/keys/export-bundle";
import { toast } from "~/lib/toast";
import { ContactsList } from "./ContactsList";
import { KeyCard } from "./KeyCard";
import { KeysContext } from "./keys-context";
import { LIST_STACK, selId, type KeysSubRoute } from "./keys-routes";
import { KeysSubPages } from "./KeysSubPages";
import { SelectionBar } from "./SelectionBar";
import { useImportHighlight } from "./useImportHighlight";
import { useKeyCardModels } from "./useKeyCardModels";
import { useKeySelection } from "./useKeySelection";

export function KeysView() {
  const keyring = useKeyring();
  const contactStore = useContacts();
  const crx = useCrxKeys();
  const { crxSigningEnabled } = usePreferences();
  const nav = useNavStack<KeysSubRoute>();
  const [justImported, highlightImported] = useImportHighlight();

  useNavIntent("keysRoute", (page) => nav.push({ page }));

  // CRX keys join the same list, gated on the feature being enabled.
  const shownCrxKeys = crxSigningEnabled ? crx.keys : [];
  const listRef = useRef<HTMLDivElement>(null);
  const headerRef = useRef<HTMLDivElement>(null);
  const headerFit = useFitLevel(headerRef, 2, [], { self: true });
  const selection = useKeySelection(listRef, {
    myKeys: keyring.keys,
    crxKeys: shownCrxKeys,
    contacts: contactStore.contacts,
  });
  const keyModels = useKeyCardModels(shownCrxKeys, nav.push);

  // A contacts-only selection has no private key to unlock: download the
  // public keys directly. Selected SSH keys are left out, and said so,
  // rather than handed to the PGP exporter.
  const bulkExport = () => {
    const skippedSsh =
      selection.selectedMyKeys.length - selection.exportableMyKeys.length;
    if (skippedSsh > 0) {
      toast.info(tn("keys_ssh_export_skipped", skippedSsh), {
        id: "ssh-export-skipped",
      });
    }
    if (
      selection.exportableMyKeys.length === 0 &&
      selection.selectedCrxKeys.length === 0
    ) {
      selection.afterExport(
        downloadPublicKeysBundle(selection.selectedContacts),
        false,
      );
      return;
    }
    nav.push({ page: "bulk-export" });
  };

  return (
    // Plain wrapper (no space-y) so mounting the sticky bar doesn't shift
    // the first spaced child; it is also the selection's range scope.
    <KeysContext value={{ nav, selection, justImported }}>
      <div ref={listRef}>
        <SelectionBar
          open={selection.selectionMode}
          count={selection.selected.size}
          allSelected={selection.allSelected}
          onToggleAll={selection.toggleSelectAll}
          onExport={bulkExport}
          onDelete={() => nav.push({ page: "bulk-delete" })}
          onExit={selection.exitSelection}
        />

        <div className="space-y-4">
          <div>
            {/* Long translations collapse the buttons to icons, Import
                first: the heading must stay on one line. */}
            <div ref={headerRef} className="mb-1.5 flex items-center gap-2">
              <BlockLabel as="h2" className="flex-1 whitespace-nowrap">
                {t("keys_my_keys_heading")}
              </BlockLabel>
              <Button
                variant="outline"
                size="sm"
                className={cn(
                  "h-7 text-xs",
                  headerFit >= 2 ? "w-7 px-0" : "px-2.5",
                )}
                aria-label={
                  headerFit >= 2 ? t("keys_generate_button") : undefined
                }
                title={headerFit >= 2 ? t("keys_generate_button") : undefined}
                onClick={() => nav.push({ page: "generate" })}
              >
                <PlusIcon className="h-3.5 w-3.5" />
                {headerFit < 2 && t("keys_generate_button")}
              </Button>
              <Button
                variant="outline"
                size="sm"
                className={cn(
                  "h-7 text-xs",
                  headerFit >= 1 ? "w-7 px-0" : "px-2.5",
                )}
                aria-label={
                  headerFit >= 1 ? t("keys_import_button") : undefined
                }
                title={headerFit >= 1 ? t("keys_import_button") : undefined}
                onClick={() => nav.push({ page: "import" })}
              >
                <ImportIcon className="h-3.5 w-3.5" />
                {headerFit < 1 && t("keys_import_button")}
              </Button>
            </div>
            {keyModels.length === 0 ? (
              <p className="text-muted-foreground px-1 text-sm">
                {t("keys_empty")}
              </p>
            ) : (
              <div className={LIST_STACK}>
                {keyModels.map((model) => {
                  const id = selId(model.kind, model.id);
                  return (
                    <div key={id} data-select-id={id}>
                      <KeyCard model={model} />
                    </div>
                  );
                })}
              </div>
            )}
          </div>

          <ContactsList />

          <KeysSubPages
            nav={nav}
            selection={selection}
            onImported={highlightImported}
          />
        </div>
      </div>
    </KeysContext>
  );
}
