import { FileIcon, FileSignatureIcon, PlusIcon } from "lucide-react";

import { Block, Button } from "@amibeingpwned/ui";

import { MarkedText } from "~/components/shared/MarkedText";
import { t } from "~/lib/i18n";
import { displayFileName } from "~/lib/utils/file-name";
import { formatFileSize } from "~/lib/utils/formatting";
import type { VerifyPair } from "./useVerifyPair";

export function FileRow({
  file,
  onRemove,
  signature = false,
}: {
  file: File;
  onRemove: () => void;
  signature?: boolean;
}) {
  const Icon = signature ? FileSignatureIcon : FileIcon;
  return (
    <div className="flex items-center gap-3 rounded-md px-1.5 py-1.5">
      <div className="bg-secondary text-muted-foreground flex h-8 w-8 shrink-0 items-center justify-center rounded-md">
        <Icon size={16} />
      </div>
      <div className="min-w-0 flex-1">
        <p className="truncate text-sm font-medium">
          <MarkedText text={displayFileName(file.name)} />
        </p>
        <p className="text-muted-foreground text-xs">
          {formatFileSize(file.size)}
        </p>
      </div>
      <Button
        variant="ghost"
        size="sm"
        className="text-muted-foreground"
        onClick={onRemove}
      >
        {t("common_remove")}
      </Button>
    </div>
  );
}

/** Verify's detached check: the signature, then the file it signs. Roles
 *  are the engine's (`useVerifyPair`), shown before anything runs. */
export function VerifyPairSlots({
  pair,
  onRemove,
  onBrowse,
}: {
  pair: VerifyPair;
  onRemove: (file: File) => void;
  onBrowse: () => void;
}) {
  return (
    <>
      <Block
        className="shrink-0 p-1.5"
        aria-label={t("workspace_verify_slot_signature")}
      >
        <p className="text-muted-foreground px-1.5 pt-0.5 text-xs">
          {t("workspace_verify_slot_signature")}
        </p>
        {pair.signature && (
          <FileRow
            file={pair.signature}
            signature
            onRemove={() => pair.signature && onRemove(pair.signature)}
          />
        )}
        {pair.problem && (
          <p role="alert" className="text-warn px-1.5 pb-1 text-xs">
            {pair.problem}
          </p>
        )}
      </Block>
      <Block
        className="shrink-0 p-1.5"
        aria-label={t("workspace_verify_slot_file")}
      >
        <p className="text-muted-foreground px-1.5 pt-0.5 text-xs">
          {t("workspace_verify_slot_file")}
        </p>
        {pair.data ? (
          <FileRow
            file={pair.data}
            onRemove={() => pair.data && onRemove(pair.data)}
          />
        ) : (
          <button
            type="button"
            onClick={onBrowse}
            className="text-muted-foreground hover:text-foreground hover:bg-accent flex w-full items-center gap-3 rounded-md px-1.5 py-1.5 text-left text-sm transition-colors"
          >
            <span className="bg-secondary flex h-8 w-8 shrink-0 items-center justify-center rounded-md">
              <PlusIcon size={16} />
            </span>
            {t("workspace_verify_add_file")}
          </button>
        )}
      </Block>
    </>
  );
}
