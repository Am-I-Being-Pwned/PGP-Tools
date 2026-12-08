import { useEffect, useRef, useState } from "react";

import { ChangeProtectionPage } from "../ChangeProtectionPage";
import type { ComponentKeyRow } from "../key-facts";
import { OwnKeyContext, type KeyEditMode, type OwnKey } from "./context";
import { KeyEditPage } from "./KeyEditPage";

/** How long an edit's rows stay lit: outlasts the 2.4s pulse plus the
 *  edit page's slide-out. */
const HIGHLIGHT_MS = 3000;

/**
 * Makes your own key editable from inside its details page: every control
 * (see `own-key-controls`) reads this, and the edit page it opens slides
 * over the details page from here.
 */
export function OwnKeyProvider({
  keyId,
  rows,
  armored,
  fileName,
  children,
}: {
  keyId: string;
  /** `null` turns every control off. */
  rows: readonly ComponentKeyRow[] | null;
  armored: string;
  fileName: string;
  children: React.ReactNode;
}) {
  const [mode, setMode] = useState<KeyEditMode | null>(null);
  const [protectionOpen, setProtectionOpen] = useState(false);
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
  const editable = primary?.status === "active";
  const own: OwnKey | null = rows
    ? {
        keyId,
        armored,
        fileName,
        rows,
        primary,
        editable,
        expiryEditable: editable || primary?.status === "expired",
        listsIdentities: primary?.status !== "revoked",
        highlight,
        edit: setMode,
        changeProtection: () => setProtectionOpen(true),
      }
    : null;

  return (
    <OwnKeyContext value={own}>
      {children}
      {protectionOpen ? (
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
      )}
    </OwnKeyContext>
  );
}
