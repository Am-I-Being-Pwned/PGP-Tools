import { useEffect, useState } from "react";

import { useKeyring } from "~/hooks";
import type { KeyInfo, SubkeyDetail } from "~/lib/pgp/types";
import { parseKey, parseKeyDetails } from "~/lib/pgp/wasm";
import { KeyEditContext, type KeyEditMode, type LoadedKey } from "./context";
import {
  AddUserIdPage,
  KeyExpiryPage,
  RevokeKeyPage,
  UserIdPage,
} from "./key-pages";
import {
  AddSubkeyPage,
  DeleteSubkeysPage,
  RevokeSubkeyPage,
  SubkeyExpiryPage,
} from "./subkey-pages";

export type { KeyEditMode } from "./context";

function page(mode: KeyEditMode) {
  switch (mode.kind) {
    case "add":
      return <AddSubkeyPage />;
    case "replace":
      return <AddSubkeyPage replacing={mode.fingerprint} />;
    case "expiry":
      return <SubkeyExpiryPage fingerprint={mode.fingerprint} />;
    case "revoke":
      return <RevokeSubkeyPage fingerprint={mode.fingerprint} />;
    case "delete":
      return <DeleteSubkeysPage fingerprint={mode.fingerprint} />;
    case "key-expiry":
      return <KeyExpiryPage />;
    case "add-uid":
      return <AddUserIdPage />;
    case "primary-uid":
      return <UserIdPage userId={mode.userId} />;
    case "revoke-uid":
      return <UserIdPage userId={mode.userId} revoke />;
    case "revoke-key":
      return <RevokeKeyPage />;
  }
}

/** Every edit to your own key. Each kind is its own page; they share the
 *  parsed key and, through `EditFrame`, the credential prompt and re-seal. */
export function KeyEditPage({
  keyId,
  mode: initialMode,
  onClose,
  onDone,
}: {
  keyId: string;
  mode: KeyEditMode;
  onClose: () => void;
  onDone?: (changed: string[]) => void;
}) {
  const blob = useKeyring().keys.find((k) => k.keyId === keyId);
  const armored = blob?.publicKeyArmored;
  const [mode, setMode] = useState(initialMode);
  const [switched, setSwitched] = useState(false);
  const [parsed, setParsed] = useState<{
    info: KeyInfo;
    allRows: SubkeyDetail[];
  } | null>(null);
  const [parseFailed, setParseFailed] = useState(false);
  const [now] = useState(() => Date.now());

  useEffect(() => {
    if (!armored) return;
    let cancelled = false;
    Promise.all([parseKey(armored), parseKeyDetails(armored)])
      .then(([info, details]) => {
        if (cancelled) return;
        setParsed({ info, allRows: details.keys });
        setParseFailed(false);
      })
      .catch(() => {
        if (!cancelled) setParseFailed(true);
      });
    return () => {
      cancelled = true;
    };
  }, [armored]);

  const key: LoadedKey | null =
    blob && parsed
      ? {
          blob,
          ...parsed,
          rows: parsed.allRows.filter((r) => !r.isPrimary),
          keyExpiresAt: parsed.info.expiresAt ?? null,
          now,
        }
      : null;

  return (
    <KeyEditContext
      value={{
        keyId,
        blob,
        key,
        parseFailed,
        close: onClose,
        onDone,
        switched,
        switchTo: (next) => {
          setSwitched(true);
          setMode(next);
        },
      }}
    >
      {page(mode)}
    </KeyEditContext>
  );
}
