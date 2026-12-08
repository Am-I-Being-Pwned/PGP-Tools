import { createContext, use } from "react";

import type { KeyInfo, SubkeyDetail } from "~/lib/pgp/types";
import type { ProtectedKeyBlob } from "~/lib/storage/keyring";

export type KeyEditMode =
  | { kind: "add" }
  /** Add a subkey of the same purpose and family, and retire this one as
   *  superseded. */
  | { kind: "replace"; fingerprint: string }
  | { kind: "expiry"; fingerprint: string }
  | { kind: "revoke"; fingerprint: string }
  /** Delete revoked or expired subkeys; this one starts selected. */
  | { kind: "delete"; fingerprint: string }
  /** The whole key's expiry, optionally moving its subkeys along. */
  | { kind: "key-expiry" }
  | { kind: "add-uid" }
  /** Make this user ID (exact text) the one apps show. */
  | { kind: "primary-uid"; userId: string }
  | { kind: "revoke-uid"; userId: string }
  | { kind: "revoke-key" };

/** The key being edited, parsed once for every page. */
export interface LoadedKey {
  blob: ProtectedKeyBlob;
  info: KeyInfo;
  /** Every component key, the primary included. */
  allRows: SubkeyDetail[];
  /** The subkeys only. */
  rows: SubkeyDetail[];
  keyExpiresAt: number | null;
  /** Captured once: pages are short-lived, and render must stay pure. */
  now: number;
}

interface KeyEdit {
  keyId: string;
  /** The stored entry, there from the start. */
  blob: ProtectedKeyBlob | undefined;
  /** Null while the key parses. */
  key: LoadedKey | null;
  close: () => void;
  /** After the edit is stored: the fingerprints it changed. */
  onDone?: (changed: string[]) => void;
  /** Swap this page for another, in place. */
  switchTo: (mode: KeyEditMode) => void;
  /** This page replaced another: appear without sliding in. */
  switched: boolean;
}

export const KeyEditContext = createContext<KeyEdit | null>(null);

export function useKeyEdit(): KeyEdit {
  const ctx = use(KeyEditContext);
  if (!ctx) throw new Error("useKeyEdit outside KeyEditPage");
  return ctx;
}

/** A subkey the page is about. Only called once the frame has found it. */
export function subkeyOf(key: LoadedKey, fingerprint: string): SubkeyDetail {
  const row = key.rows.find((r) => r.fingerprint === fingerprint);
  if (!row) throw new Error("No such subkey on this key");
  return row;
}
