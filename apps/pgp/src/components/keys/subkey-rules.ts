import type { SubkeyDetail } from "~/lib/pgp/types";
import type { SubkeyEdit } from "~/lib/pgp/wasm-secrets";

export type NewAlgorithm = Extract<SubkeyEdit, { op: "add" }>["algorithm"];

const DAY_MS = 86_400_000;
/** Within this, an active subkey's expiry is called out on its row. */
export const EXPIRING_SOON_DAYS = 30;

interface Row {
  isPrimary: boolean;
  status: SubkeyDetail["status"];
  canEncrypt: boolean;
  canSign?: boolean;
  algorithm: string;
  expiresAt?: number | null;
}

export type SubkeyPurpose = "encrypt" | "sign";

export function isLiveEncryptionSubkey(row: Row): boolean {
  return !row.isPrimary && row.status === "active" && row.canEncrypt;
}

export function isLiveSigningSubkey(row: Row): boolean {
  return !row.isPrimary && row.status === "active" && !!row.canSign;
}

/** What a subkey is for, as the add page offers it; `null` for one that
 *  does neither (authentication only), which isn't replaceable here. */
export function purposeOf(row: Row): SubkeyPurpose | null {
  return row.canEncrypt ? "encrypt" : row.canSign ? "sign" : null;
}

export function isLiveOfPurpose(row: Row, purpose: SubkeyPurpose): boolean {
  return purpose === "encrypt"
    ? isLiveEncryptionSubkey(row)
    : isLiveSigningSubkey(row);
}

export function isPostQuantum(row: Pick<SubkeyDetail, "algorithm">): boolean {
  return row.algorithm.startsWith("ML-KEM");
}

/**
 * Deletable: revoked, or past an expiry of its own that comes before the
 * key's (subkeys made with the key share its date and come back when it's
 * extended). Mirrors `delete_subkeys` in the engine, which decides.
 */
export function isDeletable(
  row: Row,
  keyExpiresAt: number | null,
  now = Date.now(),
): boolean {
  if (row.isPrimary) return false;
  if (row.status === "revoked") return true;
  return (
    row.status === "expired" &&
    !!row.expiresAt &&
    row.expiresAt <= now &&
    (keyExpiresAt === null || row.expiresAt < keyExpiresAt)
  );
}

/** Whole days left, when an active key expires within EXPIRING_SOON_DAYS. */
export function daysUntilExpiry(row: Row, now = Date.now()): number | null {
  if (row.status !== "active" || !row.expiresAt) return null;
  const days = Math.ceil((row.expiresAt - now) / DAY_MS);
  return days >= 0 && days <= EXPIRING_SOON_DAYS ? days : null;
}

/** Offer the post-quantum subkey: an editable v4 key that encrypts today
 *  but has no live ML-KEM subkey. */
export function wantsPostQuantumSubkey(rows: readonly Row[]): boolean {
  const live = rows.filter(isLiveEncryptionSubkey);
  return live.length > 0 && !live.some(isPostQuantum);
}

/** An ML-DSA (post-quantum) signer, which only a v6 key has. */
export function isPostQuantumSigner(
  row: Pick<SubkeyDetail, "algorithm">,
): boolean {
  return row.algorithm.startsWith("ML-DSA");
}

/** The new subkey's algorithm when replacing one: the same family, so a
 *  replacement never quietly drops support for apps that used the old one. */
export function replacementAlgorithm(
  row: Pick<SubkeyDetail, "algorithm">,
): NewAlgorithm {
  if (isPostQuantum(row)) return "mlkem768";
  if (isPostQuantumSigner(row)) return "mldsa65";
  if (row.algorithm.startsWith("RSA")) return "rsa4096";
  // EdDSA (v4) or Ed25519 (v6): only ever a signer.
  if (row.algorithm.startsWith("Ed")) return "ed25519";
  return "p384";
}

export interface AlgorithmChoice {
  value: NewAlgorithm;
  name: string;
  hint:
    | "subkeys_algo_hint_mlkem"
    | "subkeys_algo_hint_mlkem_v6"
    | "subkeys_algo_hint_mldsa"
    | "subkeys_algo_hint_classical_v6"
    | "subkeys_algo_hint_p384"
    | "subkeys_algo_hint_ed25519"
    | "subkeys_algo_hint_rsa";
}

/** A v4 key's choices per purpose, recommended first. Post-quantum signing
 *  (ML-DSA) needs a v6 key, so signing has no post-quantum choice here. */
const ALGORITHMS_V4: Record<SubkeyPurpose, readonly AlgorithmChoice[]> = {
  encrypt: [
    // i18n-ignore
    {
      value: "mlkem768",
      name: "ML-KEM-768 + X25519",
      hint: "subkeys_algo_hint_mlkem",
    },
    // i18n-ignore
    { value: "p384", name: "ECC P-384", hint: "subkeys_algo_hint_p384" },
    // i18n-ignore
    { value: "rsa4096", name: "RSA 4096", hint: "subkeys_algo_hint_rsa" },
  ],
  // P-384 first: what a new key signs with, so the default matches it.
  sign: [
    // i18n-ignore
    { value: "p384", name: "ECC P-384", hint: "subkeys_algo_hint_p384" },
    // i18n-ignore
    { value: "ed25519", name: "Ed25519", hint: "subkeys_algo_hint_ed25519" },
    // i18n-ignore
    { value: "rsa4096", name: "RSA 4096", hint: "subkeys_algo_hint_rsa" },
  ],
};

/** A v6 (post-quantum) key's: its subkeys are v6 too, which GnuPG can't
 *  read whatever the algorithm, so the hints don't promise it. */
const ALGORITHMS_V6: Record<SubkeyPurpose, readonly AlgorithmChoice[]> = {
  encrypt: [
    // i18n-ignore
    {
      value: "mlkem768",
      name: "ML-KEM-768 + X25519",
      hint: "subkeys_algo_hint_mlkem_v6",
    },
    // i18n-ignore
    {
      value: "p384",
      name: "ECC P-384",
      hint: "subkeys_algo_hint_classical_v6",
    },
  ],
  sign: [
    // i18n-ignore
    {
      value: "mldsa65",
      name: "ML-DSA-65 + Ed25519",
      hint: "subkeys_algo_hint_mldsa",
    },
    // i18n-ignore
    {
      value: "ed25519",
      name: "Ed25519",
      hint: "subkeys_algo_hint_classical_v6",
    },
  ],
};

/** What the add/replace page offers for this key version and purpose,
 *  recommended first. */
export function algorithmChoices(
  v6: boolean,
  purpose: SubkeyPurpose,
): readonly AlgorithmChoice[] {
  return (v6 ? ALGORITHMS_V6 : ALGORITHMS_V4)[purpose];
}
