import type { SubkeyDetail } from "~/lib/pgp/types";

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

/** The new subkey's algorithm when replacing one: the same family, so a
 *  replacement never quietly drops support for apps that used the old one. */
export function replacementAlgorithm(
  row: Pick<SubkeyDetail, "algorithm">,
): "mlkem768" | "p384" | "rsa4096" | "ed25519" {
  if (isPostQuantum(row)) return "mlkem768";
  if (row.algorithm.startsWith("RSA")) return "rsa4096";
  // EdDSA (v4) or Ed25519 (v6): only ever a signer.
  if (row.algorithm.startsWith("Ed")) return "ed25519";
  return "p384";
}
