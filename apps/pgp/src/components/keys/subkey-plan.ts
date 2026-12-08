import type { PlannedSubkeyOption } from "~/lib/pgp/types";
import type { KeyAlgorithm } from "./KeyIdentityFields";
import type { NewAlgorithm, SubkeyPurpose } from "./subkey-rules";
import { expiryToUnix, type SubkeyExpiry } from "./SubkeyExpiryField";

/** A subkey a new key will be created with, as the user sees and edits it. */
export interface PlannedSubkey {
  /** Stable across edits, for React keys and "which one is open". */
  id: number;
  purpose: SubkeyPurpose;
  algorithm: NewAlgorithm;
  /** "key": as long as the key itself. */
  expiry: "key" | SubkeyExpiry;
}

/** The engine refuses more (`MAX_PLANNED_SUBKEYS`). */
export const MAX_PLANNED_SUBKEYS = 8;

let lastId = 0;
export function plannedSubkey(
  purpose: SubkeyPurpose,
  algorithm: NewAlgorithm,
): PlannedSubkey {
  lastId += 1;
  return { id: lastId, purpose, algorithm, expiry: "key" };
}

/**
 * What each key type is made of unless the user changes it. ECC: P-384
 * signs; ML-KEM-768 is what this app encrypts to, P-384 for senders
 * without post-quantum support (GnuPG, OpenPGP.js). Post-quantum (v6):
 * ML-DSA and ML-KEM. RSA: one of each.
 */
export function defaultPlan(algorithm: KeyAlgorithm): PlannedSubkey[] {
  switch (algorithm) {
    case "pqc":
      return [
        plannedSubkey("sign", "mldsa65"),
        plannedSubkey("encrypt", "mlkem768"),
      ];
    case "rsa":
      return [
        plannedSubkey("sign", "rsa4096"),
        plannedSubkey("encrypt", "rsa4096"),
      ];
    case "ecc":
      return [
        plannedSubkey("sign", "p384"),
        plannedSubkey("encrypt", "mlkem768"),
        plannedSubkey("encrypt", "p384"),
      ];
  }
}

/** The purpose a plan still lacks (it must sign and be encrypted to). */
export function missingPurpose(
  plan: readonly PlannedSubkey[],
): SubkeyPurpose | null {
  if (!plan.some((p) => p.purpose === "sign")) return "sign";
  if (!plan.some((p) => p.purpose === "encrypt")) return "encrypt";
  return null;
}

/** For the engine. A date that is the key's own end, or "never" (which a
 *  key's expiry caps anyway), both mean "as long as the key". */
export function planToOptions(
  plan: readonly PlannedSubkey[],
  now = Date.now(),
): PlannedSubkeyOption[] {
  return plan.map((p) => {
    const end = p.expiry === "key" ? null : expiryToUnix(p.expiry);
    const expiresIn =
      end === null ? undefined : Math.max(1, end - Math.floor(now / 1000));
    return {
      purpose: p.purpose,
      algorithm: p.algorithm,
      ...(expiresIn === undefined ? {} : { expiresIn }),
    };
  });
}
