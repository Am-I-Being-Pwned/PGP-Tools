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

/**
 * What a planned subkey's expiry comes to once the key's own end is known
 * (ms; null never, undefined not picked yet). A subkey can't outlive its
 * key, so a date on or past the key's last day, or "never" on a key that
 * expires, is "as long as the key". Applied on read, so shortening the
 * key's expiry after picking a subkey date never leaves a stale date.
 */
export function effectiveExpiry(
  p: PlannedSubkey,
  keyEnd: number | null | undefined,
): PlannedSubkey["expiry"] {
  if (p.expiry === "key" || keyEnd === undefined) return p.expiry;
  if (keyEnd === null) return p.expiry;
  if (p.expiry === null) return "key";
  const day = (d: Date) =>
    new Date(d.getFullYear(), d.getMonth(), d.getDate()).getTime();
  return day(p.expiry) >= day(new Date(keyEnd)) ? "key" : p.expiry;
}

/** For the engine: "as long as the key" is left out, and the engine binds
 *  it to the key's exact end. */
export function planToOptions(
  plan: readonly PlannedSubkey[],
  {
    keyEnd,
    now = Date.now(),
  }: { keyEnd: number | null | undefined; now?: number },
): PlannedSubkeyOption[] {
  return plan.map((p) => {
    const expiry = effectiveExpiry(p, keyEnd);
    const end = expiry === "key" ? null : expiryToUnix(expiry);
    const expiresIn =
      end === null ? undefined : Math.max(1, end - Math.floor(now / 1000));
    return {
      purpose: p.purpose,
      algorithm: p.algorithm,
      ...(expiresIn === undefined ? {} : { expiresIn }),
    };
  });
}

/** Whether a plan is still each key type's default, so switching type can
 *  replace it without losing anything the user chose. */
export function isDefaultPlan(
  plan: readonly PlannedSubkey[],
  algorithm: KeyAlgorithm,
): boolean {
  const shape = (ps: readonly PlannedSubkey[]) =>
    ps.map((p) => `${p.purpose}:${p.algorithm}:${String(p.expiry)}`).join();
  return shape(plan) === shape(defaultPlan(algorithm));
}
