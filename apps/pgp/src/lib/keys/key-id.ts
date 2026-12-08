/**
 * OpenPGP key IDs from a hex fingerprint. A v4 fingerprint is 40 hex and its
 * key ID is the LAST 16; a v6 fingerprint is 64 hex and its key ID is the
 * FIRST 16 (RFC 9580 §5.5.4). Anything else (an SSH `SHA256:` id) is
 * returned whole by callers that handle it.
 */

const V6_HEX = /^[0-9A-Fa-f]{64}$/;

/** A v6 (RFC 9580) key's fingerprint. */
export function isV6Fingerprint(fingerprint: string): boolean {
  return V6_HEX.test(fingerprint);
}

/** The 16-hex long key ID, as GnuPG and Sequoia print it. */
export function shortKeyId(fingerprint: string): string {
  return isV6Fingerprint(fingerprint)
    ? fingerprint.slice(0, 16)
    : fingerprint.slice(-16);
}

/** The last 8 hex of the key ID: a name of last resort. */
export function tinyKeyId(fingerprint: string): string {
  return shortKeyId(fingerprint).slice(-8);
}

/**
 * Whether `id` (a full fingerprint, a 16-hex key ID, or GnuPG's 8-hex short
 * ID) names the key with this fingerprint. A v4 ID is the fingerprint's
 * tail; a v6 ID is its head, so a suffix test alone never matches one.
 */
export function keyIdMatches(fingerprint: string, id: string): boolean {
  const fpr = fingerprint.toUpperCase();
  const want = id.toUpperCase();
  if (want.length === 0) return false;
  if (fpr === want) return true;
  return isV6Fingerprint(fpr)
    ? shortKeyId(fpr).endsWith(want)
    : fpr.endsWith(want);
}
