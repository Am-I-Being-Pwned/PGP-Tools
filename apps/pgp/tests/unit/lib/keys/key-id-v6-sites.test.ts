/** v6 (64-hex) fingerprints at the display and matching sites that
 *  `shortKeyId` replaced `slice(-16)` in. The engine side of the rule
 *  (Sequoia's `keyid()` is the first 16 hex for v6) is pinned in
 *  `gpg-wasm/src/pqc_tests.rs`. */
import { describe, expect, it } from "vitest";

import {
  fingerprintLines,
  HEX_FINGERPRINT,
  longIdLines,
} from "~/components/keys/fingerprint-lines";
import {
  isPostQuantum,
  isPostQuantumSigner,
  replacementAlgorithm,
  wantsPostQuantumSubkey,
} from "~/components/keys/subkey-rules";
import { displayKeyId, noteKeyId } from "~/lib/identity/binding";
import { detectImportOverwrite } from "~/lib/import-overwrite";
import { isV6Fingerprint, shortKeyId } from "~/lib/keys/key-id";

const V4 = "0123456789ABCDEF0123456789ABCDEF01234567";
const V6 = "CEE59FC034A3104D9CD23274E1362C979814B6E1F2DB3BC6B482D8D432CFD7F2";
const V6_ID = "CEE59FC034A3104D";
const SSH = "SHA256:" + "a".repeat(43);

describe("shortKeyId edge cases", () => {
  it("handles lowercase v6 fingerprints", () => {
    expect(isV6Fingerprint(V6.toLowerCase())).toBe(true);
    expect(shortKeyId(V6.toLowerCase())).toBe(V6_ID.toLowerCase());
  });

  it("treats only exactly 64 hex as v6", () => {
    expect(isV6Fingerprint(V6.slice(1))).toBe(false);
    expect(isV6Fingerprint(V6 + "0")).toBe(false);
    expect(isV6Fingerprint(` ${V6}`)).toBe(false);
    // Neither 63 nor 65 hex is v6, so the v4 (suffix) rule applies.
    expect(shortKeyId(V6 + "0")).toBe((V6 + "0").slice(-16));
  });

  it("returns an already-short key ID unchanged", () => {
    expect(shortKeyId(V6_ID)).toBe(V6_ID);
  });

  it("gives the 8-hex short form from the key ID, not the fingerprint tail", () => {
    // Sites that show 8 hex take `shortKeyId(fp).slice(-8)`.
    expect(shortKeyId(V6).slice(-8)).toBe("34A3104D");
    expect(shortKeyId(V6).slice(-8)).not.toBe(V6.slice(-8));
    expect(shortKeyId(V4).slice(-8)).toBe(V4.slice(-8));
  });
});

describe("displayKeyId / noteKeyId", () => {
  it("shows a v6 key's ID from the front, uppercased", () => {
    expect(displayKeyId(V6)).toBe(V6_ID);
    expect(displayKeyId(V6.toLowerCase())).toBe(V6_ID);
    expect(noteKeyId(V6)).toBe(V6_ID);
  });

  it("keeps v4's suffix and SSH ids whole", () => {
    expect(displayKeyId(V4.toLowerCase())).toBe("89ABCDEF01234567");
    expect(displayKeyId(SSH)).toBe(SSH);
  });
});

describe("detectImportOverwrite with a v6 key", () => {
  const stored = { keyId: V6, userIds: [], addedAt: 1 };

  it("matches the full 64-hex fingerprint case-insensitively", () => {
    const hit = detectImportOverwrite(V6.toLowerCase(), [stored]);
    expect(hit?.addedAt).toBe(1);
  });

  it("names a key with no user ID by its v6 key ID", () => {
    expect(detectImportOverwrite(V6, [stored])?.userId).toBe(V6_ID);
  });

  it("never matches on a shared prefix (the key ID) alone", () => {
    const sibling = V6_ID + "0".repeat(48);
    expect(detectImportOverwrite(sibling, [stored])).toBe(null);
  });
});

describe("fingerprint layout for v6", () => {
  it("lays out a lowercase v6 fingerprint as four rows of four", () => {
    const lines = fingerprintLines(V6.toLowerCase());
    expect(HEX_FINGERPRINT.test(V6.toLowerCase())).toBe(true);
    expect(lines).toHaveLength(4);
    expect(lines.every((l) => /^([0-9a-f]{4} ){3}[0-9a-f]{4}$/.test(l))).toBe(
      true,
    );
  });

  it("shows v4's long ID from the back", () => {
    expect(longIdLines(V4)).toEqual(["89AB CDEF", "0123 4567"]);
  });
});

describe("subkey rules for v6 algorithms", () => {
  // The strings parse_key_details emits (pinned in pqc_tests.rs).
  const MLDSA = "ML-DSA-65+Ed25519";
  const MLKEM = "ML-KEM-768+X25519";

  it("tells an ML-DSA signer from an ML-KEM encryption key", () => {
    expect(isPostQuantumSigner({ algorithm: MLDSA })).toBe(true);
    expect(isPostQuantum({ algorithm: MLDSA })).toBe(false);
    expect(isPostQuantumSigner({ algorithm: MLKEM })).toBe(false);
    expect(isPostQuantum({ algorithm: MLKEM })).toBe(true);
  });

  it("replaces each v6 subkey with its own family", () => {
    expect(replacementAlgorithm({ algorithm: MLDSA })).toBe("mldsa65");
    expect(replacementAlgorithm({ algorithm: MLKEM })).toBe("mlkem768");
    expect(replacementAlgorithm({ algorithm: "Ed25519" })).toBe("ed25519");
  });

  it("doesn't count an ML-DSA signer as the post-quantum subkey", () => {
    const row = (algorithm: string, canEncrypt: boolean) => ({
      isPrimary: false,
      status: "active" as const,
      canEncrypt,
      canSign: !canEncrypt,
      algorithm,
    });
    // A fresh pqc key: ML-DSA signer + ML-KEM encryption. Nothing to offer.
    expect(wantsPostQuantumSubkey([row(MLDSA, false), row(MLKEM, true)])).toBe(
      false,
    );
    // ML-KEM retired for P-384: offer it back, the ML-DSA signer aside.
    expect(wantsPostQuantumSubkey([row(MLDSA, false), row("ECDH", true)])).toBe(
      true,
    );
  });
});
