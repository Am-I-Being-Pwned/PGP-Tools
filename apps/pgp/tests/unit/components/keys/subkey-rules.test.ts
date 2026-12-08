import { describe, expect, it } from "vitest";

import {
  algorithmChoices,
  daysUntilExpiry,
  isDeletable,
  isLiveEncryptionSubkey,
  isLiveOfPurpose,
  purposeOf,
  replacementAlgorithm,
  wantsPostQuantumSubkey,
} from "~/components/keys/subkey-rules";
import { expiryToUnix } from "~/components/keys/SubkeyExpiryField";

const DAY = 86_400_000;
const NOW = Date.UTC(2026, 11, 7, 12);

const row = (over: Partial<Parameters<typeof daysUntilExpiry>[0]> = {}) => ({
  isPrimary: false,
  status: "active" as const,
  canEncrypt: true,
  algorithm: "ECDH",
  expiresAt: null,
  ...over,
});

describe("isLiveEncryptionSubkey", () => {
  it("is an active, encrypting subkey only", () => {
    expect(isLiveEncryptionSubkey(row())).toBe(true);
    expect(isLiveEncryptionSubkey(row({ isPrimary: true }))).toBe(false);
    expect(isLiveEncryptionSubkey(row({ status: "revoked" }))).toBe(false);
    expect(isLiveEncryptionSubkey(row({ status: "expired" }))).toBe(false);
    expect(isLiveEncryptionSubkey(row({ canEncrypt: false }))).toBe(false);
  });
});

describe("wantsPostQuantumSubkey", () => {
  it("offers ML-KEM to a key that encrypts without it", () => {
    expect(wantsPostQuantumSubkey([row()])).toBe(true);
  });

  it("not when a live ML-KEM subkey exists", () => {
    expect(
      wantsPostQuantumSubkey([row(), row({ algorithm: "ML-KEM-768+X25519" })]),
    ).toBe(false);
  });

  it("still offers it when the only ML-KEM subkey is revoked", () => {
    expect(
      wantsPostQuantumSubkey([
        row(),
        row({ algorithm: "ML-KEM-768+X25519", status: "revoked" }),
      ]),
    ).toBe(true);
  });

  it("not for a key that can't encrypt at all", () => {
    expect(wantsPostQuantumSubkey([row({ canEncrypt: false })])).toBe(false);
    expect(wantsPostQuantumSubkey([])).toBe(false);
  });
});

describe("daysUntilExpiry", () => {
  it("counts whole days inside the 30-day window", () => {
    expect(daysUntilExpiry(row({ expiresAt: NOW + 21 * DAY }), NOW)).toBe(21);
    expect(daysUntilExpiry(row({ expiresAt: NOW + 2 * 3600_000 }), NOW)).toBe(
      1,
    );
    expect(daysUntilExpiry(row({ expiresAt: NOW + 30 * DAY }), NOW)).toBe(30);
  });

  it("is null outside the window, without an expiry, or when not active", () => {
    expect(daysUntilExpiry(row({ expiresAt: NOW + 31 * DAY }), NOW)).toBeNull();
    expect(daysUntilExpiry(row(), NOW)).toBeNull();
    expect(
      daysUntilExpiry(row({ status: "expired", expiresAt: NOW - DAY }), NOW),
    ).toBeNull();
  });
});

describe("expiryToUnix", () => {
  it("is null for never", () => {
    expect(expiryToUnix(null)).toBeNull();
  });

  it("is the end of the picked local day", () => {
    const picked = new Date(2028, 1, 10);
    const end = new Date(2028, 1, 10, 23, 59, 59);
    expect(expiryToUnix(picked)).toBe(Math.floor(end.getTime() / 1000));
  });
});

describe("replacementAlgorithm", () => {
  it("keeps the replaced subkey's family", () => {
    expect(replacementAlgorithm({ algorithm: "ML-KEM-768+X25519" })).toBe(
      "mlkem768",
    );
    expect(replacementAlgorithm({ algorithm: "ML-DSA-65+Ed25519" })).toBe(
      "mldsa65",
    );
    expect(replacementAlgorithm({ algorithm: "RSA" })).toBe("rsa4096");
    expect(replacementAlgorithm({ algorithm: "ECDH" })).toBe("p384");
    expect(replacementAlgorithm({ algorithm: "X25519" })).toBe("p384");
    expect(replacementAlgorithm({ algorithm: "EdDSA" })).toBe("ed25519");
    expect(replacementAlgorithm({ algorithm: "ECDSA" })).toBe("p384");
  });
});

describe("purposeOf / isLiveOfPurpose", () => {
  it("reads encryption first, then signing, else nothing", () => {
    expect(purposeOf(row())).toBe("encrypt");
    expect(purposeOf(row({ canEncrypt: false, canSign: true }))).toBe("sign");
    expect(purposeOf(row({ canEncrypt: false }))).toBeNull();
  });
  it("counts live subkeys of one purpose", () => {
    const signer = row({ canEncrypt: false, canSign: true });
    expect(isLiveOfPurpose(signer, "sign")).toBe(true);
    expect(isLiveOfPurpose(signer, "encrypt")).toBe(false);
    expect(isLiveOfPurpose({ ...signer, status: "expired" }, "sign")).toBe(
      false,
    );
  });
});

describe("isDeletable", () => {
  const sub = (over: Partial<Parameters<typeof isDeletable>[0]> = {}) => ({
    isPrimary: false,
    status: "active" as const,
    canEncrypt: true,
    algorithm: "ECDH",
    expiresAt: null,
    ...over,
  });

  it("allows revoked subkeys, never the primary or a live one", () => {
    expect(isDeletable(sub({ status: "revoked" }), null, NOW)).toBe(true);
    expect(isDeletable(sub(), null, NOW)).toBe(false);
    expect(
      isDeletable(sub({ isPrimary: true, status: "revoked" }), null, NOW),
    ).toBe(false);
  });

  it("allows a subkey past its own expiry", () => {
    const expired = sub({ status: "expired", expiresAt: NOW - DAY });
    expect(isDeletable(expired, null, NOW)).toBe(true);
    expect(isDeletable(expired, NOW + 365 * DAY, NOW)).toBe(true);
  });

  it("refuses one that only expired with the key", () => {
    // Same date as the key: extending the key brings it back.
    const withKey = sub({ status: "expired", expiresAt: NOW - DAY });
    expect(isDeletable(withKey, NOW - DAY, NOW)).toBe(false);
  });
});

describe("algorithmChoices", () => {
  const values = (v6: boolean, purpose: "encrypt" | "sign") =>
    algorithmChoices(v6, purpose).map((c) => c.value);

  it("offers ML-DSA only on a v6 key, first", () => {
    expect(values(true, "sign")[0]).toBe("mldsa65");
    expect(values(false, "sign")).not.toContain("mldsa65");
    // Same curve a new key signs with.
    expect(values(false, "sign")[0]).toBe("p384");
  });

  it("recommends ML-KEM for encryption on both", () => {
    expect(values(true, "encrypt")[0]).toBe("mlkem768");
    expect(values(false, "encrypt")[0]).toBe("mlkem768");
  });

  it("never offers an algorithm for the wrong purpose", () => {
    for (const v6 of [true, false]) {
      expect(values(v6, "sign")).not.toContain("mlkem768");
      expect(values(v6, "encrypt")).not.toContain("ed25519");
      expect(values(v6, "encrypt")).not.toContain("mldsa65");
    }
  });
});
