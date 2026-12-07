import { describe, expect, it } from "vitest";

import {
  daysUntilExpiry,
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
