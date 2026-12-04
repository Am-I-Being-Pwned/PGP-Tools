import { describe, expect, it } from "vitest";

import {
  isReaderMessage,
  isReaderNonce,
  isReaderRequest,
  newReaderNonce,
  READER_PORT_PREFIX,
} from "~/lib/reader-protocol";

describe("reader protocol", () => {
  it("makes 128-bit hex nonces, a fresh one each time", () => {
    const a = newReaderNonce();
    expect(isReaderNonce(a)).toBe(true);
    expect(newReaderNonce()).not.toBe(a);
  });

  it("accepts only its own nonce shape", () => {
    expect(isReaderNonce("")).toBe(false);
    expect(isReaderNonce("A".repeat(32))).toBe(false);
    expect(isReaderNonce("0".repeat(31))).toBe(false);
    expect(isReaderNonce(`${"0".repeat(32)}#x`)).toBe(false);
  });

  it("validates messages from the panel", () => {
    const signer = {
      contact: { keyId: "ABCD", userIds: ["Alice <a@x>"] },
      tone: "success",
      label: "Signature verified",
      unverified: false,
    };
    expect(isReaderMessage({ type: "locked" })).toBe(true);
    expect(isReaderMessage({ type: "show", signer, text: "hi" })).toBe(true);
    expect(isReaderMessage({ type: "show", signer })).toBe(false);
    expect(isReaderMessage({ type: "show", text: "hi" })).toBe(false);
    expect(isReaderMessage({ type: "show", signer: {}, text: "hi" })).toBe(
      false,
    );
    // The card state, not a bare contact.
    expect(
      isReaderMessage({ type: "show", signer: signer.contact, text: "hi" }),
    ).toBe(false);
    expect(
      isReaderMessage({
        type: "show",
        signer: { ...signer, tone: "danger" },
        text: "hi",
      }),
    ).toBe(false);
    const clash = {
      kind: "address",
      holders: [{ keyId: "EF01", userIds: ["Alice <a@x>"] }],
    };
    expect(
      isReaderMessage({
        type: "show",
        signer: { ...signer, note: "n", clash },
        text: "hi",
      }),
    ).toBe(true);
    expect(
      isReaderMessage({
        type: "show",
        signer: { ...signer, clash: { kind: "address", holders: [{}] } },
        text: "hi",
      }),
    ).toBe(false);
    const translation = { text: "salut", from: "fr", to: "en", showing: true };
    expect(
      isReaderMessage({ type: "show", signer, text: "hi", translation }),
    ).toBe(true);
    for (const bad of [
      { ...translation, text: 1 },
      { ...translation, showing: "yes" },
      { text: "salut" },
      null,
    ]) {
      expect(
        isReaderMessage({ type: "show", signer, text: "hi", translation: bad }),
      ).toBe(false);
    }
    expect(isReaderMessage({ type: "exfiltrate" })).toBe(false);
    expect(isReaderMessage(null)).toBe(false);
  });

  it("namespaces the port", () => {
    expect(READER_PORT_PREFIX).toBe("pgp-reader:");
  });
  it("validates the panel's translation offer and progress", () => {
    const signer = {
      contact: { keyId: "ABCD", userIds: ["Alice <a@x>"] },
      tone: "success",
      label: "Signature verified",
      unverified: false,
    };
    const show = { type: "show", signer, text: "hi" };
    expect(isReaderMessage({ ...show, translateTo: "en" })).toBe(true);
    expect(isReaderMessage({ ...show, translateTo: 1 })).toBe(false);
    const status = (s: unknown) =>
      isReaderMessage({ type: "translation-status", status: s });
    expect(status({ kind: "working" })).toBe(true);
    expect(status({ kind: "downloading", what: "French", progress: 0.5 })).toBe(
      true,
    );
    expect(status({ kind: "downloading", what: "French" })).toBe(false);
    expect(status({ kind: "error", message: "x" })).toBe(true);
    expect(status({ kind: "same-language", language: "en" })).toBe(true);
    // The result never travels as a status; it comes sealed, in `show`.
    expect(status({ kind: "done", from: "fr" })).toBe(false);
    expect(status(null)).toBe(false);
  });

  it("the tab can only ask the panel to translate", () => {
    expect(isReaderRequest({ type: "translate" })).toBe(true);
    expect(isReaderRequest({ type: "show" })).toBe(false);
    expect(isReaderRequest(null)).toBe(false);
  });
});
