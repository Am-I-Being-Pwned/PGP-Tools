/**
 * Which of your keys an operation signs with: it must be the one the
 * workspace's "Sign with" header names, and never a revoked key (the
 * engine refuses those, so picking one fails the whole encrypt).
 */

import { describe, expect, it } from "vitest";

import {
  pgpSignerId,
  type RunContext,
} from "~/components/workspace/operations/context";
import type { ProtectedKeyBlob } from "~/lib/storage/keyring";

const key = (keyId: string, extra: Partial<ProtectedKeyBlob> = {}) =>
  ({ keyId, ...extra }) as ProtectedKeyBlob;

const ctx = (myKeys: ProtectedKeyBlob[], keyId: string | null) =>
  ({ myKeys, keyId }) as unknown as RunContext;

describe("pgpSignerId", () => {
  it("signs with the key in effect", () => {
    expect(pgpSignerId(ctx([key("A"), key("B")], "B"))).toBe("B");
  });

  it("skips a revoked key in effect for the first one that can sign", () => {
    const keys = [key("A", { revoked: true }), key("B")];
    expect(pgpSignerId(ctx(keys, "A"))).toBe("B");
  });

  it("has no signer when every key is revoked", () => {
    expect(pgpSignerId(ctx([key("A", { revoked: true })], "A"))).toBeNull();
  });

  it("never signs with an SSH key", () => {
    expect(pgpSignerId(ctx([key("S", { kind: "ssh" })], "S"))).toBeNull();
  });
});
