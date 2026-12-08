/**
 * The edit orchestration: a result for another key is never persisted, the
 * credential is wiped on every path, and the session only gets a handle
 * after the new seal is on disk.
 */

import { beforeEach, describe, expect, it, vi } from "vitest";

import { runSubkeyEdit } from "~/lib/keys/subkey-edit";
import {
  blobFromEncrypted,
  type KeyMaterialParts,
  type ProtectedKeyBlob,
} from "~/lib/storage/keyring";

const m = vi.hoisted(() => ({
  editKeyWithPassword: vi.fn<(...args: unknown[]) => Promise<unknown>>(),
  editKeyWithPrf: vi.fn<(...args: unknown[]) => Promise<unknown>>(),
  unlockWithPassword: vi.fn<(...args: unknown[]) => Promise<number>>(),
  unlockWithPrf: vi.fn<(...args: unknown[]) => Promise<number>>(),
  authenticateAndGetPrf: vi.fn<(...args: unknown[]) => Promise<unknown>>(),
}));

/** A recorded call's argument that must be bytes. */
function bytesArg(fn: { mock: { calls: unknown[][] } }, i: number): Uint8Array {
  const v = fn.mock.calls[0]?.[i];
  if (!(v instanceof Uint8Array)) throw new Error(`argument ${i} is not bytes`);
  return v;
}

vi.mock("~/lib/pgp/wasm", () => ({
  editKeyWithPassword: m.editKeyWithPassword,
  editKeyWithPrf: m.editKeyWithPrf,
  unlockWithPassword: m.unlockWithPassword,
  unlockWithPrf: m.unlockWithPrf,
}));
vi.mock("~/lib/protection/webauthn-prf", () => ({
  authenticateAndGetPrf: m.authenticateAndGetPrf,
  generateStoredSecret: () => new Uint8Array(32).fill(7).buffer,
}));

const EDIT = { op: "revoke", fingerprint: "AB", reason: "retired" } as const;

function passwordBlob(): ProtectedKeyBlob {
  return blobFromEncrypted("FPR1", ["A"], "ecdsa", "pub", {
    method: "password",
    ciphertext: "Y3Q=",
    iv: "aXY=",
    salt: "c2FsdA==",
  });
}

function passkeyBlob(): ProtectedKeyBlob {
  return blobFromEncrypted("FPR1", ["A"], "ecdsa", "pub", {
    method: "passkey",
    ciphertext: "Y3Q=",
    iv: "aXY=",
    credentialId: "cred",
    prfSalt: "c2FsdA==",
    storedSecret: "b2xk",
  });
}

const passwordResult = (keyId = "FPR1") => ({
  meta: { keyId, publicKeyArmored: "edited", keyInfo: {} },
  blob: new Uint8Array(16 + 12 + 4).fill(1),
});
const prfResult = (keyId = "FPR1") => ({
  meta: { keyId, publicKeyArmored: "edited", keyInfo: {} },
  blob: new Uint8Array(12 + 4).fill(2),
});

beforeEach(() => {
  vi.clearAllMocks();
});

describe("runSubkeyEdit (password)", () => {
  it("persists, then reopens, and wipes the password bytes", async () => {
    m.editKeyWithPassword.mockResolvedValue(passwordResult());
    m.unlockWithPassword.mockResolvedValue(9);
    const order: string[] = [];
    const persist = vi.fn((_parts: KeyMaterialParts) => {
      order.push("persist");
      return Promise.resolve();
    });
    const reopen = vi.fn(async (open: () => Promise<number>) => {
      order.push("reopen");
      opened = await open();
    });
    let opened: number | undefined;

    await runSubkeyEdit(
      passwordBlob(),
      { method: "password", password: "pw" },
      EDIT,
      {
        persist,
        reopen,
      },
    );

    expect(order).toEqual(["persist", "reopen"]);
    expect(opened).toBe(9);
    expect(persist.mock.calls[0][0]).toMatchObject({
      publicKeyArmored: "edited",
      protection: { method: "password" },
    });
    const passwordBytes = bytesArg(m.editKeyWithPassword, 4);
    expect(passwordBytes.every((b) => b === 0)).toBe(true);
  });

  it("reopens with the password before wiping it", async () => {
    m.editKeyWithPassword.mockResolvedValue(passwordResult());
    let seenDuringReopen: Uint8Array | undefined;
    m.unlockWithPassword.mockImplementation((...args: unknown[]) => {
      seenDuringReopen = new Uint8Array(args[4] as Uint8Array);
      return Promise.resolve(3);
    });
    await runSubkeyEdit(
      passwordBlob(),
      { method: "password", password: "pw" },
      EDIT,
      { persist: vi.fn(), reopen: (open) => open().then(() => undefined) },
    );
    expect(new TextDecoder().decode(seenDuringReopen)).toBe("pw");
    expect(bytesArg(m.editKeyWithPassword, 4).every((b) => b === 0)).toBe(true);
  });

  it("never persists a result sealed for another key", async () => {
    m.editKeyWithPassword.mockResolvedValue(passwordResult("OTHER"));
    const persist = vi.fn();
    await expect(
      runSubkeyEdit(
        passwordBlob(),
        { method: "password", password: "pw" },
        EDIT,
        {
          persist,
        },
      ),
    ).rejects.toThrow(/does not match this keyring entry/);
    expect(persist).not.toHaveBeenCalled();
    const passwordBytes = bytesArg(m.editKeyWithPassword, 4);
    expect(passwordBytes.every((b) => b === 0)).toBe(true);
  });

  it("does not reopen a key that was locked", async () => {
    m.editKeyWithPassword.mockResolvedValue(passwordResult());
    await runSubkeyEdit(
      passwordBlob(),
      { method: "password", password: "pw" },
      EDIT,
      {
        persist: vi.fn(),
      },
    );
    expect(m.unlockWithPassword).not.toHaveBeenCalled();
  });

  it("does not reopen when persisting failed", async () => {
    m.editKeyWithPassword.mockResolvedValue(passwordResult());
    const reopen = vi.fn();
    await expect(
      runSubkeyEdit(
        passwordBlob(),
        { method: "password", password: "pw" },
        EDIT,
        {
          persist: () => Promise.reject(new Error("key changed")),
          reopen,
        },
      ),
    ).rejects.toThrow("key changed");
    expect(m.unlockWithPassword).not.toHaveBeenCalled();
    expect(reopen).not.toHaveBeenCalled();
  });
});

describe("runSubkeyEdit (passkey)", () => {
  it("re-seals under a fresh stored secret and wipes the PRF output", async () => {
    const prfOutput = new Uint8Array(32).fill(5);
    m.authenticateAndGetPrf.mockResolvedValue({ prfOutput });
    m.editKeyWithPrf.mockResolvedValue(prfResult());
    m.unlockWithPrf.mockResolvedValue(4);
    const persist = vi.fn((_parts: KeyMaterialParts) => Promise.resolve());

    await runSubkeyEdit(passkeyBlob(), { method: "passkey" }, EDIT, {
      persist,
      reopen: (open) => open().then(() => undefined),
    });

    const stored = persist.mock.calls[0]?.[0]?.protection;
    if (stored.method !== "passkey") throw new Error("expected a passkey seal");
    expect(stored.credentialId).toBe("cred");
    expect(stored.storedSecret).not.toBe("b2xk");
    // The reopen uses the NEW stored secret.
    expect(bytesArg(m.unlockWithPrf, 3)).toEqual(new Uint8Array(32).fill(7));
    expect(prfOutput.every((b) => b === 0)).toBe(true);
  });

  it("wipes the PRF output when the edit fails", async () => {
    const prfOutput = new Uint8Array(32).fill(5);
    m.authenticateAndGetPrf.mockResolvedValue({ prfOutput });
    m.editKeyWithPrf.mockRejectedValue(new Error("engine"));
    await expect(
      runSubkeyEdit(passkeyBlob(), { method: "passkey" }, EDIT, {
        persist: vi.fn(),
      }),
    ).rejects.toThrow("engine");
    expect(prfOutput.every((b) => b === 0)).toBe(true);
  });

  it("refuses a credential of the wrong kind", async () => {
    await expect(
      runSubkeyEdit(
        passkeyBlob(),
        { method: "password", password: "pw" },
        EDIT,
        {
          persist: vi.fn(),
        },
      ),
    ).rejects.toThrow(/Passkey required/);
    expect(m.authenticateAndGetPrf).not.toHaveBeenCalled();
  });
});
