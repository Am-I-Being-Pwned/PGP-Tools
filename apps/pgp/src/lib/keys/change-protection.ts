/**
 * Change how a key is protected at rest: a new password, or a passkey,
 * from either. The current credential opens the blob and the new one seals
 * it in ONE wasm call (`rekeyFrom*`); the plaintext never reaches JS.
 * Asking for the current credential (rather than trusting an unlocked
 * session) is the usual bar for changing a password.
 *
 * @secret-handling the current password / PRF output is obtained here and
 * `.fill(0)`'d in a `finally`; the new credential is owned by `runProtect`,
 * which zeroes it after the call.
 */

import { fromBase64, toBase64 } from "~/lib/encoding";
import {
  dropKey,
  rekeyFromPassword,
  rekeyFromPrf,
  unlockWithPassword,
  unlockWithPrf,
  type RekeyTarget,
  type ResealResult,
} from "~/lib/pgp/wasm";
import {
  ARGON2_ITERATIONS,
  ARGON2_MEMORY_KIB,
  ARGON2_PARALLELISM,
} from "~/lib/protection/password-kdf";
import {
  runProtect,
  type ProtectionInput,
} from "~/lib/protection/protect-runner";
import { authenticateAndGetPrf } from "~/lib/protection/webauthn-prf";
import type { ProtectedKeyBlob, SealParts } from "~/lib/storage/keyring";
import type { EditCredential, SubkeyEditHooks } from "./subkey-edit";

/** As an edit's hooks, but only the seal changes: the public key is the
 *  same, so there's nothing else to store. */
export type ProtectionChangeHooks = Omit<SubkeyEditHooks, "persist"> & {
  /** Writes the new seal; must refuse if the stored blob moved on. */
  persist: (seal: SealParts) => Promise<void>;
};

type Sealed = ResealResult & { blob: Uint8Array };

function checked(blob: ProtectedKeyBlob, result: ResealResult): Sealed {
  if (result.meta.keyId.toUpperCase() !== blob.keyId.toUpperCase()) {
    throw new Error(
      "Protection change refused: the sealed key does not match this keyring entry",
    );
  }
  return result;
}

export async function runChangeProtection(
  blob: ProtectedKeyBlob,
  current: EditCredential,
  next: ProtectionInput,
  hooks: ProtectionChangeHooks,
): Promise<void> {
  const ciphertext = fromBase64(blob.encryptedPrivateKey);
  const iv = fromBase64(blob.iv);
  const protection = blob.protection;

  let oldPassword: Uint8Array | undefined;
  let oldPrf: Uint8Array | undefined;
  try {
    if (protection.method === "password") {
      if (current.method !== "password") throw new Error("Password required");
      oldPassword = new TextEncoder().encode(current.password);
    } else {
      if (current.method !== "passkey") throw new Error("Passkey required");
      ({ prfOutput: oldPrf } = await authenticateAndGetPrf(
        protection.credentialId,
        fromBase64(protection.prfSalt),
        current.signal,
      ));
    }

    const rekey = async (target: RekeyTarget): Promise<Sealed> => {
      if (protection.method === "password" && oldPassword) {
        return checked(
          blob,
          await rekeyFromPassword(
            ciphertext,
            iv,
            fromBase64(protection.kdfSalt),
            blob.keyId,
            oldPassword,
            target,
            ARGON2_MEMORY_KIB,
            ARGON2_ITERATIONS,
            ARGON2_PARALLELISM,
          ),
        );
      }
      if (protection.method === "passkey" && oldPrf) {
        return checked(
          blob,
          await rekeyFromPrf(
            ciphertext,
            iv,
            oldPrf,
            fromBase64(protection.storedSecret),
            blob.keyId,
            target,
            ARGON2_MEMORY_KIB,
            ARGON2_ITERATIONS,
            ARGON2_PARALLELISM,
          ),
        );
      }
      throw new Error("No current credential");
    };

    const { blob: parts, handle } = await runProtect<Sealed, SealParts>(
      { ...next, cache: !!hooks.reopen },
      {
        userIdHint: blob.userIds[0] ?? blob.keyId,
        runPassword: (password) => rekey({ password }),
        runPrf: (prfOutput, storedSecret) => rekey({ prfOutput, storedSecret }),
        fromPassword: (_result, { salt, iv: newIv, ct }) => ({
          protection: { method: "password", kdfSalt: toBase64(salt) },
          encryptedPrivateKey: toBase64(ct),
          iv: toBase64(newIv),
        }),
        fromPrf: (_result, { iv: newIv, ct }, prf) => ({
          protection: {
            method: "passkey",
            credentialId: prf.credentialId,
            prfSalt: toBase64(prf.prfSalt),
            storedSecret: toBase64(prf.storedSecret),
          },
          encryptedPrivateKey: toBase64(ct),
          iv: toBase64(newIv),
        }),
        // Reopen the new blob through the normal unlock path, so an
        // unlocked key stays unlocked (SECURITY.md §4).
        cachePassword: (_result, { salt, iv: newIv, ct }, password) =>
          unlockWithPassword(
            ct,
            newIv,
            salt,
            blob.keyId,
            password,
            ARGON2_MEMORY_KIB,
            ARGON2_ITERATIONS,
            ARGON2_PARALLELISM,
          ),
        cachePrf: (_result, { iv: newIv, ct }, prf) =>
          unlockWithPrf(
            ct,
            newIv,
            prf.prfOutput,
            prf.storedSecretBytes,
            blob.keyId,
          ),
      },
    );

    try {
      await hooks.persist(parts);
    } catch (e) {
      if (handle !== undefined) await dropKey(handle).catch(() => undefined);
      throw e;
    }
    if (handle !== undefined && hooks.reopen) {
      await hooks.reopen(() => Promise.resolve(handle));
    }
  } finally {
    oldPassword?.fill(0);
    oldPrf?.fill(0);
  }
}
