/**
 * One subkey edit on your own key: credential prompt, then open + edit +
 * re-seal in a single wasm call, then persist, then (optionally) reopen the
 * new blob so an unlocked key stays unlocked with the edited cert.
 *
 * @secret-handling the password bytes and PRF output are obtained here and
 * `.fill(0)`'d in a `finally` that covers the edit, persist and reopen.
 */

import { fromBase64, toBase64 } from "~/lib/encoding";
import {
  editKeyWithPassword,
  editKeyWithPrf,
  unlockWithPassword,
  unlockWithPrf,
  type SubkeyEdit,
  type SubkeyEditResult,
} from "~/lib/pgp/wasm";
import {
  ARGON2_ITERATIONS,
  ARGON2_MEMORY_KIB,
  ARGON2_PARALLELISM,
} from "~/lib/protection/password-kdf";
import {
  unpackPasswordBlob,
  unpackPrfBlob,
} from "~/lib/protection/protected-blob";
import {
  authenticateAndGetPrf,
  generateStoredSecret,
} from "~/lib/protection/webauthn-prf";
import type { KeyMaterialParts, ProtectedKeyBlob } from "~/lib/storage/keyring";

export type { SubkeyEdit };

export type EditCredential =
  | { method: "password"; password: string }
  | { method: "passkey"; signal?: AbortSignal };

export interface SubkeyEditHooks {
  /** Writes the new material; must refuse if the stored blob moved on. */
  persist: (parts: KeyMaterialParts) => Promise<void>;
  /** Present only when the key is unlocked now: takes the reopened handle. */
  adoptHandle?: (handle: number) => Promise<void>;
}

/** Refuse a result for a different key: storing it under this id would
 *  replace this key's secret with another's. */
function checkedMeta(blob: ProtectedKeyBlob, result: SubkeyEditResult) {
  if (result.meta.keyId.toUpperCase() !== blob.keyId.toUpperCase()) {
    throw new Error(
      "Subkey edit refused: the sealed key does not match this keyring entry",
    );
  }
  return result.meta;
}

export async function runSubkeyEdit(
  blob: ProtectedKeyBlob,
  credential: EditCredential,
  edit: SubkeyEdit,
  hooks: SubkeyEditHooks,
): Promise<void> {
  const ciphertext = fromBase64(blob.encryptedPrivateKey);
  const iv = fromBase64(blob.iv);
  const protection = blob.protection;

  if (protection.method === "password") {
    if (credential.method !== "password") throw new Error("Password required");
    const password = new TextEncoder().encode(credential.password);
    try {
      const result = await editKeyWithPassword(
        ciphertext,
        iv,
        fromBase64(protection.kdfSalt),
        blob.keyId,
        password,
        ARGON2_MEMORY_KIB,
        ARGON2_ITERATIONS,
        ARGON2_PARALLELISM,
        edit,
      );
      const meta = checkedMeta(blob, result);
      const sealed = unpackPasswordBlob(result.blob);
      await hooks.persist({
        publicKeyArmored: meta.publicKeyArmored,
        userIds: meta.keyInfo.userIds,
        revoked: meta.keyInfo.revoked,
        protection: { method: "password", kdfSalt: toBase64(sealed.salt) },
        encryptedPrivateKey: toBase64(sealed.ct),
        iv: toBase64(sealed.iv),
      });
      if (hooks.adoptHandle) {
        await hooks.adoptHandle(
          await unlockWithPassword(
            sealed.ct,
            sealed.iv,
            sealed.salt,
            blob.keyId,
            password,
            ARGON2_MEMORY_KIB,
            ARGON2_ITERATIONS,
            ARGON2_PARALLELISM,
          ),
        );
      }
    } finally {
      password.fill(0);
    }
    return;
  }

  if (credential.method !== "passkey") throw new Error("Passkey required");
  let prfOutput: Uint8Array | undefined;
  try {
    ({ prfOutput } = await authenticateAndGetPrf(
      protection.credentialId,
      fromBase64(protection.prfSalt),
      credential.signal,
    ));
    const newStoredSecret = new Uint8Array(generateStoredSecret());
    const result = await editKeyWithPrf(
      ciphertext,
      iv,
      prfOutput,
      fromBase64(protection.storedSecret),
      blob.keyId,
      newStoredSecret,
      edit,
    );
    const meta = checkedMeta(blob, result);
    const sealed = unpackPrfBlob(result.blob);
    await hooks.persist({
      publicKeyArmored: meta.publicKeyArmored,
      userIds: meta.keyInfo.userIds,
      revoked: meta.keyInfo.revoked,
      protection: { ...protection, storedSecret: toBase64(newStoredSecret) },
      encryptedPrivateKey: toBase64(sealed.ct),
      iv: toBase64(sealed.iv),
    });
    if (hooks.adoptHandle) {
      await hooks.adoptHandle(
        await unlockWithPrf(
          sealed.ct,
          sealed.iv,
          prfOutput,
          newStoredSecret,
          blob.keyId,
        ),
      );
    }
  } finally {
    prfOutput?.fill(0);
  }
}
