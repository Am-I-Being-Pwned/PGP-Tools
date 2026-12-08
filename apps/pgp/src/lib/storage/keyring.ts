import { STORAGE_KEYRING } from "~/lib/constants";
import { AppError } from "~/lib/errors/app-error";
import { hasContactsSession } from "~/lib/pgp/wasm";
import type {
  EncryptedBlob,
  PasskeyEncryptedBlob,
  PasswordEncryptedBlob,
} from "~/lib/protection/encrypt-private-key";
import type { KeyProtection } from "~/lib/protection/protected-blob";
import {
  kindField,
  type KindDiscriminated,
  type StoredKeyKind,
} from "./key-kind";
import { createProtectedStore } from "./protected-store";

// ── key blob ─────────────────────────────────────────────────────────

export interface ProtectedKeyBlob extends KindDiscriminated {
  version: 1;
  /** OpenPGP fingerprint (`pgp`) or OpenSSH `SHA256:...` (`ssh`); what the
   *  seal's AAD binds to. */
  keyId: string;
  /** OpenPGP User IDs; an SSH key stores its comment as the sole element. */
  userIds: string[];
  algorithm: string;
  /** Local display name only; never touches the certificate. */
  alias?: string;
  /** Armored cert (`pgp`) or `<type> <base64>` recipient line (`ssh`). */
  publicKeyArmored: string;
  /** OpenPGP only -- age has no revocation concept. */
  revocationCertificate?: string;
  /** Non-blocking parse warning (e.g. SHA-1 binding); key stays usable. */
  securityWarning?: string;
  /** OpenPGP only: the whole key is revoked. It still decrypts, but never
   *  signs and is never encrypted to (self included). */
  revoked?: boolean;
  /** How the private half is sealed (`protection/protected-blob.ts`). */
  protection: KeyProtection;
  encryptedPrivateKey: string; // base64 ciphertext
  iv: string; // base64
  createdAt: number;
  lastUsedAt: number;
}

// ── constructors ─────────────────────────────────────────────────────

/** Assemble a stored blob from a fresh seal. `kind` is only persisted for
 *  "ssh" (`key-kind.ts`). */
export function blobFromEncrypted(
  keyId: string,
  userIds: string[],
  algorithm: string,
  publicKeyArmored: string,
  encrypted: EncryptedBlob,
  kind: StoredKeyKind = "pgp",
): ProtectedKeyBlob {
  const protection: KeyProtection =
    encrypted.method === "passkey"
      ? {
          method: "passkey",
          credentialId: encrypted.credentialId,
          prfSalt: encrypted.prfSalt,
          storedSecret: encrypted.storedSecret,
        }
      : {
          method: "password",
          kdfSalt: encrypted.salt,
        };

  return {
    version: 1,
    ...kindField(kind),
    keyId,
    userIds,
    algorithm,
    publicKeyArmored,
    protection,
    encryptedPrivateKey: encrypted.ciphertext,
    iv: encrypted.iv,
    createdAt: Date.now(),
    lastUsedAt: Date.now(),
  };
}

/** Reconstruct an EncryptedBlob from a stored ProtectedKeyBlob. */
export function encryptedBlobFromProtected(
  blob: ProtectedKeyBlob,
): EncryptedBlob {
  if (blob.protection.method === "passkey") {
    return {
      method: "passkey",
      ciphertext: blob.encryptedPrivateKey,
      iv: blob.iv,
      credentialId: blob.protection.credentialId,
      prfSalt: blob.protection.prfSalt,
      storedSecret: blob.protection.storedSecret,
    } satisfies PasskeyEncryptedBlob;
  }
  return {
    method: "password",
    ciphertext: blob.encryptedPrivateKey,
    iv: blob.iv,
    salt: blob.protection.kdfSalt,
  } satisfies PasswordEncryptedBlob;
}

function isValidBlob(v: unknown): v is ProtectedKeyBlob {
  if (typeof v !== "object" || v === null) return false;
  const o = v as Record<string, unknown>;
  return (
    typeof o.keyId === "string" &&
    typeof o.publicKeyArmored === "string" &&
    typeof o.encryptedPrivateKey === "string" &&
    typeof o.iv === "string" &&
    typeof o.protection === "object" &&
    o.protection !== null &&
    typeof (o.protection as Record<string, unknown>).method === "string"
  );
}

const keyringStore = createProtectedStore<ProtectedKeyBlob>({
  storageKey: STORAGE_KEYRING,
  isValid: isValidBlob,
  label: "keyring",
  idOf: (blob) => blob.keyId,
});

/** One-time upgrade of a keyring blob to canonical padding and to the
 *  domain-bound sealing envelope. */
export function normalizeKeyringPadding(): Promise<void> {
  return keyringStore.normalize();
}

// ── CRUD (all mutations serialized via withLock) ─────────────────────

export async function getKeyring(): Promise<ProtectedKeyBlob[]> {
  return keyringStore.getAll();
}

export async function addKey(blob: ProtectedKeyBlob): Promise<void> {
  await keyringStore.put(blob);
}

/** Delete one key. Must stay guarded on the vault session: a locked load
 *  returns `[]`, so an unguarded delete would persist "nothing left" over
 *  every key without the vault ever being opened. */
export async function removeKey(keyId: string): Promise<void> {
  await keyringStore.remove(keyId, {
    guard: async () => {
      if (!(await hasContactsSession())) {
        throw new AppError(
          "vault-locked",
          "Cannot delete a key: the vault is locked",
        );
      }
      return true;
    },
  });
}

/** Set (or clear, with a blank value) a key's local display alias. */
export async function updateAlias(keyId: string, alias: string): Promise<void> {
  const trimmed = alias.trim();
  await keyringStore.update(keyId, (key) => {
    key.alias = trimmed || undefined;
  });
}

/** Swap a key's at-rest sealing. Other fields are read fresh under the
 *  lock so a stale snapshot can't clobber them. Throws when the key is
 *  missing: the caller reports success, so a silent no-op would lie.
 *  `expectedCiphertext` is the sealed key the re-seal was opened from: if
 *  an edit replaced it meanwhile, writing would bring the old cert back
 *  under the edited public half, so this refuses instead. */
export async function replaceKeyProtection(
  keyId: string,
  expectedCiphertext: string,
  parts: SealParts,
): Promise<void> {
  await updateSealed(
    keyId,
    expectedCiphertext,
    "This key changed while it was being re-sealed.",
    () => undefined,
    parts,
  );
}

/** Compare-and-swap on the sealed key: apply `edit` and the new seal only
 *  if the entry still holds `expectedCiphertext`; throw if it's missing. */
async function updateSealed(
  keyId: string,
  expectedCiphertext: string,
  changedMessage: string,
  edit: (key: ProtectedKeyBlob) => void,
  seal: SealParts,
): Promise<void> {
  await keyringStore.update(
    keyId,
    (key) => {
      if (key.encryptedPrivateKey !== expectedCiphertext) {
        throw new AppError("key-changed", changedMessage);
      }
      edit(key);
      key.protection = seal.protection;
      key.encryptedPrivateKey = seal.encryptedPrivateKey;
      key.iv = seal.iv;
    },
    {
      onMissing: (id) => {
        throw new AppError("key-not-found", `Key ${id} is not in the keyring`);
      },
    },
  );
}

/** A key's at-rest seal: what a protection change replaces. */
export type SealParts = Pick<
  ProtectedKeyBlob,
  "protection" | "encryptedPrivateKey" | "iv"
>;

/** What an edit replaces: the public cert and the re-sealed secret, and
 *  the user IDs when the edit changed them. */
export type KeyMaterialParts = Pick<
  ProtectedKeyBlob,
  "publicKeyArmored" | "protection" | "encryptedPrivateKey" | "iv"
> &
  Partial<Pick<ProtectedKeyBlob, "userIds" | "revoked">>;

/**
 * Store an edited cert. `expectedCiphertext` is the sealed key the edit
 * started from: if the entry moved on meanwhile (another edit, a re-seal),
 * writing would drop that change, so this refuses instead.
 */
export async function replaceKeyMaterial(
  keyId: string,
  expectedCiphertext: string,
  parts: KeyMaterialParts,
): Promise<void> {
  await updateSealed(
    keyId,
    expectedCiphertext,
    "This key changed while it was being edited. Try again.",
    (key) => {
      key.publicKeyArmored = parts.publicKeyArmored;
      // The engine's list, primary first: names and conflict checks follow.
      if (parts.userIds && parts.userIds.length > 0)
        key.userIds = parts.userIds;
      // Only ever set: no edit un-revokes a key.
      if (parts.revoked) key.revoked = true;
    },
    parts,
  );
}

/**
 * Save a revocation certificate applied to your key's PUBLIC half. The
 * sealed secret is left as is: such a certificate is for when it can't be
 * opened (lost password). `expectedPublic` is the copy it was merged into:
 * if an edit replaced it meanwhile, this refuses rather than drop the edit.
 */
export async function revokeOwnPublicKey(
  keyId: string,
  expectedPublic: string,
  revokedPublic: string,
): Promise<void> {
  await keyringStore.update(
    keyId,
    (key) => {
      if (key.publicKeyArmored !== expectedPublic) {
        throw new AppError(
          "key-changed",
          "This key changed while it was being revoked. Try again.",
        );
      }
      key.publicKeyArmored = revokedPublic;
      key.revoked = true;
    },
    {
      onMissing: (id) => {
        throw new AppError("key-not-found", `Key ${id} is not in the keyring`);
      },
    },
  );
}

/** Backfill an imported key's revocation certificate. Overwriting is
 *  harmless: every minted revocation cert stays valid. */
export async function updateRevocationCertificate(
  keyId: string,
  armored: string,
): Promise<void> {
  await keyringStore.update(
    keyId,
    (key) => {
      key.revocationCertificate = armored;
    },
    {
      // Must NOT no-op: the caller reports "certificate created".
      onMissing: () => {
        throw new AppError(
          "key-not-found",
          "Key not found - the certificate was not saved.",
        );
      },
    },
  );
}

export async function updateLastUsed(keyId: string): Promise<void> {
  await keyringStore.update(keyId, (key) => {
    key.lastUsedAt = Date.now();
  });
}
