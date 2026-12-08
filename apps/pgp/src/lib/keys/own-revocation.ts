import { AppError } from "~/lib/errors/app-error";
import { mergePublicKey, parseKeys } from "~/lib/pgp/wasm";
import { getKeyring, revokeOwnPublicKey } from "~/lib/storage/keyring";

/**
 * Save an imported revocation certificate for one of your keys.
 * `revokedArmored` is the preview's copy (your public key with the
 * revocation merged in); it's merged again into the key as stored NOW, so
 * an edit since the preview isn't lost. Only the public half changes: the
 * certificate is for when the secret one can't be opened.
 */
export async function saveOwnRevocation(
  keyId: string,
  revokedArmored: string,
): Promise<void> {
  const blob = (await getKeyring()).find((k) => k.keyId === keyId);
  if (!blob) {
    throw new AppError("key-not-found", `Key ${keyId} is not in the keyring`);
  }
  const merged = await mergePublicKey(blob.publicKeyArmored, revokedArmored);
  const cert = (await parseKeys(merged)).at(0);
  // Never store anything but this key, revoked.
  if (
    !cert?.keyInfo.revoked ||
    cert.keyInfo.keyId.toUpperCase() !== keyId.toUpperCase()
  ) {
    throw new Error("That certificate doesn't revoke this key.");
  }
  await revokeOwnPublicKey(keyId, blob.publicKeyArmored, merged);
}
