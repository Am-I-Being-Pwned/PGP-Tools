import { EngineError, type EngineErrorCode } from "~/lib/errors/engine-error";
import * as pgpOps from "~/lib/pgp/operations";
import type { VerifyResult } from "~/lib/pgp/types";
import { fileBytes } from "./context";

/** Strict UTF-8: `TextDecoder`'s default (and `File.text()`) swaps invalid
 *  bytes for U+FFFD, so a file would be signed, or verify, as text it
 *  doesn't contain. Null if not UTF-8. */
export function strictUtf8(bytes: Uint8Array): string | null {
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    return null;
  }
}

/** Refusals that mean "cleartext can't carry this", not "can't sign". */
const CLEARTEXT_CANT_CARRY: ReadonlySet<EngineErrorCode> = new Set([
  "sign-line-too-long",
  "sign-unusual-line-break",
]);

/**
 * A text file gets a cleartext signature, as before; anything cleartext
 * can't carry gets a detached one (`gpg --detach-sign --armor`). Both are
 * `name.asc`; `detached` says which, since a detached one needs its file.
 */
export async function signFile(
  file: File,
  keyHandle: number,
): Promise<{ armored: string; detached: boolean }> {
  const bytes = await fileBytes(file);
  const text = strictUtf8(bytes);
  if (text !== null) {
    try {
      return {
        armored: await pgpOps.signWithHandle(text, keyHandle),
        detached: false,
      };
    } catch (e) {
      if (!(e instanceof EngineError && CLEARTEXT_CANT_CARRY.has(e.code))) {
        throw e;
      }
    }
  }
  return {
    armored: await pgpOps.signDetachedWithHandle(bytes, keyHandle),
    detached: true,
  };
}

export interface DetachedCheck {
  /** One entry per staged file a detached signature was checked against,
   *  and the signature file it was checked with. */
  checked: { name: string; signature: string; result: VerifyResult }[];
  /** Files that aren't part of a detached check: verified on their own. */
  rest: File[];
}

export type DetachedRefusal =
  | { kind: "no-file"; signature: string }
  | { kind: "ambiguous"; signature: string }
  | { kind: "no-signature"; name: string }
  | { kind: "misnamed"; name: string }
  | { kind: "too-large"; name: string };

export interface DetachedDeps {
  isSignature: (bytes: Uint8Array) => Promise<boolean>;
  verify: (data: Uint8Array, signature: Uint8Array) => Promise<VerifyResult>;
  maxDataBytes: number;
}

/** Signature files are a few hundred bytes; nothing big is parsed as one. */
export const MAX_SIGNATURE_BYTES = 1024 * 1024;
const SIGNED_MESSAGE = /-----BEGIN PGP (SIGNED )?MESSAGE-----/;
/** A signature file is never run, so it must look like one: a file the
 *  engine takes for a signature under any other name is refused. */
const SIGNATURE_NAME = /\.(asc|sig|sign|gpg|pgp)$/i;
export const looksLikeSignatureName = (name: string) =>
  SIGNATURE_NAME.test(name);
/** "x.gif (1).asc" -> "x.gif": the browser's rename of a repeat download. */
const signedName = (name: string) =>
  name.replace(/\.(asc|sig)$/i, "").replace(/ \(\d+\)$/, "");

/**
 * Detached signatures among the staged files, each checked against the
 * file it actually covers. Content decides throughout: the engine says
 * what is a signature, and a signature pairs with the file it verifies.
 * Only when none verifies (tampered, or a signer we don't hold) is there
 * no proof which file was meant; then the only candidate, or the one
 * named for it, gets the real result, and anything else is refused, not
 * guessed. Every other file needs a signature covering it.
 */
export async function checkDetached(
  files: readonly File[],
  deps: DetachedDeps,
): Promise<DetachedCheck | DetachedRefusal> {
  const signatures: { file: File; bytes: Uint8Array }[] = [];
  const others: File[] = [];
  for (const file of files) {
    const bytes =
      file.size <= MAX_SIGNATURE_BYTES ? await fileBytes(file) : null;
    if (bytes && (await deps.isSignature(bytes))) {
      signatures.push({ file, bytes });
    } else {
      others.push(file);
    }
  }
  if (signatures.length === 0) return { checked: [], rest: [...files] };
  const misnamed = signatures.find((s) => !SIGNATURE_NAME.test(s.file.name));
  if (misnamed) return { kind: "misnamed", name: misnamed.file.name };

  // Signed messages carry their own text and verify on their own.
  const rest: File[] = [];
  const data: File[] = [];
  for (const file of others) {
    const head = new TextDecoder().decode(
      await file.slice(0, 64 * 1024).arrayBuffer(),
    );
    (SIGNED_MESSAGE.test(head) ? rest : data).push(file);
  }
  const big = data.find((f) => f.size > deps.maxDataBytes);
  if (big) return { kind: "too-large", name: big.name };

  const dataBytes = new Map<File, Uint8Array>();
  const bytesOf = async (f: File) => {
    let b = dataBytes.get(f);
    if (!b) dataBytes.set(f, (b = await fileBytes(f)));
    return b;
  };
  const checked: DetachedCheck["checked"] = [];
  const covered = new Set<File>();
  for (const signature of signatures) {
    const tried: { file: File; result: VerifyResult }[] = [];
    for (const file of data) {
      tried.push({
        file,
        result: await deps.verify(await bytesOf(file), signature.bytes),
      });
    }
    const proven = tried.filter((r) => r.result.signatureStatus === "valid");
    if (proven.length > 0) {
      for (const { file, result } of proven) {
        checked.push({
          name: file.name,
          signature: signature.file.name,
          result,
        });
        covered.add(file);
      }
      continue;
    }
    if (data.length === 0) {
      return { kind: "no-file", signature: signature.file.name };
    }
    const named = tried.filter(
      (r) => r.file.name === signedName(signature.file.name),
    );
    const fallback = tried.length === 1 ? tried : named;
    if (fallback.length !== 1) {
      return { kind: "ambiguous", signature: signature.file.name };
    }
    checked.push({
      name: fallback[0].file.name,
      signature: signature.file.name,
      result: fallback[0].result,
    });
    covered.add(fallback[0].file);
  }
  const uncovered = data.find((f) => !covered.has(f));
  if (uncovered) return { kind: "no-signature", name: uncovered.name };
  return { checked, rest };
}
