import { signZipWithCrxKey, verifyCrxFile } from "~/lib/crx/operations";
import type { CrxSigningKeyBlob } from "~/lib/crx/types";
import { presentError } from "~/lib/errors/present";
import { t, tn } from "~/lib/i18n";
import {
  MAX_DETACHED_FILE_BYTES,
  MAX_DETACHED_FILE_LABEL,
  MAX_VERIFY_FILE_BYTES,
  MAX_VERIFY_FILE_LABEL,
} from "~/lib/limits";
import * as pgpOps from "~/lib/pgp/operations";
import type { VerifyResult } from "~/lib/pgp/types";
import { isWebAuthnCancel } from "~/lib/protection/webauthn-prf";
import { isPgpRecord } from "~/lib/storage/key-kind";
import type { FileResult } from "~/lib/utils/download";
import { displayFileName } from "~/lib/utils/file-name";
import { outputFileName } from "../output-name";
import type { Outcome, RunResult } from "../workspace-state";
import {
  autoDownload,
  batchVerdict,
  captureHistory,
  ensureUnlocked,
  fail,
  fileBytes,
  HeldBackForSize,
  heldBackIfCapped,
  hiddenCharsHold,
  nameApart,
  NONE,
  pgpSignerId,
  signatureVerdict,
  verificationKeys,
  withinCap,
  type RunContext,
} from "./context";
import {
  checkDetached,
  signFile,
  strictUtf8,
  type DetachedCheck,
  type DetachedRefusal,
} from "./detached";

export async function sign(c: RunContext): Promise<Outcome> {
  const keyId = pgpSignerId(c);
  if (!keyId) {
    return fail(
      c.myKeys.some((k) => isPgpRecord(k) && k.revoked)
        ? t("workspace_error_signing_key_revoked")
        : c.myKeys.length > 0
          ? t("workspace_error_no_signing_key_ssh")
          : t("workspace_error_no_signing_key"),
    );
  }
  const hold = c.files.length === 0 ? hiddenCharsHold(c) : null;
  if (hold) return hold;
  // Before the unlock: a file too big to hold shouldn't cost a prompt.
  const tooBig = c.files.find((f) => f.size > MAX_DETACHED_FILE_BYTES);
  if (tooBig) {
    return fail(
      t("workspace_error_sign_file_too_large", {
        name: displayFileName(tooBig.name),
        limit: MAX_DETACHED_FILE_LABEL,
      }),
    );
  }
  const keyHandle = await ensureUnlocked(c, keyId);
  if (typeof keyHandle !== "number") return keyHandle;

  let outcome: Outcome;
  if (c.files.length > 0) {
    const results: FileResult[] = [];
    const detached: string[] = [];
    for (const file of c.files) {
      const signed = await signFile(file, keyHandle);
      const name = outputFileName("sign", [file.name], false);
      if (signed.detached) detached.push(name);
      results.push({
        name,
        data: new TextEncoder().encode(signed.armored),
      });
    }
    nameApart(results);
    autoDownload(c, true, { files: results });
    outcome = {
      kind: "done",
      files: results,
      // A detached signature is useless without its file: say which.
      status:
        results.length === 1 && detached.length === 1
          ? t("workspace_status_signed_detached", {
              signature: results[0].name,
              name: displayFileName(c.files[0].name),
            })
          : detached.length > 0
            ? t("workspace_files_signed_detached", {
                count: results.length,
                names: detached.join(", "),
              })
            : results.length > 1
              ? tn("workspace_files_signed", results.length)
              : null,
    };
  } else {
    const signed = await pgpOps.signWithHandle(c.getInput(), keyHandle);
    autoDownload(c, false, { text: signed });
    outcome = { kind: "done", text: signed };
  }
  captureHistory({
    op: "sign",
    recipients: [],
    signed: true,
    ...(c.files.length > 0
      ? { files: c.files.map((f) => ({ name: f.name, size: f.size })) }
      : { content: c.getInput() }),
  });
  return outcome;
}

function detachedRefusal(r: DetachedRefusal): Outcome {
  switch (r.kind) {
    case "too-large":
      return fail(
        t("workspace_error_verify_file_too_large", {
          name: displayFileName(r.name),
          limit: MAX_DETACHED_FILE_LABEL,
        }),
      );
    case "no-file":
      return fail(t("app_error_detached_needs_file"));
    case "ambiguous":
      return fail(
        t("workspace_error_detached_ambiguous", {
          name: displayFileName(r.signature),
        }),
      );
    case "no-signature":
      return fail(
        t("workspace_error_detached_no_signature", {
          name: displayFileName(r.name),
        }),
      );
    case "misnamed":
      return fail(
        t("workspace_error_detached_misnamed", {
          name: displayFileName(r.name),
        }),
      );
  }
}

/** Every file a detached signature was checked with is named on the
 *  verdict, so no staged file leaves the result unseen. */
function withPairing(
  verdict: Partial<RunResult>,
  checked: DetachedCheck["checked"],
): Partial<RunResult> {
  if (!verdict.verdict || checked.length === 0) return verdict;
  const pairing = checked
    .map((c) =>
      t("workspace_detached_checked_with", {
        name: displayFileName(c.name),
        signature: displayFileName(c.signature),
      }),
    )
    .join(" · ");
  const note = [verdict.verdict.note, pairing].filter(Boolean).join(" · ");
  return { ...verdict, verdict: { ...verdict.verdict, note } };
}

export async function verify(c: RunContext): Promise<Outcome> {
  try {
    // Detached signatures first, each against the file it covers.
    const detached = await checkDetached(c.files, {
      isSignature: pgpOps.isDetachedSignature,
      verify: (data, signature) =>
        pgpOps.verifyDetached({
          data,
          signature,
          verificationPublicKeys: verificationKeys(c),
        }),
      maxDataBytes: MAX_DETACHED_FILE_BYTES,
    });
    if ("kind" in detached) return detachedRefusal(detached);
    const { checked, rest } = detached;
    // Size first: nothing past the engine's cap can verify.
    const tooLarge = rest.find((f) => f.size > MAX_VERIFY_FILE_BYTES);
    if (tooLarge) {
      return fail(
        t("workspace_error_verify_file_too_large", {
          name: displayFileName(tooLarge.name),
          limit: MAX_VERIFY_FILE_LABEL,
        }),
      );
    }
    const inputs: { name: string; text: string }[] = [];
    if (c.files.length === 0) inputs.push({ name: "", text: c.getInput() });
    for (const f of rest) {
      const text = strictUtf8(await fileBytes(f));
      if (text === null) {
        return fail(
          t("workspace_error_verify_not_utf8", {
            name: displayFileName(f.name),
          }),
        );
      }
      inputs.push({ name: f.name, text });
    }
    // Every staged file: a verdict under a list must speak for all of it.
    const results: { name: string; result: VerifyResult }[] = [...checked];
    for (const input of inputs) {
      const result = await heldBackIfCapped(
        pgpOps.verify({
          signedMessage: input.text,
          verificationPublicKeys: verificationKeys(c),
          maxOutputBytes: c.cap,
        }),
      );
      // An inline-signed message can be compressed.
      withinCap(c, { data: result.text });
      results.push({ name: input.name, result });
    }

    const failed = results.find(
      ({ result }) =>
        result.signatureStatus === "invalid" ||
        result.signatureStatus === "unsigned",
    );
    if (failed) {
      return {
        kind: "error",
        error: {
          message: checked.some((d) => d.result === failed.result)
            ? t("workspace_error_detached_mismatch", {
                name: displayFileName(failed.name),
              })
            : failed.result.signatureStatus === "invalid"
              ? t("workspace_error_signature_invalid")
              : t("workspace_error_not_signed"),
          ...(results.length > 1 ? { detail: failed.name } : {}),
        },
      };
    }
    if (results.length > 1) {
      return {
        kind: "done",
        ...withPairing(batchVerdict(c, results), checked),
      };
    }
    const only = results[0].result;
    // A detached check has no text: the file is the content, already here.
    if (checked.length > 0) {
      const verdict = withPairing(signatureVerdict(c, only), checked);
      // Name the file on the card: "dragon.gif is signed", not just "verified".
      return only.signatureStatus === "valid"
        ? {
            kind: "done",
            ...verdict,
            status: t("workspace_detached_verified", {
              name: displayFileName(checked[0].name),
            }),
          }
        : { kind: "done", ...verdict };
    }
    if (only.signatureStatus === "valid") {
      autoDownload(c, c.files.length > 0, { text: only.text });
    }
    // Show what was SIGNED -- the engine's text, not the paste.
    return {
      kind: "done",
      text: only.text,
      ...signatureVerdict(c, only, { text: only.text }),
    };
  } catch (e) {
    if (e instanceof HeldBackForSize) return { kind: "held-back" };
    return {
      kind: "error",
      error: presentError(e, t("workspace_error_verify_failed")),
    };
  }
}

/** Single staged .zip only; gated upstream. */
export async function signCrx(
  c: RunContext,
  crxKey: CrxSigningKeyBlob,
  password?: string,
): Promise<Outcome> {
  try {
    const crx = await signZipWithCrxKey(
      crxKey,
      await fileBytes(c.files[0]),
      password ? { password } : {},
    );
    const base = c.files[0].name.replace(/\.(zip|crx)$/i, "");
    const name = `${base}.crx`;
    return {
      kind: "done",
      files: [{ name, data: crx }],
      status: t("workspace_status_crx_signed", { name }),
    };
  } catch (e) {
    // Backing out of the passkey prompt is a decision, not a failure.
    if (isWebAuthnCancel(e)) return NONE;
    return password
      ? { kind: "rejected", message: t("workspace_error_crx_wrong_password") }
      : {
          kind: "error",
          error: presentError(e, t("workspace_error_crx_sign_failed")),
        };
  }
}

export async function verifyCrx(c: RunContext): Promise<Outcome> {
  try {
    const r = await verifyCrxFile(await fileBytes(c.files[0]));
    return r.valid
      ? {
          kind: "done",
          status: t("workspace_status_crx_valid", { id: r.extensionId ?? "" }),
        }
      : {
          kind: "error",
          error: presentError(r.error, t("workspace_error_crx_invalid")),
        };
  } catch (e) {
    // Malformed input is `valid:false`; a throw is unexpected (read failed).
    return {
      kind: "error",
      error: presentError(e, t("workspace_error_read_file")),
    };
  }
}
