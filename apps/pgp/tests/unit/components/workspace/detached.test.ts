import { describe, expect, it, vi } from "vitest";

import {
  checkDetached,
  type DetachedDeps,
} from "~/components/workspace/operations/detached";
import type { SignatureStatus, VerifyResult } from "~/lib/pgp/types";

vi.mock("~/lib/pgp/operations", () => ({}));

// A fake engine. "SIG:<content>" is a signature over exactly <content>;
// "SIG?:<content>" is one by a signer we don't hold.
const enc = new TextEncoder();
const dec = new TextDecoder();
const file = (name: string, content: string | Uint8Array<ArrayBuffer>) =>
  new File([typeof content === "string" ? enc.encode(content) : content], name);

function result(status: SignatureStatus): VerifyResult {
  return {
    text: "",
    signatureValid: status === "valid",
    signatureStatus: status,
    signerKeyId: status === "valid" ? "A".repeat(40) : null,
    signedAt: null,
    signerKeyCurrent: true,
    otherSignerKeyIds: [],
    unverifiedSignatures: 0,
    intendedRecipients: [],
  };
}

const deps: DetachedDeps = {
  isSignature: (b) => Promise.resolve(/^SIG\??:/.test(dec.decode(b))),
  verify: (data, signature) => {
    const sig = dec.decode(signature);
    const covers = sig.slice(sig.indexOf(":") + 1) === dec.decode(data);
    if (!covers) return Promise.resolve(result("invalid"));
    return Promise.resolve(
      result(sig.startsWith("SIG?:") ? "unknown_key" : "valid"),
    );
  },
  maxDataBytes: 1024,
};

const statuses = (r: Awaited<ReturnType<typeof checkDetached>>) =>
  "checked" in r
    ? r.checked.map((c) => `${c.name}:${c.result.signatureStatus}`)
    : r;

describe("checkDetached", () => {
  it("leaves everything alone when no file is a signature", async () => {
    const files = [file("a.asc", "-----BEGIN PGP SIGNED MESSAGE-----")];
    expect(await checkDetached(files, deps)).toEqual({
      checked: [],
      rest: files,
    });
  });

  it("pairs a browser's renamed download: x.gif (1).asc", async () => {
    const r = await checkDetached(
      [file("x.gif (1).asc", "SIG:gif-bytes"), file("x.gif", "gif-bytes")],
      deps,
    );
    expect(statuses(r)).toEqual(["x.gif:valid"]);
  });

  it("pairs by what verifies, whatever the names say", async () => {
    const r = await checkDetached(
      [
        file("b.png.asc", "SIG:aaa"),
        file("a.png.asc", "SIG:bbb"),
        file("a.png", "aaa"),
        file("b.png", "bbb"),
      ],
      deps,
    );
    expect(statuses(r)).toEqual(["a.png:valid", "b.png:valid"]);
  });

  it("a name ending .asc is not a signature unless its content is one", async () => {
    const files = [file("photo.png", "png"), file("photo.png.asc", "nope")];
    expect(await checkDetached(files, deps)).toEqual({
      checked: [],
      rest: files,
    });
  });

  it("shows a lone file's real verdict when its signature doesn't verify", async () => {
    const tampered = await checkDetached(
      [file("x.gif", "gif-bytes!"), file("renamed.sig", "SIG:gif-bytes")],
      deps,
    );
    expect(statuses(tampered)).toEqual(["x.gif:invalid"]);
    const stranger = await checkDetached(
      [file("x.gif", "gif-bytes"), file("x.gif.asc", "SIG?:gif-bytes")],
      deps,
    );
    expect(statuses(stranger)).toEqual(["x.gif:unknown_key"]);
  });

  it("without proof, falls back only to the file the signature is named for", async () => {
    const r = await checkDetached(
      [
        file("x.gif", "tampered"),
        file("y.gif", "other"),
        file("x.gif (2).asc", "SIG:x-bytes"),
      ],
      deps,
    );
    // x.gif gets its real verdict; y.gif still needs a signature of its own.
    expect(r).toEqual({ kind: "no-signature", name: "y.gif" });
  });

  it("refuses to guess between files when nothing verifies", async () => {
    const r = await checkDetached(
      [file("x.gif", "1"), file("y.gif", "2"), file("sig.asc", "SIG:3")],
      deps,
    );
    expect(r).toEqual({ kind: "ambiguous", signature: "sig.asc" });
  });

  it("a signature alone asks for its file", async () => {
    expect(await checkDetached([file("x.gif.asc", "SIG:x")], deps)).toEqual({
      kind: "no-file",
      signature: "x.gif.asc",
    });
  });

  it("every other staged file must be covered by a signature", async () => {
    const r = await checkDetached(
      [file("x.gif", "x"), file("x.gif.asc", "SIG:x"), file("extra.bin", "?")],
      deps,
    );
    expect(r).toEqual({ kind: "no-signature", name: "extra.bin" });
  });

  it("signed messages staged alongside still verify on their own", async () => {
    const message = file("note.asc", "-----BEGIN PGP SIGNED MESSAGE-----\nhi");
    const r = await checkDetached(
      [file("x.gif", "x"), file("x.gif.asc", "SIG:x"), message],
      deps,
    );
    expect(r).toEqual({
      checked: [expect.objectContaining({ name: "x.gif" })],
      rest: [message],
    });
  });

  it("refuses a file too large to hold before reading it", async () => {
    const r = await checkDetached(
      [file("big.iso", new Uint8Array(2048)), file("big.iso.asc", "SIG:x")],
      deps,
    );
    expect(r).toEqual({ kind: "too-large", name: "big.iso" });
  });
  it("names the signature each file was checked with", async () => {
    const r = await checkDetached(
      [file("x.gif (1).asc", "SIG:x"), file("x.gif", "x")],
      deps,
    );
    expect("checked" in r && r.checked.map((c) => c.signature)).toEqual([
      "x.gif (1).asc",
    ]);
  });

  it("refuses a signature not named like one: a script is never a signature", async () => {
    const r = await checkDetached(
      [file("tool.tar.gz", "t"), file("install.sh", "SIG:t")],
      deps,
    );
    expect(r).toEqual({ kind: "misnamed", name: "install.sh" });
  });
});
