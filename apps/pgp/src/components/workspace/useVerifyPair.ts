import { useEffect, useRef, useState } from "react";

import { t } from "~/lib/i18n";
import * as pgpOps from "~/lib/pgp/operations";
import { toast } from "~/lib/toast";
import { displayFileName } from "~/lib/utils/file-name";
import {
  looksLikeSignatureName,
  MAX_SIGNATURE_BYTES,
} from "./operations/detached";
import type { Workspace } from "./useWorkspace";

/** Verify's two slots, once a staged file is a detached signature. */
export interface VerifyPair {
  signature: File | null;
  /** The file the signature is checked against. */
  data: File | null;
  /** Why the signature can't be used; shown in its slot. */
  problem: string | null;
}

// The engine decides what is a signature; each File is asked once.
const verdicts = new WeakMap<File, Promise<boolean>>();

function isSignature(file: File): Promise<boolean> {
  let v = verdicts.get(file);
  if (!v) {
    v =
      file.size > MAX_SIGNATURE_BYTES
        ? Promise.resolve(false)
        : file
            .arrayBuffer()
            .then((b) => pgpOps.isDetachedSignature(new Uint8Array(b)))
            .catch(() => false);
    verdicts.set(file, v);
  }
  return v;
}

/**
 * Verify mode's detached check: which staged file is the signature and
 * which the file it signs, one of each. A newer file of a role replaces
 * the older; a complete pair is checked straight away (nothing to unlock).
 */
export function useVerifyPair(
  ws: Workspace,
  { vaultSettling }: { vaultSettling: boolean },
): VerifyPair | null {
  const { state: s, dispatch } = ws;
  const verifying = s.mode === "verify";
  const [classified, setClassified] = useState<{
    files: File[];
    signatures: Set<File>;
  } | null>(null);
  // Arrival order, for "the newer one wins".
  const arrived = useRef(new WeakMap<File, number>());
  const nextArrival = useRef(0);
  const checkedStaged = useRef(-1);

  useEffect(() => {
    if (!verifying || s.files.length === 0) return;
    for (const f of s.files) {
      if (!arrived.current.has(f)) {
        arrived.current.set(f, nextArrival.current++);
      }
    }
    let live = true;
    const files = s.files;
    void Promise.all(files.map(isSignature)).then((sig) => {
      if (!live) return;
      setClassified({
        files,
        signatures: new Set(files.filter((_, i) => sig[i])),
      });
    });
    return () => {
      live = false;
    };
  }, [verifying, s.files]);

  const current =
    verifying && classified?.files === s.files ? classified : null;
  const signatures = current
    ? s.files.filter((f) => current.signatures.has(f))
    : [];
  const data = current ? s.files.filter((f) => !current.signatures.has(f)) : [];

  // One check at a time: keep the newest of each role.
  const crowded = signatures.length > 1 || data.length > 1;
  useEffect(() => {
    if (signatures.length === 0 || !crowded) return;
    const newest = (fs: File[]) =>
      fs.reduce<File | null>(
        (a, f) =>
          !a || (arrived.current.get(f) ?? 0) >= (arrived.current.get(a) ?? 0)
            ? f
            : a,
        null,
      );
    const keep = [newest(signatures), newest(data)].filter(
      (f): f is File => f !== null,
    );
    const replaced = s.files.filter((f) => !keep.includes(f));
    dispatch({ type: "files-kept", files: keep });
    toast.info(
      t("workspace_verify_one_pair", {
        name: replaced.map((f) => displayFileName(f.name)).join(", "),
      }),
    );
  });

  const pair: VerifyPair | null =
    signatures.length === 0 || crowded
      ? null
      : {
          signature: signatures[0],
          data: data.at(0) ?? null,
          problem: looksLikeSignatureName(signatures[0].name)
            ? null
            : t("workspace_error_detached_misnamed", {
                name: displayFileName(signatures[0].name),
              }),
        };

  const ready =
    pair?.data !== null &&
    pair?.problem === null &&
    s.run.kind === "idle" &&
    !vaultSettling;
  useEffect(() => {
    if (!ready || checkedStaged.current === s.staged) return;
    // Once per staged pair: Back to the slots doesn't re-run it.
    checkedStaged.current = s.staged;
    void ws.execute();
  });

  return pair;
}
