// Builds gpg-wasm into a private temp dir, validates it, then renames files
// into pkg/. A failed check exits non-zero so turbo never caches a bad .wasm,
// and concurrent builds can't interleave writes into pkg/.
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const crate = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "../gpg-wasm",
);
const pkg = path.join(crate, "pkg");
const tmpName = `pkg-tmp-${process.pid}`;
const tmp = path.join(crate, tmpName);

try {
  execFileSync(
    "wasm-pack",
    ["build", "--target", "web", "--release", "--out-dir", tmpName],
    { cwd: crate, stdio: "inherit" },
  );

  const bytes = fs.readFileSync(path.join(tmp, "gpg_wasm_bg.wasm"));
  if (!WebAssembly.validate(bytes)) {
    throw new Error(
      `gpg_wasm_bg.wasm is not valid wasm (header ${bytes.subarray(0, 4).toString("hex")})`,
    );
  }

  fs.mkdirSync(pkg, { recursive: true });
  for (const name of fs.readdirSync(tmp)) {
    fs.renameSync(path.join(tmp, name), path.join(pkg, name));
  }
} finally {
  fs.rmSync(tmp, { recursive: true, force: true });
}
