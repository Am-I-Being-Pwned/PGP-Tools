# PGP Tools — Security Architecture

For auditors, security-curious users, and anyone who wants to verify
the claim "private keys never leave the WASM sandbox in plaintext."
If a claim here disagrees with the code, the code wins.

---

## 1. What we defend

- **Passive** inspection of the V8 heap: private key material is never
  present in the JS heap, so a memory-scraping bug, a heap snapshot, or
  a crash dump of the JS heap yields only encrypted blobs. Verified by
  `tests/e2e/heap.spec.ts`.
  This does **not** extend to code _executing_ in the side-panel realm.
  A compromised UI dependency does not need the heap — it can call the
  WASM exports directly. See §8.10.
- Forensic recovery of plaintext key material after the user is done
  with a key (drop / lock / idle).
- Surprise passkey ceremonies after a system-initiated lock — the
  user must click Unlock first.
- Cross-blob substitution: ciphertext AAD is bound to the key's identity
  — the cert fingerprint, the CRX extension id, or the SSH key's SHA-256
  fingerprint — under a per-key-type prefix, so swapping two encrypted-key
  blobs on disk fails authentication, whether they are the same key type
  or not.
- Outbound network exfiltration (§7) — with two deliberate exceptions,
  both of them key-discovery lookups: the background service worker may
  reach `https://api.github.com/users/` and
  `https://keys.openpgp.org/vks/v1/`, and only those. Neither is reachable
  by any code path unless the `keyDiscoveryEnabled` preference is on (it
  is on by default, and off in the strictest security preset). The side
  panel, which is the realm that holds key handles and composed
  plaintext, is still pinned to `connect-src 'self'`. Read §7 before
  relying on this line.

What we do **not** defend is in §8.

---

## 2. Trust boundary

```
                       ┌──────────────────────────────────────┐
                       │         WASM linear memory           │
                       │  (Rust / Sequoia-PGP, gpg-wasm/)     │
                       │                                      │
   passwords / PRF ───►│  Zeroizing<Vec<u8>>                  │
   passphrase      ───►│  Sequoia Password (Protected<Vec<u8>>)│
                       │   — only in decrypt_cert_secrets,    │
                       │     encrypt_cert_for_export          │
   armored input   ───►│  Zeroizing<Vec<u8>> (Drop zeroizes)  │
                       │  KEY_STORE: protected::HandleStore   │
                       │   (HashMap<u32, Zeroizing<Vec<u8>>>) │
                       │                                      │
                       │  ↑ entries inserted ONLY by         │
                       │     unlockWithPassword / unlockWithPrf│
                       │                                      │
                       │  sibling stores, same type, separate │
                       │  instances (§4, §10, §13):           │
                       │   CRX_KEY_STORE  — RSA PKCS#8 DER    │
                       │   SSH_KEY_STORE  — OpenSSH priv key  │
                       │                                      │
                       │  at-rest envelope for all three:     │
                       │   protected::seal_with_* / open_*    │
                       └────────────┬─────────────────────────┘
                                    │
              wasm-bindgen boundary │ (memcpy in / out)
                                    ▼
   ┌──────────────────────────────────────────────────────────┐
   │            JavaScript (side-panel context)               │
   │                                                          │
   │  src/lib/pgp/wasm-public.ts   ── no secret material          │
   │  src/lib/pgp/wasm-secrets.ts  ── carries secrets in/out;     │
   │                              every fn documents its      │
   │                              zeroize contract            │
   │                                                          │
   │  React components ── only see public material + opaque   │
   │                       u32 KEY_STORE handles              │
   └──────────────────────────────────────────────────────────┘
```

Private-key material crosses from WASM into JS in only two places:

- `getKeyArmored(handle)` — plaintext armored, gated by a
  type-to-confirm ("EXPORT") UI.
- `encryptKeyForExportWithHandle(handle, passphrase)` — armored cert
  re-encrypted under a user-supplied export passphrase.

Both are user-initiated destructive-export paths _in the UI_. Neither is
enforced as such at the WASM boundary — the type-to-confirm gate is React
state, not a capability check. Code running in the side-panel realm can
call either export directly. See §8.10.

---

## 3. File map

| #   | File                                           | What's in it                                                                                                                                                                                                             |
| --- | ---------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| 1   | `apps/pgp/SECURITY.md` (this file)             | The contract                                                                                                                                                                                                             |
| 2   | `apps/pgp/gpg-wasm/src/lib.rs`                 | The WASM crate root; its sibling modules (`key_store.rs`, `protect.rs`, `sessions.rs`, `decrypt.rs`, ...) are the actual sandbox.                                                                                        |
| 2a  | `apps/pgp/gpg-wasm/src/crx.rs`                 | RSA-2048 CRX (Chrome extension) signer/verifier. Separate `CRX_KEY_STORE`; see §10.                                                                                                                                      |
| 2b  | `apps/pgp/gpg-wasm/src/age.rs`                 | age encrypt/decrypt to imported SSH keys (`ssh-ed25519`, `ssh-rsa`). Separate `SSH_KEY_STORE`; see §13.                                                                                                                  |
| 2c  | `apps/pgp/gpg-wasm/src/protected.rs`           | The at-rest envelope every key type is sealed by (`seal_with_*` / `open_*`), plus the generic `HandleStore`. See §5, §13.                                                                                                |
| 5b  | `apps/pgp/src/lib/age/`                        | JS-side age coordinator and SSH-identity import/unlock/drop. Holds recipient lines and `u32` handles; no key material.                                                                                                   |
| 5a  | `apps/pgp/src/lib/crx/`                        | JS-side CRX key storage, sign/verify coordinator, and backup (de)serialization.                                                                                                                                          |
| 3   | `apps/pgp/src/lib/pgp/wasm.ts`                 | JS-side barrel.                                                                                                                                                                                                          |
| 4   | `apps/pgp/src/lib/pgp/wasm-public.ts`          | Wasm wrappers that don't carry secrets.                                                                                                                                                                                  |
| 5   | `apps/pgp/src/lib/pgp/wasm-secrets.ts`         | Wasm wrappers that do, each with a `@secret-handling` block.                                                                                                                                                             |
| 6   | `apps/pgp/src/lib/protection/protect-flow.ts`  | Generate/import/protect. Owns the `Uint8Array.fill(0)` calls.                                                                                                                                                            |
| 7   | `apps/pgp/src/hooks/useKeySession.ts`          | KEY_STORE lifetime in JS (handle map, idle-/visibility-/OS-idle locks).                                                                                                                                                  |
| 8   | `apps/pgp/src/entrypoints/sidepanel/App.tsx`   | Auto-lock wiring + workspace-draft persistence.                                                                                                                                                                          |
| 8a  | `apps/pgp/src/entrypoints/welcome/Welcome.tsx` | First-install welcome page; only does `chrome.sidePanel.open` from a user-gesture click. No secret material.                                                                                                             |
| 8b  | `apps/pgp/src/entrypoints/background.ts`       | Service worker. Context menus + welcome tab, the two key-discovery lookups (§7, §7.1), and the pending-op channel. No wasm, no keys -- but it writes the user's raw selection to `chrome.storage.session` unsealed (§7). |
| 9   | `apps/pgp/src/lib/network-lockdown.ts`         | Frozen `globalThis.fetch`; blocks XHR/WS/EventSource/RTC/sendBeacon.                                                                                                                                                     |
| 10  | `apps/pgp/scripts/audit-network.mjs`           | Build-time per-context census: worker = 2 fetches, pinned apart to api.github.com and keys.openpgp.org; pages = no code that can name a remote destination.                                                              |
| 11  | `apps/pgp/src/lib/storage/history.ts`          | Opt-in operation history. Segmented AES-256-GCM blobs under the contacts session key; holds message content. See §11.                                                                                                    |
| 11a | `apps/pgp/src/lib/storage/integrity.ts`        | Freshness ledger (local-only, sealed): per-store generations for rollback/deletion warnings, and the append-only revocation floor. See §17.                                                                              |
| 11b | `apps/pgp/src/lib/storage/vault-state.ts`      | Whether a vault exists, read from the vault rather than the forgeable bootstrap; the only erase path. See §17.                                                                                                           |
| 12  | `apps/pgp/src/lib/workspace-draft.ts`          | In-progress composer text, encrypted under a separate in-WASM draft session key (§6).                                                                                                                                    |
| 13  | `apps/pgp/src/lib/security/threat-model.ts`    | This document's attack model as typed data. `threat-model.test.ts` fails if a claimed defence names no live test.                                                                                                        |
| 14  | `apps/pgp/scripts/audit-invariants.mjs`        | Build-time enforcement of §9. Replaces running those greps by hand.                                                                                                                                                      |
| 15  | `apps/pgp/gpg-wasm/src/rng.rs`                 | ChaCha20 CSPRNG between us and `crypto.getRandomValues`. See §12 for what it does and does not cover.                                                                                                                    |

---

## 4. KEY_STORE invariant

`KEY_STORE` (Rust: a `protected::HandleStore`, i.e.
`HashMap<u32, Zeroizing<Vec<u8>>>`) is the in-WASM cache of
unlocked private keys. There is exactly one insert site:
`parse_and_store_private_key`, called only from `unlock_with_password`
and `unlock_with_prf`. Every entry traces back to a user-initiated
unlock.

```sh
grep -n 'insert_key' apps/pgp/gpg-wasm/src/key_store.rs
# → the fn definition, 1 shipping call site (parse_and_store_private_key),
#   and 1 call site inside a `#[cfg(test)]` fn (`store_key`, a unit-test
#   shim that predates the unlock-only rule and is compiled out of release
#   builds). Don't eyeball this — `scripts/audit-invariants.mjs` encodes the
#   cfg(test) exemption and fails the build if a non-test call site appears.

grep -n 'parse_and_store_private_key' apps/pgp/gpg-wasm/src/key_store.rs
# → the fn definition + 2 call sites (unlock_with_password, unlock_with_prf)
```

Generation and import (`generateProtectedWith*`,
`protectImportedWith*`) build the cert in WASM, encrypt it, and drop
it at function exit. They never insert into KEY_STORE.

Cached generation (`cache: true`) chains an `unlockWith*` against the
new blob using the credentials the user just provided, so the
KEY_STORE entry still comes from an unlock path.

"Unlock keys with the vault" (§14) is the same story from the other
side: the master passkey ceremony is a user-initiated unlock, and the
keys it opens go through `unlock_with_prf` exactly like a per-key
prompt would. `reprotect_key_with_prf` (the re-seal primitive)
reads a live handle and **inserts nothing**; the re-sealed blob only
ever enters KEY_STORE through a later unlock.

Key edits (`subkeys.rs` `edit_key_with_password` / `edit_key_with_prf`:
add, replace, revoke or delete a subkey, change a subkey's or the whole
key's expiry, and via `key_edits.rs` add, promote or revoke a user ID or
revoke the key) open the
sealed blob, edit the cert and re-seal it under the same credential in one
call, like generation: **they insert nothing**. The public cert and the
new blob go back to JS; `replaceKeyMaterial` stores them only if the
entry still holds the ciphertext the edit started from. If the key was
unlocked, `runSubkeyEdit` then reopens the NEW blob through
`unlockWith*` with the credential the user just gave, and the session
swaps its handle for that one, so the edited key enters KEY_STORE
through an unlock path like any other.

Changing a key's protection (`protect.rs` `rekey_from_password` /
`rekey_from_prf`) is the same shape: the CURRENT credential opens the
blob and the new password or PRF output seals it in one call, which
inserts nothing. The current credential is required even when the key
is unlocked, so a session left open can't move a key to an attacker's
password. `runChangeProtection` stores only the new seal
(`replaceKeyProtection`), through the same compare-and-swap, and an
unlocked key is reopened from the new blob.
The session's `adopter` captures the lock generation when an edit
STARTS, so a lock during the edit (Argon2, WebAuthn) drops the reopened
handle instead of unlocking the key behind the lock screen (INVARIANT 1
in `useKeySession.ts`). If the new handle doesn't go live (the reopen
fails, or any lock moved the generation on), the adopter drops the key's
pre-edit handle too, so the old cert never stays unlocked; the edit is
saved either way and still counts as done. The master re-seal (`replaceKeyProtection`) is
compare-and-swapped too: a re-seal opened before an edit would otherwise
bring the pre-edit secret cert back under the edited public half.

A new user ID's self-signature is built from the primary user ID's
binding as a template (same preferences, flags and key validity);
Sequoia drops the template's creation time and issuer and re-salts it.
Subpackets that would change what the new binding means (revocation
keys, non-exportability, trust and regex, embedded signatures, its own
expiry, notations) and the whole unhashed area are dropped, so an
imported key with odd ones doesn't pass them on. User ID text is checked
in the engine (`new_userid_text`): nothing `sanitize_untrusted` would
strip (control, bidi, zero-width), no `<>()@` in the name or `<>()` in
the comment, no lookalike-script word (`mixes_scripts`), one plausible
address, at most 256 bytes. So what other apps show is what this one
shows, and the text `keyInfo.userIds` returns names it back exactly.
Adding an address a contact already uses is allowed (a shared inbox)
but flagged before saving. A new main user ID must be strictly newer
than the current main one's binding, since Sequoia breaks a same-second
tie by byte order. Revoking a user ID never leaves the key without a
live one. After any edit the keyring's `userIds` are replaced with the
engine's list, so names, the key card and identity-conflict checks
follow the cert.

A revoked own key is marked `revoked` in the keyring (by the edit, or
on import). It still decrypts, but the workspace never offers it as a
signer or recipient and encrypt-to-self skips it, even as the default.
The engine refuses too: `signing_keypair` checks the cert's own
revocation, because Sequoia's per-key `.revoked(false)` lets the keys
of a revoked cert through.

A revocation CERTIFICATE imported for your own key (`saveOwnRevocation`)
changes only the public half and sets `revoked`: the certificate exists
for when the secret half can't be opened, so it asks for no credential
and leaves the seal as it was. The engine check above therefore doesn't
see it; `pgpSignerId` and `buildEncryptRecipients` (which read
`revoked`) are what keep it from signing or being encrypted to. Edits
stay closed (the public primary reads revoked), an older private copy
is refused on import, and the merge is compare-and-swapped against the
public key the preview read. A private backup exported afterwards still
lacks the revocation: keep the certificate with it.

CRX signing keys (§10) and imported SSH identities (§13) live in
**separate** stores — `CRX_KEY_STORE` and `SSH_KEY_STORE` — and never
touch `KEY_STORE`, so this invariant is unaffected: `insert_key` still
has exactly one shipping call site. All three are distinct
`thread_local!` instances of the same `protected::HandleStore` type, and
a store is only reachable through the module that declares it, which is
what keeps "KEY_STORE holds OpenPGP certs and is populated only by the
unlock paths" a checkable claim rather than a convention. Handles come
from the crate-wide monotonic `next_handle`, so no two stores ever issue
the same `u32`.

---

## 5. Zeroization — per-secret lifetime

| Secret                                         | Created in                                                                 | Zero / drop point                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               | File                                                                                             |
| ---------------------------------------------- | -------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------ |
| Typed password (JS string)                     | React `<input>` state                                                      | `setX("")`; V8 GC eventually reclaims                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           | dialog components                                                                                |
| Password bytes (`Uint8Array`) for wasm         | `TextEncoder.encode(password)`                                             | `.fill(0)` in `finally`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         | `protect-flow.ts`, `useKeySession.ts`, dialog components                                         |
| Argon2id-derived AES key (Rust)                | `argon2_derive`                                                            | `derived.zeroize()` after AES-GCM                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               | `protected.rs` `seal_with_password` / `open_with_password` (all key types)                       |
| HKDF-derived AES key (Rust)                    | `Hkdf::expand` into `vec![0u8; 32]`                                        | `derived.zeroize()` after AES-GCM                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               | `protected.rs` `seal_with_prf` / `open_with_prf` (all key types)                                 |
| Sequoia `Password`                             | `Password::from(bytes)`                                                    | Drop (Sequoia uses `Protected<Vec<u8>>`)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        | `s2k.rs` `decrypt_cert_secrets`, `key_store.rs` `encrypt_cert_for_export`                        |
| Wasm-side password / PRF `Vec<u8>` (owned)     | wasm-bindgen marshals from JS `Uint8Array`                                 | `Zeroizing::new(...)` on entry — every secret param is taken by value                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           | all `_with_password` / `_with_prf` fns, incl. the three unlock/contacts entry points             |
| JS-side OpenSSH key-file `Uint8Array`          | `new TextEncoder().encode(text)` before the wasm call                      | `.fill(0)` in a `finally`. NOTE: the source `text` is an immutable JS string and cannot be zeroized, so this scrubs one additional copy rather than eliminating the exposure                                                                                                                                                                                                                                                                                                                                                                                                                                    | `src/lib/import/prepare.ts` (`sshPrivateKeyFormatRejection` call), `src/lib/age/protect-flow.ts` |
| WebAuthn PRF output                            | `authenticateAndGetPrf`                                                    | `prfOutput.fill(0)` in `finally`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                | `protect-flow.ts`, `useKeySession.ts`, master/onboarding screens                                 |
| Plaintext serialized cert (Rust)               | `cert.as_tsk().to_vec()`                                                   | `Zeroizing<Vec<u8>>`, pre-sized to avoid realloc trail                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          | `protect.rs` `serialize_secret_cert`, `key_store.rs` `insert_key`                                |
| KEY_STORE entry (`Zeroizing<Vec<u8>>`)         | `insert_key` -> `HandleStore::insert`                                      | `Drop for Zeroizing`: zeroized on `remove`/replace                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              | `key_store.rs`                                                                                   |
| Cached handle in JS                            | `useKeySession` store (closure-private map)                                | `dropKey` / `closeSshIdentity` on lock / idle, dispatched by key kind. An unlock that resolves AFTER a lock is dropped rather than stored: the store captures a lock generation when the unlock starts and re-checks it before inserting, and insertion has exactly one entry point so a new unlock path cannot bypass it. Unit-tested in `useKeySession.test.ts`, and driven end to end on the SSH passkey path — ceremony held open, master lock, ceremony released — by `tests/e2e/ssh-memory.spec.ts`                                                                                                       | `useKeySession.ts`, `App.tsx` `doMasterLock`                                                     |
| Contacts session AES key                       | `init_contacts_session_with_prf` / `encrypt_canary_and_init_session`       | `set_contacts_key(None)` zeroizes; `dropContactsSession()` on master lock                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       | `sessions.rs`, `App.tsx` `doMasterLock`                                                          |
| AES cipher expanded key schedule               | `Aes256Gcm::new_from_slice`                                                | `zeroize_cipher` after every encrypt/decrypt; aes-gcm's `zeroize` feature (`ZeroizeOnDrop`) as backstop                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         | `aead.rs` `aes_gcm_encrypt`, `aes_gcm_decrypt`                                                   |
| Workspace draft AES key                        | `init_draft_session_if_unset`                                              | `set_draft_key(None)` on `dropDraftSession` (or panel close)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    | `sessions.rs`                                                                                    |
| Encrypted workspace draft                      | App-level `draftCiphertext`                                                | Cleared once `WorkspaceView` rehydrates on unlock                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               | `App.tsx`, `useWorkspace.ts`                                                                     |
| Symmetric message password (`Uint8Array`)      | `TextEncoder.encode(password)` in `src/lib/pgp/operations.ts`              | `.fill(0)` in `finally` on the JS side; `Zeroizing::new(...)` on entry in Rust — `decrypt_with_password` takes the param **owned**, so unlike the `unlock_*` fns there is no un-scrubbed marshalled copy (`T-UNLOCK-PARAM-NOT-OWNED`). The React `<input>` string behind it is immutable and is bounded by the panel's lifetime, as every typed password is                                                                                                                                                                                                                                                     | `src/lib/pgp/operations.ts`, `decrypt.rs` `decrypt_with_password`                                |
| Decrypted message text (user data, not key)    | `decryptWithHandle` / `decryptWithPassword`                                | UI-controlled; cleared on view dismiss / panel close                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            | `WorkspaceView.tsx`                                                                              |
| Clipboard contents after key export            | `clipboard.writeText`                                                      | **Never cleared.** Stays on the clipboard, and in any clipboard history, until the user copies something else; the copy toast says so. `T-CLIPBOARD-EXFIL`                                                                                                                                                                                                                                                                                                                                                                                                                                                      | `useCopyToClipboard` `sensitive`                                                                 |
| Workspace input plaintext (ref + DOM node)     | `useWorkspace` `inputRef` / textarea `#pgp-input`                          | `wipe()` in `doMasterLock` clears the ref, the DOM value and the clear-undo buffer. Uncontrolled on purpose — never in render state. §8.11                                                                                                                                                                                                                                                                                                                                                                                                                                                                      | `useWorkspace.ts`, `App.tsx` `doMasterLock`                                                      |
| Decrypted output plaintext (ref + DOM node)    | `useWorkspace` `outputRef` / the result `<pre>`                            | `wipe()` in `doMasterLock` clears the ref and the node's text. Written via `textContent`, never a React child, so it never enters render state. §8.11                                                                                                                                                                                                                                                                                                                                                                                                                                                           | `useWorkspace.ts`, `OutputArea.tsx`                                                              |
| History segment plaintext JSON (JS)            | `JSON.stringify` → `TextEncoder.encode` in `writeSegment`                  | **NOT zeroized** — the `Uint8Array` is never `.fill(0)`'d and the intermediate JSON string is unzeroizable. See §11.2                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           | `src/lib/storage/history.ts`                                                                     |
| History segment plaintext `&[u8]` (wasm)       | wasm-bindgen mallocs a borrowed copy into linear memory                    | **NOT zeroized as an owned value** — `encrypt_contacts` takes `&[u8]`, so no `Zeroizing` wrapper; up to 64 KB of content per call                                                                                                                                                                                                                                                                                                                                                                                                                                                                               | `sessions.rs` `encrypt_contacts` / `decrypt_contacts`                                            |
| Decrypted segment bytes returned to JS         | `decryptContacts` in `readSegment`                                         | **NOT zeroized** — decoded and dropped without `.fill(0)`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       | `src/lib/storage/history.ts`                                                                     |
| Decrypted history entries (JS objects)         | `loadHistory` → `HistoryPage` state                                        | Component unmount on master lock; nothing module-level. Verified by `tests/e2e/history-memory.spec.ts`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          | `HistoryPage.tsx`, `src/lib/storage/history.ts`                                                  |
| CRX RSA PKCS#8 DER (`CRX_KEY_STORE`)           | `unlock_crx_with_*` → `insert_crx_key`                                     | `Zeroizing<Vec<u8>>`; `dropCrxKey` / drop. Verified present-then-absent by `tests/e2e/crx-memory.spec.ts`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       | `gpg-wasm/src/crx.rs`                                                                            |
| SSH source passphrase (on the user's key file) | wasm-bindgen marshals `source_passphrase` from JS                          | `Zeroizing::new(...)` on entry — taken by value; used once to decrypt the OpenSSH file, dropped at function exit including on error paths                                                                                                                                                                                                                                                                                                                                                                                                                                                                       | `gpg-wasm/src/age.rs` `protect_ssh_identity_with_*`                                              |
| Normalized (unencrypted) OpenSSH private key   | `ssh_key::PrivateKey::to_openssh`, after the source passphrase is stripped | `Zeroizing<Vec<u8>>` over `ssh-key`'s own `Zeroizing<String>`; dropped once sealed. Never crosses to JS. Asserted absent from linear memory after the import call returns, by `tests/e2e/ssh-memory.spec.ts`                                                                                                                                                                                                                                                                                                                                                                                                    | `gpg-wasm/src/age.rs` `normalize_openssh_identity`                                               |
| SSH identity (`SSH_KEY_STORE`)                 | `unlock_ssh_identity_with_*` → `HandleStore::insert_validated`             | `Zeroizing<Vec<u8>>`; `dropSshIdentity` / replace / thread teardown. A payload that fails validation is dropped, and so wiped, before it is reachable. Verified present-then-absent (per-key lock, master lock, vault re-unlock) by `tests/e2e/ssh-memory.spec.ts`; see `T-SSH-KEY-MEMORY` for what that evidence does and does not cover                                                                                                                                                                                                                                                                       | `gpg-wasm/src/age.rs`                                                                            |
| Decrypted age plaintext returned to JS         | `decryptAgeWithHandle`                                                     | Rust-side buffer wiped by the crate's zeroize-on-free allocator when the marshalled copy is freed. **The JS-side copy is a `.slice()` the caller owns, and `src/lib/age/operations.ts` scrubs it -- `.fill(0)` on the UTF-8 branch, where the decoded string is the result and the buffer is surplus. NOT on the binary branch, where the buffer IS the result and ownership passes to the workspace (`zeroizeResultBytes` at master lock). As for the OpenSSH row above: the decoded string is an immutable JS string, is not zeroizable, and outlives the buffer -- this removes one copy, not the exposure** | `gpg-wasm/src/age.rs` `decrypt_age_with_handle`                                                  |

---

## 6. Auto-lock

KEY_STORE entries are dropped on any of:

1. Manual per-key lock (`KeyCard` Lock button).
2. Inactivity timer (only when `autoLockEnabled` is true) — fires
   after `autoLockMinutes` of no activity (5/15/30/60, configurable).
   The timer resets on every `getKeyHandle()` call, so "idle" means
   "idle since last cryptographic use," not "idle since unlock."
3. `chrome.idle.onStateChanged` fires `"locked"` (OS lockscreen,
   always immediate, not user-configurable).
4. The side panel becomes hidden (alt-tab / collapsed / window
   minimised) — only when `lockOnTabAway` is on.
5. `lockAllIfNoCache` after every encrypt/decrypt/sign when
   `neverCacheKeys` is on.
6. The side panel closes. NOTE: this is not an effect-cleanup drop --
   `useKeySession`'s unmount cleanup clears the auto-lock timer and
   releases no handles. What ends the keys' lifetime here is the panel
   being torn down along with the WASM instance holding them, so nothing
   survives; but there is no code performing the drop, and this list
   previously implied there was.

System-initiated locks (2–4) set `masterAutoLocked`, which suppresses
the `MasterUnlockScreen` auto-passkey ceremony — the user must click
Unlock to trigger WebAuthn after a system lock.

In-progress workspace text is encrypted under a separate in-WASM
session key and held at App level as ciphertext; it rehydrates on
re-unlock. See `src/lib/workspace-draft.ts`.

---

> **Fixed, and worth recording.** `src/lib/network-lockdown.ts` is the first
> import in every entrypoint, including the background service worker.
> It referenced `Clipboard.prototype` and `navigator.clipboard`
> unguarded — both document-only APIs that do not exist in a worker
> realm — so reading them threw at module scope and **the service worker
> crashed on startup**. WXT's wrapper logs "The background crashed on
> startup!" and rethrows; nothing else surfaced it. The failure mode was
> silent absence: the context menu was never created (its `onInstalled`
> listener never registered), the keyboard commands never bound, the
> install-time welcome tab never opened, and `setPanelBehavior` never
> ran. This was live in shipped builds through 1.4.4 — verified by
> finding the same reference in that release's `background.js`. No e2e
> exercised the background worker, which is why it survived. The
> document-only pins are now existence-guarded; there is nothing to pin
> in a worker because the API a tap would target is not there.

## 7. Network surface

The extension makes exactly **two** kinds of HTTP call. It used to make
one, and the sentence "the extension never talks to a remote server" was
true until the GitHub recipient lookup shipped. It is not true any more,
and this section says so before it says anything else.

1. **Wasm load**, once per side-panel session:
   `fetch(chrome.runtime.getURL("gpg_wasm_bg.wasm"))` — same-origin
   `chrome-extension://`, fetches the WASM blob from the extension's
   own bundle.

2. **GitHub SSH-key lookup**, `GET https://api.github.com/users/<u>/keys`.
   - **Where.** The background service worker, and only there. The panel
     asks the worker over the message boundary and never issues the
     request itself.
   - **When.** Only on an explicit button press in the import UI. Never
     on a timer, never on install, never on unlock, never on encrypt,
     never as a background refresh. One press, one request.
   - **What it carries.** The username, in the URL path. Nothing else:
     no body (it is a GET), no message content, no key material, no
     vault or installation identifier, no telemetry.
   - **What it does not carry.** No credentials. `network-lockdown.ts`
     forces `credentials: "omit"` and strips `Cookie`, `Authorization`
     and `X-Api-Key`, and the extension holds **no host permission** for
     `api.github.com` — the endpoint answers unauthenticated with
     `access-control-allow-origin: *`, so none is needed and none is
     requested. `host_permissions` and `optional_host_permissions` are
     both absent from the manifest, and the build audit fails if either
     appears.
   - **What it does not buy.** Omitting the cookie means the request is
     not joinable to the user's GitHub account _from the request alone_.
     It is not anonymity. GitHub still learns the username looked up,
     the IP, and the time, and can join on IP with any logged-in
     browsing from the same address. Pasting an `ssh-ed25519 …` line
     does the same job with no network at all and stays first-class.
     `T-GITHUB-LOOKUP-DISCLOSURE`.

3. **Keyserver certificate lookup**, `GET
https://keys.openpgp.org/vks/v1/by-{email,fingerprint,keyid}/<q>`.
   - **Where.** The background service worker, and only there. The panel
     asks the worker over the message boundary and never issues the
     request itself.
   - **When.** Only on an explicit button press in the import UI, and
     only while `keyDiscoveryEnabled` is on — with it off, the field that
     starts a lookup is not rendered and no code path reaches either
     endpoint. Never on a timer, never on install, never on unlock,
     never on encrypt, never as a background refresh. One press, one
     request.
   - **What it carries.** The canonical query — a lowercased address, or
     an uppercase fingerprint or long key id — in the URL path. Nothing
     else: no body (it is a GET), no message content, no key material, no
     vault or installation identifier, no telemetry.
   - **What it does not carry.** No credentials, exactly as above; the
     endpoint answers unauthenticated with `access-control-allow-origin:
*` (measured), so no host permission is needed or requested.
   - **What it does not buy, and why this one is worse than the GitHub
     lookup.** A GitHub lookup discloses an account name; this discloses
     an **email address** — the identity of the person the user is about
     to write to — in the clear in a URL path, to a third party with no
     other reason to know it. Looking up **by fingerprint** discloses
     strictly less (it names a key, not a person) and the same field
     accepts one. Pasting the armored cert does the same job with no
     network at all and stays first-class.
     `T-KEYSERVER-LOOKUP-DISCLOSURE`.
   - **What the service's own verification means.** keys.openpgp.org
     publishes an address only after an email round-trip to it. That is
     **mailbox control at upload time, not identity**, and it is a
     property an attacker who controls or intercepts that mailbox also
     has. It is not verification and the UI does not present it as such.
     `T-KEYSERVER-KEY-SUBSTITUTION`.

**The CSP is no longer uniform, and `connect-src 'self'` is no longer an
extension-wide claim.** It is now two policies:

- **Manifest** (`wxt.config.ts`, applies to every extension realm
  including the MV3 service worker — CSP does reach the worker, verified:
  with plain `connect-src 'self'` the worker's fetch fails, and widened it
  returns 200):
  `connect-src 'self' https://api.github.com/users/ https://keys.openpgp.org/vks/v1/`.
  Note that a manifest is static: the `keyDiscoveryEnabled` preference
  removes the only code path that reaches these origins, it does not and
  cannot narrow this policy.
- **Panel** (`src/entrypoints/sidepanel/index.html`): a
  `<meta http-equiv="Content-Security-Policy" content="connect-src 'self'">`
  tag. Meta CSP can only tighten, never loosen, so the panel realm is
  back to exactly where it was before this feature. Verified in a real
  build: with the manifest widened, the worker's fetch returned 200 while
  the same fetch from the panel failed. This is enforced by the browser
  at document load, **not** by our own same-realm JS, so unlike
  `network-lockdown.ts` it is not subject to §8.10's hook problem.

**The residual, stated rather than glossed.** CSP path-matches the path
and **not the query string**. `https://api.github.com/users/x/keys` is
allowed and so is `…/keys?leak=SECRET` — verified. A `/gists` path is
blocked, so the prefix itself works. The keyserver origin adds a second
host the same channel can be pointed at; it does not change the shape of
the residual. What this means: a compromised
_worker_ bundle could exfiltrate inside a query string on an allowed
path, and no narrower CSP can close that. What bounds it: the worker
is the ORIGIN of one plaintext rather than a router of it:
`contextMenus.onClicked` hands it `info.selectionText`, and
`openPanelWithOperation` writes that selection **unsealed** into
`chrome.storage.session`. It can read every storage key: the sealed blobs
(opaque to it -- no wasm instance means no session key) and the cleartext
ones. The most valuable of those is `pgp_master_protection`, which for the
password path is `kdfSalt` + `encryptedCanary`: a **verifiable offline
brute-force oracle** for the master password. What bounds it is that it
holds no key material and no wasm instance (structural -- the build audit
asserts `background.js` has no module imports), that the one plaintext it
does hold now has a bounded lifetime (`T-PENDING-OP-AT-REST`), that the
channel is GET-only to one path-prefixed origin, and that the panel realm
-- which does hold key handles and plaintext -- keeps `connect-src 'self'`.
Bandwidth is NOT offered as a bound: a query string is small, but the
worker can issue many. `T-GITHUB-CSP-SCOPE`.

Defence in depth in `src/lib/network-lockdown.ts` (first import in every
entrypoint, active in the worker as well as the pages, and unchanged by
this feature — it already permitted HTTPS GET with `credentials: "omit"`):
freezes `globalThis.fetch` non-configurable to strip auth/cookie/api-key
headers and reject plain HTTP and POST/PUT/PATCH/DELETE; replaces
`XMLHttpRequest`, `WebSocket`, `EventSource`, `RTCPeerConnection`,
`navigator.sendBeacon` with throwing stubs.

`scripts/audit-network.mjs` re-asserts all of this at build time, and now
does so **per context with exact counts** rather than against one flat
allowlist:

- **worker bundle** — exactly two `fetch` call sites beyond the
  lockdown's own reference to `globalThis.fetch`, and they are pinned
  **apart**: one call's destination must resolve statically to
  `https://api.github.com` and the other's to `https://keys.openpgp.org`,
  so two fetches to the same permitted host fail the build rather than
  sharing a budget. Exactly two `https://` origin literals, and they are
  those two; each appears in exactly one built file in the whole output,
  and that file is `background.js`; and `background.js` has no module
  imports, so worker code cannot be hiding in a chunk shared with the
  panel.
- **panel and welcome bundles** — no `fetch` beyond the two wasm loaders,
  no XHR / WebSocket / EventSource / RTCPeerConnection / sendBeacon /
  `new Worker` / `new Function` / `eval` at all, and no absolute URL
  literal outside a pinned set of XML namespaces and href targets.
- **manifest** — `connect-src` exactly as written above (not a substring
  match), no host permissions of either kind, and the panel's meta tag
  present in the built HTML.

Counts are exact, not upper bounds, so deleting a guard fails as loudly
as adding a leak. Both directions were confirmed with negative controls:
planting `https://evil.tld/x` in a panel component fails the build, and a
second `fetch` in the worker fails it twice over (count mismatch plus an
unpinned call site).

**What the audit does not prove.** Two things, and neither is small. It
reads the built bundles, so a URL assembled at runtime from fragments
never appears as a literal and is invisible to it — the URL checks are a
change detector, not a proof, and the runtime layers are what actually
stop a request. And the panel is **not** free of network primitives: the
wasm loader is a real `fetch`, and the lockdown reads `globalThis.fetch`
in order to replace it. The defensible claim is the narrower one the
audit actually makes: **the side-panel bundle contains no code that can
name a remote destination.**

### 7.1 The keyserver lookup, in detail

The GitHub lookup's own mechanics are in §13.1, next to the age engine it
feeds. This one produces an OpenPGP certificate, so it lives here.

**One preference gates both lookups.** `keyDiscoveryEnabled` (default
on; off in the "If this leaks, I'm in trouble" preset) is what decides
whether the import step renders the field that starts a lookup. Off, no
code path in the app issues either request. What it is **not** is a
capability revocation: a manifest is static, so the `connect-src` entries
remain, and code injected into the panel realm under §8.10's precondition
could still send the worker a lookup message. The preference removes the
feature, not the permission. It is one switch rather than
two because it gates one capability — the panel asking a third party who
someone is — and a user who does not want that does not want half of it.

**The query never becomes an arbitrary path.** `src/lib/keyserver/query.ts`
holds no `https://keys.openpgp.org` literal at all — it is handed the
origin — and admits exactly three shapes: a conservative address grammar,
40 hex characters, or 16 hex characters (each accepting an `0x` prefix
and GnuPG's grouping spaces, which are stripped). None admits `/`, `?`,
`#`, `\`, `:` or whitespace. The value is then **percent-encoded** rather
than interpolated — a legal `%` or `+` in a local part is data, not
syntax — and the URL is built with `new URL()` and its origin, pathname,
search, hash, username and password each re-asserted before the request
is issued. Without all of that, "look up a key" is an arbitrary-GET
primitive against keys.openpgp.org driven by the untrusted side of the
message boundary.

**The query is canonical, and the worker re-derives it.** An address is
lowercased and a fingerprint uppercased before the request, so the same
person looked up twice is one contact rather than two. The panel sends
the canonical form and the worker re-parses it and compares — a value the
panel merely _claims_ is canonical is refused, because the URL builder
interpolates what it is given.

**Redirects are refused.** `redirect: "error"`. A redirect is a
server-chosen destination, and the whole point of the URL builder is that
the destination is ours; following one would let the endpoint hand the
lookup — and the identity in its path — to any origin it liked, with the
`connect-src` entry as the only thing left saying no.

**The worker is a transport that shape-checks; the engine decides.** It
bounds the body before it is in memory: a 15-second deadline, a
`Content-Length` pre-check that cancels without reading a byte, and a
reader loop that stops at 128 KiB measured in **bytes**, not UTF-16 code
units. (That loop is `src/lib/net/capped-body.ts` and is shared with the
GitHub lookup — one copy, because a second hand-rolled bounded reader is
free to drift from the one this document quotes, and the drift would be
silent.) It requires `application/pgp-keys`, then extracts only the text
between a matched BEGIN/END **public** key armor pair. A private key
block cannot match, so the endpoint has no way to hand this app
secret-shaped material to classify. Extra blocks are counted and
surfaced, never silently truncated. Tagged result codes cross the message
boundary, never prose the service wrote — which matters more here than
for GitHub, whose 404 is JSON: this endpoint's 404 body is `text/html`
quoting the query back at you.

The armor is then re-parsed by `prepareImport` in the panel, the
identical wasm path a pasted certificate takes. **A key that reaches
storage has been through wasm, whatever its source.**
`T-KEYSERVER-UNTRUSTED-PARSE`.

**What none of that establishes is that the key is the right one.** See
`T-KEYSERVER-KEY-SUBSTITUTION`, and note in particular that the service's
email verification proves **mailbox control at upload time, not
identity**. A by-fingerprint lookup is the one path here that is
self-verifying, because the query is the check.

---

## 8. What we don't defend (and why)

### 8.1 OS / hardware

- **Swap / page file.** The OS may write WASM-linear-memory or JS-heap
  pages to disk before our zeroize runs; the on-disk copy persists
  until overwritten. macOS encrypts swap by default on T2 / Apple
  Silicon. Linux needs swap-on-LUKS or encrypted ZRAM. Windows
  BitLocker covers the page file when the system drive is encrypted.
- **Hibernation.** RAM is written to disk on hibernate. Full-disk
  encryption covers it.
- **Cold-boot attacks.** DIMMs retain bits for seconds after power-off.
- **Crash dumps.** A browser crash may dump our memory. Chrome uploads
  crash reports to Google if the user opted in (`Send usage statistics
and crash reports`).
- **Hardware side channels.** Spectre-class transient execution,
  Rowhammer, EM emanations. Mitigated by Site Isolation; not airtight.
- **Compromised firmware / SMM / TPM.**

### 8.2 V8 internals

- **GC non-determinism.** `setX("")` drops the React reference; the
  underlying string lives until V8 GCs it. A heap snapshot taken in
  between still sees it.
- **String interning.** V8 may intern strings into long-lived
  structures that survive normal GC.
- **Generational GC copies.** Promotion from young to old gen copies
  bytes; the predecessor allocation is freed without zeroing.
- **JIT artefacts.** V8 may inline string literals into JIT code, hold
  copies in optimised closure contexts, etc.

### 8.3 Rust / LLVM

- **Register spills, stack temporaries, copy elision.** `Zeroize` only
  overwrites the address it's handed. The compiler can hold secrets in
  registers, spill to stack slots that never get overwritten, or copy
  through SIMD scratch — none of which `Zeroize` sees.
- **`allow-variable-time-crypto`.** RustCrypto can't guarantee
  constant-time on `wasm32-unknown-unknown`. A same-origin attacker
  who can time crypto operations could in principle extract bits.
  Documented in `gpg-wasm/Cargo.toml`.
- **RSA: a timing side channel in OpenPGP RSA only.** RustCrypto's
  `rsa` 0.9 has variable-time big-integer arithmetic and is open to the
  Marvin attack (RUSTSEC-2023-0071); `rsa` 0.10 fixes it with
  constant-time arithmetic. CRX signing (§10) uses 0.10 directly and
  blinds every signature through `VaultRng`; `ssh-rsa` age identities
  decrypt through `age`, which also uses 0.10. OpenPGP RSA keys still go
  through Sequoia's `crypto-rust` backend, which is on 0.9 and calls
  `decrypt`/`sign` without an RNG, so without blinding either. An
  attacker who can time many private-key operations on chosen inputs may
  recover such a key. Here that takes either a same-realm attacker
  (T-ACTIVE-WASM-CALL already loses) or a remote one who gets the user to
  decrypt very many crafted messages and can time each one, which no flow
  in this app does unprompted. Accepted, and said where it matters: the
  key generator's RSA option says so and recommends ECC (the default,
  §8.14: no published attack of this kind, though §8.3's variable-time
  caveat still applies). Revisit when Sequoia moves to `rsa` 0.10.
- **Sequoia internals.** We rely on Sequoia's `Protected<T>` for
  zero-on-drop. Sequoia is not line-by-line audited; if it clones a
  secret into a non-`Protected` intermediate, that gap is unaudited.

### 8.4 wasm-bindgen boundary

When JS passes a `Uint8Array` to a Rust `Vec<u8>` parameter, wasm-bindgen
allocates in WASM linear memory, memcpys the bytes, and frees on return
without zeroing. We never see the address of the freed buffer.

So every wasm function taking a secret takes it as an owned `Vec<u8>`,
never `&[u8]`, and wraps it in `Zeroizing` on entry — owning the
marshalled copy is the only way to scrub it. Enforced by
`scripts/audit-invariants.mjs` (`owned-secret-params-zeroized`), which
fails the build on a borrowed secret param.

That check is scoped **structurally**, to every `#[wasm_bindgen]`
export, not to a naming convention. It began as a `_with_password` /
`_with_prf` suffix match, which silently covered nothing for exports
outside that convention — `sshPrivateKeyFormatRejection`, which takes a
complete unencrypted private key file, was gated by no invariant at all
until the scope was widened. A name-shaped allowlist rots; the set of
wasm exports does not. The parameter-name list it matches on is still a
list (`password`, `passphrase`, `source_passphrase`, `prf_output`,
`stored_secret`, `key_file`, `plaintext`), so an export whose secret
param is named something else — `secret`, `pin`, `recovery_code` —
still passes vacuously. The summary line prints which names it matched
on, and which listed names it never saw, so a dead entry is visible;
that makes the gap legible, it does not close it.

> Previously `unlock_with_password`, `unlock_with_prf` and
> `init_contacts_session_with_prf` took `&[u8]` and scrubbed only the
> derived AES key, leaving the raw password / PRF bytes in a freed
> allocation — on the app's three most frequently exercised secret entry
> points. Fixed by taking them by value (`T-UNLOCK-PARAM-NOT-OWNED`).
> Note the residual limit: an inner copy made _by_ wasm-bindgen before
> our binding sees the value is still outside our reach. What changed is
> that the copy we own is now scrubbed deterministically rather than left
> to allocator reuse.

### 8.5 Browser features the user controls

- **The clipboard.** Anything copied -- an exported private key, a
  revocation certificate, decrypted text -- stays on the clipboard until
  the user copies something else, and clipboard history (Windows
  Clipboard History, macOS Universal Clipboard, KDE Klipper, Alfred,
  Raycast) keeps its own copy. Nothing is wiped: a timed wipe cannot
  reach history, and anything reading the clipboard reads it at once.
  Copying secret material says so; downloading is the safer export.
  `T-CLIPBOARD-EXFIL`.
- **Browser sync.** Chrome Sync syncs extension storage if the user
  has it enabled. Encrypted blobs stay encrypted; protection is the
  master password / passkey.
- **Password managers.** Browser / 1Password / Bitwarden may save
  whatever they observe via our `autoComplete` hints.
- **Autofill, accessibility tree, screen capture.** All can observe
  React state at render — including the user's typed message before
  it's encrypted.
- **Download filenames leak metadata.** Encrypt output defaults to a
  descriptive name carrying the first recipient and a minute-precision
  timestamp — `message.to-alice.2026-07-16-1432.gpg`
  (`src/components/workspace/output-name.ts`). The _contents_ are
  ciphertext; the _filename_ is not. Once saved it is cleartext in the
  Downloads folder, indexed by Spotlight / Windows Search, and recorded
  in `chrome://downloads`, which syncs across the user's devices if
  Chrome Sync is on. Anyone with filesystem or browsing-history access
  learns who the user encrypts to and when, without breaking any
  crypto. This is a deliberate usability trade — a Downloads folder of
  identically-named `.gpg` blobs is unusable — but it means the
  encrypt-to-file path does **not** protect recipient identity or
  activity timing. Rename before sharing, and treat the local
  filesystem as in-scope for metadata.
- **DevTools open on the side panel.** Equivalent to running with
  root.

### 8.6 Other software on the device

- **Keyloggers, screen recorders, OS malware.** No application-layer
  defence.
- **Other browser extensions.** Extensions with `chrome.debugger` or
  certain `tabs` permissions may interact with our pages in surprising
  ways. Recommend a Chrome profile with minimal other extensions.

### 8.7 WebAuthn

- **Passkey sync.** If the authenticator syncs (iCloud Keychain,
  Google Password Manager, 1Password etc), the credential is on every
  synced device. Trust is bounded by the sync provider.
- **Authenticator firmware.** A compromised security-key firmware can
  do anything with the credential.
- **Recovery flows.** Account-recovery (e.g. iCloud Keychain via
  SMS / email) is an attack surface.

### 8.8 Supply chain

- **Non-reproducible builds.** The Chrome Web Store binary isn't
  reproducible from this repo; verifying source ≠ verifying ship.
- **Dependency trust.** Sequoia, RustCrypto, wasm-bindgen, React, WXT
  and transitive deps are all trusted.
- **Auto-update.** Chrome Web Store can push silent updates; a
  compromised publisher account would ship malicious code.

### 8.9a Password-encrypted messages are weaker than key-encrypted ones

`gpg --symmetric` messages are both **readable and writable** here. An
earlier version of this section said the capability was read-only, and
that the app therefore never chose an S2K cost or a cipher on anyone's
behalf. Encryption shipped afterwards, so here is what it actually picks:

- **Cipher: AES-256**, pinned explicitly rather than inherited from
  Sequoia's `Default` — a default that changes underneath us is a cipher
  change nobody reviewed.
- **S2K: SHA-256, iterated, count `0x3e00000`.** That is the _largest
  count the OpenPGP wire format can represent_ (~354ms to derive on a
  moderate CPU). There is no stronger value to choose, which is what
  made this comfortable to ship: the app takes the format's maximum
  rather than picking a number. Asserted by a test that reads the SKESK
  packet back, not left to a dependency's default.
- **Minimum password length: 8**, the same floor the vault's own
  `validatePassword` applies. A message password guards a file that can
  be attacked offline forever, so it has no business being weaker than
  the one guarding the keyring.

The password is **additive**: it adds an SKESK alongside whatever PKESKs
the message already had, and either opens it. It is a badge next to the
recipient list, not a mode that replaces it — and it does not touch
"Also encrypt to me". A message with neither recipients nor a password is
refused in the engine, because that is a valid OpenPGP message nothing
can decrypt and producing one would look like success.

What it is not: there is no identity, no key, and no forward secrecy. A
public-key message is readable by the holder of a private key that never
travelled; a symmetric message is readable by anyone holding a shared
secret that necessarily **did** travel, over a channel this app has no
view of — and can be read again later from a kept copy, because nothing
about the message expires. The only work factor between a captured
message and an offline dictionary attack is the S2K iteration count the
**sender** baked in; we read that parameter and cannot raise it.

A signature on such a message is still worth what a signature is worth: it is verified on this path exactly as on the
key path, and it is the one authenticity claim available. It comes from
the signature, never from the password. `T-SYMMETRIC-MESSAGE-PASSWORD`.

One format is refused outright: GnuPG's `--force-ocb` writes the
pre-RFC-9580 AED packet, which Sequoia's policy rejects. That is checked
**before** the password is used and reported as a format problem, because
telling a user with a correct password to go and check their password is
a loop with no exit. `T-SYMMETRIC-UNREADABLE-FORMAT`.

### 8.9 The deliberate trapdoor

A user social-engineered into typing `EXPORT` (see §2) and pasting
the result into an attacker-controlled chat leaks their key.
Unfixable in software given the feature exists.

### 8.10 Malicious code executing in the side-panel realm

A compromised UI dependency is **not** defended against.

**Calibration first, because the rest of this section is detailed and that
can read as alarm.** This is a statement about _consequence_, not
likelihood. It is downstream of §8.8: an attacker must first get code into
the side-panel realm, which means compromising a dependency, our build, or
the Web Store account. We already accept that risk there. §8.10 exists to
say honestly what it would cost us if it happened, rather than to claim a
new or probable attack.

The preconditions are not trivial. The extension ships seven runtime
dependencies plus transitives, runs no content scripts, loads no remote
code, and the CSP forbids fetching any. So the realistic path is a
poisoned package or a poisoned release, not something a website or another
tab can reach.

What makes it worth writing down anyway is that §1's WASM-isolation
guarantee is easy to over-read — someone could reasonably assume the
sandbox protects keys from in-panel JS in general, and it does not.

What _is_ opaque to such code: WASM linear memory (no in-page API
enumerates a `WebAssembly.Memory` it doesn't already hold — reading ours
needs a debugger capability like CDP `queryObjects`), and the React tree,
which carries only public metadata plus opaque `u32` handles.

What is **not** opaque is the module's _export table_. The wasm-bindgen
glue ships as an ES module chunk in our own bundle, and the ES module
registry is keyed by resolved URL — so `import()`-ing that chunk returns
the **already-initialised** instance, with the live `KEY_STORE`, not a
fresh empty one. The chunk's hashed filename needs no build-time
knowledge; it appears verbatim in the entry chunk, which same-origin JS
can read. Handles are sequential from 1 (`next_handle`), and the
type-to-confirm "EXPORT" gate is UI, not a boundary. Verified: an
in-page `import()` plus `getKeyArmored(1)` returns plaintext secret key
material with no user gesture.

Such code can equally hook the primitives the boundary is built on, all
of which are looked up per call:

- `TextEncoder.prototype.encode` — the unlock password in transit. The
  `.fill(0)` contract is forensic hygiene, not a defence here.
- `TextDecoder.prototype.decode` — every string returned from WASM, so
  even a perfectly gated export path leaks when the _user_ legitimately
  exports.
- `Crypto.prototype.getRandomValues` — the WASM module's only entropy
  source. A hook returning constants makes every subsequently generated
  key predictable. `getrandom`'s wasm backend caches the `Crypto`
  **object** and looks the method up on that instance per call, so the
  own slot on `globalThis.crypto` is pinned as well as the prototype.
- `navigator.clipboard.writeText` — sees exported key material the
  moment it is written. (Nothing on the clipboard is wiped afterwards
  anyway; see §8.5.)

Two layers are needed for these, and they block different routes: freezing
the prototype defeats plain assignment (`[[Set]]` walks the prototype chain
and refuses when it finds a non-writable data property there), while only
pinning the instance's own slot defeats `Object.defineProperty`, which
skips that check. `hostile-dep.spec.ts` probes both separately — a single
probe reported "blocked" while the `defineProperty` route was still open.

What _does_ still apply: the size of the unlocked window (§6 — no handle
survives a lock, so the attack window is exactly the unlocked window,
which makes auto-lock load-bearing security rather than convenience) and
the network lockdown (§7 — exfiltration still has to leave the process).

The honest general statement: you cannot defend against arbitrary JS in
your own realm using in-realm mechanisms. Freezing the primitives above
and shrinking the unlocked window raise an attacker's cost; only moving
the engine into a separate realm would change the structure.

**We considered moving the engine into a Worker and decided against it.**
This is a deliberate decision, not an oversight, so it should not be
silently reopened:

- A Worker alone does **not** stop a compromised panel dependency. It can
  post messages to the Worker as easily as it can call the exports today.
  Relocating the engine relocates the code, not the authority.
- It only pays off combined with gating the two export paths on a proof
  the panel realm cannot forge — e.g. a challenge minted inside WASM and
  satisfied by a fresh WebAuthn assertion verified inside WASM. That turns
  silent exfiltration into exfiltration the user sees a passkey prompt
  for, which is the real property on offer.
- But that gate is a **protocol we would have to design ourselves.** This
  project's rule is that every algorithm it relies on is one designed and
  reviewed by someone else; we do not invent constructions. That rules the
  gate out, and without the gate the rewrite buys close to nothing.
- The cost is not small: every `wasm-secrets.ts` call becomes async over
  `postMessage`, `Uint8Array` transfers need care not to create fresh
  un-zeroized copies, and the CDP-based `wasm-memory.ts` harness that
  several of our strongest tests depend on would need rebuilding.

**We also considered requiring re-authentication for the export paths**
(the PGP export rides the live session handle; the CRX path already opens
a transient handle from the password/passkey). Rejected, and the reason
generalises:

- A user who sees a passkey prompt inside a PGP tool will approve it. That
  is not user error — prompts in context get approved, and an attacker
  chooses the context.
- Worse, an in-realm attacker **owns the UI**, so it can fabricate a
  convincing prompt whenever it likes. For a password vault it can simply
  phish the password. Re-authentication through an interface the attacker
  controls is not authentication.
- The only unforgeable element is the OS passkey dialog chrome, and that is
  precisely the element habituation defeats.

What remains is that the attacker must be interactive rather than
passively harvesting, and cannot exfiltrate while the user is away — and
auto-lock already covers the unattended case. Not worth the friction.

So the limit stated above is the posture, not a temporary state. The
effort goes instead to the two levers that need no new design and route
around no user decision: shrinking the unlocked window (§6 — no handle
survives a lock, so the attack window _is_ the unlocked window, which
makes auto-lock load-bearing security rather than convenience), and the
supply-chain precondition itself (§8.8), since that is the actual cause
rather than the symptom. The primitive freeze above and the network
lockdown (§7) raise cost within the window.

Pinned by `tests/e2e/hostile-dep.spec.ts`, which asserts both the gaps and the
two genuine wins (linear memory and React state stay opaque).

### 8.11 Composer and output plaintext across a lock (fixed)

Unlike the rest of §8, this was **not** an accepted boundary — it was a
defect. It is recorded in full because the diagnosis is the useful part:
the first fix attempt was wrong in an instructive way.

The original defect: after an in-app master lock, the user's composed
plaintext remained in the V8 heap. `doMasterLock` encrypted the draft and
unmounted the workspace, so the app believed it held only ciphertext,
while a live plaintext copy survived alongside it. Confirmed not a GC
artefact — still present after six forced collections over ten seconds
plus deliberate string churn.

The first retainer chain found:

```
(GC roots) → C++ Persistent roots
  → autofill::FormTracker  [native]  <textarea id="pgp-input">
    → property[get value]  [closure]
      → context[n]         [string]  the user's plaintext
```

Two mechanisms combine. React installs its own `value` getter/setter on
controlled inputs (`inputValueTracking`), and that closure captures the
last value it saw. Chromium's autofill `FormTracker` then holds a **C++
Persistent** handle to the last-interacted form control, so unmounting
the textarea does not free the node — and the captured plaintext stays
strongly reachable from a GC root.

Blanking the DOM value (as `ImportKeyPage`'s `resetAndClose` does for
pasted key armor) removed that chain and revealed a **second** one, which
is the more important lesson:

```
(GC roots) → (Global handles) → closure
  → property[alternate]              ← React's double-buffered fiber
    → updateQueue.lastEffect.create  ← a retained effect closure
      → context → property[workspace]
        → property[input]  [string]  the user's plaintext
```

The plaintext was in React **state**, not only in the DOM. React
double-buffers hook state onto `fiber.alternate` and keeps effect closures
hanging off it reachable from a GC root long after unmount, so a
controlled `value={input}` retained the string no matter what the DOM
said. **Clearing the DOM was never going to be sufficient.**

**Fixed.** The composer input is now **uncontrolled**: the message lives
in a ref and in the DOM node, never in React render state. Only
non-sensitive derived facts (`hasInput`, `hasTrimmedInput`,
`inputVersion`) enter state. `doMasterLock` _pulls_ the draft via
`WorkspaceDraftSource.getDraft()`, encrypts it under the in-WASM draft
key, then calls `wipe()` — clearing the input ref, the textarea's DOM
value, and the clear-undo buffer — before flipping `masterUnlocked`. A ref
is a single mutable slot shared by both fiber copies, so clearing it
actually releases the string; the unmount alone does not.

This also deleted `App.tsx`'s `latestDraftRef`, which had held a live
plaintext copy for the entire panel session on top of the copy React was
already retaining. Push became pull for that reason.

Guarded by `tests/e2e/draft-memory.spec.ts`, which asserts a heap count of zero
after an in-app lock with a positive control proving the scan works. That
spec must run with tracing off — see the caveats in `tests/e2e/README.md`.

**Also fixed: decrypted output.** `s.output` was ordinary render state and
was retained by the identical mechanism (measured count 1 after a real
encrypt→decrypt→lock cycle). It now lives in `outputRef` plus the result
`<pre>`'s `textContent`, with only the boolean `hasOutput` derived into
state; `wipe()` clears both. The display node is written imperatively
through a callback ref rather than as a React child — rendering
`{output}` as JSX would put the string straight back into the fiber's
element tree, which is the whole thing being avoided. The `<pre>` was
kept rather than swapped for a textarea, so the existing wrapping and
select-all behaviour are untouched.

**And the other two output slots, which could not be fixed that way.**
`binaryOutput` (a `Uint8Array`) and `fileResults` (a `FileResult[]`) are
also decrypted content, and the paragraph above describes a remedy that
is unavailable to them: the results card renders a row per file, so they
_must_ stay in render state, and they are retained past unmount by the
same `fiber.alternate` chain. Dropping them at lock time does not work
either — `resetOutput()` is a `setState` pair, and on the lock path that
is batched with the unmount and never commits, leaving the previous
fiber's `lastRenderedState` holding the same buffer. So `wipePlaintext`
**zeroes those buffers in place** rather than releasing references.
Measured with the wipe removed: 8 retainers for the binary branch, named
`binaryOutput` / `memoizedState` / `baseState` / `lastRenderedState`, and
one per file via `FileResult.data` for the multi-file branch. Guarded by
two tests in `tests/e2e/draft-memory.spec.ts`.

**Measurement note, and read this before writing the next one.** The
snapshot helpers in `tests/e2e/heap.ts` search the heap snapshot's STRING
table, so they cannot see bytes at all — V8 records string values there,
and a typed array is a node with a size and no contents. A canary held
in a `Uint8Array` returns zero from them forever, which looks exactly
like a pass. `Runtime.queryObjects` is not the way out either: V8's
filter skips typed arrays, so `Uint8Array.prototype` yields an empty
array (verified against a blank page: `Object.prototype` → 1104 objects,
`Uint8Array.prototype` → 0). The byte-level scanner in
`draft-memory.spec.ts` therefore queries plain objects and inspects what
they point at, which works precisely because the retainers here ARE
object literals — React's hook records and each `FileResult`. Any future
"absent from the heap" test for non-string material needs that approach
and a non-zero pre-condition measurement, or it will ship a vacuous
zero.

Guarded by a third test in `tests/e2e/draft-memory.spec.ts`, validated against a
deliberate negative control: with an effect closing over the output the
count is 1 via `alternate → updateQueue.lastEffect.create → … →
lastRenderedState`; without it, 0 on both the retainer walk and the plain
heap scan — absent from the snapshot entirely, not merely weakly held.

Note this is distinct from §8.5's accepted "plaintext is observable in
the rendered UI." That accepts plaintext being visible _while composing_.
This is plaintext persisting _after_ the lock, when nothing is rendered.

---

### 8.12 Signed messages re-encrypted to you (partial)

OpenPGP signs a message's content, not who it was sent to. Anyone who
holds a message Alice signed -- one she sent to someone else, or posted
publicly -- can encrypt it to your key, and it decrypts to Alice's good
signature. No key of Alice's is needed. (Surreptitious forwarding;
Davis, 2001. T-SIG-FORWARDED.)

- **Not encrypted at all.** Decrypt refuses a message with no
  encryption layer and shows it amber as "Not encrypted" -- in the
  engine (`was_encrypted`, `refuse_unencrypted`), not only the panel.
- **Signed for someone else.** A signature carrying Intended Recipient
  Fingerprints (RFC 9580 §5.2.3.36), none of them yours, is amber.
- **Signed for no one in particular.** Many senders don't write that
  subpacket, so nothing in the message can tell a forwarded copy from
  one written to you. The card stays green -- amber on every such
  message would be amber on most real mail -- with a note that the
  signature doesn't say it was meant for you.

---

### 8.13 Deleted data is not erased from disk (accepted)

`chrome.storage.local` is LevelDB. Deleting or overwriting a record
appends a new one; the old bytes stay in the profile's
`Local Extension Settings/<id>/` log and table files until LevelDB
compacts them, whenever it decides to. A probe read a deleted key's
ciphertext and old history segments back out of `000003.log` after the
delete. An extension has no file access and no way to force compaction,
and writing junk over a key first only appends another record, so there
is no secure erase to build.

What bounds it: everything we store sealed was sealed when it was
written, so the leftover is ciphertext under the vault key -- Argon2id
from the master password, or the passkey's PRF output -- and is no
weaker than the live vault the same reader already has (T-BRUTE-OFFLINE).
Two things are worth knowing. A key deleted because its passphrase or
the master password was weak stays exactly as attackable as it was, and
changing the password later does not reach the old copy. And cleartext
records (the master protection, the history manifest, the bootstrap)
leave their old versions behind too.

So the delete confirmations no longer say "permanently deleted" or
"can't be recovered". They say the item is removed from the vault, that
this can't be undone, and that an encrypted copy may stay on disk until
the browser compacts its storage. Recorded as T-STORAGE-NOT-ERASED.

### 8.14 Classical public-key algorithms (partial)

In December 2026 the US government (NSA, CISA, ONCD) and then OpenAI and
Anthropic announced advances against widely used classical public-key
cryptography without naming the algorithms, and said NIST's post-quantum
standards are unaffected. Chrome and Edge stop trusting P-256 CA keys in
March 2027. So the default subkeys a new key is offered (`defaultPlan` in
`subkey-plan.ts`, built by `protect.rs` `build_planned_cert`) no longer
use Ed25519/X25519:

- **P-384** (ECDSA certify-only primary and signing subkey, one ECDH
  subkey): the
  classical curve the guidance keeps, and the part every other OpenPGP
  app uses. GnuPG 2.4/2.5 and OpenPGP.js 6 import the key and encrypt
  to P-384.
- **One ML-KEM-768+X25519 subkey** (RFC 9980), transport and storage.
  `encrypt` sends only to it when a recipient has one (one classical
  PKESK beside it would undo it), so messages between users of this app
  are post-quantum and don't depend on any classical curve alone.

What this does not cover: messages from senders without RFC 9980 support
are still classical (P-384), and signatures are classical. The stronger
options, ML-KEM-1024+X448 and ML-DSA signatures, are v6-only, and
neither GnuPG nor OpenPGP.js 6.3 can import a v6 key at all
(tested: GnuPG rejects the packet, OpenPGP.js finds "No key packet").
Revisit when they can. Keys made before this change keep their
algorithms; RSA stays as an option for old systems.

**Subkeys chosen at creation.** Key creation shows the subkeys it will
make and lets the user change them (`PlannedSubkeys.tsx`, the same
controls as adding a subkey later). The engine then makes a
certify-only primary and adds exactly that list through the same
`add_subkey` as a later edit, so the same algorithm rules hold (ML-DSA
only in a v6 key, ML-KEM never signs). `build_planned_cert` refuses a
plan with no signing or no encryption subkey, or more than 8 (each RSA
subkey is seconds of keygen). A subkey date on or past the key's own end,
or "never" on a key that expires, is sent as "as long as the key"
(`effectiveExpiry` in `subkey-plan.ts`), so a subkey never claims a
lifetime its key doesn't have.

**Post-quantum (opt-in, `type: "pqc"`).** For users whose correspondents
can read v6, the generator also makes a v6 (RFC 9580) key: an
ML-DSA-65+Ed25519 primary and signing subkey and one ML-KEM-768+X25519
encryption subkey, so signatures are post-quantum too. The UI warns that
GnuPG and most apps can't import it. Subkey edits on a v6 key make v6
subkeys (`subkeys.rs` `add_subkey` picks the profile from the primary's
version); ML-DSA is refused on a v4 key. Public keys are ~30 KB and
signatures ~3.3 KB. `signing_keypair` (`sign.rs`) signs with an ML-DSA
key whenever one is live, then the newest: Sequoia's own order sorts
classical keys first, so a classical signing subkey added beside ML-DSA
would otherwise silently take over. Key IDs match through
`keyIdMatches` (`lib/keys/key-id.ts`), since a v6 key ID is the head of
the fingerprint, not the tail. The keyserver lookup takes v4 (40-hex)
fingerprints only, so the revocation check is hidden for v6 contacts.
Not covered: a message to several recipients is only post-quantum if
every recipient's key is (the UI copy says so), and two PQC keys can
exceed `chrome.storage.sync`'s ~100 KB quota.

**Deleting subkeys.** `delete_subkeys` (`subkeys.rs`) removes a subkey's
public and secret packets, and only for one that is revoked or past an
expiry of its own that precedes the key's: deleting a live subkey would
not stop anyone holding the key from encrypting to it, and subkeys that
share the key's date come back when it is extended. The UI won't delete
a revoked subkey while the key has an unshared change, so the revocation
reaches people before the subkey leaves the copy they get.

## 9. Verification checklist

The invariants below are enforced mechanically by
`scripts/audit-invariants.mjs`, which runs as part of `pnpm build` and
fails the build on violation. It resolves enclosing functions and
`#[cfg(test)]` gating structurally rather than counting grep lines, and
masks out comments and string literals so a mention of `console.log(`
in prose can't trip it. The greps below are the human-readable form —
run them to understand an invariant, trust the script to enforce it.

```sh
# 1. KEY_STORE has exactly one *live* insert site. This grep returns three
#    lines: the fn definition, the live call inside
#    parse_and_store_private_key, and a call inside the `#[cfg(test)]`
#    `store_key` shim, which is compiled out of release builds.
grep -nE 'insert_key\(' apps/pgp/gpg-wasm/src/key_store.rs

# 2. That site is only called from the unlock paths:
grep -nE 'parse_and_store_private_key' apps/pgp/gpg-wasm/src/key_store.rs

# 3. No first-party JS callsite bypasses the boundary module. NOTE: this is
#    a code-hygiene check, NOT a security boundary. It cannot see a runtime
#    import() of the glue chunk, which returns the live instance — see §8.10.
grep -rnE 'wasm\.(generateProtectedWith|protectImportedWith|unlockWith|encryptKeyForExportWithHandle|getKeyArmored|argon2Derive|initContactsSessionWithPrf|encryptCanaryAndInitSession|verifyCanaryAndInitSession|encryptDraft|decryptDraft|initDraftSessionIfUnset|dropDraftSession)' \
  apps/pgp --include='*.ts' --include='*.tsx' \
  | grep -v 'apps/pgp/src/lib/pgp/wasm-secrets.ts'
# → empty.

# 4. Every wasm fn taking a secret takes it as an owned Vec<u8> (never
#    &[u8]) and wraps it in Zeroizing on entry. Owning the wasm-bindgen
#    marshalled copy is the only way to scrub it -- see §8.4.
grep -rnE 'fn (encrypt|protect|generate|unlock|verify_canary|encrypt_canary|init_contacts).*_with_(password|prf)' \
  apps/pgp/gpg-wasm/src/

# 5. No console.* in shipping code except the network-lockdown blocked-URL
#    logs. Anything else is a regression. (Note the trailing `(` -- without
#    it this also matches prose mentioning console.* in comments.)
#    Test and spec files are exempt: they are never bundled, so a log there
#    cannot reach a user's devtools alongside unlocked key material. A
#    canary printed by a test still lands in CI logs, though -- treat that
#    as a defect in review even though the gate no longer catches it.
grep -rnE 'console\.[a-z]+\(' apps/pgp --include='*.ts' --include='*.tsx' \
  | grep -vE '\.(test|spec)\.tsx?:'

# 6. A contact (a key bound to a person) is written only after the user
#    saw it on the import Review: `reviewed()` mints the ReviewedContact
#    brand the store's add requires, and is called only from
#    src/lib/import/review.ts (applyReview) and the undo-delete in
#    src/components/keys/DeletePages.tsx. The store itself is written only
#    from src/lib/storage/contacts.ts, src/hooks/useContacts.ts and the legacy
#    backfill in src/lib/storage/contact-backfill.ts.
grep -rnE '\breviewed\(' apps/pgp --include='*.ts' --include='*.tsx' \
  | grep -vE '\.(test|spec)\.tsx?:|src/lib/import/review\.ts|keys/DeletePages\.tsx'
# → empty.
```

---

## 10. CRX (Chrome extension) signing keys

Optional, off by default (`crxSigningEnabled` preference). Lets a user
sign a packed extension (`.zip`) into a CRX3 `.crx` for the Chrome Web
Store's Verified CRX Uploads, using a key kept in the vault rather than
in CI. All of it lives in `apps/pgp/gpg-wasm/src/crx.rs`.

- **Not OpenPGP.** CRX3 is signed with a raw RSA-2048 (PKCS#1-v1.5-SHA256)
  key, not an OpenPGP signature. Sequoia is not involved; the RustCrypto
  `rsa` primitive is, plus a hand-rolled protobuf encoder for the tiny
  CRX3 header.
- **Key isolation.** The RSA private key (PKCS#8 DER) lives in a separate
  `CRX_KEY_STORE` behind a `u32` handle — `Zeroizing<Vec<u8>>`, zeroized
  on drop / `dropCrxKey`. It is populated only by `unlockCrxWith*`. This
  keeps the `KEY_STORE`-only-via-unlock invariant (§4) intact. Only the
  public half (SPKI DER) and the derived extension id ever cross to JS.
- **At rest.** Identical scheme to PGP keys: Argon2id (64 MB) or
  WebAuthn-PRF → AES-256-GCM, AAD-bound via
  `gpg-tools:crx-{password,passkey}:{extensionId}` (distinct from the PGP
  prefixes, so blobs can't be cross-substituted).
- **Identity binding.** The AAD only covers the extension id _string_, not
  the stored public key — and AAD strings are public. So both trust
  boundaries re-derive the id from the key itself: on unlock, `store_
decrypted_der` (`crx.rs`) recomputes SHA-256(SPKI) → id and refuses a key
  that doesn't match the id it was sealed under; on the JS side, `addCrxKey`
  / backup import reject a blob whose `publicKeyDerB64` doesn't hash to its
  `extensionId`. A forged blob carrying a foreign key (or a swapped public
  half) is thrown out before it can sign or be shown as "your" key.
- **Verify** (`verifyCrx`) carries no key material and requires a valid
  signature **and** that the proving key's SHA-256 matches the signed
  crx_id — a valid signature by an unrelated key cannot spoof an
  extension id. The parser is panic-free on malformed input.
- **Backup.** Export/Import All Keys round-trips CRX keys in a labelled
  `PGP TOOLS CRX SIGNING KEY` block (`src/lib/crx/backup.ts`). Bulk export
  _unlocks_ each key and _re-seals_ it under the single export passphrase so
  the backup restores on any device (a passkey seal is bound to one
  authenticator); this needs each key unlocked first, exactly like the
  per-key "Copy private key". Import stores the blob under whatever
  protection it carries, and — mirroring the PGP path — skips any extension
  id already held rather than overwriting a live signing key.
- **Posture.** Stronger than a key in CI (which a poisoned dependency or
  leaked token would expose); weaker than a hardware token, where the key
  never leaves the chip — here it is briefly reconstructed in the WASM
  sandbox during signing and zeroized after.
- **Memory.** Verified present-then-absent in WASM linear memory by
  `tests/e2e/crx-memory.spec.ts`: with a `CRX_KEY_STORE` handle held open
  across a user step (the bulk-export flow), a needle from the interior
  of RSA prime `p` is found; after unmount runs `closeCrxKey` it is gone,
  with a liveness re-assert so the zero isn't a dead scan.

---

## 11. Operation history

Opt-in, off by default. Records what the user _produces_ (encrypt/sign),
not what they read — decrypt/verify rows are deliberately not captured.
Each entry may carry up to 32 KB of **message content** (`CONTENT_CAP`),
so this is the only store that persists user plaintext by design.

- **At rest.** Entries are appended to a head segment until the next
  entry would push its PADDED size past 64 KB, each segment an
  AES-256-GCM blob. A plaintext manifest at `pgp_history` tracks
  only segment numbers and byte sizes — never entry data. Each segment
  is padded to a power-of-two bucket (`padPlaintext`, 2 KB minimum)
  before sealing and the manifest records that bucket, so neither the
  blob nor the manifest moves by the exact length of a message
  (T-HISTORY-LENGTH-LEAK; before this, each append grew the manifest by
  exactly the entry's JSON length). Unpadded segments from older builds
  still read and are re-padded on the next read. The byte budget counts
  each segment at its bucket capped at 64 KB, so the budget still
  measures real content: a 2.x build sealed a segment once its JSON
  passed 64 KB, so its segments hold 64-96 KB and re-pad into the
  128 KB bucket, and counting that bucket in full made the first load
  after the upgrade prune close to half of a full history (and new
  segments, sealed the same way, fit half as much). Sealing against the
  bucket keeps every multi-entry segment within 64 KB; only a single
  oversized entry, or a pre-padding segment, sits above the cap, so on
  disk the history can reach about twice the budget in the worst case,
  well inside `local`'s quota. Verified by `tests/unit/lib/storage/history.test.ts`
  ("padding upgrade keeps a full history") and
  `tests/e2e/history-memory.spec.ts`, which also confirms the canary is absent
  from `local`, `sync` and `session`.
- **Always local.** Lives in `chrome.storage.local` regardless of the
  user's storage-location preference: sync's ~100 KB quota couldn't hold
  it, and history shouldn't leave the device.
- **After lock.** Nothing is cached at module level; every read decrypts
  on demand. Verified: after an in-app master lock the canary count in
  the V8 heap is **0**, and a probe that never opens the viewer finds
  zero string nodes containing it.
- **Budget.** Permanently 2 MB (`DEFAULT_BUDGET_BYTES`).
  `optional_permissions` no longer contains `unlimitedStorage`, so
  `requestUnlimitedHistoryStorage` can never succeed and
  `UNLIMITED_BUDGET_BYTES` (50 MB) is unreachable dead code.

### 11.1 Segments are bound to their slot and store

Every store sealed under the master session — keyring, contacts, settings,
CRX keys, and each history segment — is sealed for a **domain**, and the
domain is the `chrome.storage` key the blob lives under. The wasm side
derives both an HKDF-SHA256 subkey and the AEAD's AAD from it
(`gpg-tools:store-subkey:v1:<key>` and `gpg-tools:store:v1:<key>`), so a
blob only opens in the slot it was written to. Moving an intact blob to
another segment number, or to another store, fails the tag check.

Two independent bindings on purpose: the AAD alone would suffice for a
correct AEAD, but a distinct key means a future bug that drops or
mismatches the AAD still cannot cross a domain boundary. An empty domain
is rejected outright so it cannot silently collapse back to one subkey.

Using the storage key as the domain means there is no mapping table to
keep in sync, and the read and write paths physically cannot disagree
about a slot. It is the _key_, not the storage area, so a `local`↔`sync`
move is unaffected. Per-segment binding falls out for free rather than
being a special case.

**Migration.** Blobs written before this keep opening: `openEnvelope`
tries the domain-bound scheme first and falls back to the legacy shared
one. History re-seals on read (it already holds its lock, and re-seals the
exact data bytes, padded, then records the new bucket in the manifest);
the shared stores re-seal on the next mutation; and `normalizePadding` —
which runs on unlock — upgrades a store the user only ever reads,
including one whose padding is already canonical. Reads never write, so an
upgrade cannot race a mutation. A failed re-seal leaves the readable
legacy blob alone.

Verified by `tests/e2e/history-memory.spec.ts`, `tests/unit/lib/storage/envelope.test.ts`,
`tests/unit/lib/storage/history.test.ts` and `tests/unit/lib/storage/upgrade.test.ts` (the last
exercises a real v1.3.1 settings blob). The e2e pair was validated against
a negative control: collapsing every domain to one constant makes both
tests fail, each on its own assertion.

**The password canary has its own label.** The master-password canary
is sealed under the session key itself, and it used to carry the legacy
`CONTACTS_AAD` -- the label `decryptContacts` opens. Since the canary is
cleartext in `pgp_master_protection`, every password vault published a
blob that the legacy fallback accepts in any store slot; planted there it
opened, failed to parse, and the store read as unreadable. New canaries
use `gpg-tools:master-canary:v1`, which neither envelope opens; unlock
tries that label and then the legacy one, so older vaults still unlock.
Older canaries are not re-sealed: the master protection is written only
at onboarding by design, and on a synced vault an older build on another
device could not verify a re-sealed canary. Recorded as
T-CANARY-STORE-LABEL.

> **This does not fix the key coupling.** The per-store subkey is derived
> _from_ the contacts session key, so it inherits that key's lifetime
> exactly and possession of the contacts key still yields it. Domain
> separation buys cryptographic separation between stores, not lifetime
> independence — `T-HISTORY-KEY-COUPLING` remains open, and the Rust test
> `test_store_envelope_unreadable_after_the_session_drops` asserts the
> coupling rather than pretending it is gone. Resolving it needs an
> independently generated history key persisted under master protection.

<details>
<summary>The original gap, for the record</summary>

History reuses both the contacts **session key** and the contacts
**AAD** (`gpg-tools:contacts:master`), which is shared with the keyring,
contacts, settings and the CRX key store. Nothing in the sealed data
names the store or the segment number.

Confidentiality is unaffected — the key is master-protected and zeroized
on lock (§5), and the tests above confirm it. **Integrity is not.**
Anyone who can write `chrome.storage.local`, with no knowledge of the
vault key, can:

- **Replay a segment into another slot.** Copying
  `pgp_history_seg_0` → `pgp_history_seg_1` causes `loadHistory`'s
  `adoptStraySegments` to adopt it, producing duplicate entries in the
  viewer. Because adoption only happens for segments it _actually
  decrypted_, this is a rigorous demonstration that the AEAD accepts a
  blob in a slot it was never sealed for.
- **Substitute across stores.** Writing that segment blob to
  `pgp_public_contacts` yields a silently empty contact list after
  reload — and `loadEncryptedArray` gives the UI no way to distinguish
  "tag failed" from "decrypted fine but items failed validation."

Both are demonstrated by `tests/e2e/history-memory.spec.ts`
(`history ciphertext is not bound to its slot or its store`).

The workspace draft showed the correct pattern all along: its own session
key **and** its own versioned AAD (`gpg-tools:workspace-draft:v1`).

</details>

### 11.2 History plaintext is zeroized

Three places, all listed in §5, all previously unzeroized and now fixed:
the `Uint8Array` in `writeSegment` is `.fill(0)`'d in a `finally`;
`encrypt_contacts` and `encrypt_store` take the plaintext **by value**
under `Zeroizing::new` rather than as a borrowed `&[u8]` (the same class
of gap as §8.4, here covering up to 64 KB of message content per call);
and the bytes `decryptContacts` returns in `readSegment` are `.fill(0)`'d
in a `finally`.

Proven behaviourally rather than by inspection: the unit-test mock retains
references to the _actual_ buffers that crossed the wasm boundary and
asserts they are non-empty before the call and all-zero after — on write,
on read, on an unparseable segment, and on the legacy-migration path where
one buffer is both the decrypt output and the re-seal input.

The intermediate `JSON.stringify` string remains genuinely unzeroizable
(JS strings are immutable). Avoiding it means hand-serialising entries
into a byte buffer, which is a larger change than the residual leak
justifies; it is called out in `writeSegment`'s doc comment.

> Enforcement note: `audit-invariants.mjs` did not originally match
> `encrypt_store` / `encrypt_contacts` or the `plaintext` param, so this
> claim was unenforced and the check passed either way. `SECRET_FN_RE` and
> `SECRET_PARAM_NAMES` were extended, and the extension was verified to
> fail on a deliberate regression. A gate that cannot fail is not a gate.

---

## 12. Randomness

All randomness inside WASM ultimately comes from one place:
`crypto.getRandomValues`. On `wasm32-unknown-unknown` the `getrandom`
crate has no other source, so there is no independent entropy in the
sandbox. That is the fixed constraint everything below works within.

**A ChaCha20 CSPRNG sits between us and that source** (`gpg-wasm/src/rng.rs`,
`rand_chacha`). It is seeded once with 32 bytes from the platform RNG and
**never reseeded** — reseeding means re-reading the source we distrust, and
would let a later poisoning replace good state with attacker-chosen state.
`getrandom` is called in exactly one place in the crate.

It backs: AES-256-GCM nonces (every protected blob, every draft, every
`encrypt_store`), Argon2id salts on the PGP, CRX and SSH paths, the draft
session key, CRX RSA-2048 key generation, and the probe plaintext
`age.rs` uses to prove an unlocked SSH identity matches its fingerprint
(§13).

**What this defends:** a platform RNG that is poisoned _after_ our first
draw, or that returns constant/degenerate output. The important case is
AES-GCM nonce reuse under a fixed key — that leaks the keystream and the
GHASH key across every blob we have ever written, so it is worth ruling
out even under an unlikely precondition.

**What it does not defend, stated plainly:**

- Poisoning that lands **before** the first draw. The attacker then knows
  the seed and therefore the entire stream, and this construction buys
  nothing. `rng.rs` carries a test (`a_known_seed_still_yields_a_known_stream`)
  asserting exactly this, so the suite cannot be misread as a claim of
  unpredictability.
- **OpenPGP key generation** — the primary asset — is not covered at all.
  Sequoia's `CertBuilder::generate` takes no RNG parameter and its
  `crypto-rust` backend hard-codes `OsRng`, both via `Backend::random()`
  and in per-algorithm paths (X25519, Ed25519, RSA, the PQC algorithms).
  There is no trait object, thread-local hook, or feature flag to
  intercept. Overriding it would require forking or patching Sequoia,
  which we deliberately have not done.
- **age's own randomness** (§13) is not covered either, and for the same
  structural reason. `age::Encryptor::with_recipients` draws the file key
  (`new_file_key()`) and the payload nonce (`Nonce::random()`), and
  `age::ssh::Recipient`'s `wrap_file_key` draws the ephemeral X25519
  secret (`ssh-ed25519`) and the RSA-OAEP randomness (`ssh-rsa`). All of
  them construct their own `rand::rngs::OsRng` and take no RNG argument,
  so there is no injection point short of patching the dependency. On
  `wasm32-unknown-unknown` those draws resolve `crypto.getRandomValues`
  per call and are exposed to §8.10 in full. What `age.rs` _does_ control
  — the Argon2id salt and AES-GCM nonce of the at-rest envelope, and the
  identity-validation probe — goes through this CSPRNG.
  `T-AGE-RNG-UNHOOKABLE`.

No jitter, allocation-address, or timing-based entropy sources were added.
Combining entropy sources is a design activity, and this project's rule is
that it relies only on constructions designed and reviewed elsewhere — so
the CSPRNG is used exactly as its authors intended and nothing is mixed.

This narrows one window. It is not a fix for `T-ENTROPY-POISON`, which
remains gated on the same supply-chain precondition as §8.10.

---

## 13. age encryption to SSH keys

A second, non-OpenPGP crypto engine: encrypt and decrypt files in the
[age](https://age-encryption.org/) format using an SSH key the user
already has. All of it lives in `apps/pgp/gpg-wasm/src/age.rs`.

**Scope, deliberately narrow.**

- **Import only.** There is no `generate*` export in `age.rs`. The app
  never creates an SSH key; `ssh-keygen` does.
- **Encrypt and decrypt only.** age has no signing operation, so there is
  nothing sign-shaped to expose. Signatures remain OpenPGP-only.
- **SSH keys only.** Native age keys (`age1…` recipients,
  `AGE-SECRET-KEY-1…` identities) are not implemented. The seams are
  marked as extension points in the source.
- **`ssh-ed25519` and `ssh-rsa` only.** ECDSA, DSA (`ssh-dss`) and FIDO
  `sk-*` keys are rejected at parse time, each with its own message
  naming why. `ssh-rsa` is accepted between 2048 and 4096 bits — the
  upper bound is `rsa::RsaPublicKey::MAX_SIZE` in Rust age, which Go age
  does not share, so a file encrypted elsewhere to a larger key (GitLab
  hands out 8192-bit keys) cannot be decrypted here. That is surfaced as
  its own message, not a generic parse error.

**At rest.** Identical scheme to the PGP and CRX keys, through the same
shared envelope (`protected::seal_with_*` / `open_*`, §5): Argon2id or
WebAuthn-PRF → AES-256-GCM. The AAD prefixes are
`gpg-tools:ssh-password:` and `gpg-tools:ssh-passkey:`, and the HKDF info
string for the PRF path is `gpg-tools-ssh-prf-v1` — all three distinct
from, and not a string-prefix of, the PGP, CRX and store equivalents, so
the same authenticator and PRF output cannot derive the same AES key for
two key types and no `(prefix, identity)` pair can collide across types.
`tests/unit/lib/protection/aad-prefixes.test.ts` asserts both properties against the
Rust literals.

**The source passphrase is stripped at import.** age 0.12 exposes no way
to unwrap a passphrase-protected SSH key into reusable material — the
unencrypted type is `pub(crate)`, and the only public path
(`Identity::with_callbacks`) needs a synchronous `request_passphrase`,
which a browser cannot provide. So the RustCrypto `ssh-key` crate
decrypts the OpenSSH file with the user's passphrase and re-emits it
**unencrypted**, and those bytes are what gets sealed. Stated plainly,
because it is the security-relevant consequence: **after import, the
user's original SSH passphrase protects nothing here.** The vault
password or passkey is the only thing between an attacker holding the
blob and the key. This is the same trade the OpenPGP path makes, and the
source passphrase is zeroized the moment it has been used (§5).

**Key isolation.** The normalized key lives in a separate `SSH_KEY_STORE`
behind a `u32` handle (§4), populated only by `unlockSshIdentityWith*`.
No export in this module returns private key material to JS; the only
secret that crosses the boundary is the decrypted message, which is the
point of the call.

This is measured, not only read off the code. `tests/e2e/ssh-memory.spec.ts`
finds a slice of the ed25519 **seed** in linear memory while an identity
is unlocked (password and passkey alike) and finds it gone after a
per-key lock, after a master lock, and after a passkey ceremony that
completes _behind_ a lock screen — each absence paired with a moment the
same needle is present, so none of them can pass vacuously. The JS heap
holds the key only where the import UI necessarily does: the file the
user supplied crosses as an immutable `String` in `ImportKeyPage`'s ref
(§5), and the spec pins it there and then shows it gone once the import
finishes. What that evidence does _not_ reach — ed25519 only, no
passphrase-protected source file, no `ssh-rsa`, and nothing about the
transient copies `age` makes while decrypting — is stated in
`T-SSH-KEY-MEMORY` rather than glossed here.

**Identity binding.** The AAD covers the key's SSH SHA-256 fingerprint —
a _public_ string — so binding to it proves nothing on its own, exactly
as with the CRX extension id (§10). Two checks close that on unlock,
inside `HandleStore::insert_validated`, before the key is reachable:

1. the public blob carried inside the decrypted OpenSSH key must hash to
   the bound fingerprint (identity → public key); and
2. a live round-trip — encrypt a random probe to the recipient derived
   from that public blob, then decrypt it with the identity (public key →
   private key).

Check 1 alone would accept a file whose cleartext public section was
copied from the victim; check 2 alone would accept a self-consistent
foreign key. A payload failing either is dropped, and so zeroized, rather
than stored.

**Randomness.** The envelope's Argon2id salt and AES-GCM nonce, and the
validation probe, all come from the crate CSPRNG. age's _own_ draws — the
file key, the payload nonce, the ephemeral X25519 secret, the RSA-OAEP
randomness — construct their own `OsRng` and take no RNG argument, so
they bypass it entirely and remain exposed to §8.10 in full. See §12 and
`T-AGE-RNG-UNHOOKABLE`. This is an unclosable gap given the dependency,
recorded rather than papered over.

**Recipients are not anonymous.** An age file encrypted to an SSH key
carries a short identifier of that public key in its stanza, so the file
is linkable to the key. Upstream is explicit about it; `age/src/ssh.rs`:

> these recipient types are not anonymous: the encrypted message will
> include a short 32-bit ID of the public key

and the `age` man page:

> This feature employs more complex cryptography, and should only be used
> when a native key is not available for the recipient. Note that SSH
> keys might not be protected long-term by the recipient, since they are
> revokable when used only for authentication.

Both halves matter: the file leaks _who it is for_ to anyone who holds it
and a candidate public key (and SSH public keys are routinely published —
`https://github.com/<user>.keys`), and the recipient's long-term custody
of an authentication key is weaker than that of an encryption key.
`T-AGE-SSH-STANZA-LINKABLE`; related in kind to §8.5's filename metadata,
but here the leak is inside the ciphertext and survives renaming.

**Cross-tool compatibility is the only specification.** The `ssh-rsa` and
`ssh-ed25519` stanza types are **not** in the C2SP age spec — they are a
convention shared by Go age and Rust age. `age.rs`'s test module
therefore pins vectors in both directions: ciphertexts produced by the
real Go `age` CLI (v1.2.1) that we must decrypt, and a live check that
the CLI decrypts ours when it is installed.

**No plaintext export path.** The OpenPGP trapdoor of §2 / §8.9
(`getKeyArmored`) has no SSH sibling: no export in `age.rs` returns
private key material, and `src/lib/age/` has no plaintext-export flow. An
imported SSH key leaves this app only as ciphertext the app itself
produced. That removes one route, not the class — §8.10 still applies,
since in-realm code that can call `unlockSshIdentityWith*` can decrypt
with the resulting handle for as long as it is held.

### 13.1 Getting someone else's public key

Two ways in, and they converge immediately.

- **Paste.** The user pastes an `ssh-ed25519 …` or `ssh-rsa …` line.
  Fully offline, no network, no third party. This is the original path
  and it stays first-class.
- **GitHub lookup.** The user types a GitHub username and presses a
  button; the background service worker does one
  `GET https://api.github.com/users/<u>/keys` (§7) and returns the key
  strings. GitHub already strips comments and email addresses from that
  response, so the strings carry no identity beyond the account name the
  user typed.

**The username never becomes an arbitrary path.** `src/lib/github/username.ts`
holds no `https://api.github.com` literal at all — it is handed the origin
— and admits only GitHub's own account-name grammar (alphanumerics and
single interior hyphens, ≤39 chars: no `/`, `.`, `%`, `?`, `#`, `@`, `\`
or whitespace). The URL is then built with `new URL()` and the origin,
pathname, search, hash, username and password are each re-asserted before
the request is issued. Belt and braces on purpose: without it, "fetch a
user's SSH keys" is an arbitrary-GET primitive against api.github.com
driven by the untrusted side of the message boundary.

**Redirects are refused.** The request sets `redirect: "error"`. GitHub
301-redirects renamed accounts, and following one silently would import
the keys of whoever holds that name _now_ under the name the user typed —
exactly the confusion this feature must not create. A rename surfaces as
an error the user resolves, not a silent substitution.

**The worker is a transport that shape-checks; the engine decides.** The
worker bounds the response before it is in memory, not merely before it
is parsed: a 15-second request deadline, a `Content-Length` pre-check
that cancels without reading a byte, and a reader loop that stops at
64 KiB — measured in BYTES, not UTF-16 code units, so a body of astral
characters cannot reach three times the stated cap. Then 20 keys and
4096 characters per key string. It requires a JSON content type, runs
`JSON.parse` and nothing else — no eval, no dynamic import — takes
`entry.key` when it is a non-empty string, ignores every other field,
and returns tagged result codes rather than any prose GitHub wrote.

The worker does **not** filter by key type, and that is deliberate: it
forwards any `<algorithm> AAAA<base64>`-shaped line and lets the engine
refuse what it cannot use. It briefly did filter, and the consequence is
worth recording — an account whose only key was ECDSA was reported as
having published no SSH keys at all, which was false and sent the user
to fix something that was not broken. Anything held back by a cap is
counted and surfaced as a refusal rather than dropped silently, because
the preview tells the user their message goes to every key listed. It never concludes that a
string is a key. Every string is re-parsed by `parseSshRecipient` in the
panel, the identical wasm path a pasted line takes, and a string the
engine refuses shows up as a rejected row with the engine's own message.
**A key that reaches storage has been through wasm, whatever its source.**
`T-GITHUB-UNTRUSTED-PARSE`.

**What none of that establishes is that the key is the right one.**
`/users/<u>/keys` is an assertion by GitHub. There is no transparency
log, no signature over the response, no certificate pinning. GitHub,
anyone who compromises the target's account, or anyone who can mint a
certificate for `api.github.com` can substitute a key the user will then
encrypt to — cleanly, with no error and nothing to see. The import
preview shows every fingerprint before storing, which **only helps a user
who already knows the real one**; for the common case of looking someone
up precisely because you don't have their key, it is a number with
nothing to compare it against and must not be read as verification. The
contact records a `source` so the UI can distinguish "GitHub said so"
from "I verified this myself" — that is a provenance label, and the app
deliberately ships **no affordance to record an out-of-band
verification**, because a half-built one that shows a tick for something
nobody checked would be worse than the honest label.
`T-GITHUB-KEY-SUBSTITUTION`.

**And the lookup itself is a disclosure.** It tells GitHub which username
you are about to encrypt to, from your IP, at that moment, before the
message exists. That is the feature working, not a bug in it, and nothing
mitigates it. See §7 for exactly what the request does and does not
carry. If that matters to you, paste.

**Scope of this section.** It documents the Rust engine and the trust
boundary around it. The JS side (`src/lib/age/`) carries recipient lines and
opaque handles only, and is described here no further than that.

---

## 14. Unlock keys with the vault (`unlockKeysOnOpen`)

Off by default. When on, and the master protection is a passkey, the
one WebAuthn ceremony that opens the vault also opens every key
**sealed under the master's credential and PRF salt**, with no per-key
prompt. Nothing else changes: every lock trigger in §6 still drops
every handle, and the at-rest format is untouched.

**Why it works without new crypto.** A PRF-sealed blob is
`AES-GCM(HKDF(prfOutput, storedSecret), cert, aad=fingerprint)`. Two
blobs sealed under the same `(credentialId, prfSalt)` share
`prfOutput` but not `storedSecret`, so they have distinct AES keys and
distinct AAD. Onboarding's first key has always been sealed this way
(`prfReuse`); the feature extends that to any key the user chooses.

**Eligibility is exact** (`src/lib/protection/vault-unlock.ts`,
`isSealedUnderMaster`): credential _and_ salt must match. A key on its
own salt (every single-key import before this feature), on a different
passkey, or on a password is skipped and keeps its own prompt.

**There is no migration step.** A key on the master credential but
its own salt cannot be opened by the master's output (one salt's PRF
says nothing about another's), and the keyring where those salts live
is only readable after the master ceremony -- so nothing can be done
at vault-unlock time. What CAN be done is at the key's own prompt: the
PRF extension evaluates up to two salts per ceremony, so when the user
unlocks such a key the way they always have, `unlockWithPasskey` asks
for the master salt as the `second` evaluation, unlocks the key with
the first output, and re-seals it under the master with the second
(`needsMasterReseal`, `resealUnderMaster`, `replaceKeyProtection`) --
same prompt, zero extra interaction. From the next vault unlock on
that key opens with the vault. A key on a DIFFERENT passkey cannot be
carried this way (wrong authenticator secret) and a password key has
no ceremony at all; both simply keep their own prompt.
`reprotect_key_with_prf` / `reprotect_ssh_identity_with_prf` do the
re-seal from the live handle in wasm under a fresh stored secret; the
plaintext never crosses to JS and the handle is read rather than
consumed. Two guards on the write: wasm reports back the fingerprint the new blob's
AAD was derived from (from the key the HANDLE holds), and
`resealUnderMaster` refuses to proceed unless it equals the keyring
entry's id -- so a handle/id mix-up can never overwrite key X with
key Y's ciphertext; and the write goes through the store's `update`
(`replaceKeyProtection`), which swaps only the three sealing fields
under the store lock rather than putting back a stale snapshot. While the
option is on, new keys that reuse the master credential are sealed
under the master salt directly (`ProtectionInput.prfSalt`); while it is
off they get a random salt as before. Two honest caveats about "off":
onboarding's first key has always been master-sealed (`prfReuse`),
and a key re-sealed while the option was on STAYS master-sealed after
it is turned off -- off means the extension will not open them off the
vault ceremony, not that no such blob exists. The at-rest exposure is
the same either way (a vault dump without the authenticator opens
nothing); a user who wants per-key salts back re-imports the key.

**The unlock path.** `MasterUnlockScreen` loans its `prfOutput` to
`onUnlocked` for the duration of that call and `.fill(0)`s it in a
`finally`. That loan spans one settings read even when the option is
off (the preference is encrypted, so it cannot be known sooner); the
cost is one IndexedDB round trip of extra PRF lifetime, bounded and
accepted. App reads the preference (an encrypted setting, so readable
only once the session is live), reads the keyring, partitions it, and
hands the eligible blobs to `KeySessionStore.unlockMany` -- as a
LOADER, so the batch's lock generation is captured before the
preference and keyring reads, and a lock landing during either cancels
the batch. Each unlock then goes through the same generation-checked
funnel as a manual unlock, and the loop **stops** if a lock landed
since the batch started -- otherwise the iteration after a mid-batch
lock would begin under the new generation and insert a live key behind
the lock screen.

**What it costs**, recorded as T-VAULT-UNLOCK-OPENS-KEYS: an attacker
who can obtain one ceremony now gets the migrated keys as well as the
vault. That is the trade the option exists to make, and the reason it
is off by default, mutually exclusive with `neverCacheKeys`, pinned
off by the Paranoid preset, and never auto-prompted after a system
lock (§6).

It also widens what an open key does without a click: a message opened
from the context menu decrypts by itself when its key is already open
(§15), and this option is the usual way a key is open on first launch.

**Verified by:** `tests/unit/lib/protection/vault-unlock.test.ts` (eligibility,
re-seal blob shape), `tests/unit/hooks/useKeySession.test.ts` (a lock mid-batch
stops the batch), `gpg-wasm/src/tests.rs` and `age.rs` (re-seal round
trip, wrong material and wrong AAD both fail, handle survives), and
`tests/e2e/unlock-on-open.spec.ts`, which asserts the virtual authenticator's
sign count rose by **exactly one** across an unlock that left the key
live.

## 15. Context-menu auto-run

A selection opened with "Open in PGP Tools" that classifies as decrypt
or verify runs without a click (`useAutoRun`;
`useWorkspace.executeUnattended`). Verify always -- it needs
nothing secret. Decrypt **only when the key the message is addressed to
already has an open handle**; a locked key, a password-only message, or
no matching key falls back to the Decrypt button exactly as before.

**Unattended means no secret is asked for and nothing reaches disk.**
The flag is checked at the point of each prompt, not decided up front,
because a key can close (idle timer, OS lock, master lock) between the
auto-run's handle check and the decrypt: `ensureUnlocked` returns null
instead of starting a passkey ceremony or showing the password row, the
message-password prompt is skipped, and `maybeAutoDownload` does nothing
-- the "Auto-download text results" preference is for results the user
asked for, and this input is whatever a web page put in the selection.
History never records decrypts (§11), and translation only runs on a
click, so neither changes.

**Ordering.** The run waits while the vault is settling (`vaultSettling`:
contacts and keyring being read back, keys opening off the unlock
ceremony) so a verdict is not reached against an empty contact list. A
generation counter bumped by every unlock and every lock stops a stale
unlock from clearing that flag. The user editing the input, clearing it,
or changing mode cancels the run; waiting for the default key selection
to land is bounded at 2s.

**What it costs**, recorded as T-AUTORUN-UNATTENDED-DECRYPT: with a key
open, one right-click on attacker-chosen text puts its plaintext on
screen with no further confirmation. Nothing leaves the panel -- the page
cannot read it, and the download is suppressed -- so this is not an
oracle; the exposure is shoulder-surfing and heap residue (a decrypt
already running when a lock lands, the existing T-OUTPUT-HEAP-RESIDUE
window, is now more likely because nobody need be at the panel). With
`neverCacheKeys` on, handles are dropped after each operation, so
decrypt never qualifies.

**Verified by:** `tests/e2e/context-menu-autorun.spec.ts` (runs when the key
is open; with it locked, no prompt and no plaintext until the click;
a verify delivered to a locked panel runs on unlock; first open off one passkey
ceremony with exactly one assertion; no download with auto-download on).

## 16. Reply: the reader tab

Reply, on a decrypted message from a verified signer, moves the message
into a **reader tab** (`reader.html#<nonce>`) and turns the panel into
the reply: empty, encrypt mode, addressed to the signer.

**The tab is a view, not a second app.** No vault, no keys, no wasm, no
storage and no network: it connects one runtime port named for its
128-bit nonce and writes whatever the panel sends into a `<pre>`'s
`textContent`, never into React state (`src/entrypoints/reader/Reader.tsx`,
`src/lib/reader-protocol.ts`). The signer is shown with the panel's own
read-only `ContactCard`, sent only the fields that card displays (no
public key, top-level or per-key `recipients`) and dropped from the
tab's state on lock with the text, since contact data is lock-protected
too. The card's pure record helpers live in
`src/lib/storage/contact-recipients.ts`, so the page's import graph contains
no store and no wasm.
The URL holds only the nonce; nothing about the message or its sender is
written to any storage area.

**The panel owns the message** (`src/hooks/useReaderTabs.ts`). It is sealed
under the in-WASM draft key the moment Reply is pressed, the workspace
output is wiped by the reset that follows, and it is unsealed only to
post it to every connected tab while the vault is open -- every tab, since
a duplicated reader connects with the same nonce. `doMasterLock` calls
`lockNow` first, synchronously, which posts `locked` to all of them and
stops any in-flight `show` from posting after it; unlocking sends the
message again. When the last tab for a message closes, the sealed bytes
are zeroed and dropped (also if opening the tab fails, and on panel
unmount). Closing or reloading the panel disconnects every port -- each
tab clears its text and closes itself -- and the draft key dies with the
page (nothing calls `dropDraftSession`; the WASM instance is torn down),
so nothing survives. Without a master password there is no master lock,
so nothing ever sends `locked` -- the same as the panel's own output view
in that setup.

**Measuring it.** The panel and its reader tabs run in one renderer
process, so a heap snapshot of either page covers both. The heap test
reads the reader's text in the page's own context rather than with
Playwright's `toHaveText`/`getByText` on the canary: those match text in
Playwright's injected context, which then holds it as its last RegExp
match (and caches it on the DOM node it inspected) -- retainers that are
the test's, not ours. The app-side counterpart of that mechanism is real,
though: every successful regex match records its subject in the realm,
and the app runs regexes over plaintext, so every wipe path also calls
`forgetLastRegExpMatch` (`src/lib/utils/regexp-residue.ts`). An unknown or forged nonce gets no answer and
the tab shows nothing. Recorded as T-READER-TAB-PLAINTEXT.

**Not through the context menu.** "Open in PGP Tools" writes the
selection unsealed to `chrome.storage.session` (§15), which is fine for
a web page's text but not for the reader's. The menu is created with no
`documentUrlPatterns` (Chrome matches those against the frame's URL, so
they hid it in the about:blank frames webmail puts message bodies in);
instead whether it may act is checked when clicked, from the top page's
URL, by `menuMayActOn` (`src/lib/context-menu.ts`): the top page must be an
http, https or file page, the frame one too or an about:blank /
about:srcdoc frame inside it, and neither may be the extension's own
origin. The item therefore still shows on the extension's own pages,
where choosing it does nothing.

**Verified by:** `tests/unit/lib/reader-protocol.test.ts`, `tests/unit/lib/context-menu.test.ts`
and `tests/e2e/reply-tab.spec.ts` (reader shows the message and the panel becomes
the reply; Reply by shortcut and palette; no Reply without a verified
signer; lock clears the reader and nothing in either page's heap holds
the message, with a positive control while shown, and unlock restores
it; a duplicated reader is locked too; closing the panel closes the
reader tab; an unopened nonce shows nothing; no storage area holds the
canary).

## 17. Storage you can write but not read

The attacker here can WRITE `chrome.storage` but does not know the vault
password. For a "sync across devices" user that is anyone signed in to
their Google account: sign in to Chrome, install the extension, write
`chrome.storage.sync` from DevTools. Domain separation (§11.1) already
stops them moving a sealed blob to another slot. Three more things it
did not stop, each demonstrated and now fixed; recorded as
T-LEGACY-PLAINTEXT-ADOPTION, T-BOOTSTRAP-FORGERY and T-STORE-ROLLBACK.

**Plaintext migrations that ran forever.** The keyring, contacts and CRX
stores used to migrate the original plaintext format (an id index plus
one plaintext item per id) whenever they found it, on every unlock:
seal the items under the vault key, delete the plaintext. So replacing a
sealed blob with an index planted any record the attacker liked, sealed
as genuine -- a contact marked `verified` with `identityVersion: 999`
(so the contacts hook never re-derived its identity from the armor), or
an "own" key. That format was only ever written by pre-release 0.x
builds (contacts until 2026-04-01, the keyring until v0.1.2 on
2026-04-05), so it is no longer read at all: a non-envelope value reads
as an empty store and is never sealed. The pre-split preferences
migration (format written until 2026-07-05) is kept, but reads only
`chrome.storage.local` directly (never the sync bootstrap, never through
the engine's forgeable location), runs at most once per device behind a
marker sealed in the local ledger below, never over a sealed settings
blob, and every preference, legacy or sealed, is validated field by
field (`sanitizeSettings`).

**The bootstrap decided whether a vault existed.** `onboardingComplete`
and `storageLocation` live in plaintext in sync, for local vaults too.
`onboardingComplete: false` put onboarding back up; setting a password
replaced the real master protection and every key became unopenable. Now
`vault-state.ts` decides from what is stored: a master protection in the
configured area is a vault; one only in the other area means the
location was changed under it (the panel says so and offers to point it
back, moving nothing); sealed stores with no master protection anywhere
are an orphaned vault, never a fresh install, and the only way on is an
explicit, separately confirmed erase. `saveMasterProtection` refuses when
a master protection exists in either area, and onboarding checks before
minting a session or passkey. What remains is availability: whoever can
write the area a vault lives in can delete it.

The location itself was the second half of that. Planting any validly
shaped master protection in sync and setting `storageLocation: "sync"`
routed a LOCAL vault's lock screen to the planted record, which nothing
unlocks, and the real vault was never mentioned; an odd value such as
`"SYNC"` matched neither area and hid a sync vault behind onboarding.
Decision: where a device's vault lives is a fact about that device, so
it now keeps its own record (`pgp_device_location`, in
`chrome.storage.local`, never synced), written on onboarding, on a
location change, and the first time the lock screen finds the vault in
exactly one place. Once it exists it is authoritative and the synced
bootstrap is only the default for a device that has none (a new device
of a sync vault, the first run after an upgrade). Every stored location
value is normalised strictly (exactly `"sync"`, else local). Both areas
are always read: with no device record, a master protection in both is
`ambiguous` and the user chooses, rather than the panel picking one;
with a record, the lock screen still offers the other one after a failed
unlock, in case it was the record that was changed. Side effect, also
intended: one device switching to sync no longer re-routes another
device's local vault. Onboarding now writes the master protection, in
the chosen area, before it records the location, so a refusal (another
window got there first) leaves the location where it was.

**Rollback and deletion were silent.** A seal says where a blob belongs,
not when it was written, so an older copy written back was believed:
it un-revoked a revoked contact (whose pre-revocation armor still
encrypted), brought deleted keys and contacts back, and deleting
`pgp_settings` reset a Paranoid user to defaults. Now:

- every sealed store carries a generation inside its sealed plaintext
  (`$gen`: a field of the settings object, a lone element of an array
  store, so an older build's validator just drops it), stamped
  `max(last seen + 1, wall clock)`;
- a sealed ledger (`pgp_integrity`) in `chrome.storage.local`, never
  synced, records the highest generation this device has seen per store.
  Lower on load, or absent although seen, raises a dismissible warning
  banner. It warns rather than refuses, by decision: a refusal turns
  every false positive into a locked-out user;
- an emptied store is saved as a sealed empty array, never removed, so
  "gone" always means something happened;
- the ledger keeps an append-only set of revoked fingerprints, merged
  into contacts on every load and save (revoked, and unusable for
  encryption). A rolled-back contacts blob cannot un-revoke anyone,
  because the floor is not in that blob;
- missing settings on a device that has seen them read as the strictest
  preset, and the next change persists on top of that, not the defaults.
  So do settings that are present but will not open or parse (junk, or
  another store's blob copied into the slot), reported as "unreadable".
  That used to throw, the panel dropped the rejection and kept the
  DEFAULTS (a Paranoid user silently back on a 15-minute auto-lock), and
  every later save threw too. Now the next save replaces the blob, but
  only when the session provably holds the vault key (it opens the
  ledger), so a wrong passkey's session cannot overwrite real settings;
- a deleted or unreadable ledger is itself detected. Without it nothing
  could tell a rolled-back store from the real one: deleting
  `pgp_integrity` quietly re-enabled every rollback, and re-ran the
  legacy-preferences migration over planted values (auto-lock off,
  encrypt-to-self off). A missing ledger is recognised when this
  device's LOCAL area holds a sealed store stamped with a generation
  (only a ledger-keeping build writes one); the replacement ledger is
  marked lost, so the warning repeats on every unlock until dismissed,
  the settings read as the strictest preset until then, and the legacy
  migration never runs while any local store carries a generation. The
  old floor is gone, but the contacts blob's own revoked records go
  straight back into the new one on the next load, and the warning asks
  the user to check revocations;
- the strictest preset that a lost ledger (or an older settings copy,
  below) puts the panel on is an OVERLAY on what the panel runs with,
  never saved: a save merges onto the stored settings, so only the
  fields the user changed are written. It used to merge onto the
  overlay, and since every encrypt saves `recentRecipients`, the first
  routine save made the strictest preset the user's settings for good,
  long after the warning was dismissed;
- a settings blob older than this device's mark (or with no generation
  after one was recorded) is held like a lost ledger: the strictest
  preset applies, and the ledger keeps saying so on every unlock, until
  the user dismisses the warning, even after a routine save has stamped
  a newer generation over the old values. It used to be applied as it
  was. Dismissing accepts that copy (its mark is lowered to the copy's
  generation if nothing was written since), so it is not held again;
- a new vault's ledger is written inside `saveMasterProtection`'s lock,
  before the master protection and before any store, and records a
  digest of the master protection beside it (`pgp_integrity_vault`,
  local, plaintext). Before, the first store write created the ledger
  after itself, so a panel closed in between, or two first writes
  racing, looked exactly like a deleted ledger. A ledger that will not
  open, recorded for a DIFFERENT master protection than the stored one,
  was left by a vault since erased and recreated (on another device of
  a sync vault, say) and is replaced without a warning. The digest only
  chooses between "replace quietly" and "replace and warn" for a ledger
  that already fails to open under a session the stores have proven, and
  it is local, so a sync writer cannot use it.

**Multi-device sync.** Each device keeps its own marks; reading another
device's newer write just raises them, so ordinary sync is silent. The
generation is a timestamp rather than a counter so that two devices
writing the same store at once agree with sync's last-write-wins: the
later write carries the larger stamp. Only when the device whose write
sync discarded has a clock ahead by more than the gap between the two
writes does it warn, once; the banner names "two devices changing the
same data at once" as a cause. A test pins this trade-off.

**A 2.0.x build on another device.** Its store validators drop the
`$gen` element, so when it rewrites a store of a shared sync vault the
store comes back with no generation, and when it empties one it removes
it. Both look like tampering to an updated device. The design taken is
honest rather than silent: a store with NO generation after this device
recorded one is reported as its own, softer kind (`no-generation`),
whose copy says an older version of PGP Tools on another device saves
data this way, or the data was rolled back, and that if every device is
updated it should be treated as tampering. A real rollback to a
generation-carrying copy still reads as rolled back, and a missing store
still reads as missing, with an extra line on sync vaults naming older
devices as a cause. The revocation floor applies either way, and an
older settings copy is held at the strictest preset (above) whichever
kind it is. The cost: an attacker who rolls a sync store back to a
pre-generation blob gets the softer wording, and a user with an
un-updated device sees a warning on every rewrite until that device
updates. A 2.0.x point release whose validators keep unknown array
elements would remove the false positives; it has not been built.

**The storage switch.** Settings copies every blob to the destination,
records the location, then purges the old area (`moveVault`). The
master protection is copied FIRST and purged LAST, so no area ever holds
sealed stores without one: another device of a sync vault catching that
moment would have offered to erase an "orphaned" vault, and the orphaned
state now also has to persist across a short re-check
(`resolveVaultState`) before it is shown. The device record of the
location is written only after the synced bootstrap write succeeds,
and a failed switch puts it back: it used to be recorded first, so a
rejected sync write (quota, rate limit) left the device pointed at the
area the rollback had just emptied. Other panel windows drop their
cached location when either record changes (`chrome.storage.onChanged`),
so they stop reading and writing the area the switch purges.

**The legacy-settings migration and the first unlock.** Its gate refuses
once a local store carries a generation, so the unlock runs it before
anything can write a store; the contacts backfill that the unlock starts
used to be able to stamp one first, on exactly the old installs that
still had a legacy object, refusing their migration and deleting their
plaintext settings unmigrated.

**Cross-window races.** The per-key locks (`withLock`) are one map per
page, so two panel windows could interleave. The two sequences where
that does real damage now hold a lock shared by every extension page
(Web Locks, `withSharedLock`): the master protection's "none exists"
check and write (two windows onboarding at once could both pass it), and
the ledger's read-modify-write (a lost update can drop a revocation from
the floor). The store read-merge-writes (settings, contacts, keyring)
are still per window; two windows editing the same store at the same
moment can lose one edit, an availability issue no attacker controls.

**Not covered.** A consistent rollback of everything at once, ledger
included, is indistinguishable from the real past; it needs write access
to this device's profile, which is a stronger attacker than this section
is about. That includes deleting the ledger AND rolling every local
store back to blobs from before generations existed (or deleting them):
with no generation anywhere locally, a missing ledger reads as a first
upgrade. Deleting just the ledger, or replacing it with junk, is
detected (above); a rollback written in the same moment as the ledger
loss is warned about but not undone, since the floor that would undo it
was in the ledger. A sync vault's ledger loss is not detected the same
way: its stores carry generations on a brand-new second device too,
which rightly has no ledger. A device that has never seen a store
cannot know it existed:
a new second device of a sync vault adopts what it finds on first
unlock, exactly as an upgrade from a build without generations does
(which never warns). History segments carry no generation (local-only).
The master protection is plaintext and carries none; substituting it
fails the canary or the passkey rather than opening anything.

**Verified by:** `tests/unit/lib/storage/integrity.test.ts` (each attack above, the
must-not-warn cases, and the documented sync false positive),
`tests/unit/lib/storage/master-protection.test.ts`,
`tests/unit/lib/storage/encrypted-store.test.ts`,
`tests/unit/lib/storage/preferences.test.ts`, `tests/unit/lib/storage/engine.test.ts` (the
shared lock, and the cached location across windows) and
`tests/e2e/storage-tamper.spec.ts` (what the panel shows).

---

## 18. Who a key belongs to

A contact binds a key to a person; the recipient picker and the signer
card act on that binding. Key files are attacker-supplied text, so the
binding is never made for the user.

- **Every import is reviewed.** Paste, drop, "Open in PGP Tools",
  keyserver and GitHub lookups and backup restore all list their keys
  on the Review (name, address, key id, what changes) before anything
  is saved. The store only takes a `ReviewedContact`, minted by
  `applyReview` (enforced by `audit-invariants.mjs`, §9 check 6).
  One write skips the Review: "Check revocation" merges the keyserver's
  copy into the stored contact (`mergeIntoContact`). It may only add
  what cannot change who the key is (a revocation, an expiry, a
  subkey). A copy that adds a User ID is not written; the panel opens
  the Review with it instead, like any update. A revoked copy that adds
  one is written, because the revocation must stick, but under the
  contact's old User IDs and without "verified".
- **Private and CRX keys are checked too.** Saved, they are the user's
  own keys, so a backup or paste could slip in a private key named as
  a contact. A new private key (and a backup's CRX key, by its label)
  is checked against contacts and the other keys in the import like
  any key. Against the user's own keys it is flagged only for a
  lookalike, because a new key with their own name and address is how
  a rotation looks.
- **Identity clashes start on Skip.** A key is checked against every
  contact, the user's own keys and the other new keys in the same
  import (both ways, so order doesn't pick the "real" one):
  - the same address anywhere in a User ID, compared after stripping
    every invisible / format character (engine and TS keep the same
    table; a test pins them equal) and also on a confusable skeleton,
    so `alıce@corp.com` clashes with `alice@corp.com`;
  - a name that only LOOKS like another's: the UTS #39-style skeletons
    match (look-alike letters from Cyrillic, Greek, Armenian, Cherokee,
    Lisu and Coptic, small capitals, stroked Latin such as `ł`/`ø`,
    fullwidth and mathematical forms, capital I as l, `rn`/`m`,
    invisible characters; and an out-of-script letter the table does
    not list, taken as a wildcard) but the names as plainly written
    (case, spacing, punctuation and accents aside) differ. An accent
    is a canonical decomposition with a mark (`José`, `İvan`); a
    character that NFD replaces outright (the Kelvin sign K, the Ohm
    sign) is a different character drawn the same, so it is a lookalike.
    A combining grapheme joiner draws nothing and is not an accent;
  - the same name, plainly written, is two people sharing a name. The
    policy: under DIFFERENT addresses it is not flagged, because the
    address tells them apart. When either side has no address at all,
    it is flagged ("Same name"), because nothing on screen tells them
    apart;
  - a contact's (or own key's) alias counts as one more of its names:
    a comment-less SSH contact the user called "Alice" is checked like
    one whose comment says so. A letter or digit from any script other
    than its word's main one (by Unicode Script property, not a list of
    known scripts) is marked and taken as a wildcard, in names and in
    addresses. The ideographic full stops read as a dot, and a quoted
    local part (`"carol"@corp.com`) as the bare address;
  - an update only on the User IDs it adds; a revoked contact's
    address still asks;
  - SSH comments and groups the same way, and any SSH line or group
    that touches a key the user already holds is an update of that
    record (or flagged), never a silent merge into a contact or over
    an own key.
- **Shown afterwards.** "Same address", "Lookalike name", "Same name"
  and "Lookalike address" pills on contact cards, in the recipient
  picker and on the signer card; key details name the other key and
  link to it. The picker always shows the key id (the start of the
  SHA256 hash for an SSH key, whole on hover), and an own key always
  wins an id it shares with a contact. The check is indexed, not
  pairwise: a list of 1000 contacts is checked in well under a second
  (a test pins it).
- **Replace replaces one contact.** It is offered only when exactly one
  stored contact holds the address. With several, the Review says why
  it is not offered, and only Skip and Keep both remain.
- **"Import all" says when it is risky.** It is labelled "Import all
  anyway" whenever any row started on Skip for a reason: an identity
  clash, or an update that would leave only keys the user turned off.
- **Mark as verified** is the user's own statement that they compared
  the fingerprint. Nothing else sets it, and it never carries to a
  different key or a changed key set.
- **Keys the user turned off stay off.** A contact whose remaining keys
  are all disabled is refused for encryption rather than falling back
  to all of them, and an update that would leave only disabled keys is
  flagged on the Review.

Out of scope: a key whose owner really is someone else with the same
name and a different, unrelated address -- by design not flagged (the
address is shown on the Review and is what tells the two apart), and
only the user can say which is the person they mean. Forwarded signed
messages: §8.12. Tests: `tests/unit/lib/identity/binding.test.ts`,
`tests/unit/lib/utils/lookalike.test.ts`, `tests/unit/lib/import-public-keys.test.ts`,
`tests/unit/lib/import/revocation-check.test.ts`,
`tests/unit/lib/import/prepare.test.ts`, `tests/unit/lib/import/review.test.ts`,
`tests/unit/lib/import/github.test.ts`, `tests/unit/lib/storage/contacts.test.ts`,
`tests/unit/lib/encrypt-recipients.test.ts`, `tests/unit/components/workspace/recipient-engine.test.ts`,
`tests/e2e/identity-binding.spec.ts`, `tests/e2e/import-preview.spec.ts`,
`tests/e2e/github-import.spec.ts`.
