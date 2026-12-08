//! Protect flows (generate/import -> sealed blob), Argon2id, and the per-key
//! AAD / HKDF constants.

use std::time::{Duration, SystemTime};

use argon2::{Algorithm, Argon2, Params, Version};
use openpgp::cert::{CertBuilder, CipherSuite};
use openpgp::parse::Parse;
use openpgp::serialize::Serialize as _;
use openpgp::serialize::SerializeInto as _;
use openpgp::packet::key::{SecretParts, SubordinateRole};
use openpgp::packet::signature::SignatureBuilder;
use openpgp::packet::{Key, Packet};
use openpgp::types::{HashAlgorithm, KeyFlags, PublicKeyAlgorithmSpecification, SignatureType};
use sequoia_openpgp as openpgp;
use serde::{Deserialize, Serialize};
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

use crate::subkeys::{add_subkey, NewSubkeyAlgorithm, SubkeyPurpose};
use crate::{armor_cert, decrypt_cert_secrets, extract_key_info, protected, KeyInfo, StrErr};

/// Protect-flow metadata; the blob itself is appended as a binary tail
/// (`pack_protect_result`).
#[derive(Serialize)]
struct ProtectResultMeta {
    #[serde(rename = "publicKeyArmored")]
    public_key_armored: String,
    #[serde(rename = "keyInfo")]
    key_info: KeyInfo,
    #[serde(rename = "revocationCertificate", skip_serializing_if = "Option::is_none")]
    revocation_certificate: Option<String>,
}

#[derive(Deserialize)]
pub struct GenerateKeyOptions {
    pub name: String,
    /// A UID may have no address. Empty is treated as absent.
    #[serde(default)]
    pub email: Option<String>,
    pub comment: Option<String>,
    #[serde(rename = "type")]
    pub key_type: Option<String>,
    #[serde(rename = "expiresIn")]
    pub expires_in: Option<u64>,
    /// The subkeys to create, as the user reviewed them. Absent: the
    /// built-in layout for `type`.
    #[serde(default)]
    pub(crate) subkeys: Option<Vec<PlannedSubkey>>,
}

/// One subkey of a new key.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PlannedSubkey {
    pub(crate) purpose: SubkeyPurpose,
    pub(crate) algorithm: NewSubkeyAlgorithm,
    /// Seconds from now. Absent or 0: it lasts as long as the key.
    #[serde(default)]
    pub(crate) expires_in: Option<u64>,
}

/// Past any sensible key; keeps a crafted request from burning minutes of
/// RSA keygen.
const MAX_PLANNED_SUBKEYS: usize = 8;

/// `Name (comment) <email>`, as GnuPG writes a user ID. An empty or
/// whitespace-only email is absent.
pub(crate) fn format_userid(name: &str, email: Option<&str>, comment: Option<&str>) -> String {
    let mut userid = name.to_string();
    if let Some(comment) = comment {
        userid = format!("{} ({})", userid, comment);
    }
    if let Some(email) = email.map(str::trim).filter(|e| !e.is_empty()) {
        userid = format!("{} <{}>", userid, email);
    }
    userid
}

/// Build a new cert + its armored revocation cert from `GenerateKeyOptions` JSON.
pub(crate) fn build_cert_from_options(
    options_json: &str,
) -> Result<(openpgp::Cert, String), String> {
    let opts: GenerateKeyOptions = serde_json::from_str(options_json).str_err()?;

    let userid = format_userid(&opts.name, opts.email.as_deref(), opts.comment.as_deref());

    let validity = opts.expires_in.filter(|&s| s > 0).map(Duration::from_secs);
    let (cert, revocation) = if let Some(plan) = &opts.subkeys {
        build_planned_cert(opts.key_type.as_deref(), userid, validity, plan)?
    } else {
        match opts.key_type.as_deref() {
        // Post-quantum: a v6 key, ML-DSA-65+Ed25519 for certifying and
        // signing, one ML-KEM-768+X25519 subkey for encryption. GnuPG
        // can't import v6, so it's opt-in.
        Some("pqc") => {
            let mut builder = CertBuilder::new()
                .set_profile(openpgp::Profile::RFC9580)
                .str_err()?
                .set_cipher_suite(CipherSuite::MLDSA65_Ed25519)
                .add_userid(userid)
                .add_signing_subkey()
                .add_subkey(
                    KeyFlags::empty().set_transport_encryption().set_storage_encryption(),
                    None,
                    None,
                );
            if let Some(validity) = validity {
                builder = builder.set_validity_period(validity);
            }
            builder.generate().str_err()?
        }
        key_type => {
            let mut builder = CertBuilder::new()
                .add_userid(userid)
                .add_signing_subkey()
                .add_transport_encryption_subkey()
                .add_storage_encryption_subkey();

            // Default: P-384, the classical curve that holds up best in the
            // 2026 guidance, for signing and for senders without post-quantum
            // support (GnuPG, OpenPGP.js), plus an ML-KEM-768+X25519 subkey
            // that `encrypt` prefers. Both stay v4 for GnuPG. "pq" (the old
            // ML-KEM-only option) maps here too.
            let rsa = key_type == Some("rsa");
            builder = builder
                .set_cipher_suite(if rsa { CipherSuite::RSA4k } else { CipherSuite::P384 });
            if let Some(validity) = validity {
                builder = builder.set_validity_period(validity);
            }
            let (cert, revocation) = builder.generate().str_err()?;
            let cert = if rsa { cert } else { add_post_quantum_subkey(cert, validity)? };
            (cert, revocation)
        }
        }
    };

    let rev_packet: openpgp::Packet = revocation.into();
    let mut rev_buf = Vec::with_capacity(rev_packet.serialized_len() + 256);
    let mut rev_writer =
        openpgp::armor::Writer::new(&mut rev_buf, openpgp::armor::Kind::Signature).str_err()?;
    rev_packet.serialize(&mut rev_writer).str_err()?;
    rev_writer.finalize().str_err()?;

    Ok((cert, String::from_utf8(rev_buf).str_err()?))
}

/// A primary key that only certifies, plus exactly the subkeys the user
/// reviewed, each made by the same `add_subkey` the edit page uses (so the
/// same algorithm rules hold: ML-DSA only in a v6 key, and so on). It must
/// be able to sign and be encrypted to.
fn build_planned_cert(
    key_type: Option<&str>,
    userid: String,
    validity: Option<Duration>,
    plan: &[PlannedSubkey],
) -> Result<(openpgp::Cert, openpgp::packet::Signature), String> {
    if plan.is_empty() || plan.len() > MAX_PLANNED_SUBKEYS {
        return Err(format!("A key needs between 1 and {MAX_PLANNED_SUBKEYS} subkeys"));
    }
    if !plan.iter().any(|p| p.purpose == SubkeyPurpose::Sign) {
        return Err("A key needs a signing subkey".to_string());
    }
    if !plan.iter().any(|p| p.purpose == SubkeyPurpose::Encrypt) {
        return Err("A key needs an encryption subkey".to_string());
    }
    let mut builder = CertBuilder::new().add_userid(userid);
    builder = match key_type {
        Some("pqc") => builder
            .set_profile(openpgp::Profile::RFC9580)
            .str_err()?
            .set_cipher_suite(CipherSuite::MLDSA65_Ed25519),
        Some("rsa") => builder.set_cipher_suite(CipherSuite::RSA4k),
        _ => builder.set_cipher_suite(CipherSuite::P384),
    };
    if let Some(validity) = validity {
        builder = builder.set_validity_period(validity);
    }
    let (mut cert, revocation) = builder.generate().str_err()?;
    let mut signer = cert
        .primary_key()
        .key()
        .clone()
        .parts_into_secret()
        .str_err()?
        .into_keypair()
        .str_err()?;
    // Sequoia's clock: `SystemTime::now()` panics on wasm32. Whole seconds,
    // as Sequoia signs.
    let now: SystemTime = openpgp::types::Timestamp::now().into();
    // "As long as the key" is the key's exact end, as CertBuilder gives its
    // own subkeys (the primary is backdated, so `now + validity` isn't it).
    let key_end = validity.map(|v| cert.primary_key().key().creation_time() + v);
    for p in plan {
        let expires = match p.expires_in.filter(|&s| s > 0) {
            Some(s) => Some(now + Duration::from_secs(s)),
            None => key_end,
        };
        cert = add_subkey(cert, &mut signer, p.algorithm, p.purpose, expires, now)?;
    }
    Ok((cert, revocation))
}

/// Bind an ML-KEM-768+X25519 transport and storage subkey to a freshly
/// generated cert, matching CertBuilder's own subkeys: same creation time,
/// SHA-512 binding, same validity.
fn add_post_quantum_subkey(
    cert: openpgp::Cert,
    validity: Option<Duration>,
) -> Result<openpgp::Cert, String> {
    let primary = cert.primary_key().key();
    let created = primary.creation_time();
    let mut signer = primary.clone().parts_into_secret().str_err()?.into_keypair().str_err()?;
    let mut subkey: Key<SecretParts, SubordinateRole> = PublicKeyAlgorithmSpecification::mlkem768_x25519()
        .generate_key(openpgp::Profile::RFC4880)
        .str_err()?
        .role_into_subordinate();
    subkey.set_creation_time(created).str_err()?;
    let binding = SignatureBuilder::new(SignatureType::SubkeyBinding)
        .set_hash_algo(HashAlgorithm::SHA512)
        .set_signature_creation_time(created)
        .str_err()?
        .set_key_flags(KeyFlags::empty().set_transport_encryption().set_storage_encryption())
        .str_err()?
        .set_key_validity_period(validity)
        .str_err()?;
    let binding = subkey.bind(&mut signer, &cert, binding).str_err()?;
    let (cert, _) = cert
        .insert_packets([Packet::from(subkey), binding.into()])
        .str_err()?;
    Ok(cert)
}

/// Serialize a cert with secrets (binary) into a `Zeroizing` buffer.
/// `to_vec()` pre-sizes, so no realloc leaves partial copies behind.
pub(crate) fn serialize_secret_cert(cert: &openpgp::Cert) -> Result<Zeroizing<Vec<u8>>, String> {
    Ok(Zeroizing::new(cert.as_tsk().to_vec().str_err()?))
}

/// Pack as `[u32_le json_len][json][blob]` (`protected::pack_meta_blob`,
/// shared with CRX).
fn pack_protect_result(meta: &ProtectResultMeta, blob: &[u8]) -> Result<Vec<u8>, String> {
    let json = serde_json::to_string(meta).str_err()?;
    Ok(protected::pack_meta_blob(&json, blob))
}

/// Encrypt a cert's secrets under an Argon2id-derived AES-GCM key ->
/// `[16-byte salt][12-byte iv][ciphertext]`. AAD binds the fingerprint (no
/// swapping between entries) and `PASSWORD_AAD_PREFIX` (no swapping with CRX).
pub(crate) fn encrypt_cert_with_password(
    cert: &openpgp::Cert,
    password: &[u8],
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
) -> Result<Vec<u8>, String> {
    let plaintext = serialize_secret_cert(cert)?;
    protected::seal_with_password(
        &plaintext,
        &cert.fingerprint().to_hex(),
        PASSWORD_AAD_PREFIX,
        password,
        memory_kib,
        iterations,
        parallelism,
    )
}

/// Encrypt a cert's secrets under HKDF(PRF, storedSecret) AES-GCM ->
/// `[12-byte iv][ciphertext]`.
pub(crate) fn encrypt_cert_with_prf(
    cert: &openpgp::Cert,
    prf_output: &[u8],
    stored_secret: &[u8],
) -> Result<Vec<u8>, String> {
    let plaintext = serialize_secret_cert(cert)?;
    protected::seal_with_prf(
        &plaintext,
        &cert.fingerprint().to_hex(),
        PASSKEY_AAD_PREFIX,
        PASSKEY_HKDF_INFO,
        prf_output,
        stored_secret,
    )
}

// ---- Atomic protect-flow API ----
// Generate or import, under password or passkey. The plaintext cert lives
// for one call and is NEVER inserted into `KEY_STORE` (only `unlockWith*`
// does). Each returns `[u32_le json_len][ProtectResultMeta json][blob]`;
// blob is `[16 salt][12 iv][ct]` (password) or `[12 iv][ct]` (prf).

#[wasm_bindgen(js_name = "generateProtectedWithPassword")]
pub fn generate_protected_with_password(
    options_json: &str,
    password: Vec<u8>,
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
) -> Result<Vec<u8>, String> {
    let password = Zeroizing::new(password);
    let (cert, revocation_armored) = build_cert_from_options(options_json)?;
    let blob = encrypt_cert_with_password(
        &cert, &password, memory_kib, iterations, parallelism,
    )?;
    let meta = ProtectResultMeta {
        public_key_armored: armor_cert(&cert, false)?,
        key_info: extract_key_info(&cert, true),
        revocation_certificate: Some(revocation_armored),
    };
    pack_protect_result(&meta, &blob)
}

#[wasm_bindgen(js_name = "generateProtectedWithPrf")]
pub fn generate_protected_with_prf(
    options_json: &str,
    prf_output: Vec<u8>,
    stored_secret: Vec<u8>,
) -> Result<Vec<u8>, String> {
    let prf_output = Zeroizing::new(prf_output);
    let stored_secret = Zeroizing::new(stored_secret);
    let (cert, revocation_armored) = build_cert_from_options(options_json)?;
    let blob = encrypt_cert_with_prf(&cert, &prf_output, &stored_secret)?;
    let meta = ProtectResultMeta {
        public_key_armored: armor_cert(&cert, false)?,
        key_info: extract_key_info(&cert, true),
        revocation_certificate: Some(revocation_armored),
    };
    pack_protect_result(&meta, &blob)
}

/// Import an armored private key, strip its source passphrase (empty if
/// none), and re-encrypt under a new password.
#[wasm_bindgen(js_name = "protectImportedWithPassword")]
pub fn protect_imported_with_password(
    armored: &str,
    source_passphrase: Vec<u8>,
    password: Vec<u8>,
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
) -> Result<Vec<u8>, String> {
    let source_passphrase = Zeroizing::new(source_passphrase);
    let password = Zeroizing::new(password);
    let raw = openpgp::Cert::from_bytes(armored.as_bytes()).str_err()?;
    let cert = decrypt_cert_secrets(raw, &source_passphrase)?;
    let blob = encrypt_cert_with_password(
        &cert, &password, memory_kib, iterations, parallelism,
    )?;
    let meta = ProtectResultMeta {
        public_key_armored: armor_cert(&cert, false)?,
        key_info: extract_key_info(&cert, true),
        revocation_certificate: None,
    };
    pack_protect_result(&meta, &blob)
}

#[wasm_bindgen(js_name = "protectImportedWithPrf")]
pub fn protect_imported_with_prf(
    armored: &str,
    source_passphrase: Vec<u8>,
    prf_output: Vec<u8>,
    stored_secret: Vec<u8>,
) -> Result<Vec<u8>, String> {
    let source_passphrase = Zeroizing::new(source_passphrase);
    let prf_output = Zeroizing::new(prf_output);
    let stored_secret = Zeroizing::new(stored_secret);
    let raw = openpgp::Cert::from_bytes(armored.as_bytes()).str_err()?;
    let cert = decrypt_cert_secrets(raw, &source_passphrase)?;
    let blob = encrypt_cert_with_prf(&cert, &prf_output, &stored_secret)?;
    let meta = ProtectResultMeta {
        public_key_armored: armor_cert(&cert, false)?,
        key_info: extract_key_info(&cert, true),
        revocation_certificate: None,
    };
    pack_protect_result(&meta, &blob)
}

// ---- Argon2id key derivation (password -> AES key) ----

/// Argon2id password -> 32-byte AES key (JS entry point): 64 MB, 3
/// iterations, parallelism 1.
///
/// Owned at the ABI: a borrowed param's marshalled copy is freed unscrubbed
/// (SECURITY.md §8.4, T-UNLOCK-PARAM-NOT-OWNED). `argon2_derive` stays
/// borrowing because its in-crate callers already hold a `Zeroizing`; by
/// value there would add an unscrubbed copy.
#[wasm_bindgen(js_name = "argon2Derive")]
pub fn argon2_derive_owned(
    password: Vec<u8>,
    salt: &[u8],
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
) -> Result<Vec<u8>, String> {
    let password = Zeroizing::new(password);
    argon2_derive(&password, salt, memory_kib, iterations, parallelism)
}

/// In-crate Argon2id. Not a wasm export; see `argon2_derive_owned`.
pub fn argon2_derive(
    password: &[u8],
    salt: &[u8],
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
) -> Result<Vec<u8>, String> {
    if salt.len() < 16 {
        return Err("Salt must be at least 16 bytes".to_string());
    }

    let params = Params::new(memory_kib, iterations, parallelism, Some(32)).str_err()?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut output = vec![0u8; 32];
    argon2
        .hash_password_into(password, salt, &mut output)
        .str_err()?;

    Ok(output)
}

// ---- Shared helpers ----

/// Per-key protection AAD prefixes (mirrored in `encrypt-private-key.ts`).
/// Distinct from crx.rs's `gpg-tools:crx-*`, so the blobs can't be swapped.
pub(crate) const PASSWORD_AAD_PREFIX: &str = "gpg-tools:password:";
pub(crate) const PASSKEY_AAD_PREFIX: &str = "gpg-tools:passkey:";
/// HKDF info for the PRF-derived OpenPGP key. Distinct from crx.rs's: one
/// PRF output must never derive the same key for two key types.
pub(crate) const PASSKEY_HKDF_INFO: &[u8] = b"gpg-tools-prf-v1";

// ---- Change protection ----
// Open a sealed key under its current credential and seal it under a new
// one in ONE call: the plaintext never reaches JS or `KEY_STORE`. The new
// credential is a password OR a PRF output (exactly one non-empty), with
// a fresh stored secret for a PRF.

/// Re-seal opened plaintext under the new credential ->
/// `[u32_le json_len][{"keyId"}][blob]`, blob as the matching protect export.
#[allow(clippy::too_many_arguments)]
fn reseal_plaintext(
    plaintext: Zeroizing<Vec<u8>>,
    key_id: &str,
    new_password: &[u8],
    new_prf_output: &[u8],
    new_stored_secret: &[u8],
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
) -> Result<Vec<u8>, String> {
    let parsed = openpgp::Cert::from_bytes(&*plaintext).str_err();
    drop(plaintext);
    let cert = parsed?;
    if cert.fingerprint().to_hex() != key_id.to_uppercase() {
        return Err("The sealed key does not match this keyring entry".to_string());
    }
    if cert.keys().secret().next().is_none() {
        return Err("Decrypted data is not a private key".to_string());
    }
    let blob = match (new_password.is_empty(), new_prf_output.is_empty()) {
        (false, true) => {
            encrypt_cert_with_password(&cert, new_password, memory_kib, iterations, parallelism)?
        }
        (true, false) => {
            if new_stored_secret.is_empty() {
                return Err("A new passkey seal needs a fresh stored secret".to_string());
            }
            encrypt_cert_with_prf(&cert, new_prf_output, new_stored_secret)?
        }
        _ => return Err("Give exactly one new password or passkey".to_string()),
    };
    let meta = serde_json::json!({ "keyId": cert.fingerprint().to_hex() });
    Ok(protected::pack_meta_blob(&meta.to_string(), &blob))
}

/// Change a password-sealed key's protection (new password, or passkey).
///
/// @secret-handling
///   in:  `password`, `new_password`, `new_prf_output` (owned, zeroized here)
///   out: ciphertext + public fingerprint only
#[wasm_bindgen(js_name = "rekeyFromPassword")]
#[allow(clippy::too_many_arguments)] // flat wasm ABI
pub fn rekey_from_password(
    ciphertext: &[u8],
    iv: &[u8],
    salt: &[u8],
    key_id: &str,
    password: Vec<u8>,
    new_password: Vec<u8>,
    new_prf_output: Vec<u8>,
    new_stored_secret: Vec<u8>,
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
) -> Result<Vec<u8>, String> {
    let password = Zeroizing::new(password);
    let new_password = Zeroizing::new(new_password);
    let new_prf_output = Zeroizing::new(new_prf_output);
    let new_stored_secret = Zeroizing::new(new_stored_secret);
    let plaintext = protected::open_with_password(
        ciphertext,
        iv,
        salt,
        key_id,
        PASSWORD_AAD_PREFIX,
        &password,
        memory_kib,
        iterations,
        parallelism,
    )?;
    reseal_plaintext(
        plaintext,
        key_id,
        &new_password,
        &new_prf_output,
        &new_stored_secret,
        memory_kib,
        iterations,
        parallelism,
    )
}

/// Change a passkey-sealed key's protection (password, or another passkey).
///
/// @secret-handling
///   in:  `prf_output`, `new_password`, `new_prf_output` (owned, zeroized
///        here); stored secrets are HKDF salts
///   out: ciphertext + public fingerprint only
#[wasm_bindgen(js_name = "rekeyFromPrf")]
#[allow(clippy::too_many_arguments)] // flat wasm ABI
pub fn rekey_from_prf(
    ciphertext: &[u8],
    iv: &[u8],
    prf_output: Vec<u8>,
    stored_secret: Vec<u8>,
    key_id: &str,
    new_password: Vec<u8>,
    new_prf_output: Vec<u8>,
    new_stored_secret: Vec<u8>,
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
) -> Result<Vec<u8>, String> {
    let prf_output = Zeroizing::new(prf_output);
    let stored_secret = Zeroizing::new(stored_secret);
    let new_password = Zeroizing::new(new_password);
    let new_prf_output = Zeroizing::new(new_prf_output);
    let new_stored_secret = Zeroizing::new(new_stored_secret);
    let plaintext = protected::open_with_prf(
        ciphertext,
        iv,
        key_id,
        PASSKEY_AAD_PREFIX,
        PASSKEY_HKDF_INFO,
        &prf_output,
        &stored_secret,
    )?;
    reseal_plaintext(
        plaintext,
        key_id,
        &new_password,
        &new_prf_output,
        &new_stored_secret,
        memory_kib,
        iterations,
        parallelism,
    )
}
