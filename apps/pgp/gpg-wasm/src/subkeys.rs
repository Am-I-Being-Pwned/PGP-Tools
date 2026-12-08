//! Key management on your own keys: add an encryption or signing subkey,
//! change a subkey's expiry, revoke or delete one, change the whole key's
//! expiry, and (`key_edits.rs`) edit user IDs or revoke the key.
//!
//! Each export opens the sealed blob, applies one edit, and re-seals the
//! result under the same credential in ONE call: the plaintext cert never
//! reaches JS and never enters `KEY_STORE` (SECURITY.md §4). The new blob is
//! bound to the same fingerprint, since the primary key never changes.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use openpgp::cert::amalgamation::ValidAmalgamation;
use openpgp::cert::SubkeyRevocationBuilder;
use openpgp::crypto::KeyPair;
use openpgp::packet::key::{SecretParts, SubordinateRole};
use openpgp::packet::signature::SignatureBuilder;
use openpgp::packet::{Key, Packet};
use openpgp::parse::Parse;
use openpgp::types::{
    HashAlgorithm, KeyFlags, PublicKeyAlgorithmSpecification, ReasonForRevocation,
    RevocationStatus, SignatureType,
};
use openpgp::{Cert, Fingerprint};
use sequoia_openpgp as openpgp;
use serde::Deserialize;
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

use crate::key_edits;
use crate::{
    armor_cert, extract_key_info, policy, protected, serialize_secret_cert, StrErr,
    PASSKEY_AAD_PREFIX, PASSKEY_HKDF_INFO, PASSWORD_AAD_PREFIX,
};

#[derive(Deserialize, Debug)]
#[serde(tag = "op", rename_all = "camelCase", deny_unknown_fields)]
pub(crate) enum SubkeyEdit {
    /// A new subkey: transport + storage encryption, or signing. `retire`
    /// revokes an existing subkey as superseded in the same edit.
    #[serde(rename_all = "camelCase")]
    Add {
        algorithm: NewSubkeyAlgorithm,
        #[serde(default)]
        purpose: SubkeyPurpose,
        /// Unix seconds; `None` never expires.
        expires_at: Option<u64>,
        #[serde(default)]
        retire: Option<String>,
    },
    #[serde(rename_all = "camelCase")]
    Expiry {
        fingerprint: String,
        expires_at: Option<u64>,
    },
    #[serde(rename_all = "camelCase")]
    Revoke {
        fingerprint: String,
        reason: RevokeReason,
    },
    /// A new user ID (name, optional email and comment), bound with the
    /// primary user ID's settings; `primary` makes it the one apps show.
    #[serde(rename_all = "camelCase")]
    AddUserId {
        name: String,
        #[serde(default)]
        email: Option<String>,
        #[serde(default)]
        comment: Option<String>,
        #[serde(default)]
        primary: bool,
    },
    /// Make this user ID (exact text) the one apps show.
    #[serde(rename_all = "camelCase")]
    PrimaryUserId { user_id: String },
    /// Revoke a user ID (exact text); never the last live one.
    #[serde(rename_all = "camelCase")]
    RevokeUserId { user_id: String },
    /// Revoke the whole key. Hard ("compromised") or soft.
    #[serde(rename_all = "camelCase")]
    RevokeKey { reason: RevokeReason },
    /// Remove subkeys outright, secret halves included. Only revoked or
    /// expired ones: deleting a live subkey from this copy wouldn't stop
    /// anyone holding the key from encrypting to it.
    #[serde(rename_all = "camelCase")]
    Delete { fingerprints: Vec<String> },
    /// The primary key's expiry. `with_subkeys` moves every subkey that
    /// would otherwise stop it mattering (see `set_key_expiry`) to the
    /// same date.
    #[serde(rename_all = "camelCase")]
    KeyExpiry {
        expires_at: Option<u64>,
        #[serde(default)]
        with_subkeys: bool,
    },
}

#[derive(Deserialize, Debug, Clone, Copy)]
#[serde(rename_all = "camelCase")]
pub(crate) enum NewSubkeyAlgorithm {
    /// Encryption only, ML-KEM-768+X25519; v4 or v6.
    Mlkem768,
    P384,
    Rsa4096,
    /// Signing only: v4 EdDSA (algorithm 22), which GnuPG 2.2 reads, or
    /// native Ed25519 in a v6 key.
    Ed25519,
    /// Signing only, ML-DSA-65+Ed25519: post-quantum, v6 keys only.
    Mldsa65,
}

#[derive(Deserialize, Debug, Clone, Copy, Default, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub(crate) enum SubkeyPurpose {
    #[default]
    Encrypt,
    Sign,
}

#[derive(Deserialize, Debug, Clone, Copy)]
#[serde(rename_all = "camelCase")]
pub(crate) enum RevokeReason {
    /// Soft: signatures made before the revocation stay valid.
    Superseded,
    /// Soft, as above.
    Retired,
    /// Hard: every signature the subkey ever made stops being trusted.
    Compromised,
}

impl From<RevokeReason> for ReasonForRevocation {
    fn from(r: RevokeReason) -> Self {
        match r {
            RevokeReason::Superseded => ReasonForRevocation::KeySuperseded,
            RevokeReason::Retired => ReasonForRevocation::KeyRetired,
            RevokeReason::Compromised => ReasonForRevocation::KeyCompromised,
        }
    }
}

fn primary_signer(cert: &Cert) -> Result<KeyPair, String> {
    cert.primary_key()
        .key()
        .clone()
        .parts_into_secret()
        .and_then(|k| k.into_keypair())
        .map_err(|_| "This key's primary secret key is not available, so its subkeys can't be changed".to_string())
}

/// A future expiry as a `SystemTime`; refuses the past so an edit can't
/// silently expire a subkey.
fn future_time(expires_at: Option<u64>, now: SystemTime) -> Result<Option<SystemTime>, String> {
    let Some(secs) = expires_at else { return Ok(None) };
    let t = UNIX_EPOCH + Duration::from_secs(secs);
    if t <= now {
        return Err("The expiry date must be in the future".to_string());
    }
    Ok(Some(t))
}

/// The one subkey (never the primary) with this full fingerprint.
fn find_subkey(cert: &Cert, fingerprint: &str) -> Result<Key<openpgp::packet::key::PublicParts, SubordinateRole>, String> {
    let fpr: Fingerprint = fingerprint.parse().map_err(|_| "Not a fingerprint".to_string())?;
    cert.keys()
        .subkeys()
        .find(|ka| ka.key().fingerprint() == fpr)
        .map(|ka| ka.key().clone())
        .ok_or_else(|| "No such subkey on this key".to_string())
}

fn is_revoked(cert: &Cert, fpr: &Fingerprint) -> bool {
    cert.keys().subkeys().any(|ka| {
        ka.key().fingerprint() == *fpr
            && matches!(ka.revocation_status(policy(), None), RevocationStatus::Revoked(_))
    })
}

fn revoke_subkey(
    cert: Cert,
    signer: &mut KeyPair,
    fingerprint: &str,
    reason: RevokeReason,
) -> Result<Cert, String> {
    let subkey = find_subkey(&cert, fingerprint)?;
    if is_revoked(&cert, &subkey.fingerprint()) {
        return Err("This subkey is already revoked".to_string());
    }
    let sig = SubkeyRevocationBuilder::new()
        .set_reason_for_revocation(reason.into(), b"")
        .str_err()?
        .build(signer, &cert, &subkey, HashAlgorithm::SHA512)
        .str_err()?;
    Ok(cert.insert_packets(sig).str_err()?.0)
}

pub(crate) fn add_subkey(
    cert: Cert,
    signer: &mut KeyPair,
    algorithm: NewSubkeyAlgorithm,
    purpose: SubkeyPurpose,
    expires_at: Option<SystemTime>,
    now: SystemTime,
) -> Result<Cert, String> {
    // A subkey has the primary's version: a v4 subkey can't be bound into
    // a v6 cert, nor the reverse. ML-DSA exists only in v6 (RFC 9980);
    // ML-KEM-768 is the one post-quantum algorithm a v4 key may carry.
    let (v6, profile) = match cert.primary_key().key().version() {
        4 => (false, openpgp::Profile::RFC4880),
        6 => (true, openpgp::Profile::RFC9580),
        _ => return Err("Subkeys can only be added to v4 or v6 keys".to_string()),
    };
    use NewSubkeyAlgorithm as A;
    use PublicKeyAlgorithmSpecification as Spec;
    use SubkeyPurpose as P;
    let spec = match (purpose, algorithm) {
        (P::Encrypt, A::Mlkem768) => Spec::mlkem768_x25519(),
        (P::Encrypt, A::P384) => Spec::nistp384_for_encryption(),
        (P::Sign, A::P384) => Spec::nistp384_for_signing(),
        (P::Sign, A::Ed25519) if v6 => Spec::ed25519(),
        (P::Sign, A::Ed25519) => Spec::legacy_ed25519(),
        (P::Sign, A::Mldsa65) if v6 => Spec::mldsa65_ed25519(),
        (P::Sign, A::Mldsa65) => {
            return Err("ML-DSA needs a post-quantum (v6) key".to_string())
        }
        (_, A::Rsa4096) => Spec::rsa(4096),
        (P::Sign, A::Mlkem768) => return Err("ML-KEM can't sign".to_string()),
        (P::Encrypt, A::Ed25519) => return Err("Ed25519 can't encrypt".to_string()),
        (P::Encrypt, A::Mldsa65) => return Err("ML-DSA can't encrypt".to_string()),
    };
    let flags = match purpose {
        P::Encrypt => KeyFlags::empty().set_transport_encryption().set_storage_encryption(),
        P::Sign => KeyFlags::empty().set_signing(),
    };
    let mut subkey: Key<SecretParts, SubordinateRole> =
        spec.generate_key(profile).str_err()?.role_into_subordinate();
    subkey.set_creation_time(now).str_err()?;
    let validity = expires_at
        .map(|t| t.duration_since(now).map_err(|_| "The expiry date must be in the future".to_string()))
        .transpose()?;
    let binding = SignatureBuilder::new(SignatureType::SubkeyBinding)
        .set_hash_algo(HashAlgorithm::SHA512)
        .set_signature_creation_time(now)
        .str_err()?
        .set_key_flags(flags)
        .str_err()?
        .set_key_validity_period(validity)
        .str_err()?;
    // A signing subkey must vouch for the primary in turn (the embedded
    // "back-signature"), or anyone could claim it. SHA-512, never SHA-1.
    let binding = if purpose == P::Sign {
        let mut sub_signer = subkey.clone().into_keypair().str_err()?;
        let backsig = SignatureBuilder::new(SignatureType::PrimaryKeyBinding)
            .set_hash_algo(HashAlgorithm::SHA512)
            .set_signature_creation_time(now)
            .str_err()?
            .sign_primary_key_binding(&mut sub_signer, cert.primary_key().key(), &subkey)
            .str_err()?;
        binding.set_embedded_signature(backsig).str_err()?
    } else {
        binding
    };
    let binding = subkey.bind(signer, &cert, binding).str_err()?;
    Ok(cert.insert_packets([Packet::from(subkey), binding.into()]).str_err()?.0)
}

fn set_subkey_expiry(
    cert: Cert,
    signer: &mut KeyPair,
    fingerprint: &str,
    expires_at: Option<SystemTime>,
) -> Result<Cert, String> {
    let target = find_subkey(&cert, fingerprint)?.fingerprint();
    if is_revoked(&cert, &target) {
        return Err("A revoked subkey can't be given a new expiry".to_string());
    }
    let sigs = {
        let vc = cert.with_policy(policy(), None).str_err()?;
        let ka = vc
            .keys()
            .subkeys()
            .find(|ka| ka.key().fingerprint() == target)
            .ok_or("This subkey isn't valid under the current policy")?;
        // Sequoia signs at its own clock, in whole seconds: a second edit in
        // the same second would tie with the first and either could win.
        let latest = ka.binding_signature().signature_creation_time();
        if latest.is_some_and(|t| t >= openpgp::types::Timestamp::now().into()) {
            return Err("This subkey was just changed. Wait a moment and try again".to_string());
        }
        // A signing-capable subkey also signs its new back-signature.
        let mut sub_signer = if ka.for_signing() || ka.for_certification() || ka.for_authentication() {
            Some(
                ka.key()
                    .clone()
                    .parts_into_secret()
                    .and_then(|k| k.into_keypair())
                    .map_err(|_| "This subkey's secret key is not available".to_string())?,
            )
        } else {
            None
        };
        ka.set_expiration_time(
            signer,
            sub_signer.as_mut().map(|s| s as &mut dyn openpgp::crypto::Signer),
            expires_at,
        )
        .str_err()?
    };
    Ok(cert.insert_packets(sigs).str_err()?.0)
}

/// Change the primary key's expiry: a new direct-key signature and a new
/// binding for every non-revoked User ID (Sequoia's primary
/// `set_expiration_time`). Works on an expired key, since bringing one back
/// is the point; refuses a revoked one.
///
/// With `with_subkeys`, every non-revoked subkey with its own expiry that is
/// still alive, or that ran out no earlier than the key did (it expired
/// WITH the key), gets the same date. A subkey left to expire before the
/// key did stays expired, and one that never expires stays that way.
fn set_key_expiry(
    cert: Cert,
    signer: &mut KeyPair,
    expires_at: Option<SystemTime>,
    with_subkeys: bool,
    now: SystemTime,
) -> Result<Cert, String> {
    let (sigs, subkeys) = {
        let vc = cert.with_policy(policy(), None).str_err()?;
        if matches!(vc.revocation_status(), RevocationStatus::Revoked(_)) {
            return Err("This key is revoked, so its expiry can't be changed".to_string());
        }
        let latest = vc.primary_key().binding_signature().signature_creation_time();
        if latest.is_some_and(|t| t >= openpgp::types::Timestamp::now().into()) {
            return Err("This key was just changed. Wait a moment and try again".to_string());
        }
        let old = vc.primary_key().key_expiration_time();
        let subkeys: Vec<String> = if with_subkeys {
            vc.keys()
                .subkeys()
                .filter(|ka| !matches!(ka.revocation_status(), RevocationStatus::Revoked(_)))
                .filter_map(|ka| {
                    let own = ka
                        .binding_signature()
                        .key_validity_period()
                        .map(|p| ka.key().creation_time() + p)?;
                    (own > now || old.is_some_and(|o| own >= o)).then(|| ka.key().fingerprint().to_hex())
                })
                .collect()
        } else {
            Vec::new()
        };
        (vc.primary_key().set_expiration_time(signer, expires_at).str_err()?, subkeys)
    };
    let mut cert = cert.insert_packets(sigs).str_err()?.0;
    for fpr in subkeys {
        cert = set_subkey_expiry(cert, signer, &fpr, expires_at)?;
    }
    Ok(cert)
}

/// Apply one edit as of `now`. Pure: no store, no seal.
pub(crate) fn apply_subkey_edit(cert: Cert, edit: SubkeyEdit, now: SystemTime) -> Result<Cert, String> {
    let mut signer = primary_signer(&cert)?;
    match edit {
        SubkeyEdit::Add { algorithm, purpose, expires_at, retire } => {
            let expires = future_time(expires_at, now)?;
            // Check the retiree first, so a bad fingerprint costs no keygen.
            if let Some(fpr) = retire.as_deref() {
                let sub = find_subkey(&cert, fpr)?;
                if is_revoked(&cert, &sub.fingerprint()) {
                    return Err("This subkey is already revoked".to_string());
                }
            }
            let cert = add_subkey(cert, &mut signer, algorithm, purpose, expires, now)?;
            match retire {
                Some(fpr) => revoke_subkey(cert, &mut signer, &fpr, RevokeReason::Superseded),
                None => Ok(cert),
            }
        }
        SubkeyEdit::Expiry { fingerprint, expires_at } => {
            let expires = future_time(expires_at, now)?;
            set_subkey_expiry(cert, &mut signer, &fingerprint, expires)
        }
        SubkeyEdit::Revoke { fingerprint, reason } => revoke_subkey(cert, &mut signer, &fingerprint, reason),
        SubkeyEdit::KeyExpiry { expires_at, with_subkeys } => {
            let expires = future_time(expires_at, now)?;
            set_key_expiry(cert, &mut signer, expires, with_subkeys, now)
        }
        SubkeyEdit::Delete { fingerprints } => delete_subkeys(cert, &fingerprints, now),
        SubkeyEdit::AddUserId { name, email, comment, primary } => {
            let text = key_edits::new_userid_text(&name, email.as_deref(), comment.as_deref())?;
            key_edits::add_userid(cert, &mut signer, text, primary, now)
        }
        SubkeyEdit::PrimaryUserId { user_id } => key_edits::set_primary_userid(cert, &mut signer, &user_id, now),
        SubkeyEdit::RevokeUserId { user_id } => key_edits::revoke_userid(cert, &mut signer, &user_id, now),
        SubkeyEdit::RevokeKey { reason } => key_edits::revoke_key(cert, &mut signer, reason.into(), now),
    }
}

/// At most this many in one edit; a key can't sensibly have more.
const MAX_DELETE: usize = 256;

fn delete_subkeys(cert: Cert, fingerprints: &[String], now: SystemTime) -> Result<Cert, String> {
    if fingerprints.is_empty() || fingerprints.len() > MAX_DELETE {
        return Err("Pick the subkeys to delete".to_string());
    }
    let vc = cert.with_policy(policy(), None).str_err()?;
    let key_ends = vc.primary_key().key_expiration_time();
    let mut targets = Vec::with_capacity(fingerprints.len());
    for fpr in fingerprints {
        let fpr = find_subkey(&cert, fpr)?.fingerprint();
        // Revoked, or past an expiry of its own that comes before the
        // key's: subkeys made with the key share its date, and extending
        // the key (`set_key_expiry` with subkeys) brings those back.
        let dead = is_revoked(&cert, &fpr)
            || vc
                .keys()
                .subkeys()
                .find(|ka| ka.key().fingerprint() == fpr)
                .and_then(|ka| ka.key_expiration_time())
                .is_some_and(|own| own <= now && key_ends.is_none_or(|k| own < k));
        if !dead {
            return Err("Only revoked or expired subkeys can be deleted. Revoke it first".to_string());
        }
        targets.push(fpr);
    }
    Ok(cert.retain_subkeys(|ska| !targets.contains(&ska.key().fingerprint())))
}

/// Parse the opened plaintext, apply the edit, and return the edited cert.
/// The plaintext buffer is wiped as soon as it is parsed.
fn open_and_edit(plaintext: Zeroizing<Vec<u8>>, key_id: &str, edit_json: &str) -> Result<Cert, String> {
    let edit: SubkeyEdit = serde_json::from_str(edit_json).str_err()?;
    let parsed = Cert::from_bytes(&*plaintext).str_err();
    drop(plaintext);
    let cert = parsed?;
    // The AAD already bound the blob to `key_id`; this keeps a future
    // caller from re-sealing a different key under it.
    if cert.fingerprint().to_hex() != key_id.to_uppercase() {
        return Err("The sealed key does not match this keyring entry".to_string());
    }
    // `SystemTime::now()` panics on wasm32; Sequoia's clock reads JS time,
    // whole seconds as packets store them.
    apply_subkey_edit(cert, edit, openpgp::types::Timestamp::now().into())
}

fn edit_result(cert: &Cert, blob: &[u8]) -> Result<Vec<u8>, String> {
    let meta = serde_json::json!({
        "keyId": cert.fingerprint().to_hex(),
        "publicKeyArmored": armor_cert(cert, false)?,
        "keyInfo": extract_key_info(cert, true),
    });
    Ok(protected::pack_meta_blob(&meta.to_string(), blob))
}

/// Edit a password-sealed key and re-seal it under the same password with
/// a fresh salt and IV.
///
/// Returns `[u32_le json_len][{"keyId","publicKeyArmored","keyInfo"}][16 salt][12 iv][ct]`.
///
/// @secret-handling
///   in:  `password` (owned, zeroized here)
///   out: ciphertext + public cert only
#[wasm_bindgen(js_name = "editKeyWithPassword")]
#[allow(clippy::too_many_arguments)] // flat wasm ABI, as unlockWithPassword
pub fn edit_key_with_password(
    ciphertext: &[u8],
    iv: &[u8],
    salt: &[u8],
    key_id: &str,
    password: Vec<u8>,
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
    edit_json: &str,
) -> Result<Vec<u8>, String> {
    let password = Zeroizing::new(password);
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
    let cert = open_and_edit(plaintext, key_id, edit_json)?;
    let sealed = serialize_secret_cert(&cert)?;
    let blob = protected::seal_with_password(
        &sealed,
        &cert.fingerprint().to_hex(),
        PASSWORD_AAD_PREFIX,
        &password,
        memory_kib,
        iterations,
        parallelism,
    )?;
    edit_result(&cert, &blob)
}

/// Edit a passkey-sealed key and re-seal it under the same PRF output with
/// a fresh `new_stored_secret`, so the AES key changes too.
///
/// Returns `[u32_le json_len][{"keyId","publicKeyArmored","keyInfo"}][12 iv][ct]`.
///
/// @secret-handling
///   in:  `prf_output` (owned, zeroized here); stored secrets are HKDF salts
///   out: ciphertext + public cert only
#[wasm_bindgen(js_name = "editKeyWithPrf")]
pub fn edit_key_with_prf(
    ciphertext: &[u8],
    iv: &[u8],
    prf_output: Vec<u8>,
    stored_secret: Vec<u8>,
    key_id: &str,
    new_stored_secret: Vec<u8>,
    edit_json: &str,
) -> Result<Vec<u8>, String> {
    let prf_output = Zeroizing::new(prf_output);
    // HKDF salts, not secrets; wiped anyway, as unlock_with_prf does.
    let stored_secret = Zeroizing::new(stored_secret);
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
    let cert = open_and_edit(plaintext, key_id, edit_json)?;
    let sealed = serialize_secret_cert(&cert)?;
    let blob = protected::seal_with_prf(
        &sealed,
        &cert.fingerprint().to_hex(),
        PASSKEY_AAD_PREFIX,
        PASSKEY_HKDF_INFO,
        &prf_output,
        &new_stored_secret,
    )?;
    edit_result(&cert, &blob)
}
