//! Post-quantum v6 (RFC 9580) keys through every engine path the app
//! exposes: generate/seal under password and passkey, unlock, decrypt,
//! sign (cleartext, detached, inside encryption), verify, key details,
//! subkey edits, import, export, revocation, and interop with v4 keys.

use super::*;

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use openpgp::cert::amalgamation::ValidateAmalgamation as _;
use openpgp::parse::{PacketParser, PacketParserResult, Parse};
use openpgp::types::{PublicKeyAlgorithm, RevocationStatus};
use openpgp::{Cert, Fingerprint, KeyHandle};

use crate::error_code::{self, ErrorCode};
use crate::subkeys::{apply_subkey_edit, SubkeyEdit};

const DAY: Duration = Duration::from_secs(86_400);
// Argon2 params the other unlock tests use.
const MEM: u32 = 4096;
const ITER: u32 = 3;
const PAR: u32 = 1;

const PQC: &str = r#"{"name":"PQ","email":"pq@example.com","type":"pqc"}"#;

fn pqc_cert() -> Cert {
    build_cert_from_options(PQC).unwrap().0
}

/// The default v4 key: P-384 plus an ML-KEM-768 subkey.
fn v4_cert() -> Cert {
    build_cert_from_options(r#"{"name":"V4","email":"v4@example.com"}"#).unwrap().0
}

/// A classical-only v4 key (RSA, no ML-KEM subkey), as GnuPG users have.
fn rsa_cert() -> Cert {
    build_cert_from_options(r#"{"name":"R","email":"r@example.com","type":"rsa"}"#).unwrap().0
}

fn now() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(unix(SystemTime::now()))
}

fn unix(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH).unwrap().as_secs()
}

fn unpack(packed: &[u8]) -> (serde_json::Value, Vec<u8>) {
    let n = u32::from_le_bytes([packed[0], packed[1], packed[2], packed[3]]) as usize;
    (
        serde_json::from_str(std::str::from_utf8(&packed[4..4 + n]).unwrap()).unwrap(),
        packed[4 + n..].to_vec(),
    )
}

fn json(s: &str) -> serde_json::Value {
    serde_json::from_str(s).unwrap()
}

fn keys_json(certs: &[&Cert]) -> String {
    let armors: Vec<String> = certs.iter().map(|c| armor_cert(c, false).unwrap()).collect();
    serde_json::to_string(&armors).unwrap()
}

fn apply(cert: &Cert, edit: &str) -> Result<Cert, String> {
    let edit: SubkeyEdit = serde_json::from_str(edit).unwrap();
    apply_subkey_edit(cert.clone(), edit, now())
}

/// Decrypt through a fresh handle; (signature report, plaintext).
fn open(ct: &[u8], key: &Cert, verify: &[&Cert]) -> (serde_json::Value, Vec<u8>) {
    let h = insert_key(key).unwrap();
    let vk = (!verify.is_empty()).then(|| keys_json(verify));
    let out = decrypt_with_handle(ct, h, vk, None);
    drop_key(h).unwrap();
    unpack(&out.unwrap())
}

fn pkesks(ct: &[u8]) -> Vec<(KeyHandle, PublicKeyAlgorithm)> {
    let mut out = Vec::new();
    let mut ppr = PacketParser::from_bytes(ct).unwrap();
    while let PacketParserResult::Some(pp) = ppr {
        if let openpgp::Packet::PKESK(p) = &pp.packet {
            out.push((p.recipient().expect("no wildcard recipients"), p.pk_algo()));
        }
        ppr = pp.next().unwrap().1;
    }
    out
}

fn subkey_with(cert: &Cert, algo: PublicKeyAlgorithm) -> Fingerprint {
    let fprs: Vec<_> = cert
        .keys()
        .subkeys()
        .filter(|ka| ka.key().pk_algo() == algo)
        .map(|ka| ka.key().fingerprint())
        .collect();
    assert_eq!(fprs.len(), 1, "{algo}");
    fprs[0].clone()
}

fn details(cert: &Cert) -> Vec<serde_json::Value> {
    let v = json(&parse_key_details(&armor_cert(cert, false).unwrap()).unwrap());
    assert_eq!(v["truncated"], false);
    v["keys"].as_array().unwrap().clone()
}

fn row<'a>(rows: &'a [serde_json::Value], fpr: &Fingerprint) -> &'a serde_json::Value {
    rows.iter().find(|r| r["fingerprint"] == fpr.to_hex()).unwrap()
}

fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_lowercase())
}

// ── key IDs: what the frontend's `shortKeyId` relies on ──────────────

/// `src/lib/keys/key-id.ts`: v6 key ID = first 16 hex of the 64-hex
/// fingerprint, v4 = last 16 of 40. Pinned against Sequoia for every
/// component key, and the strings the UI receives are uppercase hex.
#[test]
fn key_ids_match_the_frontend_rule_for_v6_and_v4() {
    for (cert, version, len) in [(pqc_cert(), 6, 64), (v4_cert(), 4, 40)] {
        for ka in cert.keys() {
            let key = ka.key();
            assert_eq!(key.version(), version);
            let fp = key.fingerprint().to_hex();
            assert!(is_hex(&fp, len), "{fp}");
            let want = if version == 6 { &fp[..16] } else { &fp[len - 16..] };
            assert_eq!(key.keyid().to_hex(), want, "v{version}");
        }
        for r in details(&cert) {
            let fp = r["fingerprint"].as_str().unwrap();
            let id = r["keyId"].as_str().unwrap();
            assert!(is_hex(fp, len), "{fp}");
            if version == 6 {
                assert!(fp.starts_with(id), "v6 {id} not a prefix of {fp}");
            } else {
                assert!(fp.ends_with(id), "v4 {id} not a suffix of {fp}");
            }
        }
        let info = extract_key_info(&cert, true);
        assert_eq!(info.key_id, cert.fingerprint().to_hex());
        assert!(is_hex(&info.key_id, len));
    }
}

/// The UI names algorithms from these strings (`subkey-rules.ts` matches
/// `ML-DSA` / `ML-KEM` prefixes); a Sequoia rename must show up here.
#[test]
fn v6_algorithm_display_strings_are_pinned() {
    assert_eq!(PublicKeyAlgorithm::MLDSA65_Ed25519.to_string(), "ML-DSA-65+Ed25519");
    assert_eq!(PublicKeyAlgorithm::MLKEM768_X25519.to_string(), "ML-KEM-768+X25519");
    assert_eq!(PublicKeyAlgorithm::Ed25519.to_string(), "Ed25519");
    assert!(PublicKeyAlgorithm::EdDSA.to_string().starts_with("Ed"));
}

// ── generation ──────────────────────────────────────────────────────

#[test]
fn pqc_key_details_rows() {
    let cert = pqc_cert();
    let rows = details(&cert);
    assert_eq!(rows.len(), 3);

    let p = &rows[0];
    assert_eq!(p["isPrimary"], true);
    assert_eq!(p["fingerprint"], cert.fingerprint().to_hex());
    assert_eq!(p["algorithm"], "ML-DSA-65+Ed25519");
    assert_eq!(p["canCertify"], true);
    assert_eq!(p["status"], "active");

    let sig = row(&rows, &subkey_with(&cert, PublicKeyAlgorithm::MLDSA65_Ed25519));
    assert_eq!(sig["isPrimary"], false);
    assert_eq!((sig["canSign"].clone(), sig["canEncrypt"].clone()), (true.into(), false.into()));
    assert_eq!(sig["status"], "active");

    let enc = row(&rows, &subkey_with(&cert, PublicKeyAlgorithm::MLKEM768_X25519));
    assert_eq!((enc["canSign"].clone(), enc["canEncrypt"].clone()), (false.into(), true.into()));
    assert_eq!(enc["status"], "active");
    for r in &rows {
        assert!(r["policyError"].is_null(), "{r}");
        assert!(r["expiresAt"].is_null(), "no expiry asked: {r}");
    }

    let info = json(&parse_key(&armor_cert(&cert, true).unwrap()).unwrap());
    assert_eq!(info["algorithm"], "ML-DSA-65+Ed25519");
    assert_eq!(info["isPrivate"], true);
    assert_eq!(info["usableForEncryption"], true);
    assert_eq!(info["usableForSigning"], true);
    assert!(info["policyError"].is_null() && info["securityWarning"].is_null(), "{info}");
}

/// `expiresIn` must reach the subkeys' own bindings too, not only the
/// primary: a subkey with none would otherwise outlive an extension.
#[test]
fn pqc_expires_in_sets_every_component_expiry() {
    let year = 365 * 86_400;
    let (cert, _) = build_cert_from_options(&format!(
        r#"{{"name":"PQ","type":"pqc","expiresIn":{year}}}"#
    ))
    .unwrap();
    let vc = cert.with_policy(policy(), None).unwrap();
    let born = vc.primary_key().key().creation_time();
    assert_eq!(vc.primary_key().key_expiration_time(), Some(born + Duration::from_secs(year)));
    for ka in vc.keys().subkeys() {
        let own = ka.binding_signature().key_validity_period();
        assert_eq!(own, Some(Duration::from_secs(year)), "{}", ka.key().pk_algo());
    }
    let after = cert.with_policy(policy(), born + Duration::from_secs(year) + DAY).unwrap();
    assert_eq!(after.keys().alive().count(), 0);

    let expiry_ms = system_time_to_millis(born + Duration::from_secs(year));
    for r in details(&cert) {
        assert_eq!(r["expiresAt"].as_f64(), Some(expiry_ms), "{r}");
    }

    // `expiresIn: 0` means never, as for v4.
    let (cert, _) = build_cert_from_options(r#"{"name":"PQ","type":"pqc","expiresIn":0}"#).unwrap();
    assert!(cert.keys().all(|ka| ka
        .with_policy(policy(), None)
        .unwrap()
        .key_expiration_time()
        .is_none()));
}

#[test]
fn pqc_generation_revocation_certificate_revokes_it() {
    let (cert, rev) = build_cert_from_options(PQC).unwrap();
    let issuers: Vec<String> = serde_json::from_str(&revocation_issuers(&rev).unwrap()).unwrap();
    // `applyRevocation` matches stored keyIds by `endsWith(issuer)`: a v6
    // revocation must name the full 64-hex fingerprint, never a bare key ID.
    assert!(issuers.contains(&cert.fingerprint().to_hex()), "{issuers:?}");
    assert!(issuers.iter().all(|i| i.len() == 64), "{issuers:?}");

    let merged = merge_public_key(&armor_cert(&cert, false).unwrap(), &rev).unwrap();
    let info = json(&parse_key(&merged).unwrap());
    assert_eq!(info["revoked"], true);
    assert_eq!(info["usableForEncryption"], false);
}

// ── sealed under a password ─────────────────────────────────────────

#[test]
fn pqc_password_seal_unlock_and_every_operation() {
    let pw = b"pq password".to_vec();
    let packed = generate_protected_with_password(PQC, pw.clone(), MEM, ITER, PAR).unwrap();
    let (meta, blob) = unpack(&packed);
    let key_id = meta["keyInfo"]["keyId"].as_str().unwrap().to_string();
    assert!(is_hex(&key_id, 64), "{key_id}");
    assert_eq!(meta["keyInfo"]["isPrivate"], true);
    assert!(meta["revocationCertificate"].as_str().unwrap().contains("BEGIN PGP"));
    let pub_armor = meta["publicKeyArmored"].as_str().unwrap();
    assert!(!pub_armor.contains("PRIVATE"));
    let public = Cert::from_bytes(pub_armor.as_bytes()).unwrap();
    assert!(!public.is_tsk());
    assert_eq!(public.fingerprint().to_hex(), key_id);
    assert_eq!(public.primary_key().key().version(), 6);

    // Wrong password, and another key's id as AAD.
    let (salt, rest) = blob.split_at(16);
    let (iv, ct) = rest.split_at(12);
    let err = unlock_with_password(ct, iv, salt, &key_id, b"nope".to_vec(), MEM, ITER, PAR).unwrap_err();
    assert_eq!(error_code::error_code(&err), Some(ErrorCode::WrongPassphrase), "{err}");
    let other = pqc_cert().fingerprint().to_hex();
    assert!(unlock_with_password(ct, iv, salt, &other, pw.clone(), MEM, ITER, PAR).is_err());

    let h = unlock_with_password(ct, iv, salt, &key_id, pw, MEM, ITER, PAR).unwrap();
    let recipients = keys_json(&[&public]);

    // Encrypt (public entry point), decrypt by handle.
    let msg = encrypt(b"to a v6 key", &recipients, None, None).unwrap();
    let pk = pkesks(&msg);
    assert_eq!(pk.len(), 1);
    assert_eq!(pk[0].1, PublicKeyAlgorithm::MLKEM768_X25519);
    assert_eq!(select_decryption_key(&msg, &recipients).unwrap(), format!("\"{key_id}\""));
    let (_, pt) = unpack(&decrypt_with_handle(&msg, h, None, None).unwrap());
    assert_eq!(pt, b"to a v6 key");

    // Encrypt + sign by handle, to self.
    let msg = encrypt_with_signing_handle(b"signed to self", &recipients, h, None).unwrap();
    let (sig, pt) = unpack(&decrypt_with_handle(&msg, h, Some(recipients.clone()), None).unwrap());
    assert_eq!(pt, b"signed to self");
    assert_eq!(sig["signatureStatus"], "valid");
    assert_eq!(sig["signerKeyId"], key_id);
    assert_eq!(sig["signerKeyCurrent"], true);
    assert_eq!(sig["intendedRecipients"], serde_json::json!([key_id]));

    // Cleartext signature.
    let signed = sign_with_handle("cleartext from v6", h).unwrap();
    let v = json(&verify_message(&signed, &recipients, None).unwrap());
    assert_eq!(v["signatureStatus"], "valid");
    assert_eq!(v["signerKeyId"], key_id);
    assert_eq!(v["text"], "cleartext from v6");
    let tampered = signed.replace("cleartext from v6", "cleartext from v4");
    let v = json(&verify_message(&tampered, &recipients, None).unwrap());
    assert_eq!(v["signatureStatus"], "invalid");

    // Detached signature over binary data.
    let data: Vec<u8> = (0..=255u8).cycle().take(5000).collect();
    let det = sign_detached_with_handle(&data, h).unwrap();
    assert!(is_detached_signature(det.as_bytes()));
    let v = json(&verify_detached(&data, det.as_bytes(), &recipients).unwrap());
    assert_eq!(v["signatureStatus"], "valid");
    assert_eq!(v["signerKeyId"], key_id);
    let mut bad = data.clone();
    bad[100] ^= 1;
    let v = json(&verify_detached(&bad, det.as_bytes(), &recipients).unwrap());
    assert_eq!(v["signatureStatus"], "invalid");
    // Without the signer's key: unknown, named by the v6 signing subkey's
    // full fingerprint (v6 signatures carry no 8-byte issuer).
    let v = json(&verify_detached(&data, det.as_bytes(), "[]").unwrap());
    assert_eq!(v["signatureStatus"], "unknown_key");
    let signer = v["signerKeyId"].as_str().unwrap();
    assert_eq!(signer, subkey_with(&public, PublicKeyAlgorithm::MLDSA65_Ed25519).to_hex());

    // The signatures are ML-DSA, by the signing subkey.
    let sig_pkt = openpgp::Packet::from_bytes(det.as_bytes()).unwrap();
    let openpgp::Packet::Signature(sig_pkt) = sig_pkt else { panic!("not a signature") };
    assert_eq!(sig_pkt.version(), 6);
    assert_eq!(sig_pkt.pk_algo(), PublicKeyAlgorithm::MLDSA65_Ed25519);

    // Revocation certificate from the handle (imported keys have none).
    let rev = revocation_certificate_with_handle(h).unwrap();
    let issuers: Vec<String> = serde_json::from_str(&revocation_issuers(&rev).unwrap()).unwrap();
    assert!(issuers.contains(&key_id), "{issuers:?}");
    let merged = merge_public_key(pub_armor, &rev).unwrap();
    assert_eq!(json(&parse_key(&merged).unwrap())["revoked"], true);

    drop_key(h).unwrap();
    assert!(sign_with_handle("after lock", h).is_err());
}

// ── sealed under a passkey ──────────────────────────────────────────

#[test]
fn pqc_prf_seal_unlock_edit_and_reprotect() {
    let prf = vec![0x5au8; 32];
    let (s0, s1, s2) = (vec![1u8; 32], vec![2u8; 32], vec![3u8; 32]);
    let packed = generate_protected_with_prf(PQC, prf.clone(), s0.clone()).unwrap();
    let (meta, blob) = unpack(&packed);
    let key_id = meta["keyInfo"]["keyId"].as_str().unwrap().to_string();
    assert!(is_hex(&key_id, 64));
    let public = Cert::from_bytes(meta["publicKeyArmored"].as_str().unwrap().as_bytes()).unwrap();
    let (iv, ct) = blob.split_at(12);

    let err = unlock_with_prf(ct, iv, vec![0u8; 32], s0.clone(), &key_id).unwrap_err();
    assert_eq!(error_code::error_code(&err), Some(ErrorCode::WrongPassphrase), "{err}");
    let h = unlock_with_prf(ct, iv, prf.clone(), s0.clone(), &key_id).unwrap();
    let msg = encrypt(b"prf v6", &keys_json(&[&public]), None, None).unwrap();
    assert_eq!(unpack(&decrypt_with_handle(&msg, h, None, None).unwrap()).1, b"prf v6");

    // Reprotect from the handle under a fresh stored secret.
    let (rmeta, rblob) = unpack(&reprotect_key_with_prf(h, prf.clone(), s1.clone()).unwrap());
    drop_key(h).unwrap();
    assert_eq!(rmeta["keyId"], key_id);

    // Edit under the passkey: add an Ed25519 signer, rotating s1 -> s2.
    let edit = r#"{"op":"add","purpose":"sign","algorithm":"ed25519","expiresAt":null}"#;
    let packed =
        edit_key_with_prf(&rblob[12..], &rblob[..12], prf.clone(), s1.clone(), &key_id, s2.clone(), edit)
            .unwrap();
    let (emeta, eblob) = unpack(&packed);
    assert_eq!(emeta["keyId"], key_id);
    assert_eq!(emeta["keyInfo"]["keyId"], key_id);
    let edited = Cert::from_bytes(emeta["publicKeyArmored"].as_str().unwrap().as_bytes()).unwrap();
    assert!(!edited.is_tsk());
    let ed = subkey_with(&edited, PublicKeyAlgorithm::Ed25519);
    assert_eq!(edited.keys().subkeys().count(), 3);

    assert!(unlock_with_prf(&eblob[12..], &eblob[..12], prf.clone(), s1, &key_id).is_err());
    let h = unlock_with_prf(&eblob[12..], &eblob[..12], prf, s2, &key_id).unwrap();
    let back = get_cert_from_handle(h).unwrap();
    assert_eq!(back.keys().secret().count(), 4, "every secret kept");
    // Two live signers now; the edited public key verifies either.
    let signed = sign_with_handle("after prf edit", h).unwrap();
    drop_key(h).unwrap();
    let v = json(&verify_message(&signed, &keys_json(&[&edited]), None).unwrap());
    assert_eq!(v["signatureStatus"], "valid");

    // A contact holding the old public key merges in the update.
    let merged = merge_public_key(
        &armor_cert(&public, false).unwrap(),
        &armor_cert(&edited, false).unwrap(),
    )
    .unwrap();
    let merged = Cert::from_bytes(merged.as_bytes()).unwrap();
    assert!(merged.keys().subkeys().any(|ka| ka.key().fingerprint() == ed));
}

// ── subkey edits on v6 ──────────────────────────────────────────────

#[test]
fn v6_subkey_revoke_and_expiry_show_in_details_and_encryption() {
    let cert = pqc_cert();
    let kem = subkey_with(&cert, PublicKeyAlgorithm::MLKEM768_X25519);
    let sig = subkey_with(&cert, PublicKeyAlgorithm::MLDSA65_Ed25519);

    // Expiry on the ML-KEM subkey.
    let until = unix(now() + 30 * DAY);
    let out = apply(&cert, &format!(r#"{{"op":"expiry","fingerprint":"{}","expiresAt":{until}}}"#, kem.to_hex()))
        .unwrap();
    let r = row(&details(&out), &kem).clone();
    assert_eq!(r["expiresAt"].as_f64(), Some(until as f64 * 1000.0));
    assert_eq!(r["status"], "active");
    let later = UNIX_EPOCH + Duration::from_secs(until) + DAY;
    let vc = out.with_policy(policy(), later).unwrap();
    assert!(vc.keys().subkeys().alive().all(|ka| ka.key().fingerprint() != kem));

    // Lowercase fingerprints are accepted (the UI may lowercase).
    let lower = apply(
        &cert,
        &format!(r#"{{"op":"expiry","fingerprint":"{}","expiresAt":{until}}}"#, kem.to_hex().to_lowercase()),
    );
    assert!(lower.is_ok(), "{lower:?}");

    // A v6 KEY ID (16 hex) is not a subkey fingerprint.
    let err = apply(
        &cert,
        &format!(r#"{{"op":"revoke","fingerprint":"{}","reason":"retired"}}"#, kem.to_hex()[..16].to_string()),
    )
    .unwrap_err();
    assert!(err.contains("No such subkey"), "{err}");

    // Revoke the only encryption subkey: the key can no longer be encrypted to.
    let out = apply(&cert, &format!(r#"{{"op":"revoke","fingerprint":"{}","reason":"compromised"}}"#, kem.to_hex()))
        .unwrap();
    let r = row(&details(&out), &kem).clone();
    assert_eq!(r["status"], "revoked");
    assert!(r["revocationReason"].as_str().unwrap().contains("compromised"), "{r}");
    let err = encrypt(b"x", &keys_json(&[&out]), None, None).unwrap_err();
    assert!(!err.is_empty());
    let info = json(&parse_key(&armor_cert(&out, false).unwrap()).unwrap());
    assert_eq!(info["usableForEncryption"], false);
    assert_eq!(info["usableForSigning"], true);

    // Revoke the only signer: the primary certifies only, so nothing signs.
    let out = apply(&cert, &format!(r#"{{"op":"revoke","fingerprint":"{}","reason":"retired"}}"#, sig.to_hex()))
        .unwrap();
    assert_eq!(row(&details(&out), &sig)["status"], "revoked");
    let info = json(&parse_key(&armor_cert(&out, false).unwrap()).unwrap());
    assert_eq!(info["usableForSigning"], false);
    assert!(cleartext_sign("no signer", &out).is_err());
}

#[test]
fn v6_add_mlkem_subkey_then_encrypt_reaches_only_the_new_one_after_retire() {
    let cert = pqc_cert();
    let old = subkey_with(&cert, PublicKeyAlgorithm::MLKEM768_X25519);
    let out = apply(&cert, &format!(r#"{{"op":"add","algorithm":"mlkem768","retire":"{}"}}"#, old.to_hex()))
        .unwrap();
    let new: Vec<_> = out
        .keys()
        .subkeys()
        .filter(|ka| ka.key().pk_algo() == PublicKeyAlgorithm::MLKEM768_X25519 && ka.key().fingerprint() != old)
        .map(|ka| ka.key().fingerprint())
        .collect();
    assert_eq!(new.len(), 1);
    assert!(out.keys().all(|ka| ka.key().version() == 6));

    let msg = encrypt(b"rotated", &keys_json(&[&out]), None, None).unwrap();
    let pk = pkesks(&msg);
    assert_eq!(pk.len(), 1);
    assert!(pk[0].0.aliases(&KeyHandle::from(new[0].clone())));
    assert_eq!(open(&msg, &out, &[]).1, b"rotated");

    // A P-384 encryption subkey in a v6 key: v6 too, and once the PQ one
    // is retired, encryption falls back to it.
    let out = apply(&cert, r#"{"op":"add","algorithm":"p384","expiresAt":null}"#).unwrap();
    let ecdh = subkey_with(&out, PublicKeyAlgorithm::ECDH);
    assert_eq!(out.keys().subkeys().find(|k| k.key().fingerprint() == ecdh).unwrap().key().version(), 6);
    // While the ML-KEM subkey lives, only it gets a PKESK.
    let pk = pkesks(&encrypt(b"pq wins", &keys_json(&[&out]), None, None).unwrap());
    assert_eq!(pk.len(), 1);
    assert_eq!(pk[0].1, PublicKeyAlgorithm::MLKEM768_X25519);
    let out = apply(&out, &format!(r#"{{"op":"revoke","fingerprint":"{}","reason":"retired"}}"#, old.to_hex()))
        .unwrap();
    let msg = encrypt(b"classical v6", &keys_json(&[&out]), None, None).unwrap();
    let pk = pkesks(&msg);
    assert_eq!(pk.len(), 1);
    assert_eq!(pk[0].1, PublicKeyAlgorithm::ECDH);
    assert_eq!(open(&msg, &out, &[]).1, b"classical v6");
}

#[test]
fn v6_key_expiry_via_password_edit_round_trip() {
    let cert = pqc_cert();
    let key_id = cert.fingerprint().to_hex();
    let pw = b"pq expiry".to_vec();
    let sealed = encrypt_cert_with_password(&cert, &pw, MEM, ITER, PAR).unwrap();
    let until = unix(now() + 90 * DAY);
    // Same-second guard: the generated signatures are at `now`.
    std::thread::sleep(Duration::from_millis(1100));
    let edit = format!(r#"{{"op":"keyExpiry","expiresAt":{until},"withSubkeys":true}}"#);
    let packed =
        edit_key_with_password(&sealed[28..], &sealed[16..28], &sealed[..16], &key_id, pw.clone(), MEM, ITER, PAR, &edit)
            .unwrap();
    let (meta, blob) = unpack(&packed);
    assert_eq!(meta["keyId"], key_id);
    assert_eq!(meta["keyInfo"]["expiresAt"].as_f64(), Some(until as f64 * 1000.0));
    let public = Cert::from_bytes(meta["publicKeyArmored"].as_str().unwrap().as_bytes()).unwrap();
    for r in details(&public) {
        assert_eq!(r["expiresAt"].as_f64(), Some(until as f64 * 1000.0), "{r}");
    }
    let past = UNIX_EPOCH + Duration::from_secs(until) + DAY;
    assert_eq!(public.with_policy(policy(), past).unwrap().keys().alive().count(), 0);

    // The re-sealed key unlocks and still decrypts.
    let h = unlock_with_password(&blob[28..], &blob[16..28], &blob[..16], &key_id, pw, MEM, ITER, PAR).unwrap();
    let msg = encrypt(b"still works", &keys_json(&[&public]), None, None).unwrap();
    assert_eq!(unpack(&decrypt_with_handle(&msg, h, None, None).unwrap()).1, b"still works");
    drop_key(h).unwrap();
}

// ── import / export ─────────────────────────────────────────────────

#[test]
fn v6_import_unprotected_and_passphrase_protected() {
    let cert = pqc_cert();
    let key_id = cert.fingerprint().to_hex();
    let secret = armor_cert(&cert, true).unwrap();
    assert!(!is_secret_encrypted(&secret).unwrap());
    let parsed = json(&parse_keys(&secret).unwrap());
    assert_eq!(parsed[0]["keyInfo"]["keyId"], key_id);
    assert_eq!(parsed[0]["keyInfo"]["isPrivate"], true);

    // Unprotected, under a password.
    let pw = b"imported".to_vec();
    let (meta, blob) =
        unpack(&protect_imported_with_password(&secret, Vec::new(), pw.clone(), MEM, ITER, PAR).unwrap());
    assert_eq!(meta["keyInfo"]["keyId"], key_id);
    assert!(meta.get("revocationCertificate").is_none());
    let public = Cert::from_bytes(meta["publicKeyArmored"].as_str().unwrap().as_bytes()).unwrap();
    assert!(!public.is_tsk());
    let h = unlock_with_password(&blob[28..], &blob[16..28], &blob[..16], &key_id, pw, MEM, ITER, PAR).unwrap();
    let msg = encrypt(b"imported v6", &keys_json(&[&public]), None, None).unwrap();
    assert_eq!(unpack(&decrypt_with_handle(&msg, h, None, None).unwrap()).1, b"imported v6");

    // Exported under a passphrase (S2K on v6 secret packets), re-imported.
    let exported = encrypt_key_for_export_with_handle(h, b"export pass".to_vec()).unwrap();
    drop_key(h).unwrap();
    assert!(is_secret_encrypted(&exported).unwrap());
    let ex = Cert::from_bytes(exported.as_bytes()).unwrap();
    assert_eq!(ex.fingerprint(), cert.fingerprint());
    assert_eq!(ex.keys().secret().count(), 3);
    assert!(ex.keys().secret().all(|ka| ka.key().secret().is_encrypted()));

    let err =
        protect_imported_with_password(&exported, b"wrong".to_vec(), b"x".to_vec(), MEM, ITER, PAR).unwrap_err();
    assert_eq!(error_code::error_code(&err), Some(ErrorCode::WrongPassphrase), "{err}");

    let prf = vec![4u8; 32];
    let ss = vec![5u8; 32];
    let (meta, blob) =
        unpack(&protect_imported_with_prf(&exported, b"export pass".to_vec(), prf.clone(), ss.clone()).unwrap());
    assert_eq!(meta["keyInfo"]["keyId"], key_id);
    let h = unlock_with_prf(&blob[12..], &blob[..12], prf, ss, &key_id).unwrap();
    let back = get_cert_from_handle(h).unwrap();
    assert!(back.keys().secret().all(|ka| !ka.key().secret().is_encrypted()));
    assert_eq!(unpack(&decrypt_with_handle(&msg, h, None, None).unwrap()).1, b"imported v6");
    let signed = sign_with_handle("re-imported", h).unwrap();
    drop_key(h).unwrap();
    assert_eq!(json(&verify_message(&signed, &keys_json(&[&public]), None).unwrap())["signatureStatus"], "valid");
}

#[test]
fn v6_public_key_imports_as_a_contact() {
    let cert = pqc_cert();
    let public = armor_cert(&cert, false).unwrap();
    assert!(extract_public_key(&armor_cert(&cert, true).unwrap()).unwrap().contains("PUBLIC KEY"));
    let info = json(&parse_key(&public).unwrap());
    assert_eq!(info["isPrivate"], false);
    assert_eq!(info["keyId"], cert.fingerprint().to_hex());
    assert_eq!(info["usableForEncryption"], true);
    // Sealing a public-only key "succeeds" (pre-existing, not v6-specific:
    // the import UI routes by `isPrivate` first), but it must never unlock
    // into a handle that looks like a private key.
    let packed = protect_imported_with_password(&public, Vec::new(), b"pw".to_vec(), MEM, ITER, PAR).unwrap();
    let (meta, blob) = unpack(&packed);
    let id = meta["keyInfo"]["keyId"].as_str().unwrap().to_string();
    let err = unlock_with_password(&blob[28..], &blob[16..28], &blob[..16], &id, b"pw".to_vec(), MEM, ITER, PAR)
        .unwrap_err();
    assert!(err.contains("not a private key"), "{err}");
}

// ── interop between v4 and v6 ───────────────────────────────────────

#[test]
fn mixed_v4_and_v6_recipients_each_decrypt() {
    let v6 = pqc_cert();
    let v4 = v4_cert();
    let rsa = rsa_cert();
    let msg = encrypt(b"to everyone", &keys_json(&[&v6, &v4, &rsa]), None, None).unwrap();
    let pk = pkesks(&msg);
    // One ML-KEM PKESK each for v6 and v4; RSA has no PQ subkey, so both
    // its (transport, storage) subkeys get one.
    assert_eq!(pk.len(), 4, "{pk:?}");
    let kem6 = subkey_with(&v6, PublicKeyAlgorithm::MLKEM768_X25519);
    let kem4 = subkey_with(&v4, PublicKeyAlgorithm::MLKEM768_X25519);
    assert!(pk.iter().any(|(h, a)| h.aliases(&KeyHandle::from(kem6.clone())) && *a == PublicKeyAlgorithm::MLKEM768_X25519));
    assert!(pk.iter().any(|(h, a)| h.aliases(&KeyHandle::from(kem4.clone())) && *a == PublicKeyAlgorithm::MLKEM768_X25519));
    for (cert, name) in [(&v6, "v6"), (&v4, "v4"), (&rsa, "rsa")] {
        assert_eq!(open(&msg, cert, &[]).1, b"to everyone", "{name}");
        let picked = select_decryption_key(&msg, &keys_json(&[cert])).unwrap();
        assert_eq!(picked, format!("\"{}\"", cert.fingerprint().to_hex()), "{name}");
    }
    // A password beside v4 and v6 recipients.
    let msg = encrypt(b"pw too", &keys_json(&[&v6, &rsa]), None, Some(b"shared".to_vec())).unwrap();
    let (_, pt) = unpack(&decrypt_with_password(&msg, b"shared".to_vec(), None, None).unwrap());
    assert_eq!(pt, b"pw too");
    assert_eq!(open(&msg, &v6, &[]).1, b"pw too");
}

/// A v4 sender signing for a v6 contact and the reverse: each verifies,
/// and the signer / intended-recipient ids are full fingerprints of the
/// right length, so `findSigner`'s `endsWith` match lands.
#[test]
fn v4_and_v6_sign_and_encrypt_to_each_other() {
    let v6 = pqc_cert();
    for v4 in [v4_cert(), rsa_cert()] {
        for (from, to) in [(&v4, &v6), (&v6, &v4)] {
            let msg = encrypt_impl(b"cross", &keys_json(&[to]), Some(from), None).unwrap();
            let (sig, pt) = open(&msg, to, &[from]);
            assert_eq!(pt, b"cross");
            assert_eq!(sig["signatureStatus"], "valid", "{sig}");
            assert_eq!(sig["signerKeyId"], from.fingerprint().to_hex());
            assert_eq!(sig["intendedRecipients"], serde_json::json!([to.fingerprint().to_hex()]));

            // And unknown when the recipient lacks the sender's key.
            let (sig, _) = open(&msg, to, &[]);
            assert_eq!(sig["signatureStatus"], "unknown_key");
            let id = sig["signerKeyId"].as_str().unwrap();
            assert!(
                from.keys().any(|ka| KeyHandle::from(ka.key().fingerprint())
                    .aliases(&id.parse::<KeyHandle>().unwrap())),
                "{id} names none of the signer's keys"
            );

            // Cleartext and detached signatures cross over too.
            let signed = cleartext_sign("cross", from).unwrap();
            let v = json(&verify_message(&signed, &keys_json(&[from, to]), None).unwrap());
            assert_eq!(v["signerKeyId"], from.fingerprint().to_hex());
            let det = detached_sign(b"cross", from).unwrap();
            let v = json(&verify_detached(b"cross", det.as_bytes(), &keys_json(&[to, from])).unwrap());
            assert_eq!(v["signatureStatus"], "valid");
            assert_eq!(v["signerKeyId"], from.fingerprint().to_hex());
        }
    }
}

#[test]
fn a_v6_signature_does_not_verify_against_another_v6_key() {
    let alice = pqc_cert();
    let mallory = pqc_cert();
    let det = detached_sign(b"data", &alice).unwrap();
    let v = json(&verify_detached(b"data", det.as_bytes(), &keys_json(&[&mallory])).unwrap());
    assert_eq!(v["signatureStatus"], "unknown_key");
    assert_ne!(v["signatureValid"], true);
}

#[test]
fn v6_whole_key_revocation_blocks_encryption() {
    let (cert, rev) = build_cert_from_options(PQC).unwrap();
    let merged = merge_public_key(&armor_cert(&cert, false).unwrap(), &rev).unwrap();
    let revoked = Cert::from_bytes(merged.as_bytes()).unwrap();
    assert!(matches!(
        revoked.revocation_status(policy(), None),
        RevocationStatus::Revoked(_)
    ));
    assert!(encrypt(b"x", &keys_json(&[&revoked]), None, None).is_err());
    for r in details(&revoked) {
        assert_eq!(r["status"], "revoked", "{r}");
    }
}
