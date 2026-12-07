//! Subkey editing: `apply_subkey_edit` directly, then full seal/edit/re-seal
//! round trips through `edit_key_with_password` and `edit_key_with_prf`.

use super::*;

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use openpgp::cert::{CertBuilder, CipherSuite};
use openpgp::parse::Parse;
use openpgp::serialize::stream::{Encryptor, LiteralWriter, Message};
use openpgp::types::{
    PublicKeyAlgorithm, ReasonForRevocation, RevocationStatus, RevocationType,
};
use openpgp::{Cert, Fingerprint};

use crate::error_code::{self, ErrorCode};
use crate::subkeys::{apply_subkey_edit, SubkeyEdit};

const DAY: Duration = Duration::from_secs(86_400);
// Argon2 params the other unlock tests use.
const MEM: u32 = 4096;
const ITER: u32 = 3;
const PAR: u32 = 1;

/// Real now, floored to whole seconds (OpenPGP times are seconds).
fn now() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(unix(SystemTime::now()))
}

fn unix(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH).unwrap().as_secs()
}

/// Default generation: P-384 primary, signing, two P-384 encryption subkeys
/// and one ML-KEM subkey.
fn default_cert() -> Cert {
    build_cert_from_options(r#"{"name":"Sub","email":"sub@example.com"}"#).unwrap().0
}

/// Backdated three days, so an edit's new signature is strictly newer than
/// the generated one, and a revocation can be checked at an earlier time.
fn backdated_cert(validity: Option<Duration>) -> Cert {
    CertBuilder::new()
        .add_userid("Old <old@example.com>")
        .add_signing_subkey()
        .add_transport_encryption_subkey()
        .set_cipher_suite(CipherSuite::P384)
        .set_creation_time(SystemTime::now() - 3 * DAY)
        .set_validity_period(validity)
        .generate()
        .unwrap()
        .0
}

fn edit(json: &str) -> SubkeyEdit {
    serde_json::from_str(json).unwrap()
}

fn apply(cert: &Cert, json: &str) -> Result<Cert, String> {
    apply_subkey_edit(cert.clone(), edit(json), now())
}

fn subkey_fprs(cert: &Cert) -> Vec<Fingerprint> {
    cert.keys().subkeys().map(|ka| ka.key().fingerprint()).collect()
}

/// The one subkey in `after` that `before` lacks.
fn added_subkey(before: &Cert, after: &Cert) -> Fingerprint {
    let old = subkey_fprs(before);
    let new: Vec<_> = subkey_fprs(after).into_iter().filter(|f| !old.contains(f)).collect();
    assert_eq!(new.len(), 1, "exactly one subkey added");
    new[0].clone()
}

fn first_subkey(cert: &Cert, pred: impl Fn(&openpgp::types::KeyFlags, PublicKeyAlgorithm) -> bool) -> Fingerprint {
    let vc = cert.with_policy(policy(), None).unwrap();
    vc.keys()
        .subkeys()
        .revoked(false)
        .find(|ka| pred(&ka.key_flags().unwrap(), ka.key().pk_algo()))
        .map(|ka| ka.key().fingerprint())
        .expect("matching subkey")
}

fn mlkem_fpr(cert: &Cert) -> Fingerprint {
    first_subkey(cert, |_, a| a == PublicKeyAlgorithm::MLKEM768_X25519)
}

fn encryption_fpr(cert: &Cert) -> Fingerprint {
    first_subkey(cert, |f, a| f.for_transport_encryption() && a == PublicKeyAlgorithm::ECDH)
}

fn signing_fpr(cert: &Cert) -> Fingerprint {
    first_subkey(cert, |f, _| f.for_signing())
}

/// The subkey's revocation reason as of `t`, `None` if not revoked then.
fn revocation_at(cert: &Cert, fpr: &Fingerprint, t: Option<SystemTime>) -> Option<ReasonForRevocation> {
    let ka = cert.keys().subkeys().find(|ka| ka.key().fingerprint() == *fpr).unwrap();
    match ka.revocation_status(policy(), t) {
        RevocationStatus::Revoked(sigs) => Some(sigs[0].reason_for_revocation().unwrap().0),
        _ => None,
    }
}

/// The expiry the subkey's own binding sets. Sequoia's `key_expiration_time`
/// falls back to the primary's direct-key period when the binding has none.
fn key_expiry(cert: &Cert, fpr: &Fingerprint) -> Option<SystemTime> {
    let vc = cert.with_policy(policy(), None).unwrap();
    let ka = vc.keys().subkeys().find(|ka| ka.key().fingerprint() == *fpr).unwrap();
    ka.binding_signature().key_validity_period().map(|p| ka.key().creation_time() + p)
}

fn hex(f: &Fingerprint) -> String {
    f.to_hex()
}

fn unpack(packed: &[u8]) -> (serde_json::Value, Vec<u8>) {
    let n = u32::from_le_bytes([packed[0], packed[1], packed[2], packed[3]]) as usize;
    (
        serde_json::from_str(std::str::from_utf8(&packed[4..4 + n]).unwrap()).unwrap(),
        packed[4 + n..].to_vec(),
    )
}

/// Encrypt to exactly one subkey of `cert`.
fn encrypt_to_subkey(cert: &Cert, fpr: &Fingerprint, msg: &[u8]) -> Vec<u8> {
    let vc = cert.with_policy(policy(), None).unwrap();
    let keys: Vec<_> = vc.keys().subkeys().filter(|ka| ka.key().fingerprint() == *fpr).collect();
    assert_eq!(keys.len(), 1);
    let mut ct = Vec::new();
    let m = Encryptor::for_recipients(Message::new(&mut ct), keys).build().unwrap();
    let mut w = LiteralWriter::new(m).build().unwrap();
    std::io::Write::write_all(&mut w, msg).unwrap();
    w.finalize().unwrap();
    ct
}

fn decrypt_handle(ct: &[u8], h: u32) -> Vec<u8> {
    let out = decrypt_with_handle(ct, h, None, None);
    drop_key(h).unwrap();
    unpack(&out.unwrap()).1
}

// ── add ─────────────────────────────────────────────────────────────

#[test]
fn add_each_algorithm_binds_a_live_encryption_subkey() {
    let cases = [
        ("mlkem768", PublicKeyAlgorithm::MLKEM768_X25519, None),
        ("p384", PublicKeyAlgorithm::ECDH, Some(384)),
        ("rsa4096", PublicKeyAlgorithm::RSAEncryptSign, Some(4096)),
    ];
    let cert = default_cert();
    let in_30d = Some(unix(now() + 30 * DAY));
    // RSA-4096 keygen is slow in debug builds: one pass each, except ML-KEM.
    let runs = [(cases[0], None), (cases[0], in_30d), (cases[1], None), (cases[2], in_30d)];
    for ((alg, pk, bits), expires) in runs {
        {
            let json = serde_json::json!({ "op": "add", "algorithm": alg, "expiresAt": expires });
            let t = now();
            let out = apply_subkey_edit(cert.clone(), edit(&json.to_string()), t).unwrap();
            let fpr = added_subkey(&cert, &out);

            let vc = out.with_policy(policy(), None).expect("valid under policy()");
            let ka = vc.keys().subkeys().find(|ka| ka.key().fingerprint() == fpr).unwrap();
            ka.alive().unwrap();
            assert_eq!(ka.key().version(), 4);
            assert_eq!(ka.key().pk_algo(), pk, "{alg}");
            if let Some(b) = bits {
                assert_eq!(ka.key().mpis().bits(), Some(b), "{alg}");
            }
            let flags = ka.key_flags().unwrap();
            assert!(flags.for_transport_encryption() && flags.for_storage_encryption(), "{alg}");
            assert!(!flags.for_signing() && !flags.for_certification(), "{alg}");
            assert_eq!(ka.key().creation_time(), t);
            assert!(ka.key().has_secret(), "secret kept in the edited cert");
            assert_eq!(
                ka.key_expiration_time(),
                expires.map(|s| UNIX_EPOCH + Duration::from_secs(s)),
                "{alg}"
            );

            // Existing subkeys keep their packets and bindings.
            for old in cert.keys().subkeys() {
                let new = out.keys().subkeys().find(|k| k.key().fingerprint() == old.key().fingerprint()).unwrap();
                assert_eq!(new.self_signatures().count(), old.self_signatures().count());
                assert!(revocation_at(&out, &old.key().fingerprint(), None).is_none());
            }
            assert_eq!(out.fingerprint(), cert.fingerprint());
        }
    }
}

#[test]
fn add_refuses_past_or_present_expiry() {
    let cert = default_cert();
    for secs in [unix(now()), unix(now()) - 60, 0] {
        let err = apply(&cert, &format!(r#"{{"op":"add","algorithm":"p384","expiresAt":{secs}}}"#))
            .unwrap_err();
        assert!(err.contains("future"), "{err}");
    }
}

#[test]
fn add_with_retire_supersedes_the_old_subkey() {
    let cert = default_cert();
    let old = mlkem_fpr(&cert);
    let out = apply(&cert, &format!(r#"{{"op":"add","algorithm":"mlkem768","retire":"{}"}}"#, hex(&old)))
        .unwrap();
    let new = added_subkey(&cert, &out);
    assert_eq!(revocation_at(&out, &old, None), Some(ReasonForRevocation::KeySuperseded));
    assert!(revocation_at(&out, &new, None).is_none());
    assert_eq!(mlkem_fpr(&out), new, "only the new ML-KEM subkey is still valid");
}

#[test]
fn add_with_bad_retire_target_fails() {
    let cert = default_cert();
    let unknown = hex(&mlkem_fpr(&default_cert()));
    let primary = hex(&cert.fingerprint());
    for (target, want) in [(unknown.as_str(), "No such subkey"), (primary.as_str(), "No such subkey"), ("zz", "Not a fingerprint")] {
        let err = apply(&cert, &format!(r#"{{"op":"add","algorithm":"p384","retire":"{target}"}}"#)).unwrap_err();
        assert!(err.contains(want), "{target}: {err}");
    }

    let fpr = hex(&encryption_fpr(&cert));
    let revoked = apply(&cert, &format!(r#"{{"op":"revoke","fingerprint":"{fpr}","reason":"retired"}}"#)).unwrap();
    let err = apply(&revoked, &format!(r#"{{"op":"add","algorithm":"p384","retire":"{fpr}"}}"#)).unwrap_err();
    assert!(err.contains("already revoked"), "{err}");
}

#[test]
fn add_to_a_classical_v6_cert_makes_a_v6_subkey() {
    let (cert, _) = CertBuilder::new()
        .set_profile(openpgp::Profile::RFC9580)
        .unwrap()
        .add_userid("Six <six@example.com>")
        .add_transport_encryption_subkey()
        .generate()
        .unwrap();
    assert_eq!(cert.primary_key().key().version(), 6);
    let out = apply(&cert, r#"{"op":"add","algorithm":"mlkem768"}"#).unwrap();
    let fpr = added_subkey(&cert, &out);
    let ka = out.keys().subkeys().find(|ka| ka.key().fingerprint() == fpr).unwrap();
    assert_eq!(ka.key().version(), 6);
    assert_eq!(ka.key().pk_algo(), PublicKeyAlgorithm::MLKEM768_X25519);
}

// ── missing primary secret ──────────────────────────────────────────

#[test]
fn every_edit_needs_the_primary_secret() {
    let cert = default_cert();
    let public = cert.clone().strip_secret_key_material();
    // Secret subkeys, public primary (a gpg --export-secret-subkeys shape).
    let secret_subs: Vec<openpgp::Packet> = cert
        .keys()
        .subkeys()
        .secret()
        .map(|ka| ka.key().clone().into())
        .collect();
    let stripped = public.clone().insert_packets(secret_subs).unwrap().0;
    assert!(!stripped.primary_key().key().has_secret());
    assert!(stripped.keys().subkeys().secret().next().is_some());

    let fpr = hex(&encryption_fpr(&cert));
    let edits = [
        r#"{"op":"add","algorithm":"p384"}"#.to_string(),
        format!(r#"{{"op":"expiry","fingerprint":"{fpr}","expiresAt":null}}"#),
        format!(r#"{{"op":"revoke","fingerprint":"{fpr}","reason":"compromised"}}"#),
    ];
    for c in [&public, &stripped] {
        for e in &edits {
            let err = apply(c, e).unwrap_err();
            assert!(err.contains("primary secret key is not available"), "{e}: {err}");
        }
    }
}

// ── expiry ──────────────────────────────────────────────────────────

#[test]
fn expiry_extends_shortens_and_clears_on_an_encryption_subkey() {
    // Ten-day validity from three days ago: seven days left.
    let cert = backdated_cert(Some(10 * DAY));
    let fpr = encryption_fpr(&cert);
    for t in [Some(now() + 30 * DAY), Some(now() + DAY), None] {
        let json = serde_json::json!({ "op": "expiry", "fingerprint": hex(&fpr), "expiresAt": t.map(unix) });
        let out = apply(&cert, &json.to_string()).unwrap();
        assert_eq!(key_expiry(&out, &fpr), t);
        assert_eq!(subkey_fprs(&out), subkey_fprs(&cert));
        let vc = out.with_policy(policy(), None).unwrap();
        let ka = vc.keys().subkeys().find(|ka| ka.key().fingerprint() == fpr).unwrap();
        ka.alive().unwrap();
        assert!(ka.key_flags().unwrap().for_transport_encryption());
    }
    // Shortened to a day: dead two days out.
    let short = apply(&cert, &format!(r#"{{"op":"expiry","fingerprint":"{}","expiresAt":{}}}"#, hex(&fpr), unix(now() + DAY))).unwrap();
    let later = short.with_policy(policy(), now() + 2 * DAY).unwrap();
    assert!(later.keys().subkeys().find(|ka| ka.key().fingerprint() == fpr).unwrap().alive().is_err());
}

#[test]
fn expiry_edits_chain() {
    let cert = backdated_cert(None);
    let fpr = encryption_fpr(&cert);
    let mut cur = cert;
    for t in [Some(now() + 30 * DAY), None, Some(now() + 2 * DAY)] {
        // Superseding binding signatures need distinct whole-second times.
        std::thread::sleep(Duration::from_millis(1100));
        let json = serde_json::json!({ "op": "expiry", "fingerprint": hex(&fpr), "expiresAt": t.map(unix) });
        cur = apply(&cur, &json.to_string()).unwrap();
        assert_eq!(key_expiry(&cur, &fpr), t);
    }
}

#[test]
fn expiry_on_a_signing_subkey_keeps_it_valid_for_signing() {
    for validity in [None, Some(7 * DAY)] {
        let cert = backdated_cert(validity);
        let fpr = signing_fpr(&cert);
        for t in [Some(now() + 3 * DAY), Some(now() + 90 * DAY), None] {
            let json = serde_json::json!({ "op": "expiry", "fingerprint": hex(&fpr), "expiresAt": t.map(unix) });
            let out = apply(&cert, &json.to_string()).unwrap();
            assert_eq!(key_expiry(&out, &fpr), t, "{validity:?}");
            let vc = out.with_policy(policy(), None).unwrap();
            let ka = vc
                .keys()
                .for_signing()
                .alive()
                .revoked(false)
                .find(|ka| ka.key().fingerprint() == fpr)
                .expect("still a live signing subkey");
            assert!(ka.binding_signature().embedded_signatures().next().is_some(), "back-sig present");

            // And it still produces a signature through the handle path.
            let h = insert_key(&out).unwrap();
            let signed = sign_with_handle("still signs", h);
            drop_key(h).unwrap();
            assert!(signed.unwrap().contains("BEGIN PGP SIGNED MESSAGE"));
        }
    }
}

#[test]
fn expiry_refuses_past_revoked_primary_and_unknown() {
    let cert = default_cert();
    let fpr = hex(&encryption_fpr(&cert));
    for secs in [unix(now()), unix(now()) - 1] {
        let err = apply(&cert, &format!(r#"{{"op":"expiry","fingerprint":"{fpr}","expiresAt":{secs}}}"#)).unwrap_err();
        assert!(err.contains("future"), "{err}");
    }

    let primary = hex(&cert.fingerprint());
    let err = apply(&cert, &format!(r#"{{"op":"expiry","fingerprint":"{primary}","expiresAt":null}}"#)).unwrap_err();
    assert!(err.contains("No such subkey"), "{err}");

    let other = hex(&encryption_fpr(&default_cert()));
    let err = apply(&cert, &format!(r#"{{"op":"expiry","fingerprint":"{other}","expiresAt":null}}"#)).unwrap_err();
    assert!(err.contains("No such subkey"), "{err}");

    let revoked = apply(&cert, &format!(r#"{{"op":"revoke","fingerprint":"{fpr}","reason":"superseded"}}"#)).unwrap();
    let err = apply(&revoked, &format!(r#"{{"op":"expiry","fingerprint":"{fpr}","expiresAt":null}}"#)).unwrap_err();
    assert!(err.contains("revoked"), "{err}");
}

// ── revoke ──────────────────────────────────────────────────────────

#[test]
fn revoke_maps_each_reason_and_its_hardness() {
    let cases = [
        ("superseded", ReasonForRevocation::KeySuperseded, RevocationType::Soft),
        ("retired", ReasonForRevocation::KeyRetired, RevocationType::Soft),
        ("compromised", ReasonForRevocation::KeyCompromised, RevocationType::Hard),
    ];
    let cert = backdated_cert(None);
    let earlier = Some(now() - DAY);
    for fpr in [encryption_fpr(&cert), signing_fpr(&cert)] {
        for (reason, want, kind) in cases {
            let out = apply(&cert, &format!(r#"{{"op":"revoke","fingerprint":"{}","reason":"{reason}"}}"#, hex(&fpr)))
                .unwrap();
            assert_eq!(revocation_at(&out, &fpr, None), Some(want), "{reason}");
            assert_eq!(want.revocation_type(), kind);
            // Soft revocation leaves the past intact; hard reaches back.
            match kind {
                RevocationType::Soft => assert_eq!(revocation_at(&out, &fpr, earlier), None, "{reason}"),
                RevocationType::Hard => assert_eq!(revocation_at(&out, &fpr, earlier), Some(want), "{reason}"),
            }
            // Only the target is revoked.
            for other in subkey_fprs(&out).into_iter().filter(|f| *f != fpr) {
                assert!(revocation_at(&out, &other, None).is_none());
            }
            let vc = out.with_policy(policy(), None).unwrap();
            assert!(vc.keys().revoked(false).all(|ka| ka.key().fingerprint() != fpr));
        }
    }
}

#[test]
fn revoke_refuses_double_unknown_and_primary() {
    let cert = default_cert();
    let fpr = hex(&mlkem_fpr(&cert));
    let once = apply(&cert, &format!(r#"{{"op":"revoke","fingerprint":"{fpr}","reason":"retired"}}"#)).unwrap();
    for reason in ["retired", "compromised"] {
        let err = apply(&once, &format!(r#"{{"op":"revoke","fingerprint":"{fpr}","reason":"{reason}"}}"#)).unwrap_err();
        assert!(err.contains("already revoked"), "{err}");
    }

    let other = hex(&mlkem_fpr(&default_cert()));
    let primary = hex(&cert.fingerprint());
    for target in [other, primary] {
        let err = apply(&cert, &format!(r#"{{"op":"revoke","fingerprint":"{target}","reason":"retired"}}"#)).unwrap_err();
        assert!(err.contains("No such subkey"), "{err}");
    }
}

// ── edit JSON ───────────────────────────────────────────────────────

#[test]
fn malformed_or_unknown_edits_are_rejected() {
    let fpr = "0123456789ABCDEF0123456789ABCDEF01234567";
    let bad = [
        "".to_string(),
        "{".to_string(),
        "[]".to_string(),
        r#"{"algorithm":"p384"}"#.to_string(),
        r#"{"op":"delete","fingerprint":"x"}"#.to_string(),
        r#"{"op":"Add","algorithm":"p384"}"#.to_string(),
        r#"{"op":"add","algorithm":"x448"}"#.to_string(),
        r#"{"op":"add","purpose":"certify","algorithm":"p384"}"#.to_string(),
        r#"{"op":"add","algorithm":"p384","expiresAt":-1}"#.to_string(),
        r#"{"op":"add","algorithm":"p384","expiresAt":"tomorrow"}"#.to_string(),
        r#"{"op":"add","algorithm":"p384","extra":1}"#.to_string(),
        r#"{"op":"add","algorithm":"p384","expires_at":1}"#.to_string(),
        format!(r#"{{"op":"expiry","fingerprint":"{fpr}","expiresAt":null,"retire":"{fpr}"}}"#),
        format!(r#"{{"op":"revoke","fingerprint":"{fpr}","reason":"stolen"}}"#),
        format!(r#"{{"op":"revoke","fingerprint":"{fpr}"}}"#),
        format!(r#"{{"op":"revoke","fingerprint":"{fpr}","reason":"retired","note":"x"}}"#),
        r#"{"op":"expiry","expiresAt":null}"#.to_string(),
    ];
    for json in &bad {
        assert!(serde_json::from_str::<SubkeyEdit>(json).is_err(), "accepted: {json}");
    }
    // The good shapes parse.
    for json in [
        r#"{"op":"add","algorithm":"rsa4096"}"#.to_string(),
        r#"{"op":"add","purpose":"sign","algorithm":"ed25519"}"#.to_string(),
        r#"{"op":"add","algorithm":"mlkem768","expiresAt":null,"retire":null}"#.to_string(),
        format!(r#"{{"op":"expiry","fingerprint":"{fpr}","expiresAt":2000000000}}"#),
        format!(r#"{{"op":"revoke","fingerprint":"{fpr}","reason":"compromised"}}"#),
    ] {
        serde_json::from_str::<SubkeyEdit>(&json).unwrap();
    }
}

// ── sealed round trips ──────────────────────────────────────────────

/// Checks the packed meta; returns (edited public cert, blob).
fn check_meta(packed: &[u8], cert: &Cert) -> (Cert, Vec<u8>) {
    let (meta, blob) = unpack(packed);
    let fp = cert.fingerprint().to_hex();
    assert_eq!(meta["keyId"], fp);
    assert_eq!(meta["keyInfo"]["keyId"], fp);
    assert!(meta["keyInfo"].is_object());
    let armored = meta["publicKeyArmored"].as_str().unwrap();
    assert!(armored.contains("BEGIN PGP PUBLIC KEY"));
    assert!(!armored.contains("PRIVATE"));
    let public = Cert::from_bytes(armored.as_bytes()).unwrap();
    assert!(!public.is_tsk(), "no secret material in the meta");
    assert_eq!(public.fingerprint(), cert.fingerprint());
    (public, blob)
}

#[test]
fn password_round_trip_adds_a_usable_mlkem_subkey() {
    let cert = default_cert();
    let key_id = cert.fingerprint().to_hex();
    let old_pq = hex(&mlkem_fpr(&cert));
    let pw = b"edit me".to_vec();
    let sealed = encrypt_cert_with_password(&cert, &pw, MEM, ITER, PAR).unwrap();
    let (salt, rest) = sealed.split_at(16);
    let (iv, ct) = rest.split_at(12);
    let json = format!(r#"{{"op":"add","algorithm":"mlkem768","retire":"{old_pq}"}}"#);

    let packed = edit_key_with_password(ct, iv, salt, &key_id, pw.clone(), MEM, ITER, PAR, &json).unwrap();
    let (public, blob) = check_meta(&packed, &cert);
    let new_pq = added_subkey(&cert, &public);
    assert_eq!(mlkem_fpr(&public), new_pq);
    assert_eq!(revocation_at(&public, &mlkem_fpr(&cert), None), Some(ReasonForRevocation::KeySuperseded));
    assert_ne!(&blob[..16], salt, "fresh salt");

    // Same password opens the new blob, and the new subkey decrypts.
    let msg = encrypt_to_subkey(&public, &new_pq, b"to the new subkey");
    let h = unlock_with_password(&blob[28..], &blob[16..28], &blob[..16], &key_id, pw.clone(), MEM, ITER, PAR)
        .unwrap();
    assert_eq!(decrypt_handle(&msg, h), b"to the new subkey");
    // encrypt_impl now picks only the new ML-KEM subkey.
    let auto = encrypt_impl(b"auto", &serde_json::to_string(&[armor_cert(&public, false).unwrap()]).unwrap(), None, None).unwrap();
    let h = unlock_with_password(&blob[28..], &blob[16..28], &blob[..16], &key_id, pw, MEM, ITER, PAR).unwrap();
    assert_eq!(decrypt_handle(&auto, h), b"auto");

    // Wrong password: coded error, no blob.
    let err = edit_key_with_password(ct, iv, salt, &key_id, b"nope".to_vec(), MEM, ITER, PAR, &json).unwrap_err();
    assert_eq!(error_code::error_code(&err), Some(ErrorCode::WrongPassphrase), "{err}");

    // Malformed edit JSON is refused after a correct open.
    let err = edit_key_with_password(ct, iv, salt, &key_id, b"edit me".to_vec(), MEM, ITER, PAR, r#"{"op":"nope"}"#)
        .unwrap_err();
    assert!(error_code::error_code(&err).is_none(), "{err}");
}

#[test]
fn password_blob_is_bound_to_its_key_id() {
    let a = default_cert();
    let b = default_cert();
    let pw = b"pw".to_vec();
    let json = r#"{"op":"add","algorithm":"p384"}"#;

    // A's blob under B's id: the AAD fails.
    let sealed = encrypt_cert_with_password(&a, &pw, MEM, ITER, PAR).unwrap();
    let err = edit_key_with_password(&sealed[28..], &sealed[16..28], &sealed[..16], &b.fingerprint().to_hex(), pw.clone(), MEM, ITER, PAR, json)
        .unwrap_err();
    assert_eq!(error_code::error_code(&err), Some(ErrorCode::WrongPassphrase), "{err}");

    // A's cert sealed under B's identity: the AAD passes, the fingerprint check refuses.
    let plain = serialize_secret_cert(&a).unwrap();
    let forged = protected::seal_with_password(&plain, &b.fingerprint().to_hex(), PASSWORD_AAD_PREFIX, &pw, MEM, ITER, PAR).unwrap();
    let err = edit_key_with_password(&forged[28..], &forged[16..28], &forged[..16], &b.fingerprint().to_hex(), pw, MEM, ITER, PAR, json)
        .unwrap_err();
    assert!(err.contains("does not match"), "{err}");
}

#[test]
fn prf_round_trip_rotates_the_stored_secret() {
    let cert = default_cert();
    let key_id = cert.fingerprint().to_hex();
    let prf = vec![7u8; 32];
    let old_secret = vec![1u8; 32];
    let new_secret = vec![2u8; 32];
    let sealed = encrypt_cert_with_prf(&cert, &prf, &old_secret).unwrap();
    let (iv, ct) = sealed.split_at(12);
    let json = r#"{"op":"add","algorithm":"mlkem768"}"#;

    let packed = edit_key_with_prf(ct, iv, prf.clone(), old_secret.clone(), &key_id, new_secret.clone(), json).unwrap();
    let (public, blob) = check_meta(&packed, &cert);
    let new_pq = added_subkey(&cert, &public);
    let (new_iv, new_ct) = blob.split_at(12);

    let err = unlock_with_prf(new_ct, new_iv, prf.clone(), old_secret.clone(), &key_id).unwrap_err();
    assert_eq!(error_code::error_code(&err), Some(ErrorCode::WrongPassphrase), "{err}");

    let msg = encrypt_to_subkey(&public, &new_pq, b"prf sealed");
    let h = unlock_with_prf(new_ct, new_iv, prf.clone(), new_secret.clone(), &key_id).unwrap();
    assert_eq!(decrypt_handle(&msg, h), b"prf sealed");

    // Wrong PRF output or wrong stored secret on the original blob.
    let err = edit_key_with_prf(ct, iv, vec![8u8; 32], old_secret.clone(), &key_id, new_secret.clone(), json).unwrap_err();
    assert_eq!(error_code::error_code(&err), Some(ErrorCode::WrongPassphrase), "{err}");
    let err = edit_key_with_prf(ct, iv, prf.clone(), new_secret.clone(), &key_id, new_secret.clone(), json).unwrap_err();
    assert_eq!(error_code::error_code(&err), Some(ErrorCode::WrongPassphrase), "{err}");

    // Another key's id.
    let other = default_cert().fingerprint().to_hex();
    let err = edit_key_with_prf(ct, iv, prf, old_secret, &other, new_secret, json).unwrap_err();
    assert_eq!(error_code::error_code(&err), Some(ErrorCode::WrongPassphrase), "{err}");
}

#[test]
fn prf_round_trip_revoke_and_expiry() {
    let cert = default_cert();
    let key_id = cert.fingerprint().to_hex();
    let prf = vec![9u8; 32];
    let (s0, s1, s2) = (vec![1u8; 32], vec![2u8; 32], vec![3u8; 32]);
    let target = encryption_fpr(&cert);

    let sealed = encrypt_cert_with_prf(&cert, &prf, &s0).unwrap();
    let exp = unix(now() + 10 * DAY);
    let json = format!(r#"{{"op":"expiry","fingerprint":"{}","expiresAt":{exp}}}"#, hex(&target));
    let packed = edit_key_with_prf(&sealed[12..], &sealed[..12], prf.clone(), s0, &key_id, s1.clone(), &json).unwrap();
    let (public, blob) = check_meta(&packed, &cert);
    assert_eq!(key_expiry(&public, &target), Some(UNIX_EPOCH + Duration::from_secs(exp)));

    let json = format!(r#"{{"op":"revoke","fingerprint":"{}","reason":"compromised"}}"#, hex(&target));
    let packed = edit_key_with_prf(&blob[12..], &blob[..12], prf.clone(), s1, &key_id, s2.clone(), &json).unwrap();
    let (public, blob) = check_meta(&packed, &cert);
    assert_eq!(revocation_at(&public, &target, None), Some(ReasonForRevocation::KeyCompromised));
    assert_eq!(subkey_fprs(&public), subkey_fprs(&cert));

    // The twice-edited secret cert still carries every secret.
    let h = unlock_with_prf(&blob[12..], &blob[..12], prf, s2, &key_id).unwrap();
    let back = get_cert_from_handle(h).unwrap();
    drop_key(h).unwrap();
    assert_eq!(back.keys().secret().count(), cert.keys().secret().count());
    assert_eq!(revocation_at(&back, &target, None), Some(ReasonForRevocation::KeyCompromised));
}

// ── whole-key expiry ─────────────────────────────────────────────────

/// Whether the primary and every non-revoked subkey are alive at `t`.
fn alive_at(cert: &Cert, t: SystemTime) -> (bool, Vec<bool>) {
    let vc = cert.with_policy(policy(), Some(t)).unwrap();
    let primary = vc.primary_key().alive().is_ok();
    let subs = vc.keys().subkeys().revoked(false).map(|ka| ka.alive().is_ok()).collect();
    (primary, subs)
}

fn primary_expiry(cert: &Cert) -> Option<SystemTime> {
    cert.with_policy(policy(), None).unwrap().primary_key().key_expiration_time()
}

#[test]
fn key_expiry_with_subkeys_extends_the_whole_key() {
    let cert = backdated_cert(Some(10 * DAY));
    let target = now() + 365 * DAY;
    let json = format!(r#"{{"op":"keyExpiry","expiresAt":{},"withSubkeys":true}}"#, unix(target));
    let edited = apply(&cert, &json).unwrap();
    assert_eq!(primary_expiry(&edited), Some(target));
    let (primary, subs) = alive_at(&edited, now() + 200 * DAY);
    assert!(primary);
    assert!(subs.iter().all(|a| *a), "every subkey moved with the key: {subs:?}");
    // Not past the new date.
    let (primary, _) = alive_at(&edited, target + DAY);
    assert!(!primary);
}

#[test]
fn key_expiry_brings_back_an_expired_key_and_its_subkeys() {
    // Created three days ago, expired two days ago.
    let cert = backdated_cert(Some(DAY));
    assert!(!alive_at(&cert, now()).0);
    let json = format!(r#"{{"op":"keyExpiry","expiresAt":{},"withSubkeys":true}}"#, unix(now() + 30 * DAY));
    let edited = apply(&cert, &json).unwrap();
    let (primary, subs) = alive_at(&edited, now() + DAY);
    assert!(primary);
    assert!(subs.iter().all(|a| *a), "{subs:?}");
    // Still usable for encryption and signing under the policy.
    let vc = edited.with_policy(policy(), None).unwrap();
    assert!(vc.keys().alive().revoked(false).for_transport_encryption().next().is_some());
    assert!(vc.keys().alive().revoked(false).for_signing().next().is_some());
}

#[test]
fn key_expiry_alone_leaves_subkey_dates() {
    let cert = backdated_cert(Some(10 * DAY));
    let enc = encryption_fpr(&cert);
    let before = key_expiry(&cert, &enc);
    let json = format!(r#"{{"op":"keyExpiry","expiresAt":{}}}"#, unix(now() + 365 * DAY));
    let edited = apply(&cert, &json).unwrap();
    assert_eq!(primary_expiry(&edited), Some(now() + 365 * DAY));
    assert_eq!(key_expiry(&edited, &enc), before);
}

#[test]
fn key_expiry_never_clears_the_date() {
    let cert = backdated_cert(Some(10 * DAY));
    let edited = apply(&cert, r#"{"op":"keyExpiry","expiresAt":null,"withSubkeys":true}"#).unwrap();
    assert_eq!(primary_expiry(&edited), None);
    let (primary, subs) = alive_at(&edited, now() + 3650 * DAY);
    assert!(primary);
    assert!(subs.iter().all(|a| *a), "{subs:?}");
}

#[test]
fn key_expiry_leaves_a_subkey_that_expired_before_the_key() {
    let t = SystemTime::now() - 3 * DAY;
    let (cert, _) = CertBuilder::new()
        .add_userid("Old <old@example.com>")
        .set_cipher_suite(CipherSuite::P384)
        .set_creation_time(t)
        .set_validity_period(None)
        .add_subkey(
            openpgp::types::KeyFlags::empty().set_transport_encryption(),
            Some(DAY),
            None,
        )
        .add_transport_encryption_subkey()
        .generate()
        .unwrap();
    let json = format!(r#"{{"op":"keyExpiry","expiresAt":{},"withSubkeys":true}}"#, unix(now() + 365 * DAY));
    let edited = apply(&cert, &json).unwrap();
    let (primary, subs) = alive_at(&edited, now() + DAY);
    assert!(primary);
    // One retired by expiry before the key ever expired; one never expiring.
    let mut subs = subs;
    subs.sort();
    assert_eq!(subs, vec![false, true]);
}

#[test]
fn key_expiry_refuses_past_and_revoked() {
    let cert = backdated_cert(Some(10 * DAY));
    let past = format!(r#"{{"op":"keyExpiry","expiresAt":{}}}"#, unix(now() - DAY));
    assert!(apply(&cert, &past).is_err());

    let mut signer = cert.primary_key().key().clone().parts_into_secret().unwrap().into_keypair().unwrap();
    let rev = cert
        .revoke(&mut signer, ReasonForRevocation::KeyRetired, b"")
        .unwrap();
    let revoked = cert.insert_packets(rev).unwrap().0;
    let json = format!(r#"{{"op":"keyExpiry","expiresAt":{}}}"#, unix(now() + 30 * DAY));
    let err = apply(&revoked, &json).unwrap_err();
    assert!(err.contains("revoked"), "{err}");
}

// ── signing subkeys ──────────────────────────────────────────────────

#[test]
fn add_signing_subkey_binds_a_backsigned_signer() {
    let cert = default_cert();
    for (alg, pk) in [("p384", PublicKeyAlgorithm::ECDSA), ("ed25519", PublicKeyAlgorithm::EdDSA)] {
        let json = format!(r#"{{"op":"add","purpose":"sign","algorithm":"{alg}","expiresAt":null}}"#);
        let out = apply(&cert, &json).unwrap();
        let fpr = added_subkey(&cert, &out);

        let vc = out.with_policy(policy(), None).unwrap();
        // `for_signing` only yields it when the back-signature verifies.
        let ka = vc
            .keys()
            .subkeys()
            .alive()
            .revoked(false)
            .for_signing()
            .find(|ka| ka.key().fingerprint() == fpr)
            .unwrap_or_else(|| panic!("{alg}: not a valid signing subkey"));
        assert_eq!(ka.key().pk_algo(), pk);
        let flags = ka.key_flags().unwrap();
        assert!(!flags.for_transport_encryption() && !flags.for_storage_encryption());
        let backsig = ka.binding_signature().embedded_signatures().next().expect("back-signature");
        assert_eq!(backsig.hash_algo(), openpgp::types::HashAlgorithm::SHA512);
        assert_eq!(ka.binding_signature().hash_algo(), openpgp::types::HashAlgorithm::SHA512);
    }
}

#[test]
fn replace_a_signing_subkey() {
    let cert = default_cert();
    let old = signing_fpr(&cert);
    let json = format!(r#"{{"op":"add","purpose":"sign","algorithm":"p384","retire":"{}"}}"#, hex(&old));
    let out = apply(&cert, &json).unwrap();
    let new = added_subkey(&cert, &out);
    assert_eq!(revocation_at(&out, &old, None), Some(ReasonForRevocation::KeySuperseded));
    assert_eq!(signing_fpr(&out), new);
}

#[test]
fn add_refuses_an_algorithm_for_the_wrong_purpose() {
    let cert = default_cert();
    let err = apply(&cert, r#"{"op":"add","purpose":"sign","algorithm":"mlkem768"}"#).unwrap_err();
    assert!(err.contains("can't sign"), "{err}");
    let err = apply(&cert, r#"{"op":"add","algorithm":"ed25519"}"#).unwrap_err();
    assert!(err.contains("can't encrypt"), "{err}");
}

// ── post-quantum (v6) keys ───────────────────────────────────────────

fn pqc_cert() -> Cert {
    build_cert_from_options(r#"{"name":"PQ","email":"pq@example.com","type":"pqc"}"#).unwrap().0
}

#[test]
fn pqc_generation_is_v6_mldsa_with_one_mlkem_subkey() {
    let cert = build_cert_from_options(
        r#"{"name":"PQ","email":"pq@example.com","type":"pqc","expiresIn":31536000}"#,
    )
    .unwrap()
    .0;
    let vc = cert.with_policy(policy(), None).unwrap();
    assert_eq!(vc.primary_key().key().version(), 6);
    assert_eq!(vc.primary_key().key().pk_algo(), PublicKeyAlgorithm::MLDSA65_Ed25519);
    assert!(vc.primary_key().key_expiration_time().is_some());

    let signers: Vec<_> = vc.keys().subkeys().for_signing().collect();
    assert_eq!(signers.len(), 1);
    assert_eq!(signers[0].key().pk_algo(), PublicKeyAlgorithm::MLDSA65_Ed25519);
    let enc: Vec<_> = vc.keys().subkeys().for_transport_encryption().collect();
    assert_eq!(enc.len(), 1);
    assert_eq!(enc[0].key().pk_algo(), PublicKeyAlgorithm::MLKEM768_X25519);
    assert!(enc[0].key_flags().unwrap().for_storage_encryption());
    assert!(cert.keys().all(|ka| ka.key().version() == 6));
}

#[test]
fn v6_add_signing_subkeys_are_v6_and_backsigned() {
    let cert = pqc_cert();
    for (alg, pk) in [
        ("mldsa65", PublicKeyAlgorithm::MLDSA65_Ed25519),
        ("ed25519", PublicKeyAlgorithm::Ed25519),
        ("p384", PublicKeyAlgorithm::ECDSA),
    ] {
        let json = format!(r#"{{"op":"add","purpose":"sign","algorithm":"{alg}","expiresAt":null}}"#);
        let out = apply(&cert, &json).unwrap();
        let fpr = added_subkey(&cert, &out);
        let vc = out.with_policy(policy(), None).unwrap();
        let ka = vc
            .keys()
            .subkeys()
            .alive()
            .revoked(false)
            .for_signing()
            .find(|ka| ka.key().fingerprint() == fpr)
            .unwrap_or_else(|| panic!("{alg}: not a valid signing subkey"));
        assert_eq!(ka.key().pk_algo(), pk, "{alg}");
        assert_eq!(ka.key().version(), 6, "{alg}");
        assert!(ka.binding_signature().embedded_signatures().next().is_some(), "{alg}: back-signature");
    }
}

#[test]
fn v6_replace_mlkem_and_mldsa() {
    let cert = pqc_cert();
    let old_pq = mlkem_fpr(&cert);
    let json = format!(r#"{{"op":"add","algorithm":"mlkem768","retire":"{}"}}"#, hex(&old_pq));
    let out = apply(&cert, &json).unwrap();
    let new_pq = added_subkey(&cert, &out);
    assert_eq!(mlkem_fpr(&out), new_pq);
    assert_eq!(revocation_at(&out, &old_pq, None), Some(ReasonForRevocation::KeySuperseded));

    let old_sig = signing_fpr(&cert);
    let json = format!(r#"{{"op":"add","purpose":"sign","algorithm":"mldsa65","retire":"{}"}}"#, hex(&old_sig));
    let out = apply(&cert, &json).unwrap();
    let new_sig = added_subkey(&cert, &out);
    assert_eq!(signing_fpr(&out), new_sig);
    assert_eq!(revocation_at(&out, &old_sig, None), Some(ReasonForRevocation::KeySuperseded));
}

#[test]
fn mldsa_is_refused_on_v4_and_for_encryption() {
    let err = apply(&default_cert(), r#"{"op":"add","purpose":"sign","algorithm":"mldsa65"}"#).unwrap_err();
    assert!(err.contains("v6"), "{err}");
    let err = apply(&pqc_cert(), r#"{"op":"add","algorithm":"mldsa65"}"#).unwrap_err();
    assert!(err.contains("can't encrypt"), "{err}");
}

#[test]
fn v6_password_round_trip_signs_with_the_new_mldsa_subkey() {
    let cert = pqc_cert();
    let key_id = cert.fingerprint().to_hex();
    let pw = b"pq edit".to_vec();
    let sealed = encrypt_cert_with_password(&cert, &pw, MEM, ITER, PAR).unwrap();
    let (salt, rest) = sealed.split_at(16);
    let (iv, ct) = rest.split_at(12);
    let old_sig = signing_fpr(&cert);
    let json = format!(r#"{{"op":"add","purpose":"sign","algorithm":"mldsa65","retire":"{}"}}"#, hex(&old_sig));

    let packed = edit_key_with_password(ct, iv, salt, &key_id, pw.clone(), MEM, ITER, PAR, &json).unwrap();
    let (public, blob) = check_meta(&packed, &cert);
    let new_sig = added_subkey(&cert, &public);

    let h = unlock_with_password(&blob[28..], &blob[16..28], &blob[..16], &key_id, pw, MEM, ITER, PAR).unwrap();
    let signed = sign_with_handle("signed by the new subkey", h).unwrap();
    let keys = serde_json::to_string(&[armor_cert(&public, false).unwrap()]).unwrap();
    let v: serde_json::Value = serde_json::from_str(&verify_message(&signed, &keys, None).unwrap()).unwrap();
    assert_eq!(v["signatureValid"], true);
    // Parsing detects the armor.
    let armored = format!("-----BEGIN PGP SIGNATURE-----{}", signed.split("-----BEGIN PGP SIGNATURE-----").nth(1).unwrap());
    let sig = openpgp::Packet::from_bytes(armored.as_bytes()).unwrap();
    let openpgp::Packet::Signature(sig) = sig else { panic!("not a signature") };
    assert!(sig.issuer_fingerprints().any(|f| *f == new_sig), "signed by the new ML-DSA subkey");
}

#[test]
fn v6_key_expiry_moves_subkeys() {
    let cert = pqc_cert();
    let until = unix(now() + 400 * DAY);
    // Same-second guard: the generated signatures are at `now`.
    std::thread::sleep(Duration::from_millis(1100));
    let out = apply(&cert, &format!(r#"{{"op":"keyExpiry","expiresAt":{until},"withSubkeys":true}}"#)).unwrap();
    let vc = out.with_policy(policy(), None).unwrap();
    assert_eq!(vc.primary_key().key_expiration_time().map(unix), Some(until));
}

// ── delete ───────────────────────────────────────────────────────────

fn delete_json(fprs: &[&Fingerprint]) -> String {
    let list: Vec<String> = fprs.iter().map(|f| format!("\"{}\"", hex(f))).collect();
    format!(r#"{{"op":"delete","fingerprints":[{}]}}"#, list.join(","))
}

/// A key made three days ago with an encryption subkey that expired after
/// one day, beside a live one.
fn cert_with_expired_subkey() -> (Cert, Fingerprint, Fingerprint) {
    use openpgp::types::KeyFlags;
    let enc = KeyFlags::empty().set_transport_encryption().set_storage_encryption();
    let (cert, _) = CertBuilder::new()
        .add_userid("Exp <exp@example.com>")
        .set_cipher_suite(CipherSuite::P384)
        .set_creation_time(SystemTime::now() - 3 * DAY)
        .add_subkey(enc.clone(), Some(DAY), None)
        .add_subkey(enc, None, None)
        .generate()
        .unwrap();
    let mut dead = None;
    let mut live = None;
    let vc = cert.with_policy(policy(), None).unwrap();
    for ka in vc.keys().subkeys() {
        if ka.key_expiration_time().is_some() { dead = Some(ka.key().fingerprint()) } else { live = Some(ka.key().fingerprint()) }
    }
    (cert.clone(), dead.unwrap(), live.unwrap())
}

#[test]
fn delete_removes_a_revoked_subkey_and_its_secret() {
    let cert = default_cert();
    let old = mlkem_fpr(&cert);
    let json = format!(r#"{{"op":"add","algorithm":"mlkem768","retire":"{}"}}"#, hex(&old));
    let rotated = apply(&cert, &json).unwrap();
    let before = subkey_fprs(&rotated).len();

    let out = apply(&rotated, &delete_json(&[&old])).unwrap();
    assert_eq!(subkey_fprs(&out).len(), before - 1);
    assert!(!subkey_fprs(&out).contains(&old));
    // Nothing of it survives serialization, secret or public.
    let bytes = openpgp::serialize::SerializeInto::to_vec(&out.as_tsk()).unwrap();
    let reparsed = Cert::from_bytes(&bytes).unwrap();
    assert!(!subkey_fprs(&reparsed).contains(&old));
    // The rest still works: the new ML-KEM subkey is untouched.
    assert_eq!(mlkem_fpr(&out), added_subkey(&cert, &rotated));
}

#[test]
fn delete_removes_a_subkey_past_its_own_expiry() {
    let (cert, dead, live) = cert_with_expired_subkey();
    let out = apply(&cert, &delete_json(&[&dead])).unwrap();
    assert_eq!(subkey_fprs(&out), vec![live.clone()]);
    let err = apply(&cert, &delete_json(&[&live])).unwrap_err();
    assert!(err.contains("revoked or expired"), "{err}");
}

#[test]
fn delete_refuses_live_subkeys_and_is_all_or_nothing() {
    let cert = default_cert();
    let live = mlkem_fpr(&cert);
    let err = apply(&cert, &delete_json(&[&live])).unwrap_err();
    assert!(err.contains("revoked or expired"), "{err}");

    // One live among dead ones: nothing is removed.
    let (cert, dead, live) = cert_with_expired_subkey();
    assert!(apply(&cert, &delete_json(&[&dead, &live])).is_err());
}

#[test]
fn delete_refuses_subkeys_only_expired_with_the_key() {
    // The primary expired, and the subkey with it (CertBuilder gives it
    // the key's date): extending the key would bring it back.
    let (cert, _) = CertBuilder::new()
        .add_userid("Old <old@example.com>")
        .add_transport_encryption_subkey()
        .set_cipher_suite(CipherSuite::P384)
        .set_creation_time(SystemTime::now() - 3 * DAY)
        .set_validity_period(Some(DAY))
        .generate()
        .unwrap();
    let sub = subkey_fprs(&cert)[0].clone();
    let err = apply(&cert, &delete_json(&[&sub])).unwrap_err();
    assert!(err.contains("revoked or expired"), "{err}");
}

#[test]
fn delete_refuses_the_primary_unknown_and_empty() {
    let cert = default_cert();
    let primary = cert.fingerprint();
    assert!(apply(&cert, &delete_json(&[&primary])).unwrap_err().contains("No such subkey"));
    let other = default_cert();
    let stranger = subkey_fprs(&other)[0].clone();
    assert!(apply(&cert, &delete_json(&[&stranger])).is_err());
    assert!(apply(&cert, r#"{"op":"delete","fingerprints":[]}"#).is_err());
    assert!(serde_json::from_str::<SubkeyEdit>(r#"{"op":"delete"}"#).is_err());
}

// ── which key signs ──────────────────────────────────────────────────

fn signer_of(cert: &Cert) -> Fingerprint {
    let signed = sign_message("who signs", &armor_cert(cert, true).unwrap()).unwrap();
    let armored = format!(
        "-----BEGIN PGP SIGNATURE-----{}",
        signed.split("-----BEGIN PGP SIGNATURE-----").nth(1).unwrap()
    );
    let openpgp::Packet::Signature(sig) = openpgp::Packet::from_bytes(armored.as_bytes()).unwrap() else {
        panic!("not a signature")
    };
    let fpr = sig.issuer_fingerprints().next().expect("issuer fingerprint").clone();
    fpr
}

#[test]
fn a_classical_subkey_beside_ml_dsa_never_takes_over_signing() {
    let cert = pqc_cert();
    let mldsa = signing_fpr(&cert);
    for alg in ["ed25519", "p384"] {
        let json = format!(r#"{{"op":"add","purpose":"sign","algorithm":"{alg}","expiresAt":null}}"#);
        let out = apply(&cert, &json).unwrap();
        assert_eq!(signer_of(&out), mldsa, "{alg} took over signing");
    }
}

#[test]
fn the_newest_signing_subkey_signs() {
    let cert = default_cert();
    let old = signer_of(&cert);
    std::thread::sleep(Duration::from_millis(1100));
    let out = apply(&cert, r#"{"op":"add","purpose":"sign","algorithm":"ed25519","expiresAt":null}"#).unwrap();
    let new = added_subkey(&cert, &out);
    assert_ne!(old, new);
    assert_eq!(signer_of(&out), new);
}
