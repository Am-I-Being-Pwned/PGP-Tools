//! User IDs, whole-key revocation and protection changes on your own key.

use super::*;

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use openpgp::cert::amalgamation::ValidAmalgamation;
use openpgp::parse::Parse;
use openpgp::types::{ReasonForRevocation, RevocationStatus};
use openpgp::Cert;

use crate::subkeys::{apply_subkey_edit, SubkeyEdit};

const MEM: u32 = 4096;
const ITER: u32 = 3;
const PAR: u32 = 1;

fn now() -> SystemTime {
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    UNIX_EPOCH + Duration::from_secs(secs)
}

/// Wait out Sequoia's whole-second signature clock.
fn next_second() {
    std::thread::sleep(Duration::from_millis(1100));
}

fn v4() -> Cert {
    build_cert_from_options(r#"{"name":"Ada","email":"ada@old.example"}"#).unwrap().0
}

fn v6() -> Cert {
    build_cert_from_options(r#"{"name":"Ada","email":"ada@old.example","type":"pqc"}"#).unwrap().0
}

fn apply(cert: &Cert, json: &str) -> Result<Cert, String> {
    let edit: SubkeyEdit = serde_json::from_str(json).map_err(|e| e.to_string())?;
    apply_subkey_edit(cert.clone(), edit, now())
}

fn primary_uid(cert: &Cert) -> String {
    let vc = cert.with_policy(policy(), None).unwrap();
    String::from_utf8(vc.primary_userid().unwrap().userid().value().to_vec()).unwrap()
}

fn live_uids(cert: &Cert) -> Vec<String> {
    let vc = cert.with_policy(policy(), None).unwrap();
    let mut v: Vec<String> = vc
        .userids()
        .filter(|ua| !matches!(ua.revocation_status(), RevocationStatus::Revoked(_)))
        .map(|ua| String::from_utf8(ua.userid().value().to_vec()).unwrap())
        .collect();
    v.sort();
    v
}

fn unpack(packed: &[u8]) -> (serde_json::Value, Vec<u8>) {
    let n = u32::from_le_bytes([packed[0], packed[1], packed[2], packed[3]]) as usize;
    (
        serde_json::from_str(std::str::from_utf8(&packed[4..4 + n]).unwrap()).unwrap(),
        packed[4 + n..].to_vec(),
    )
}

// ── user IDs ─────────────────────────────────────────────────────────

#[test]
fn add_userid_binds_a_valid_second_identity() {
    for cert in [v4(), v6()] {
        let out = apply(&cert, r#"{"op":"addUserId","name":"Ada L","email":"ada@new.example"}"#).unwrap();
        assert_eq!(live_uids(&out), vec!["Ada <ada@old.example>", "Ada L <ada@new.example>"]);
        // Not asked to be primary: the original stays the one shown.
        assert_eq!(primary_uid(&out), "Ada <ada@old.example>");
        // It carries the original's settings (algorithm preferences).
        let vc = out.with_policy(policy(), None).unwrap();
        let new = vc.userids().find(|u| u.userid().value() == b"Ada L <ada@new.example>").unwrap();
        let sig = new.binding_signature();
        assert_eq!(sig.hash_algo(), openpgp::types::HashAlgorithm::SHA512);
        assert!(sig.preferred_symmetric_algorithms().is_some());
        assert!(sig.primary_userid().is_none() || sig.primary_userid() == Some(false));
        // And still encrypts/signs as before.
        assert!(vc.keys().for_transport_encryption().next().is_some());
    }
}

#[test]
fn add_userid_as_primary_takes_over() {
    let cert = v4();
    next_second();
    let out = apply(&cert, r#"{"op":"addUserId","name":"Ada","email":"ada@new.example","primary":true}"#).unwrap();
    assert_eq!(primary_uid(&out), "Ada <ada@new.example>");
}

#[test]
fn add_userid_refuses_bad_and_duplicate_input() {
    let cert = v4();
    for json in [
        r#"{"op":"addUserId","name":"  "}"#,
        r#"{"op":"addUserId","name":"Ada <evil@x.example>"}"#,
        r#"{"op":"addUserId","name":"Ada","email":"not an email"}"#,
        r#"{"op":"addUserId","name":"Ada","email":"a@b@c.example"}"#,
        r#"{"op":"addUserId","name":"Ada","email":"ada@localhost"}"#,
        r#"{"op":"addUserId","name":"Ada","comment":"x) (y"}"#,
        "{\"op\":\"addUserId\",\"name\":\"Ada\\u0000\"}",
        "{\"op\":\"addUserId\",\"name\":\"Ada\\nEve\"}",
    ] {
        assert!(apply(&cert, json).is_err(), "accepted {json}");
    }
    let long = format!(r#"{{"op":"addUserId","name":"{}"}}"#, "a".repeat(600));
    assert!(apply(&cert, &long).is_err());
    let err = apply(&cert, r#"{"op":"addUserId","name":"Ada","email":"ada@old.example"}"#).unwrap_err();
    assert!(err.contains("already"), "{err}");
    // A name alone, no address, is a valid user ID.
    let out = apply(&cert, r#"{"op":"addUserId","name":"Ada Lovelace"}"#).unwrap();
    assert!(live_uids(&out).contains(&"Ada Lovelace".to_string()));
}

#[test]
fn set_primary_userid_switches_which_one_is_shown() {
    for cert in [v4(), v6()] {
        let two = apply(&cert, r#"{"op":"addUserId","name":"Ada","email":"ada@new.example"}"#).unwrap();
        next_second();
        let out = apply(&two, r#"{"op":"primaryUserId","userId":"Ada <ada@new.example>"}"#).unwrap();
        assert_eq!(primary_uid(&out), "Ada <ada@new.example>");
        next_second();
        let back = apply(&out, r#"{"op":"primaryUserId","userId":"Ada <ada@old.example>"}"#).unwrap();
        assert_eq!(primary_uid(&back), "Ada <ada@old.example>");
    }
    let err = apply(&v4(), r#"{"op":"primaryUserId","userId":"Nobody <n@x.example>"}"#).unwrap_err();
    assert!(err.contains("No such"), "{err}");
}

#[test]
fn revoke_userid_keeps_at_least_one() {
    for cert in [v4(), v6()] {
        let err = apply(&cert, r#"{"op":"revokeUserId","userId":"Ada <ada@old.example>"}"#).unwrap_err();
        assert!(err.contains("at least one"), "{err}");

        let two = apply(&cert, r#"{"op":"addUserId","name":"Ada","email":"ada@new.example"}"#).unwrap();
        let out = apply(&two, r#"{"op":"revokeUserId","userId":"Ada <ada@old.example>"}"#).unwrap();
        assert_eq!(live_uids(&out), vec!["Ada <ada@new.example>"]);
        // The remaining one is now the primary, and the key still works.
        assert_eq!(primary_uid(&out), "Ada <ada@new.example>");
        let vc = out.with_policy(policy(), None).unwrap();
        assert!(vc.keys().for_transport_encryption().next().is_some());
        // Re-adding a revoked one is refused: a new binding wouldn't undo it.
        let err = apply(&out, r#"{"op":"addUserId","name":"Ada","email":"ada@old.example"}"#).unwrap_err();
        assert!(err.contains("already"), "{err}");
        // Revoking it twice is "no such".
        assert!(apply(&out, r#"{"op":"revokeUserId","userId":"Ada <ada@old.example>"}"#).is_err());
    }
}

// ── revoke the key ───────────────────────────────────────────────────

#[test]
fn revoke_key_revokes_with_the_reason_and_only_once() {
    for (reason, want) in [
        ("superseded", ReasonForRevocation::KeySuperseded),
        ("retired", ReasonForRevocation::KeyRetired),
        ("compromised", ReasonForRevocation::KeyCompromised),
    ] {
        let cert = v4();
        let out = apply(&cert, &format!(r#"{{"op":"revokeKey","reason":"{reason}"}}"#)).unwrap();
        match out.revocation_status(policy(), None) {
            RevocationStatus::Revoked(sigs) => {
                assert_eq!(sigs[0].reason_for_revocation().map(|(r, _)| r), Some(want));
            }
            other => panic!("{reason}: not revoked: {other:?}"),
        }
        let err = apply(&out, r#"{"op":"revokeKey","reason":"retired"}"#).unwrap_err();
        assert!(err.contains("already revoked"), "{err}");
        // Nothing encrypts to it any more.
        let recips = serde_json::to_string(&[armor_cert(&out, false).unwrap()]).unwrap();
        assert!(encrypt(b"x", &recips, None, None).is_err());
    }
    let out = apply(&v6(), r#"{"op":"revokeKey","reason":"superseded"}"#).unwrap();
    assert!(matches!(out.revocation_status(policy(), None), RevocationStatus::Revoked(_)));
}

#[test]
fn userid_edits_through_the_sealed_password_path() {
    let cert = v4();
    let key_id = cert.fingerprint().to_hex();
    let pw = b"identity".to_vec();
    let sealed = encrypt_cert_with_password(&cert, &pw, MEM, ITER, PAR).unwrap();
    let json = r#"{"op":"addUserId","name":"Ada","email":"ada@new.example","primary":true}"#;
    next_second();
    let packed = edit_key_with_password(&sealed[28..], &sealed[16..28], &sealed[..16], &key_id, pw.clone(), MEM, ITER, PAR, json).unwrap();
    let (meta, blob) = unpack(&packed);
    let public = Cert::from_bytes(meta["publicKeyArmored"].as_str().unwrap().as_bytes()).unwrap();
    assert_eq!(primary_uid(&public), "Ada <ada@new.example>");
    assert_eq!(meta["keyInfo"]["userIds"][0], "Ada <ada@new.example>");
    // The re-sealed blob still opens under the same password.
    unlock_with_password(&blob[28..], &blob[16..28], &blob[..16], &key_id, pw, MEM, ITER, PAR).unwrap();
}

// ── change protection ────────────────────────────────────────────────

const PRF_A: [u8; 32] = [7; 32];
const PRF_B: [u8; 32] = [9; 32];
const STORED_A: [u8; 32] = [1; 32];
const STORED_B: [u8; 32] = [2; 32];

#[test]
fn rekey_password_to_password_and_to_passkey() {
    let cert = v4();
    let id = cert.fingerprint().to_hex();
    let sealed = encrypt_cert_with_password(&cert, b"old password", MEM, ITER, PAR).unwrap();
    let (salt, rest) = sealed.split_at(16);
    let (iv, ct) = rest.split_at(12);

    // New password: the new one opens it, the old one doesn't.
    let packed = rekey_from_password(ct, iv, salt, &id, b"old password".to_vec(), b"new password".to_vec(), vec![], vec![], MEM, ITER, PAR).unwrap();
    let (meta, blob) = unpack(&packed);
    assert_eq!(meta["keyId"], id);
    assert!(unlock_with_password(&blob[28..], &blob[16..28], &blob[..16], &id, b"old password".to_vec(), MEM, ITER, PAR).is_err());
    let h = unlock_with_password(&blob[28..], &blob[16..28], &blob[..16], &id, b"new password".to_vec(), MEM, ITER, PAR).unwrap();
    assert!(sign_with_handle("still mine", h).is_ok());

    // Passkey.
    let packed = rekey_from_password(ct, iv, salt, &id, b"old password".to_vec(), vec![], PRF_A.to_vec(), STORED_A.to_vec(), MEM, ITER, PAR).unwrap();
    let (_, blob) = unpack(&packed);
    let (iv2, ct2) = blob.split_at(12);
    assert!(unlock_with_prf(ct2, iv2, PRF_B.to_vec(), STORED_A.to_vec(), &id).is_err());
    unlock_with_prf(ct2, iv2, PRF_A.to_vec(), STORED_A.to_vec(), &id).unwrap();
}

#[test]
fn rekey_passkey_to_password_and_to_another_passkey() {
    let cert = v6();
    let id = cert.fingerprint().to_hex();
    let sealed = encrypt_cert_with_prf(&cert, &PRF_A, &STORED_A).unwrap();
    let (iv, ct) = sealed.split_at(12);

    let packed = rekey_from_prf(ct, iv, PRF_A.to_vec(), STORED_A.to_vec(), &id, b"a password".to_vec(), vec![], vec![], MEM, ITER, PAR).unwrap();
    let (_, blob) = unpack(&packed);
    unlock_with_password(&blob[28..], &blob[16..28], &blob[..16], &id, b"a password".to_vec(), MEM, ITER, PAR).unwrap();

    let packed = rekey_from_prf(ct, iv, PRF_A.to_vec(), STORED_A.to_vec(), &id, vec![], PRF_B.to_vec(), STORED_B.to_vec(), MEM, ITER, PAR).unwrap();
    let (_, blob) = unpack(&packed);
    let (iv2, ct2) = blob.split_at(12);
    assert!(unlock_with_prf(ct2, iv2, PRF_A.to_vec(), STORED_A.to_vec(), &id).is_err());
    unlock_with_prf(ct2, iv2, PRF_B.to_vec(), STORED_B.to_vec(), &id).unwrap();
}

#[test]
fn rekey_refuses_wrong_credentials_and_ambiguous_targets() {
    let cert = v4();
    let id = cert.fingerprint().to_hex();
    let sealed = encrypt_cert_with_password(&cert, b"old password", MEM, ITER, PAR).unwrap();
    let (salt, rest) = sealed.split_at(16);
    let (iv, ct) = rest.split_at(12);
    let go = |old: &[u8], key_id: &str, pw: &[u8], prf: &[u8], stored: &[u8]| {
        rekey_from_password(ct, iv, salt, key_id, old.to_vec(), pw.to_vec(), prf.to_vec(), stored.to_vec(), MEM, ITER, PAR)
    };
    assert!(go(b"wrong", &id, b"new password", &[], &[]).is_err());
    assert!(go(b"old password", &id, &[], &[], &[]).is_err(), "no new credential");
    assert!(go(b"old password", &id, b"new password", &PRF_A, &STORED_A).is_err(), "both");
    assert!(go(b"old password", &id, &[], &PRF_A, &[]).is_err(), "passkey without stored secret");
    // Bound to the entry: another key id can't open it.
    let other = v4().fingerprint().to_hex();
    assert!(go(b"old password", &other, b"new password", &[], &[]).is_err());

    let psealed = encrypt_cert_with_prf(&cert, &PRF_A, &STORED_A).unwrap();
    let (piv, pct) = psealed.split_at(12);
    assert!(rekey_from_prf(pct, piv, PRF_B.to_vec(), STORED_A.to_vec(), &id, b"x password".to_vec(), vec![], vec![], MEM, ITER, PAR).is_err());
}

#[test]
fn a_second_main_user_id_in_the_same_second_is_refused() {
    // Both would carry the primary flag with the same timestamp, so which
    // one wins would come down to byte order.
    let cert = apply(&v4(), r#"{"op":"addUserId","name":"Ada","email":"ada@one.example","primary":true}"#).unwrap();
    let err = apply(&cert, r#"{"op":"addUserId","name":"Ada","email":"ada@two.example","primary":true}"#).unwrap_err();
    assert!(err.contains("just changed"), "{err}");
    // Not main: no tie to lose.
    apply(&cert, r#"{"op":"addUserId","name":"Ada","email":"ada@two.example"}"#).unwrap();
}

#[test]
fn user_ids_that_would_read_back_differently_are_refused() {
    for (name, email) in [
        ("Ada\u{200b}", "ada@new.example"),         // zero-width space
        ("Ada", "ada\u{202e}@new.example"),         // bidi override
        ("ceo@corp.example", ""),                    // an address as the name
        ("Bob (CEO", "bob@new.example"),             // a comment that never closes
        ("\u{410}da", "ada@new.example"),            // Cyrillic А in a Latin word
        ("Ada", "ada@n\u{435}w.example"),            // Cyrillic е in the domain
        ("Ada", "a,b@new.example"),
    ] {
        let uid = crate::key_edits::new_userid_text(name, Some(email), None);
        assert!(uid.is_err(), "{name:?} {email:?} -> {uid:?}");
    }
    // A name in one other script is fine.
    crate::key_edits::new_userid_text("Ада Лавлейс", Some("ada@new.example"), None).unwrap();
}

#[test]
fn a_new_user_id_does_not_copy_odd_subpackets_from_the_template() {
    use openpgp::packet::signature::subpacket::SubpacketTag;
    use openpgp::packet::signature::SignatureBuilder;
    use openpgp::types::{RevocationKey, SignatureType};

    // An imported key whose main user ID binding carries a revoker, is
    // marked non-exportable and has a notation and its own expiry.
    let cert = v4();
    let mut signer = cert.primary_key().key().clone().parts_into_secret().unwrap().into_keypair().unwrap();
    let uid = cert.userids().next().unwrap().userid().clone();
    let other = v4();
    let crafted = SignatureBuilder::new(SignatureType::PositiveCertification)
        .set_primary_userid(true)
        .unwrap()
        .set_exportable_certification(false)
        .unwrap()
        .set_revocation_key(RevocationKey::new(
            other.primary_key().key().pk_algo(),
            other.fingerprint(),
            false,
        ))
        .unwrap()
        .add_notation("x@example.org", b"y", None, false)
        .unwrap()
        .set_signature_validity_period(Duration::from_secs(10 * 365 * 86400))
        .unwrap();
    next_second();
    let sig = uid.bind(&mut signer, &cert, crafted).unwrap();
    let cert = cert.insert_packets(sig).unwrap().0;
    next_second();

    let cert = apply(&cert, r#"{"op":"addUserId","name":"Ada","email":"ada@new.example"}"#).unwrap();
    let vc = cert.with_policy(policy(), None).unwrap();
    let new = vc.userids().find(|ua| ua.userid().value() == b"Ada <ada@new.example>").unwrap();
    let area = new.binding_signature().hashed_area();
    for tag in [
        SubpacketTag::RevocationKey,
        SubpacketTag::ExportableCertification,
        SubpacketTag::SignatureExpirationTime,
        SubpacketTag::PrimaryUserID,
    ] {
        assert!(area.subpacket(tag).is_none(), "{tag:?} was copied");
    }
    // Only Sequoia's own fresh salt notation.
    let notations: Vec<_> = new
        .binding_signature()
        .notation_data()
        .map(|n| n.name().to_string())
        .collect();
    assert_eq!(notations, vec!["salt@notations.sequoia-pgp.org"]);
}

#[test]
fn a_revoked_key_no_longer_signs() {
    for cert in [v4(), v6()] {
        assert!(crate::sign::signing_keypair(&cert).is_ok());
        let cert = apply(&cert, r#"{"op":"revokeKey","reason":"superseded"}"#).unwrap();
        let err = crate::sign::signing_keypair(&cert).err().expect("signed with a revoked key");
        assert!(err.contains("revoked"), "{err}");
    }
}
