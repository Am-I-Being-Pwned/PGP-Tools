//! A new key built from the subkeys the user reviewed at creation.

use std::time::{Duration, SystemTime};

use openpgp::types::PublicKeyAlgorithm as A;
use openpgp::Cert;
use sequoia_openpgp as openpgp;

use crate::policy;
use crate::protect::build_cert_from_options;

fn build(json: &str) -> Result<Cert, String> {
    build_cert_from_options(json).map(|(c, _)| c)
}

/// (algorithm, can sign, can encrypt) per subkey, in order of creation.
fn layout(cert: &Cert) -> Vec<(A, bool, bool)> {
    let vc = cert.with_policy(policy(), None).unwrap();
    let mut keys: Vec<_> = vc.keys().subkeys().collect();
    keys.sort_by_key(|ka| ka.key().creation_time());
    keys.iter()
        .map(|ka| (ka.key().pk_algo(), ka.for_signing(), ka.for_transport_encryption()))
        .collect()
}

#[test]
fn the_default_plan_is_what_gets_made() {
    let cert = build(
        r#"{"name":"Ada","email":"ada@example.org","subkeys":[
            {"purpose":"sign","algorithm":"p384"},
            {"purpose":"encrypt","algorithm":"mlkem768"},
            {"purpose":"encrypt","algorithm":"p384"}]}"#,
    )
    .unwrap();
    assert_eq!(cert.primary_key().key().version(), 4);
    let vc = cert.with_policy(policy(), None).unwrap();
    // The primary only certifies; the plan does everything else.
    assert!(vc.primary_key().for_certification());
    assert!(!vc.primary_key().for_signing());
    let got = layout(&cert);
    assert_eq!(got.len(), 3);
    assert!(matches!(got[0], (A::ECDSA, true, false)));
    assert!(got.iter().any(|g| matches!(g, (A::MLKEM768_X25519, false, true))));
    assert!(got.iter().any(|g| matches!(g, (A::ECDH, false, true))));
    // It signs.
    crate::sign::signing_keypair(&cert).unwrap();
}

#[test]
fn a_post_quantum_plan_makes_a_v6_key() {
    let cert = build(
        r#"{"name":"Ada","type":"pqc","subkeys":[
            {"purpose":"sign","algorithm":"mldsa65"},
            {"purpose":"encrypt","algorithm":"mlkem768"}]}"#,
    )
    .unwrap();
    assert_eq!(cert.primary_key().key().version(), 6);
    let got = layout(&cert);
    assert!(matches!(got[0], (A::MLDSA65_Ed25519, true, false)));
    assert!(matches!(got[1], (A::MLKEM768_X25519, false, true)));
}

#[test]
fn a_subkey_can_end_before_the_key() {
    let cert = build(
        r#"{"name":"Ada","expiresIn":94608000,"subkeys":[
            {"purpose":"sign","algorithm":"ed25519","expiresIn":31536000},
            {"purpose":"encrypt","algorithm":"p384"}]}"#,
    )
    .unwrap();
    let vc = cert.with_policy(policy(), None).unwrap();
    let year = SystemTime::now() + Duration::from_secs(31_536_000);
    let signer = vc.keys().subkeys().find(|ka| ka.for_signing()).unwrap();
    let ends = signer.key_expiration_time().unwrap();
    assert!(ends <= year + Duration::from_secs(5) && ends + Duration::from_secs(60) >= year);
    // The other lasts as long as the key: no date of its own.
    let enc = vc.keys().subkeys().find(|ka| ka.for_transport_encryption()).unwrap();
    assert_eq!(enc.key_expiration_time(), vc.primary_key().key_expiration_time());
}

#[test]
fn a_plan_that_cant_sign_or_be_encrypted_to_is_refused() {
    let no_sign = build(r#"{"name":"Ada","subkeys":[{"purpose":"encrypt","algorithm":"p384"}]}"#);
    assert!(no_sign.unwrap_err().contains("signing"));
    let no_enc = build(r#"{"name":"Ada","subkeys":[{"purpose":"sign","algorithm":"p384"}]}"#);
    assert!(no_enc.unwrap_err().contains("encryption"));
    assert!(build(r#"{"name":"Ada","subkeys":[]}"#).is_err());
    let many = format!(
        r#"{{"name":"Ada","subkeys":[{}]}}"#,
        vec![r#"{"purpose":"sign","algorithm":"ed25519"}"#; 9].join(",")
    );
    assert!(build(&many).unwrap_err().contains("between"));
}

#[test]
fn the_engine_holds_the_same_algorithm_rules_as_the_edit_page() {
    // ML-DSA is v6-only; ML-KEM can't sign.
    let err = build(
        r#"{"name":"Ada","subkeys":[
            {"purpose":"sign","algorithm":"mldsa65"},
            {"purpose":"encrypt","algorithm":"p384"}]}"#,
    )
    .unwrap_err();
    assert!(err.contains("v6"), "{err}");
    let err = build(
        r#"{"name":"Ada","subkeys":[
            {"purpose":"sign","algorithm":"mlkem768"},
            {"purpose":"encrypt","algorithm":"p384"}]}"#,
    )
    .unwrap_err();
    assert!(err.contains("can't sign"), "{err}");
}
