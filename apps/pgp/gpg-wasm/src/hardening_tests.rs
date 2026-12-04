//! What the sequoia 2.5 bump changed at our boundary: the wasm Argon2
//! ceiling (key import and password messages) and the cleartext line cap.

use super::*;

use std::io::Write as _;

use openpgp::cert::{CertBuilder, CipherSuite};
use openpgp::crypto::{Password, S2K};
use openpgp::packet::key::SecretKeyMaterial;
use openpgp::policy::{Policy as _, S2KContext};
use openpgp::serialize::stream::{Encryptor, LiteralWriter, Message, Signer};
use openpgp::types::{AEADAlgorithm, SymmetricAlgorithm};

fn argon2(t: u8, p: u8, m: u8) -> S2K {
    S2K::argon2(t, p, m).unwrap()
}

#[test]
fn argon2_ceiling_admits_real_profiles_and_refuses_heavier() {
    let accepted = [(3, 4, 16), (1, 4, 21), (4, 4, 20), (8, 4, 19), (16, 1, 18), (16, 255, 10)];
    let refused = [(2, 4, 21), (5, 1, 20), (9, 1, 19), (17, 1, 18), (17, 1, 10), (1, 1, 22), (255, 255, 16)];
    for ctx in [S2KContext::Key, S2KContext::SKESK] {
        for (t, p, m) in accepted {
            assert!(policy().s2k(&argon2(t, p, m), ctx.clone()).is_ok(), "t={t} p={p} m={m}");
        }
        for (t, p, m) in refused {
            assert!(policy().s2k(&argon2(t, p, m), ctx.clone()).is_err(), "t={t} p={p} m={m}");
        }
    }
    // Sequoia's and OpenPGP.js's default.
    assert!(policy().s2k(&S2K::argon2_defaults().unwrap(), S2KContext::Key).is_ok());
}

/// A generated cert whose primary secret is protected with `s2k`.
fn cert_protected_with(s2k: S2K, password: &str) -> openpgp::Cert {
    let (cert, _) = CertBuilder::new()
        .add_userid("Import <import@example.com>")
        .set_cipher_suite(CipherSuite::Cv25519)
        .generate()
        .unwrap();
    let (key, secret) = cert.primary_key().key().clone().parts_into_secret().unwrap().take_secret();
    let SecretKeyMaterial::Unencrypted(u) = secret else { panic!("fresh key is unencrypted") };
    let encrypted = u
        .encrypt_with(&key, s2k, SymmetricAlgorithm::AES256, Some(AEADAlgorithm::OCB), &Password::from(password))
        .unwrap();
    let (key, _) = key.add_secret(encrypted.into());
    let cert = cert.insert_packets(vec![openpgp::Packet::from(key.role_into_primary())]).unwrap().0;
    assert!(cert.primary_key().key().optional_secret().unwrap().is_encrypted());
    cert
}

#[test]
fn import_refuses_an_argon2_key_over_the_ceiling_without_running_it() {
    // t=17 at 1 MiB: refused by every row, yet cheap to build here.
    let heavy = cert_protected_with(argon2(17, 1, 10), "pw");
    let err = decrypt_cert_secrets(heavy, b"pw").unwrap_err();
    assert_eq!(error_code::error_code(&err), Some(ErrorCode::KdfTooCostly), "{err}");

    let light = cert_protected_with(argon2(3, 1, 10), "pw");
    let opened = decrypt_cert_secrets(light.clone(), b"pw").unwrap();
    assert!(!opened.primary_key().key().optional_secret().unwrap().is_encrypted());
    // A wrong passphrase is still that, not "too costly".
    let err = decrypt_cert_secrets(light, b"nope").unwrap_err();
    assert_ne!(error_code::error_code(&err), Some(ErrorCode::KdfTooCostly), "{err}");
}

fn password_message(s2k: S2K) -> Vec<u8> {
    let mut sink = Vec::new();
    let message = Message::new(&mut sink);
    let message = Encryptor::with_passwords(message, Some("pw"))
        .s2k(s2k)
        .build()
        .unwrap();
    let mut w = LiteralWriter::new(message).build().unwrap();
    w.write_all(b"hello").unwrap();
    w.finalize().unwrap();
    sink
}

#[test]
fn password_message_over_the_ceiling_is_not_called_a_wrong_password() {
    let err = decrypt_with_password(&password_message(argon2(17, 1, 10)), b"pw".to_vec(), None, None)
        .unwrap_err();
    assert_eq!(error_code::error_code(&err), Some(ErrorCode::KdfTooCostly), "{err}");

    let ok = decrypt_with_password(&password_message(argon2(3, 1, 10)), b"pw".to_vec(), None, None);
    assert!(ok.is_ok(), "{ok:?}");
}

fn signer_cert() -> openpgp::Cert {
    CertBuilder::new()
        .add_userid("Signer <signer@example.com>")
        .add_signing_subkey()
        .set_cipher_suite(CipherSuite::Cv25519)
        .set_creation_time(std::time::SystemTime::now() - std::time::Duration::from_secs(86_400))
        .generate()
        .unwrap()
        .0
}

fn signer_keys(cert: &openpgp::Cert) -> String {
    serde_json::to_string(&[armor_cert(cert, false).unwrap()]).unwrap()
}

#[test]
fn cleartext_sign_never_makes_a_signature_verify_refuses() {
    let cert = signer_cert();
    // Longest lines signing accepts, plain and dash-escaped (+2 bytes).
    for line in ["a".repeat(4095), format!("-{}", "a".repeat(4092))] {
        let csf = cleartext_sign(&format!("{line}\nend"), &cert).unwrap();
        let report = verify_message(&csf, &signer_keys(&cert), None).unwrap();
        assert!(report.contains(r#""signatureStatus":"valid""#), "{report}");
    }
    let refused = |line: &str| error_code::error_code(&cleartext_sign(line, &cert).unwrap_err());
    for line in ["a".repeat(4096), format!("-{}", "a".repeat(4093)), "a".repeat(10_000)] {
        assert_eq!(refused(&line), Some(ErrorCode::SignLineTooLong));
    }
    // CJK: ~1,365 characters at 3 bytes each already reach the cap.
    assert_eq!(refused(&"語".repeat(1_400)), Some(ErrorCode::SignLineTooLong));
}

#[test]
fn signing_refuses_line_breaks_verify_would_refuse() {
    let cert = signer_cert();
    for text in ["a\rb", "a\r", "a\x0cb", "a\x0bb", "a\u{85}b", "a\u{2028}b", "a\u{2029}b"] {
        let err = cleartext_sign(text, &cert).unwrap_err();
        assert_eq!(error_code::error_code(&err), Some(ErrorCode::SignUnusualLineBreak), "{text:?}");
    }
    // Ordinary line endings still round-trip.
    for text in ["a\nb\n", "a\r\nb\r\n", "", "\n\n"] {
        let csf = cleartext_sign(text, &cert).unwrap();
        let report = verify_message(&csf, &signer_keys(&cert), None).unwrap();
        assert!(report.contains(r#""signatureStatus":"valid""#), "{text:?}: {report}");
    }
}

#[test]
fn verify_explains_a_foreign_overlong_cleartext_line() {
    let cert = signer_cert();
    let mut sink = Vec::new();
    let keypair = signing_keypair(&cert).unwrap();
    let mut signer = Signer::new(Message::new(&mut sink), keypair)
        .unwrap()
        .cleartext()
        .build()
        .unwrap();
    signer.write_all("b".repeat(5_000).as_bytes()).unwrap();
    signer.finalize().unwrap();
    let csf = String::from_utf8(sink).unwrap();

    // Both ways in: the Verify tab and opening an unencrypted message.
    let err = verify_message(&csf, &signer_keys(&cert), None).unwrap_err();
    assert_eq!(error_code::error_code(&err), Some(ErrorCode::VerifyLineTooLong), "{err}");
    let err = open_unencrypted(csf.as_bytes(), Some(signer_keys(&cert)), None).unwrap_err();
    assert_eq!(error_code::error_code(&err), Some(ErrorCode::VerifyLineTooLong), "{err}");
}

/// GnuPG 2.5's default for a key it made: v3 PKESK + OCB AED packet (tag 20).
/// Public data only; the throwaway key is gone.
const GPG_PUBKEY_OCB: &str = "-----BEGIN PGP MESSAGE-----\n\n\
hF4DVwYQz5GxUrYSAQdAfIHqomivQO6UDmzuPX54EvGPonV47clyvf91hgUJDUow\n\
/j37kqytOw1x3lgHhjZAdeSSjNI3NoqlfX+UW6X3xSTuRYXQxWrbM6WBWF8PP7W8\n\
1EkBCQIQ5i0PgB/aapKGtdcXJSZJcFw1ATwYrRTLzJ2kfNEqZAB+olXuyaRFEYGg\n\
KNQl1H2uC8iW6DsvNpKIqabduJoBdT5yv22X\n\
=kYoG\n\
-----END PGP MESSAGE-----\n";

#[test]
fn gpg_default_ocb_to_a_key_is_named_not_a_policy_error() {
    let h = insert_key(&signer_cert()).unwrap();
    let err = decrypt_with_handle(GPG_PUBKEY_OCB.as_bytes(), h, None, None).unwrap_err();
    drop_key(h).unwrap();
    assert_eq!(error_code::error_code(&err), Some(ErrorCode::OcbUnsupported), "{err}");
}

/// `gpg --quick-gen-key ... pqc`: v4 Brainpool P-384 primary + v5 Kyber
/// subkey. Public only.
const GPG_PQC_PUBLIC: &str = "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\
\n\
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\n\
=nVKP\n\
-----END PGP PUBLIC KEY BLOCK-----\n";

#[test]
fn brainpool_key_names_its_curve_not_a_missing_binding() {
    let info: serde_json::Value = serde_json::from_str(&parse_key(GPG_PQC_PUBLIC).unwrap()).unwrap();
    let why = info["policyError"].as_str().unwrap();
    assert!(why.contains("brainpoolP384r1") && !why.contains("binding"), "{why}");

    let err = encrypt(b"x", &serde_json::to_string(&[GPG_PQC_PUBLIC]).unwrap(), None, None).unwrap_err();
    assert!(err.contains("brainpoolP384r1"), "{err}");
}

fn encryption_cert() -> openpgp::Cert {
    CertBuilder::new()
        .add_transport_encryption_subkey()
        .set_cipher_suite(CipherSuite::Cv25519)
        .generate()
        .unwrap()
        .0
}

/// `others` first, then `me`; `anonymous` blanks every recipient id.
fn message_to(others: &[openpgp::Cert], me: Option<&openpgp::Cert>, anonymous: bool) -> Vec<u8> {
    use openpgp::serialize::stream::Recipient;
    use openpgp::types::Features;
    let p = policy();
    let keys: Vec<_> = others
        .iter()
        .chain(me)
        .map(|c| {
            c.keys().with_policy(p, None).for_transport_encryption().next().unwrap().key().clone()
        })
        .collect();
    let recipients = keys.iter().map(|k| {
        let handle = (!anonymous).then(|| k.key_handle());
        // v3 PKESK + SEIPDv1, where an anonymous id is a wildcard KeyID.
        Recipient::new(Features::empty().set_seipdv1(), handle, k)
    });
    let mut sink = Vec::new();
    let message = Encryptor::for_recipients(Message::new(&mut sink), recipients)
        .symmetric_algo(SymmetricAlgorithm::AES256)
        .build()
        .unwrap();
    let mut w = LiteralWriter::new(message).build().unwrap();
    w.write_all(b"hello").unwrap();
    w.finalize().unwrap();
    sink
}

fn open(ct: &[u8], me: &openpgp::Cert) -> Result<Vec<u8>, String> {
    let h = insert_key(me).unwrap();
    let out = decrypt_with_handle(ct, h, None, None);
    drop_key(h).unwrap();
    out.map(|p| {
        let n = u32::from_le_bytes(p[..4].try_into().unwrap()) as usize;
        p[4 + n..].to_vec()
    })
}

#[test]
fn hidden_recipient_still_decrypts() {
    let me = encryption_cert();
    let others: Vec<_> = (0..3).map(|_| encryption_cert()).collect();
    assert_eq!(open(&message_to(&others, Some(&me), true), &me).unwrap(), b"hello");
}

#[test]
fn entries_addressed_elsewhere_are_skipped_not_tried() {
    let me = encryption_cert();
    let others: Vec<_> = (0..100).map(|_| encryption_cert()).collect();
    // Trying all 100 would blow the attempt cap before reaching ours.
    assert_eq!(open(&message_to(&others, Some(&me), false), &me).unwrap(), b"hello");
}

#[test]
fn a_long_hidden_recipient_list_still_decrypts() {
    // Our key has two encryption subkeys: the cap counts entries, not tries.
    let me = build_cert_from_options(r#"{"name":"Me","type":"pq"}"#).unwrap().0;
    let others: Vec<_> = (0..100).map(|_| encryption_cert()).collect();
    assert_eq!(open(&message_to(&others, Some(&me), true), &me).unwrap(), b"hello");
}

#[test]
fn a_flood_of_hidden_recipients_stops_at_the_cap() {
    let me = encryption_cert();
    let others: Vec<_> = (0..MAX_PKESKS_TRIED).map(|_| encryption_cert()).collect();
    let err = open(&message_to(&others, Some(&me), true), &me).unwrap_err();
    assert!(err.contains(TOO_MANY_PKESKS), "{err}");
}
