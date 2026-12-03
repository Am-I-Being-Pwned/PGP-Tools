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
    assert_eq!(decrypt_cert_secrets(heavy, b"pw").unwrap_err(), S2K_TOO_COSTLY);

    let light = cert_protected_with(argon2(3, 1, 10), "pw");
    let opened = decrypt_cert_secrets(light.clone(), b"pw").unwrap();
    assert!(!opened.primary_key().key().optional_secret().unwrap().is_encrypted());
    // A wrong passphrase is still that, not "too costly".
    assert_ne!(decrypt_cert_secrets(light, b"nope").unwrap_err(), S2K_TOO_COSTLY);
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
    assert!(err.contains(SKESK_TOO_COSTLY), "{err}");
    assert_ne!(error_code::error_code(&err), Some(ErrorCode::SymmetricWrongPassword));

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
    for line in ["a".repeat(4094), format!("-{}", "a".repeat(4091))] {
        let csf = cleartext_sign(&format!("{line}\nend"), &cert).unwrap();
        let report = verify_message(&csf, &signer_keys(&cert), None).unwrap();
        assert!(report.contains(r#""signatureStatus":"valid""#), "{report}");
    }
    for line in ["a".repeat(4095), format!("-{}", "a".repeat(4092)), "a".repeat(10_000)] {
        assert_eq!(cleartext_sign(&line, &cert).unwrap_err(), CSF_LINE_TOO_LONG);
    }
    // CJK: ~1,365 characters at 3 bytes each already reach the cap.
    assert_eq!(cleartext_sign(&"語".repeat(1_400), &cert).unwrap_err(), CSF_LINE_TOO_LONG);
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

    let err = verify_message(&csf, &signer_keys(&cert), None).unwrap_err();
    assert!(err.contains("line over 4,096 bytes"), "{err}");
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
