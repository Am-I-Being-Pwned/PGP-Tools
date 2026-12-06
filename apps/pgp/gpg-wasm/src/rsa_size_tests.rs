//! RSA encryption subkeys over the backend's 4096-bit ceiling are skipped,
//! not fatal. Moduli are synthetic: the backend refuses on size alone.

use super::*;

use std::time::{Duration, SystemTime};

use openpgp::cert::{CertBuilder, CipherSuite};
use openpgp::crypto::mpi::{PublicKey, MPI};
use openpgp::packet::key::{Key4, PublicParts, SubordinateRole};
use openpgp::packet::signature::SignatureBuilder;
use openpgp::packet::Key;
use openpgp::parse::{PacketParser, PacketParserResult, Parse};
use openpgp::types::{KeyFlags, PublicKeyAlgorithm, SignatureType};
use openpgp::{Fingerprint, KeyHandle};

const DAY: Duration = Duration::from_secs(86_400);

fn cert(with_encryption_subkey: bool) -> openpgp::Cert {
    let mut b = CertBuilder::new()
        .add_userid("Big RSA <big@example.com>")
        .set_cipher_suite(CipherSuite::Cv25519)
        .set_creation_time(SystemTime::now() - 3 * DAY);
    if with_encryption_subkey {
        b = b.add_transport_encryption_subkey();
    }
    b.generate().unwrap().0
}

/// `cert` plus a properly bound RSA encryption subkey with an exactly
/// `bits`-bit odd modulus and exponent `e`.
fn with_rsa_subkey_e(cert: &openpgp::Cert, bits: usize, e: &[u8]) -> (openpgp::Cert, Fingerprint) {
    let born = SystemTime::now() - 2 * DAY;
    let mut n = vec![0x5a; bits.div_ceil(8)];
    n[0] = if bits.is_multiple_of(8) { 0xc3 } else { 1 << (bits % 8 - 1) };
    *n.last_mut().unwrap() |= 1;
    let mpis = PublicKey::RSA { e: MPI::new(e), n: MPI::new(&n) };
    let subkey: Key<PublicParts, SubordinateRole> =
        Key4::new(born, PublicKeyAlgorithm::RSAEncryptSign, mpis).unwrap().into();
    let builder = SignatureBuilder::new(SignatureType::SubkeyBinding)
        .set_signature_creation_time(born)
        .unwrap()
        .set_key_flags(KeyFlags::empty().set_transport_encryption().set_storage_encryption())
        .unwrap();
    let mut kp = cert.primary_key().key().clone().parts_into_secret().unwrap().into_keypair().unwrap();
    let binding = subkey.bind(&mut kp, cert, builder).unwrap();
    let fp = subkey.fingerprint();
    let out = cert
        .clone()
        .insert_packets(vec![openpgp::Packet::from(subkey), binding.into()])
        .unwrap()
        .0;
    (out, fp)
}

fn with_rsa_subkey(cert: &openpgp::Cert, bits: usize) -> (openpgp::Cert, Fingerprint) {
    with_rsa_subkey_e(cert, bits, &[1, 0, 1])
}

fn usable_for_encryption(cert: &openpgp::Cert) -> bool {
    let details: serde_json::Value =
        serde_json::from_str(&parse_key(&armor_cert(cert, false).unwrap()).unwrap()).unwrap();
    details["usableForEncryption"].as_bool().unwrap()
}

fn json(cert: &openpgp::Cert) -> String {
    serde_json::to_string(&[armor_cert(cert, false).unwrap()]).unwrap()
}

fn recipients(ct: &[u8]) -> Vec<KeyHandle> {
    let mut out = Vec::new();
    let mut ppr = PacketParser::from_bytes(ct).unwrap();
    while let PacketParserResult::Some(pp) = ppr {
        if let openpgp::Packet::PKESK(p) = &pp.packet {
            out.push(p.recipient().unwrap());
        }
        ppr = pp.next().unwrap().1;
    }
    out
}

fn addressed(ct: &[u8], fp: &Fingerprint) -> bool {
    recipients(ct).iter().any(|h| h.aliases(KeyHandle::from(fp.clone())))
}

#[test]
fn oversized_rsa_subkey_is_skipped_and_the_rest_used() {
    let base = cert(true);
    let (cert, big) = with_rsa_subkey(&base, 8192);
    let ct = encrypt(b"hi", &json(&cert), None, None).unwrap();
    assert!(!addressed(&ct, &big));
    assert_eq!(recipients(&ct).len(), 1, "only the Curve25519 subkey");

    let h = insert_key(&base).unwrap();
    let out = decrypt_with_handle(&ct, h, None, None);
    drop_key(h).unwrap();
    assert!(out.is_ok());
}

#[test]
fn rsa_4096_is_still_used() {
    let (cert, rsa) = with_rsa_subkey(&cert(true), 4096);
    let ct = encrypt(b"hi", &json(&cert), None, None).unwrap();
    assert!(addressed(&ct, &rsa));
}

#[test]
fn the_boundary_is_4096_bits() {
    let (cert, rsa) = with_rsa_subkey(&cert(true), 4097);
    let ct = encrypt(b"hi", &json(&cert), None, None).unwrap();
    assert!(!addressed(&ct, &rsa));
}

#[test]
fn malformed_rsa_subkey_is_skipped() {
    for (what, e) in [("even exponent", &[1, 0, 0][..]), ("exponent too large", &[2, 0, 0, 0, 1][..]), ("exponent 1", &[1][..])] {
        let (cert, rsa) = with_rsa_subkey_e(&cert(true), 2048, e);
        let ct = encrypt(b"hi", &json(&cert), None, None).unwrap_or_else(|err| panic!("{what}: {err}"));
        assert!(!addressed(&ct, &rsa), "{what}");
    }
}

#[test]
fn only_oversized_rsa_names_the_reason() {
    let (cert, _) = with_rsa_subkey(&cert(false), 8192);
    let err = encrypt(b"hi", &json(&cert), None, None).unwrap_err();
    assert_eq!(error_code::error_code(&err), Some(ErrorCode::KeyUnsupported), "{err}");
    assert!(err.contains("larger than 4096 bits"), "{err}");
}

#[test]
fn key_list_agrees_with_encrypt() {
    assert!(usable_for_encryption(&with_rsa_subkey(&cert(true), 8192).0));
    assert!(!usable_for_encryption(&with_rsa_subkey(&cert(false), 8192).0));
    assert!(usable_for_encryption(&with_rsa_subkey(&cert(false), 4096).0));
}

/// Local-only real sample (gitignored `messy/`): 8192- and 16384-bit RSA
/// subkeys beside a Curve25519 one.
#[test]
fn real_big_rsa_cert_encrypts_when_present() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../messy/pqc/public_to.asc");
    let Ok(armored) = std::fs::read_to_string(path) else {
        eprintln!("messy/pqc/public_to.asc not present (local-only sample)");
        return;
    };
    let ct = encrypt(b"hi", &serde_json::to_string(&[armored]).unwrap(), None, None).unwrap();
    let got = recipients(&ct);
    assert_eq!(got.len(), 1);
    assert!(got[0].aliases(KeyHandle::from(openpgp::KeyID::from_hex("D2568911537872C8").unwrap())), "the Curve25519 subkey");
}
