//! GnuPG 2.5's padded v6 PKESK + v1 SEIPD (see `gnupg_compat`), built here
//! byte for byte from a v3 entry Sequoia makes.

use super::*;

use std::io::Write as _;

use openpgp::crypto::SessionKey;
use openpgp::packet::pkesk::PKESK3;
use openpgp::serialize::stream::{Armorer, Encryptor, LiteralWriter, Message};
use openpgp::serialize::MarshalInto as _;
use openpgp::parse::Dearmor;
use openpgp::types::{AEADAlgorithm, PublicKeyAlgorithm, SymmetricAlgorithm};

const TEXT: &[u8] = b"hello from a padded GnuPG entry";

fn pq_cert() -> openpgp::Cert {
    build_cert_from_options(r#"{"name":"PQ User","email":"pq@example.com","type":"pq"}"#)
        .unwrap()
        .0
}

fn mlkem_subkey(cert: &openpgp::Cert) -> openpgp::packet::Key<openpgp::packet::key::PublicParts, openpgp::packet::key::UnspecifiedRole> {
    cert.keys()
        .subkeys()
        .find(|k| k.key().pk_algo() == PublicKeyAlgorithm::MLKEM768_X25519)
        .expect("a PQ cert has an ML-KEM subkey")
        .key()
        .clone()
        .parts_into_public()
        .role_into_unspecified()
}

fn new_packet(tag: u8, body: &[u8]) -> Vec<u8> {
    let n = body.len() - 192;
    let mut out = vec![0xc0 | tag, (n >> 8) as u8 + 192, n as u8];
    out.extend_from_slice(body);
    out
}

/// A v3 PKESK's body, as Sequoia writes it.
fn v3_body(algo: SymmetricAlgorithm, sk: &SessionKey, key: &openpgp::packet::Key<openpgp::packet::key::PublicParts, openpgp::packet::key::UnspecifiedRole>) -> Vec<u8> {
    let packet = openpgp::Packet::from(PKESK3::for_recipient(algo, sk, key).unwrap());
    let bytes = packet.to_vec().unwrap();
    assert_eq!(bytes[0], 0xc1, "new-format PKESK header");
    bytes[3..].to_vec()
}

/// GnuPG's entry for the same encapsulation: v6, v4 fingerprint, 12 zeros.
fn gnupg_body(v3: &[u8], fp: &openpgp::Fingerprint) -> Vec<u8> {
    let mut b = vec![6, 21, 4];
    b.extend_from_slice(fp.as_bytes());
    b.extend_from_slice(&[0; 12]);
    b.push(35);
    b.extend_from_slice(&v3[10..1130]);
    b.push(v3[1130] - 1);
    b.extend_from_slice(&v3[1132..]);
    b
}

fn seipd(algo: SymmetricAlgorithm, sk: &SessionKey, aead: Option<AEADAlgorithm>) -> Vec<u8> {
    let mut sink = Vec::new();
    let mut enc = Encryptor::with_session_key(Message::new(&mut sink), algo, sk.clone()).unwrap();
    if let Some(a) = aead {
        enc = enc.aead_algo(a);
    }
    let mut w = LiteralWriter::new(enc.build().unwrap()).build().unwrap();
    w.write_all(TEXT).unwrap();
    w.finalize().unwrap();
    sink
}

struct Fixture {
    cert: openpgp::Cert,
    v3: Vec<u8>,
    v6: Vec<u8>,
    payload: Vec<u8>,
}

fn fixture(algo: SymmetricAlgorithm) -> Fixture {
    let cert = pq_cert();
    let key = mlkem_subkey(&cert);
    let sk = SessionKey::new(algo.key_size().unwrap()).unwrap();
    let v3 = v3_body(algo, &sk, &key);
    let v6 = gnupg_body(&v3, &key.fingerprint());
    Fixture { cert, v3, v6, payload: seipd(algo, &sk, None) }
}

fn message(f: &Fixture, v6: &[u8]) -> Vec<u8> {
    let mut m = new_packet(1, v6);
    m.extend_from_slice(&f.payload);
    m
}

fn repaired(m: &[u8]) -> Option<Vec<u8>> {
    use std::io::Read as _;
    gnupg_compat::repair(m).map(|r| {
        let mut out = Vec::new();
        r.reader().read_to_end(&mut out).unwrap();
        out
    })
}

fn open(ct: &[u8], cert: &openpgp::Cert) -> Result<Vec<u8>, String> {
    let h = insert_key(cert).unwrap();
    let out = decrypt_with_handle(ct, h, None, None);
    drop_key(h).unwrap();
    out.map(|packed| {
        let n = u32::from_le_bytes(packed[..4].try_into().unwrap()) as usize;
        packed[4 + n..].to_vec()
    })
}

fn armored(binary: &[u8]) -> Vec<u8> {
    let mut sink = Vec::new();
    let mut w = Armorer::new(Message::new(&mut sink)).build().unwrap();
    w.write_all(binary).unwrap();
    w.finalize().unwrap();
    sink
}

#[test]
fn fixture_matches_the_gnupg_shape() {
    let f = fixture(SymmetricAlgorithm::AES256);
    assert_eq!(f.v3.len(), 1172);
    assert_eq!(f.v6.len(), 1197, "the observed GnuPG 2.5.24 packet length");
    assert_eq!(f.payload[0] & 0x3f, 18);
}

#[test]
fn gnupg_padded_entry_decrypts_binary_and_armored() {
    let f = fixture(SymmetricAlgorithm::AES256);
    let m = message(&f, &f.v6);
    assert_eq!(open(&m, &f.cert).unwrap(), TEXT);
    assert_eq!(open(&armored(&m), &f.cert).unwrap(), TEXT);
}

#[test]
fn repair_yields_the_standard_v3_entry() {
    let f = fixture(SymmetricAlgorithm::AES256);
    let repaired = repaired(&message(&f, &f.v6)).unwrap();
    let mut expected = new_packet(1, &f.v3);
    expected.extend_from_slice(&f.payload);
    assert_eq!(repaired, expected);
}

#[test]
fn padded_entry_among_other_recipients_decrypts() {
    let f = fixture(SymmetricAlgorithm::AES256);
    let other = pq_cert();
    let mut m = new_packet(1, &gnupg_body(&f.v3, &mlkem_subkey(&other).fingerprint()));
    m.extend(message(&f, &f.v6));
    assert_eq!(open(&m, &f.cert).unwrap(), TEXT);
}

#[test]
fn well_formed_messages_are_not_rewritten() {
    let f = fixture(SymmetricAlgorithm::AES256);
    let mut m = new_packet(1, &f.v3);
    m.extend_from_slice(&f.payload);
    assert_eq!(repaired(&m), None);
    assert_eq!(open(&m, &f.cert).unwrap(), TEXT);
}

#[test]
fn near_misses_are_left_to_fail() {
    let f = fixture(SymmetricAlgorithm::AES256);
    let tweak = |i: usize, v: u8| {
        let mut b = f.v6.clone();
        b[i] = v;
        message(&f, &b)
    };
    // `true`: the gate passes, so the byte-level shape check is what refuses.
    let cases = [
        ("nonzero padding", tweak(3 + 20 + 5, 1), true),
        ("algorithm", tweak(35, 25), true),
        ("wrapped length", tweak(1156, 48), true),
        ("size octet", tweak(1, 33), false),
        ("key version", tweak(2, 6), false),
    ];
    for (what, m, past_gate) in cases {
        assert_eq!(gnupg_compat::has_padded_entry(&m, Dearmor::Disabled), past_gate, "{what}");
        assert_eq!(repaired(&m), None, "{what}");
    }
}

#[test]
fn only_a_32_octet_key_is_read_as_aes256() {
    let f = fixture(SymmetricAlgorithm::AES128);
    let m = message(&f, &f.v6);
    assert_eq!(repaired(&m), None);
    assert!(open(&m, &f.cert).is_err());
}

#[test]
fn a_v2_container_is_not_rewritten() {
    let f = fixture(SymmetricAlgorithm::AES256);
    let sk = SessionKey::new(32).unwrap();
    let mut m = new_packet(1, &f.v6);
    m.extend(seipd(SymmetricAlgorithm::AES256, &sk, Some(AEADAlgorithm::OCB)));
    assert_eq!(repaired(&m), None);
}

#[test]
fn every_truncation_is_handled_without_panic() {
    let f = fixture(SymmetricAlgorithm::AES256);
    let m = message(&f, &f.v6);
    for n in 0..m.len() {
        let _ = repaired(&m[..n]);
    }
}

/// Local-only real sample (gitignored `messy/`).
#[test]
fn real_gnupg_sample_decrypts_when_present() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../messy/pqc");
    let (Ok(key), Ok(msg)) = (std::fs::read(dir.join("key.asc")), std::fs::read(dir.join("msg.asc"))) else {
        eprintln!("messy/pqc not present (local-only sample)");
        return;
    };
    use openpgp::parse::Parse as _;
    let cert = openpgp::Cert::from_bytes(&key).unwrap();
    assert!(!open(&msg, &cert).unwrap().is_empty());
}

#[test]
fn only_the_first_armor_block_is_read() {
    let f = fixture(SymmetricAlgorithm::AES256);
    let decoy = fixture(SymmetricAlgorithm::AES256);
    let block = |kind, bytes: &[u8]| {
        let mut sink = Vec::new();
        let mut w = openpgp::armor::Writer::new(&mut sink, kind).unwrap();
        w.write_all(bytes).unwrap();
        w.finalize().unwrap();
        sink
    };
    let mut m = block(openpgp::armor::Kind::Signature, &message(&decoy, &decoy.v6));
    m.extend(block(openpgp::armor::Kind::Message, &message(&f, &f.v6)));
    assert_eq!(repaired(&m), None);
    assert!(open(&m, &f.cert).is_err());
}

#[test]
fn another_32_octet_cipher_fails_cleanly() {
    if !SymmetricAlgorithm::Twofish.is_supported() {
        return;
    }
    let f = fixture(SymmetricAlgorithm::Twofish);
    let m = message(&f, &f.v6);
    assert!(repaired(&m).is_some(), "same shape as AES-256");
    assert!(open(&m, &f.cert).is_err());
}

#[test]
fn skesk_marker_and_old_format_entries_in_the_run_are_kept() {
    use openpgp::crypto::Password;
    use openpgp::packet::skesk::SKESK4;
    use openpgp::crypto::S2K;
    let f = fixture(SymmetricAlgorithm::AES256);
    let other = pq_cert();
    let other_sk = SessionKey::new(32).unwrap();
    let other_v3 = v3_body(SymmetricAlgorithm::AES256, &other_sk, &mlkem_subkey(&other));
    let skesk = SKESK4::with_password(
        SymmetricAlgorithm::AES256,
        SymmetricAlgorithm::AES256,
        S2K::default(),
        &other_sk,
        &Password::from("unused"),
    )
    .unwrap();

    let mut m = vec![0xca, 3, b'P', b'G', b'P'];
    m.extend(openpgp::Packet::from(skesk).to_vec().unwrap());
    // Old-format CTB, two-octet length.
    m.push(0x80 | (1 << 2) | 1);
    m.extend((other_v3.len() as u16).to_be_bytes());
    m.extend(&other_v3);
    m.extend(message(&f, &f.v6));
    assert_eq!(open(&m, &f.cert).unwrap(), TEXT);
}

#[test]
fn mutated_headers_never_panic() {
    let f = fixture(SymmetricAlgorithm::AES256);
    let base = message(&f, &f.v6);
    let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    for n in 0..3000 {
        let mut m = base.clone();
        for _ in 0..1 + next() % 3 {
            let i = (next() % 1210) as usize;
            m[i] = next() as u8;
        }
        let _ = repaired(&m);
        if n % 10 == 0 {
            let _ = open(&m, &f.cert);
        }
    }
}


/// Sequoia reads a binary message as binary; armor text hidden inside one of
/// its packets must not be dearmored and decrypted in its place.
#[test]
fn armor_hidden_in_a_binary_message_is_not_read() {
    let f = fixture(SymmetricAlgorithm::AES256);
    let mut decoy = vec![6, 21, 4];
    decoy.extend_from_slice(&[0xab; 20]);
    decoy.push(0);
    decoy.push(b'\n');
    decoy.extend(armored(&message(&f, &f.v6)));
    decoy.push(b'\n');
    let sk = SessionKey::new(32).unwrap();
    let v3 = v3_body(SymmetricAlgorithm::AES256, &sk, &mlkem_subkey(&f.cert));
    let mut m = new_packet(1, &decoy);
    m.extend(new_packet(1, &v3));
    let mut sink = Vec::new();
    let enc = Encryptor::with_session_key(Message::new(&mut sink), SymmetricAlgorithm::AES256, sk).unwrap();
    let mut w = LiteralWriter::new(enc.build().unwrap()).build().unwrap();
    w.write_all(b"outer").unwrap();
    w.finalize().unwrap();
    m.extend(sink);
    assert_eq!(repaired(&m), None);
    assert_eq!(open(&m, &f.cert).unwrap(), b"outer");
}
