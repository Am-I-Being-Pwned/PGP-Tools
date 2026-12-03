//! Post-quantum ("pq") generation and the PQ-preferring recipient selection
//! in `encrypt_impl`.

use super::*;

use std::time::{Duration, SystemTime};

use openpgp::cert::{CertBuilder, CipherSuite, SubkeyRevocationBuilder};
use openpgp::crypto::mpi;
use openpgp::packet::key::{Key4, SecretParts, SubordinateRole};
use openpgp::packet::signature::SignatureBuilder;
use openpgp::packet::Key;
use openpgp::parse::{PacketParser, PacketParserResult, Parse};
use openpgp::serialize::SerializeInto as _;
use openpgp::types::{KeyFlags, PublicKeyAlgorithm, ReasonForRevocation, SignatureType};
use openpgp::{Fingerprint, KeyHandle};

const DAY: Duration = Duration::from_secs(86_400);
const MLKEM768_EK_LEN: usize = 1184;

fn pq_cert() -> openpgp::Cert {
    build_cert_from_options(r#"{"name":"PQ User","email":"pq@example.com","type":"pq"}"#)
        .unwrap()
        .0
}

fn classical_cert(name: &str) -> openpgp::Cert {
    CertBuilder::new()
        .add_userid(format!("{name} <{}@example.com>", name.to_lowercase()))
        .add_signing_subkey()
        .add_transport_encryption_subkey()
        .set_cipher_suite(CipherSuite::Cv25519)
        .set_creation_time(SystemTime::now() - 3 * DAY)
        .generate()
        .unwrap()
        .0
}

fn keys_json(certs: &[&openpgp::Cert]) -> String {
    let armors: Vec<String> = certs.iter().map(|c| armor_cert(c, false).unwrap()).collect();
    serde_json::to_string(&armors).unwrap()
}

fn primary_keypair(cert: &openpgp::Cert) -> openpgp::crypto::KeyPair {
    cert.primary_key().key().clone().parts_into_secret().unwrap().into_keypair().unwrap()
}

fn unpack(packed: &[u8]) -> (serde_json::Value, Vec<u8>) {
    let n = u32::from_le_bytes([packed[0], packed[1], packed[2], packed[3]]) as usize;
    (
        serde_json::from_str(std::str::from_utf8(&packed[4..4 + n]).unwrap()).unwrap(),
        packed[4 + n..].to_vec(),
    )
}

/// Decrypt through the key-store handle path; (signature json, plaintext).
fn open(ct: &[u8], key: &openpgp::Cert, verify: Option<&openpgp::Cert>) -> (serde_json::Value, Vec<u8>) {
    let h = insert_key(key).unwrap();
    let out = decrypt_with_handle(ct, h, verify.map(|c| keys_json(&[c])), None);
    drop_key(h).unwrap();
    unpack(&out.unwrap())
}

/// Every PKESK in the message: (recipient, algorithm).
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

fn addressed_to(handles: &[(KeyHandle, PublicKeyAlgorithm)], fp: &Fingerprint) -> usize {
    let target = KeyHandle::from(fp.clone());
    handles.iter().filter(|(h, _)| h.aliases(&target)).count()
}

/// Encryption-capable subkeys under `policy()`, alive and not revoked.
fn encryption_subkeys(cert: &openpgp::Cert) -> Vec<(Fingerprint, PublicKeyAlgorithm)> {
    let vc = cert.with_policy(policy(), None).unwrap();
    let mut v: Vec<_> = vc
        .keys()
        .subkeys()
        .alive()
        .revoked(false)
        .filter(|ka| {
            ka.key_flags()
                .is_some_and(|f| f.for_transport_encryption() || f.for_storage_encryption())
        })
        .map(|ka| (ka.key().fingerprint(), ka.key().pk_algo()))
        .collect();
    v.dedup_by(|a, b| a.0 == b.0);
    v
}

enum PqState {
    Live,
    Expired,
    Revoked,
}

/// `cert` plus an ML-KEM-768+X25519 encryption subkey bound by a proper
/// SubkeyBinding signature, in the given state. Returns (cert, pq fingerprint).
fn with_pq_subkey(cert: &openpgp::Cert, state: PqState) -> (openpgp::Cert, Fingerprint) {
    let born = SystemTime::now() - 2 * DAY;
    let mut k4 = Key4::<SecretParts, SubordinateRole>::generate_mlkem768_x25519().unwrap();
    k4.set_creation_time(born).unwrap();
    let subkey: Key<SecretParts, SubordinateRole> = k4.into();
    let mut builder = SignatureBuilder::new(SignatureType::SubkeyBinding)
        .set_signature_creation_time(born)
        .unwrap()
        .set_key_flags(KeyFlags::empty().set_transport_encryption().set_storage_encryption())
        .unwrap();
    if let PqState::Expired = state {
        builder = builder.set_key_validity_period(DAY).unwrap();
    }
    let mut kp = primary_keypair(cert);
    let binding = subkey.bind(&mut kp, cert, builder).unwrap();
    let fp = subkey.fingerprint();
    let (mut out, _) = cert
        .clone()
        .insert_packets(vec![openpgp::Packet::from(subkey.clone()), binding.into()])
        .unwrap();
    if let PqState::Revoked = state {
        let rev = SubkeyRevocationBuilder::new()
            .set_reason_for_revocation(ReasonForRevocation::KeyCompromised, b"leaked")
            .unwrap()
            .build(&mut kp, &out, subkey.parts_as_public(), None)
            .unwrap();
        out = out.insert_packets(vec![openpgp::Packet::from(rev)]).unwrap().0;
    }
    (out, fp)
}

fn classical_encryption_fp(cert: &openpgp::Cert) -> Fingerprint {
    let fps: Vec<_> = encryption_subkeys(cert)
        .into_iter()
        .filter(|(_, a)| !is_post_quantum(*a))
        .map(|(fp, _)| fp)
        .collect();
    assert_eq!(fps.len(), 1);
    fps[0].clone()
}

// ── generation ──────────────────────────────────────────────────────

#[test]
fn pq_display_string_is_pinned() {
    // The UI formats this string; a sequoia rename must show up here.
    assert_eq!(PublicKeyAlgorithm::MLKEM768_X25519.to_string(), "ML-KEM-768+X25519");
}

#[test]
fn is_post_quantum_covers_exactly_the_composite_kems() {
    assert!(is_post_quantum(PublicKeyAlgorithm::MLKEM768_X25519));
    assert!(is_post_quantum(PublicKeyAlgorithm::MLKEM1024_X448));
    for a in [
        PublicKeyAlgorithm::X25519,
        PublicKeyAlgorithm::ECDH,
        PublicKeyAlgorithm::RSAEncryptSign,
        PublicKeyAlgorithm::EdDSA,
        PublicKeyAlgorithm::Ed25519,
    ] {
        assert!(!is_post_quantum(a), "{a}");
    }
}

#[test]
fn pq_generation_is_v4_eddsa_with_mlkem_encryption_subkeys() {
    let cert = pq_cert();
    assert_eq!(cert.primary_key().key().version(), 4);
    assert_eq!(cert.primary_key().key().pk_algo(), PublicKeyAlgorithm::EdDSA);

    let vc = cert.with_policy(policy(), None).expect("pq cert passes policy()");
    vc.alive().unwrap();

    let mut enc = 0;
    let mut sig = 0;
    for ka in vc.keys().subkeys() {
        assert_eq!(ka.key().version(), 4);
        let flags = ka.key_flags().unwrap();
        if flags.for_transport_encryption() || flags.for_storage_encryption() {
            enc += 1;
            assert_eq!(ka.key().pk_algo(), PublicKeyAlgorithm::MLKEM768_X25519);
            assert!(!flags.for_signing());
        }
        if flags.for_signing() {
            sig += 1;
            assert!(!is_post_quantum(ka.key().pk_algo()));
            assert_eq!(ka.key().pk_algo(), PublicKeyAlgorithm::EdDSA);
        }
    }
    // Separate transport and storage subkeys, as for "ecc".
    assert_eq!(enc, 2);
    assert_eq!(sig, 1);
    assert!(vc.keys().for_transport_encryption().all(|k| is_post_quantum(k.key().pk_algo())));
    assert!(vc.keys().for_storage_encryption().all(|k| is_post_quantum(k.key().pk_algo())));

    let info = extract_key_info(&cert, true);
    assert!(info.usable_for_encryption);
    assert!(info.usable_for_signing);
    assert!(info.policy_error.is_none());
    assert!(info.security_warning.is_none());
    assert_eq!(info.algorithm, "EdDSA");
}

#[test]
fn ecc_and_rsa_generation_have_no_pq_subkeys() {
    for opts in [
        r#"{"name":"E","type":"ecc"}"#,
        r#"{"name":"D"}"#,
        r#"{"name":"R","type":"rsa"}"#,
    ] {
        let (cert, _) = build_cert_from_options(opts).unwrap();
        assert!(
            cert.keys().all(|k| !is_post_quantum(k.key().pk_algo())),
            "{opts}"
        );
        assert!(!encryption_subkeys(&cert).is_empty(), "{opts}");
    }
}

#[test]
fn pq_public_key_armors_reparses_and_has_an_mlkem768_ek() {
    let cert = pq_cert();
    let armored = armor_cert(&cert, false).unwrap();
    assert!(armored.contains("BEGIN PGP PUBLIC KEY"));
    let back = openpgp::Cert::from_bytes(armored.as_bytes()).unwrap();
    assert_eq!(back.fingerprint(), cert.fingerprint());
    assert!(!back.is_tsk());

    let pq: Vec<_> = back
        .keys()
        .subkeys()
        .filter(|k| k.key().pk_algo() == PublicKeyAlgorithm::MLKEM768_X25519)
        .collect();
    assert_eq!(pq.len(), 2);
    for ka in pq {
        match ka.key().mpis() {
            mpi::PublicKey::MLKEM768_X25519 { ecdh, mlkem } => {
                assert_eq!(ecdh.len(), 32);
                assert_eq!(mlkem.len(), MLKEM768_EK_LEN);
            }
            other => panic!("unexpected key material {other:?}"),
        }
        let packet_len = openpgp::Packet::from(ka.key().clone()).to_vec().unwrap().len();
        assert!((MLKEM768_EK_LEN + 32..MLKEM768_EK_LEN + 64).contains(&packet_len), "{packet_len}");
    }

    let info: serde_json::Value = serde_json::from_str(&parse_key(&armored).unwrap()).unwrap();
    assert_eq!(info["usableForEncryption"], true);
    assert_eq!(info["isPrivate"], false);

    let details: serde_json::Value =
        serde_json::from_str(&parse_key_details(&armored).unwrap()).unwrap();
    let rows = details["keys"].as_array().unwrap();
    let pq_rows: Vec<_> =
        rows.iter().filter(|r| r["algorithm"] == "ML-KEM-768+X25519").collect();
    assert_eq!(pq_rows.len(), 2);
    for r in pq_rows {
        assert_eq!(r["canEncrypt"], true);
        assert_eq!(r["canSign"], false);
        assert_eq!(r["status"], "active");
    }
}

// ── round trips through the entry points ────────────────────────────

#[test]
fn pq_generate_key_encrypt_decrypt_round_trip() {
    let gen: serde_json::Value = serde_json::from_str(
        &generate_key(r#"{"name":"PQ","email":"pq@example.com","type":"pq"}"#).unwrap(),
    )
    .unwrap();
    let pub_armor = gen["publicKeyArmored"].as_str().unwrap();
    let priv_armor = gen["privateKeyArmored"].as_str().unwrap();
    assert_eq!(gen["keyInfo"]["usableForEncryption"], true);

    let recipients = serde_json::to_string(&[pub_armor]).unwrap();
    let ct = encrypt(b"post-quantum hello", &recipients, None, None).unwrap();
    let h = store_key(priv_armor).unwrap();
    let out = decrypt_with_handle(&ct, h, None, None);
    drop_key(h).unwrap();
    let (_, pt) = unpack(&out.unwrap());
    assert_eq!(pt, b"post-quantum hello");
}

#[test]
fn pq_generate_protected_unlock_and_decrypt() {
    let pw = b"correct horse".to_vec();
    let packed = generate_protected_with_password(
        r#"{"name":"PQ","email":"pq@example.com","type":"pq"}"#,
        pw.clone(),
        4096,
        3,
        1,
    )
    .unwrap();
    let (meta, blob) = unpack(&packed);
    let key_id = meta["keyInfo"]["keyId"].as_str().unwrap();
    let pub_armor = meta["publicKeyArmored"].as_str().unwrap();
    let public = openpgp::Cert::from_bytes(pub_armor.as_bytes()).unwrap();

    let ct = encrypt_impl(b"sealed pq", &keys_json(&[&public]), None, None).unwrap();
    let h = unlock_with_password(&blob[28..], &blob[16..28], &blob[..16], key_id, pw, 4096, 3, 1)
        .unwrap();
    let out = decrypt_with_handle(&ct, h, None, None);
    let signed = sign_with_handle("pq signer", h);
    drop_key(h).unwrap();
    assert_eq!(unpack(&out.unwrap()).1, b"sealed pq");
    assert!(signed.unwrap().contains("BEGIN PGP SIGNED MESSAGE"));
}

#[test]
fn pq_cert_signs_and_encrypts_and_both_verify() {
    let alice = pq_cert();
    let bob = pq_cert();
    let ct = encrypt_impl(b"signed pq", &keys_json(&[&bob]), Some(&alice), None).unwrap();
    let (sig, pt) = open(&ct, &bob, Some(&alice));
    assert_eq!(pt, b"signed pq");
    assert_eq!(sig["signatureStatus"], "valid");
    assert_eq!(sig["signatureValid"], true);
}

// ── PKESK selection ─────────────────────────────────────────────────

#[test]
fn pq_recipient_gets_one_mlkem_pkesk_per_pq_subkey() {
    let bob = pq_cert();
    let ct = encrypt_impl(b"x", &keys_json(&[&bob]), None, None).unwrap();
    let got = pkesks(&ct);
    let subs = encryption_subkeys(&bob);
    assert_eq!(subs.len(), 2);
    assert_eq!(got.len(), subs.len());
    assert!(got.iter().all(|(_, a)| *a == PublicKeyAlgorithm::MLKEM768_X25519));
    for (fp, _) in &subs {
        assert_eq!(addressed_to(&got, fp), 1);
    }
}

#[test]
fn mixed_cert_encrypts_only_to_its_pq_subkey() {
    let (bob, pq_fp) = with_pq_subkey(&classical_cert("Bob"), PqState::Live);
    let classical_fp = classical_encryption_fp(&bob);
    assert_eq!(encryption_subkeys(&bob).len(), 2);
    assert!(extract_key_info(&bob, true).usable_for_encryption);

    let ct = encrypt_impl(b"mixed", &keys_json(&[&bob]), None, None).unwrap();
    let got = pkesks(&ct);
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].1, PublicKeyAlgorithm::MLKEM768_X25519);
    assert_eq!(addressed_to(&got, &pq_fp), 1);
    assert_eq!(addressed_to(&got, &classical_fp), 0);

    assert_eq!(open(&ct, &bob, None).1, b"mixed");
}

#[test]
fn mixed_cert_with_dead_pq_subkey_falls_back_to_classical() {
    for state in [PqState::Expired, PqState::Revoked] {
        let (bob, pq_fp) = with_pq_subkey(&classical_cert("Bob"), state);
        let classical_fp = classical_encryption_fp(&bob);
        assert_eq!(encryption_subkeys(&bob).len(), 1);

        let ct = encrypt_impl(b"fallback", &keys_json(&[&bob]), None, None).unwrap();
        let got = pkesks(&ct);
        assert_eq!(got.len(), 1);
        assert!(!is_post_quantum(got[0].1));
        assert_eq!(addressed_to(&got, &classical_fp), 1);
        assert_eq!(addressed_to(&got, &pq_fp), 0);

        assert_eq!(open(&ct, &bob, None).1, b"fallback");
    }
}

#[test]
fn subkey_flagged_for_transport_and_storage_gets_one_pkesk() {
    let (cert, _) = CertBuilder::new()
        .add_userid("Both <both@example.com>")
        .set_cipher_suite(CipherSuite::Cv25519)
        .add_subkey(
            KeyFlags::empty().set_transport_encryption().set_storage_encryption(),
            None,
            None,
        )
        .generate()
        .unwrap();
    let sub = encryption_subkeys(&cert);
    assert_eq!(sub.len(), 1);

    let ct = encrypt_impl(b"once", &keys_json(&[&cert]), None, None).unwrap();
    let got = pkesks(&ct);
    assert_eq!(got.len(), 1);
    assert_eq!(addressed_to(&got, &sub[0].0), 1);
    assert_eq!(open(&ct, &cert, None).1, b"once");
}

#[test]
fn dual_flag_pq_subkey_gets_one_pkesk() {
    let (bob, pq_fp) = with_pq_subkey(&classical_cert("Bob"), PqState::Live);
    let ct = encrypt_impl(b"once", &keys_json(&[&bob]), None, None).unwrap();
    assert_eq!(addressed_to(&pkesks(&ct), &pq_fp), 1);
}

#[test]
fn classical_and_pq_recipients_each_get_their_own_kind() {
    let alice = classical_cert("Alice");
    let bob = pq_cert();
    let ct = encrypt_impl(b"both", &keys_json(&[&alice, &bob]), Some(&alice), None).unwrap();
    let got = pkesks(&ct);
    assert_eq!(got.len(), 3);

    let alice_fp = classical_encryption_fp(&alice);
    assert_eq!(addressed_to(&got, &alice_fp), 1);
    let alice_algo = got.iter().find(|(h, _)| h.aliases(&KeyHandle::from(alice_fp.clone()))).unwrap().1;
    assert!(!is_post_quantum(alice_algo));
    for (fp, algo) in encryption_subkeys(&bob) {
        assert_eq!(algo, PublicKeyAlgorithm::MLKEM768_X25519);
        assert_eq!(addressed_to(&got, &fp), 1);
    }

    let (sig, pt) = open(&ct, &alice, Some(&alice));
    assert_eq!(pt, b"both");
    assert_eq!(sig["signatureStatus"], "valid");
    let (sig, pt) = open(&ct, &bob, Some(&alice));
    assert_eq!(pt, b"both");
    assert_eq!(sig["signatureStatus"], "valid");
}

#[test]
fn pq_recipient_with_every_pq_subkey_dead_and_no_classical_is_refused() {
    let base = CertBuilder::new()
        .add_userid("Only <only@example.com>")
        .set_cipher_suite(CipherSuite::Cv25519)
        .set_creation_time(SystemTime::now() - 3 * DAY)
        .generate()
        .unwrap()
        .0;
    let (bob, _) = with_pq_subkey(&base, PqState::Expired);
    assert!(encrypt_impl(b"x", &keys_json(&[&bob]), None, None).is_err());
}
