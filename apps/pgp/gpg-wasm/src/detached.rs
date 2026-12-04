//! Detached signatures (`gpg --detach-sign --armor`): for files a cleartext
//! signature can't carry. The file is never changed; the signature is a
//! separate armored block that covers its exact bytes.

use std::io::Write;

use std::io::Read;

use openpgp::armor;
use openpgp::parse::stream::DetachedVerifierBuilder;
use openpgp::parse::{PacketParserBuilder, PacketParserResult, Parse};
use openpgp::types::SignatureType;
use openpgp::{Packet, PacketPile};
use openpgp::serialize::stream::{Armorer, Message, Signer};
use sequoia_openpgp as openpgp;
use wasm_bindgen::prelude::*;

use crate::{
    coded, get_cert_from_handle, parse_armored_certs, policy, signing_keypair, ErrorCode,
    SignatureReport, StrErr, VerifyHelper, VerifyResult, MAX_DETACHED_DATA_BYTES,
};

fn too_large() -> String {
    coded(
        ErrorCode::TooLarge,
        &format!(
            "This file is too large to sign or check here (limit {} MiB).",
            MAX_DETACHED_DATA_BYTES / (1024 * 1024)
        ),
    )
}

const ARMOR_BEGIN: &[u8] = b"-----BEGIN PGP ";
const SIG_BEGIN: &[u8] = b"-----BEGIN PGP SIGNATURE-----";

fn find_all(haystack: &[u8], needle: &[u8]) -> Vec<usize> {
    haystack
        .windows(needle.len())
        .enumerate()
        .filter(|(_, w)| *w == needle)
        .map(|(i, _)| i)
        .collect()
}

/// Every armored signature block, as binary packets, or the bytes as they
/// are if unarmored. Every block, not the first: a bad signature appended
/// after a good one must count (GnuPG reads them all). Any other armor (a
/// cleartext message's own signature block included) is not a detached
/// signature.
fn signature_packets(signature: &[u8]) -> Result<Vec<u8>, String> {
    let starts = find_all(signature, SIG_BEGIN);
    if find_all(signature, ARMOR_BEGIN).len() != starts.len() {
        return Err(not_a_detached_signature());
    }
    if starts.is_empty() {
        return Ok(signature.to_vec());
    }
    let mut binary = Vec::new();
    for start in starts {
        let mode = armor::ReaderMode::Tolerant(Some(armor::Kind::Signature));
        armor::Reader::from_bytes(&signature[start..], mode)
            .read_to_end(&mut binary)
            .str_err()?;
    }
    Ok(binary)
}

/// A text-mode signature hashes a lone CR as a line end, so the data could
/// be re-broken (`# note\rrm -rf x` is one comment line to a shell) and
/// still verify. GnuPG calls that BAD; so do we.
fn text_signature_over_lone_cr(packets: &[u8], data: &[u8]) -> Result<bool, String> {
    let lone_cr = data
        .iter()
        .enumerate()
        .any(|(i, &b)| b == b'\r' && data.get(i + 1) != Some(&b'\n'));
    if !lone_cr {
        return Ok(false);
    }
    let mut ppr = PacketParserBuilder::from_bytes(packets)
        .str_err()?
        .dearmor(openpgp::parse::Dearmor::Disabled)
        .build()
        .str_err()?;
    while let PacketParserResult::Some(pp) = ppr {
        if let Packet::Signature(sig) = &pp.packet {
            if sig.typ() == SignatureType::Text {
                return Ok(true);
            }
        }
        ppr = pp.recurse().str_err()?.1;
    }
    Ok(false)
}

pub(crate) fn detached_needs_file() -> String {
    coded(
        ErrorCode::DetachedNeedsFile,
        "This is a detached signature: it covers a separate file, which must be \
         checked along with it.",
    )
}

fn not_a_detached_signature() -> String {
    "This is not a detached signature.".to_string()
}

/// Binary-mode signature over `data`, armored.
pub(crate) fn detached_sign(data: &[u8], cert: &openpgp::Cert) -> Result<String, String> {
    let keypair = signing_keypair(cert)?;
    let mut sink = Vec::new();
    {
        let message = Armorer::new(Message::new(&mut sink))
            .kind(armor::Kind::Signature)
            .build()
            .str_err()?;
        let mut signer = Signer::new(message, keypair).str_err()?.detached().build().str_err()?;
        signer.write_all(data).str_err()?;
        signer.finalize().str_err()?;
    }
    String::from_utf8(sink).str_err()
}

/// Whether `bytes` are a detached signature and nothing else: one or more
/// data signatures (binary or text), armored or not. Content decides, never
/// the file name; a PNG can share a signature packet's first byte.
#[wasm_bindgen(js_name = "isDetachedSignature")]
pub fn is_detached_signature(bytes: &[u8]) -> bool {
    let Ok(packets) = signature_packets(bytes) else {
        return false;
    };
    let Ok(pile) = PacketPile::from_bytes(&packets) else {
        return false;
    };
    let mut packets = pile.children().peekable();
    packets.peek().is_some()
        && packets.all(|p| {
            matches!(p, Packet::Signature(sig)
                if matches!(sig.typ(), SignatureType::Binary | SignatureType::Text))
        })
}

#[wasm_bindgen(js_name = "signDetachedWithHandle")]
pub fn sign_detached_with_handle(data: &[u8], key_handle: u32) -> Result<String, String> {
    if data.len() > MAX_DETACHED_DATA_BYTES {
        return Err(too_large());
    }
    detached_sign(data, &get_cert_from_handle(key_handle)?)
}

/// Check `signature` (armored or binary) over `data` -> JSON `VerifyResult`
/// with no text: the file itself is the content, and the caller has it.
#[wasm_bindgen(js_name = "verifyDetached")]
pub fn verify_detached(
    data: &[u8],
    signature: &[u8],
    verification_keys_json: &str,
) -> Result<String, String> {
    if data.len() > MAX_DETACHED_DATA_BYTES {
        return Err(too_large());
    }
    let packets = signature_packets(signature)?;
    let signatures = if text_signature_over_lone_cr(&packets, data)? {
        SignatureReport::invalid()
    } else {
        let helper = VerifyHelper {
            certs: parse_armored_certs(verification_keys_json)?,
            signatures: SignatureReport::unsigned(),
        };
        let mut verifier = DetachedVerifierBuilder::from_bytes(&packets)
            .str_err()?
            .with_policy(policy(), None, helper)
            .str_err()?;
        verifier.verify_bytes(data).str_err()?;
        verifier.into_helper().signatures
    };
    serde_json::to_string(&VerifyResult {
        text: String::new(),
        signatures,
    })
    .str_err()
}
