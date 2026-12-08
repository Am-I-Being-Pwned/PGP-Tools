//! GnuPG 2.5's ML-KEM-768+X25519 entry for a v4 key: a v6 PKESK whose v4
//! fingerprint is padded with 12 zero octets (so the algorithm reads as 0),
//! before a v1 SEIPD. [`repair`] rewrites exactly that entry as the RFC 9869
//! v3 PKESK, cipher AES-256 in the clear: inferred only for a 40-octet
//! wrapped key, and a wrong guess fails the MDC. Anything else is untouched.

use std::borrow::Cow;
use std::io::Read;

use openpgp::armor;
use openpgp::packet::{Tag, PKESK};
use openpgp::parse::{Dearmor, PacketParserBuilder, PacketParserResult, Parse};
use openpgp::types::{PublicKeyAlgorithm, SymmetricAlgorithm};
use openpgp::Fingerprint;
use sequoia_openpgp as openpgp;

const MLKEM768_X25519: u8 = 35;
const FP_V4: usize = 20;
const PAD: usize = 12;
const X25519_CT: usize = 32;
const MLKEM768_CT: usize = 1088;
/// AES key wrap of a 32-octet session key.
const WRAPPED_AES256: usize = 40;

const KEM_START: usize = 3 + FP_V4 + PAD + 1;
const KEM_END: usize = KEM_START + X25519_CT + MLKEM768_CT;
const V6_BODY: usize = KEM_END + 1 + WRAPPED_AES256;

/// A message whose GnuPG entries were rewritten: `prefix` (the rewritten
/// session-key run) then `binary[container..]`, copied by the reader only.
pub(crate) struct Repaired<'a> {
    binary: Cow<'a, [u8]>,
    prefix: Vec<u8>,
    container: usize,
}

impl Repaired<'_> {
    pub(crate) fn reader(&self) -> impl Read + Send + Sync + '_ {
        std::io::Cursor::new(&self.prefix[..]).chain(&self.binary[self.container..])
    }
}

/// `None` when the message has no padded entry or anything is outside the
/// pattern; never an error, so the normal path reports its own.
pub(crate) fn repair(message: &[u8]) -> Option<Repaired<'_>> {
    // Binary or armor is decided once, by the lead octet (a packet tag has its
    // top bit set, armor text can't), and the gate and rewrite read the same
    // bytes: armor hidden inside a binary packet is never opened.
    let binary = if message.first().is_some_and(|b| b & 0x80 != 0) {
        Cow::Borrowed(message)
    } else {
        // Cheap pre-check, so ordinary armored messages aren't copied.
        if !has_padded_entry(message, Dearmor::default()) {
            return None;
        }
        // The FIRST block of any kind, as Sequoia's own parse reads it.
        let mut reader = armor::Reader::from_bytes(message, armor::ReaderMode::Tolerant(None));
        let mut out = Vec::new();
        reader.read_to_end(&mut out).ok()?;
        if reader.kind() != Some(armor::Kind::Message) {
            return None;
        }
        Cow::Owned(out)
    };
    if !has_padded_entry(&binary, Dearmor::Disabled) {
        return None;
    }
    let (prefix, container) = rewrite(&binary)?;
    Some(Repaired { binary, prefix, container })
}

/// A top-level v6 PKESK to a v4 fingerprint whose algorithm reads as 0.
pub(crate) fn has_padded_entry(message: &[u8], dearmor: Dearmor) -> bool {
    let Ok(builder) = PacketParserBuilder::from_bytes(message) else { return false };
    let Ok(mut ppr) = builder.dearmor(dearmor).build() else { return false };
    while let PacketParserResult::Some(pp) = ppr {
        match &pp.packet {
            openpgp::Packet::PKESK(PKESK::V6(p))
                if p.pk_algo() == PublicKeyAlgorithm::Unknown(0)
                    && matches!(p.recipient(), Some(Fingerprint::V4(_))) =>
            {
                return true;
            }
            p if matches!(p.tag(), Tag::PKESK | Tag::SKESK | Tag::Marker) => {}
            _ => return false,
        }
        match pp.next() {
            Ok((_, next)) => ppr = next,
            Err(_) => return false,
        }
    }
    false
}

struct Header {
    tag: u8,
    len: usize,
    /// `None`: partial or indeterminate body length.
    body: Option<usize>,
}

fn header(buf: &[u8]) -> Option<Header> {
    let ctb = *buf.first()?;
    if ctb & 0x80 == 0 {
        return None;
    }
    if ctb & 0x40 != 0 {
        let tag = ctb & 0x3f;
        let l0 = *buf.get(1)? as usize;
        return Some(match l0 {
            0..=191 => Header { tag, len: 2, body: Some(l0) },
            192..=223 => Header { tag, len: 3, body: Some(((l0 - 192) << 8) + *buf.get(2)? as usize + 192) },
            255 => {
                let n: [u8; 4] = buf.get(2..6)?.try_into().ok()?;
                Header { tag, len: 6, body: Some(u32::from_be_bytes(n) as usize) }
            }
            _ => Header { tag, len: 2, body: None },
        });
    }
    let tag = (ctb >> 2) & 0x0f;
    Some(match ctb & 3 {
        0 => Header { tag, len: 2, body: Some(*buf.get(1)? as usize) },
        1 => Header { tag, len: 3, body: Some(u16::from_be_bytes(buf.get(1..3)?.try_into().ok()?) as usize) },
        2 => Header { tag, len: 5, body: Some(u32::from_be_bytes(buf.get(1..5)?.try_into().ok()?) as usize) },
        _ => Header { tag, len: 1, body: None },
    })
}

/// The rewritten session-key run and the offset of the container after it,
/// which must be a v1 SEIPD and is left untouched.
fn rewrite(bin: &[u8]) -> Option<(Vec<u8>, usize)> {
    let mut out = Vec::new();
    let mut repaired = false;
    let mut rest = bin;
    loop {
        let h = header(rest)?;
        if h.tag == u8::from(Tag::SEIP) {
            return (repaired && rest.get(h.len) == Some(&1)).then(|| (out, bin.len() - rest.len()));
        }
        if !matches!(Tag::from(h.tag), Tag::PKESK | Tag::SKESK | Tag::Marker) {
            return None;
        }
        let end = h.len.checked_add(h.body?)?;
        let body = rest.get(h.len..end)?;
        match (Tag::from(h.tag), as_v3(body)) {
            (Tag::PKESK, Some(v3)) => {
                out.push(0xc0 | u8::from(Tag::PKESK));
                let n = v3.len() - 192;
                out.extend_from_slice(&[(n >> 8) as u8 + 192, n as u8]);
                out.extend_from_slice(&v3);
                repaired = true;
            }
            _ => out.extend_from_slice(&rest[..end]),
        }
        rest = &rest[end..];
    }
}

/// GnuPG's padded v6 body -> the v3 body it stands for, or `None`.
fn as_v3(body: &[u8]) -> Option<Vec<u8>> {
    let padded = body.len() == V6_BODY
        && body[..3] == [6, 1 + FP_V4 as u8, 4]
        && body[3 + FP_V4..3 + FP_V4 + PAD].iter().all(|&b| b == 0)
        && body[KEM_START - 1] == MLKEM768_X25519
        && body[KEM_END] as usize == WRAPPED_AES256;
    if !padded {
        return None;
    }
    let key_id = &body[3 + FP_V4 - 8..3 + FP_V4];
    let mut v3 = Vec::with_capacity(V6_BODY - PAD - 2);
    v3.push(3);
    v3.extend_from_slice(key_id);
    v3.push(MLKEM768_X25519);
    v3.extend_from_slice(&body[KEM_START..KEM_END]);
    v3.push(1 + WRAPPED_AES256 as u8);
    v3.push(SymmetricAlgorithm::AES256.into());
    v3.extend_from_slice(&body[KEM_END + 1..]);
    Some(v3)
}
