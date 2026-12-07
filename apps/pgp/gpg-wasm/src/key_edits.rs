//! Whole-key edits on your own key, applied through the same sealed
//! open/edit/re-seal path as subkey edits (`subkeys.rs`): add, revoke or
//! promote a user ID (a name and email), and revoke the key itself.

use std::time::SystemTime;

use openpgp::cert::amalgamation::ValidAmalgamation;
use openpgp::cert::{CertRevocationBuilder, UserIDRevocationBuilder};
use openpgp::crypto::KeyPair;
use openpgp::packet::signature::subpacket::SubpacketTag;
use openpgp::packet::signature::SignatureBuilder;
use openpgp::packet::UserID;
use openpgp::types::{HashAlgorithm, ReasonForRevocation, RevocationStatus};
use openpgp::Cert;
use sequoia_openpgp as openpgp;

use crate::protect::format_userid;
use crate::sanitize::{mixes_scripts, sanitize_untrusted};
use crate::{policy, StrErr};

/// Longest user ID accepted, in bytes: past any real name and address, and
/// under the 300 characters `bound_user_ids` shows, so what is shown can be
/// sent back to name it exactly.
const MAX_USERID_BYTES: usize = 256;

/// Text the display would change: control and invisible characters
/// (bidi overrides, zero-width) are stripped before a user ID is shown, so
/// one holding them couldn't be named back, and other apps would show it
/// differently.
fn hidden_characters(s: &str) -> bool {
    sanitize_untrusted(s, usize::MAX) != s
}

/// The user ID text a name, email and comment make, refusing what would
/// read back as something else (an address in the name, a comment that
/// closes early, a lookalike-script word) or isn't text a person would
/// type.
pub(crate) fn new_userid_text(name: &str, email: Option<&str>, comment: Option<&str>) -> Result<String, String> {
    let name = name.trim();
    let email = email.map(str::trim).filter(|e| !e.is_empty());
    let comment = comment.map(str::trim).filter(|c| !c.is_empty());
    if name.is_empty() {
        return Err("A name is required".to_string());
    }
    let parts = || [Some(name), email, comment].into_iter().flatten();
    if parts().any(hidden_characters) {
        return Err("Names and addresses can't contain invisible or control characters".to_string());
    }
    if name.contains(['<', '>', '(', ')', '@']) || comment.is_some_and(|c| c.contains(['<', '>', '(', ')'])) {
        return Err("Names and comments can't contain < > ( ), and an address goes in the email field".to_string());
    }
    if parts().any(mixes_scripts) {
        return Err("A word mixes lookalike letters from different alphabets".to_string());
    }
    if let Some(e) = email {
        let plain = !e.contains(|c: char| c.is_whitespace() || "<>()\",;:[]\\".contains(c));
        let shaped = e.split_once('@').is_some_and(|(local, domain)| {
            !local.is_empty()
                && !domain.contains('@')
                && domain.contains('.')
                && !domain.starts_with('.')
                && !domain.ends_with('.')
        });
        if !plain || !shaped {
            return Err("That doesn't look like an email address".to_string());
        }
    }
    let text = format_userid(name, email, comment);
    if text.len() > MAX_USERID_BYTES {
        return Err("That name and address are too long".to_string());
    }
    Ok(text)
}

/// The live (not revoked) user ID with exactly this text.
fn live_userid(cert: &Cert, text: &str, now: SystemTime) -> Result<UserID, String> {
    let vc = cert.with_policy(policy(), now).str_err()?;
    vc.userids()
        .find(|ua| ua.userid().value() == text.as_bytes())
        .filter(|ua| !matches!(ua.revocation_status(), RevocationStatus::Revoked(_)))
        .map(|ua| ua.userid().clone())
        .ok_or_else(|| "No such name and address on this key".to_string())
}

/// A self-signature template: the primary user ID's own binding, so the
/// new one carries the same preferences, flags and validity. Sequoia drops
/// the old creation time and issuer and re-salts it when signing.
fn binding_template(cert: &Cert, now: SystemTime, primary: bool) -> Result<SignatureBuilder, String> {
    let vc = cert.with_policy(policy(), now).str_err()?;
    let template = vc
        .primary_userid()
        .map_err(|_| "This key has no valid name and address to copy settings from".to_string())?
        .binding_signature()
        .clone();
    let builder = SignatureBuilder::from(template)
        .set_hash_algo(HashAlgorithm::SHA512)
        .set_signature_creation_time(now)
        .str_err()?
        .modify_hashed_area(|mut area| {
            // Keep the preferences, flags and key validity. Drop what's
            // about this one signature or would change what it means for
            // a key imported with odd ones: a revoker, non-exportability,
            // trust and embedded signatures, its own expiry, notations.
            for tag in [
                SubpacketTag::PrimaryUserID,
                SubpacketTag::RevocationKey,
                SubpacketTag::ExportableCertification,
                SubpacketTag::Revocable,
                SubpacketTag::TrustSignature,
                SubpacketTag::RegularExpression,
                SubpacketTag::EmbeddedSignature,
                SubpacketTag::SignatureExpirationTime,
                SubpacketTag::NotationData,
            ] {
                area.remove_all(tag);
            }
            Ok(area)
        })
        .str_err()?
        .modify_unhashed_area(|mut area| {
            area.clear();
            Ok(area)
        })
        .str_err()?;
    if primary {
        builder.set_primary_userid(true).str_err()
    } else {
        Ok(builder)
    }
}

/// Sequoia signs in whole seconds: a second self-signature on the same
/// user ID in the same second would tie with the first.
fn refuse_same_second(cert: &Cert, uid: &UserID, now: SystemTime) -> Result<(), String> {
    let vc = cert.with_policy(policy(), now).str_err()?;
    let latest = vc
        .userids()
        .filter(|ua| ua.userid() == uid)
        .filter_map(|ua| ua.binding_signature().signature_creation_time())
        .max();
    if latest.is_some_and(|t| t >= now) {
        return Err("This key was just changed. Wait a moment and try again".to_string());
    }
    Ok(())
}

/// A new main user ID must be strictly newer than the current main one's
/// binding: Sequoia breaks a same-second tie by byte order, so the change
/// could silently not take.
fn refuse_tie_with_primary(cert: &Cert, now: SystemTime) -> Result<(), String> {
    let vc = cert.with_policy(policy(), now).str_err()?;
    match vc.primary_userid() {
        Ok(current) => refuse_same_second(cert, current.userid(), now),
        Err(_) => Ok(()),
    }
}

pub(crate) fn add_userid(
    cert: Cert,
    signer: &mut KeyPair,
    text: String,
    primary: bool,
    now: SystemTime,
) -> Result<Cert, String> {
    // Revoked ones count too: a new binding wouldn't undo the revocation.
    if cert.userids().any(|ua| ua.userid().value() == text.as_bytes()) {
        return Err("This name and address is already on the key".to_string());
    }
    if primary {
        refuse_tie_with_primary(&cert, now)?;
    }
    let uid = UserID::from(text);
    let builder = binding_template(&cert, now, primary)?;
    let sig = uid.bind(signer, &cert, builder).str_err()?;
    Ok(cert.insert_packets([openpgp::Packet::from(uid), sig.into()]).str_err()?.0)
}

/// Promote a user ID. The newest self-signature carrying the primary flag
/// wins (RFC 9580 §5.2.3.27, Sequoia's `primary_userid`), so the others
/// need no re-signing.
pub(crate) fn set_primary_userid(cert: Cert, signer: &mut KeyPair, text: &str, now: SystemTime) -> Result<Cert, String> {
    let uid = live_userid(&cert, text, now)?;
    refuse_same_second(&cert, &uid, now)?;
    refuse_tie_with_primary(&cert, now)?;
    let builder = binding_template(&cert, now, true)?;
    let sig = uid.bind(signer, &cert, builder).str_err()?;
    Ok(cert.insert_packets(sig).str_err()?.0)
}

pub(crate) fn revoke_userid(cert: Cert, signer: &mut KeyPair, text: &str, now: SystemTime) -> Result<Cert, String> {
    let uid = live_userid(&cert, text, now)?;
    let vc = cert.with_policy(policy(), now).str_err()?;
    let live = vc
        .userids()
        .filter(|ua| !matches!(ua.revocation_status(), RevocationStatus::Revoked(_)))
        .count();
    if live <= 1 {
        return Err("A key needs at least one name and address. Add another first".to_string());
    }
    let sig = UserIDRevocationBuilder::new()
        .set_reason_for_revocation(ReasonForRevocation::UIDRetired, b"")
        .str_err()?
        .set_signature_creation_time(now)
        .str_err()?
        .build(signer, &cert, &uid, HashAlgorithm::SHA512)
        .str_err()?;
    Ok(cert.insert_packets(sig).str_err()?.0)
}

pub(crate) fn revoke_key(
    cert: Cert,
    signer: &mut KeyPair,
    reason: ReasonForRevocation,
    now: SystemTime,
) -> Result<Cert, String> {
    if matches!(cert.revocation_status(policy(), now), RevocationStatus::Revoked(_)) {
        return Err("This key is already revoked".to_string());
    }
    let sig = CertRevocationBuilder::new()
        .set_reason_for_revocation(reason, b"")
        .str_err()?
        .set_signature_creation_time(now)
        .str_err()?
        .build(signer, &cert, HashAlgorithm::SHA512)
        .str_err()?;
    Ok(cert.insert_packets(sig).str_err()?.0)
}
