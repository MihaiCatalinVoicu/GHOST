//! Draft ADR-74 detached proof. The channel commit and transport do not use this codec yet.

use sha2::{Digest, Sha256};

use crate::canonical::CanonicalKeyPackage;
use crate::codec::Reader;
use crate::derive::committers_digest;
use crate::ext::{AdmitEvidence, ChannelContext};
use crate::group::{ChannelHandle, MlsContext};
use crate::invite::verify_ed25519;
use crate::join::{InviteCandidate, JoinAuth, RequestType};
use crate::result::{Code, MlsError, MlsResult};

const VERSION: u8 = 1;
const ACCEPT: u8 = 1;
const ACCEPT_DOMAIN: &[u8] = b"ghost/v1/ch/sponsor-admission-accept";
const REQUEST_DOMAIN: &[u8] = b"ghost/v1/ch/sponsor-admission-request";
const UNSIGNED_BYTES: usize = 263;
pub const PROOF_BYTES: usize = UNSIGNED_BYTES + 64;

/// Only invitation-backed requests require a sponsor's explicit approval.
#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SponsoredRequest {
    Join = 1,
    Restore = 3,
}

/// The caller constructs these values from pre-commit state and the verified canonical request.
#[derive(Clone, PartialEq, Eq)]
pub struct AdmissionBinding {
    pub channel_id: [u8; 32],
    pub generation: u32,
    pub invite_id: [u8; 16],
    pub invite_pk: [u8; 32],
    pub sponsor: [u8; 32],
    pub joiner: [u8; 32],
    pub kp_ref: [u8; 32],
    pub request_hash: [u8; 32],
    pub request_type: SponsoredRequest,
    pub committers_digest: [u8; 32],
}

/// Hashes the exact wire bytes after canonical JoinRequest and KeyPackage verification.
pub fn request_hash(canonical_request: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(REQUEST_DOMAIN);
    hasher.update(canonical_request);
    hasher.finalize().into()
}

/// Bytes the sponsor's channel pseudonym key signs, including the draft domain separator.
fn signing_message(decision_id: &[u8; 16], binding: &AdmissionBinding) -> MlsResult<Vec<u8>> {
    if *decision_id == [0; 16] {
        return Err(MlsError::new(Code::NonCanonical));
    }
    let mut message = Vec::with_capacity(ACCEPT_DOMAIN.len() + UNSIGNED_BYTES);
    message.extend_from_slice(ACCEPT_DOMAIN);
    message.push(VERSION);
    message.extend_from_slice(decision_id);
    message.push(ACCEPT);
    message.extend_from_slice(&binding.channel_id);
    message.extend_from_slice(&binding.generation.to_be_bytes());
    message.extend_from_slice(&binding.invite_id);
    message.extend_from_slice(&binding.invite_pk);
    message.extend_from_slice(&binding.sponsor);
    message.extend_from_slice(&binding.joiner);
    message.extend_from_slice(&binding.kp_ref);
    message.extend_from_slice(&binding.request_hash);
    message.push(binding.request_type as u8);
    message.extend_from_slice(&binding.committers_digest);
    Ok(message)
}

/// Build and sign one complete detached proof using the channel-local pseudonym key.
/// The caller checks user consent and sponsor eligibility before calling this draft primitive.
pub fn sign(
    channel: &ChannelHandle,
    decision_id: &[u8; 16],
    binding: &AdmissionBinding,
) -> MlsResult<[u8; PROOF_BYTES]> {
    if channel.channel_id() != &binding.channel_id || channel.pseudonym() != binding.sponsor {
        return Err(MlsError::new(Code::InvalidEvidence));
    }
    let message = signing_message(decision_id, binding)?;
    let mut proof = [0; PROOF_BYTES];
    proof[..UNSIGNED_BYTES].copy_from_slice(&message[ACCEPT_DOMAIN.len()..]);
    proof[UNSIGNED_BYTES..].copy_from_slice(&channel.sign_raw(&message));
    Ok(proof)
}

/// Verify an exact proof and return its decision ID for replay accounting.
/// Eligibility, expiry, consent UX, and branch-local consumption belong to the caller.
pub fn verify(proof: &[u8], expected: &AdmissionBinding) -> MlsResult<[u8; 16]> {
    let malformed = MlsError::new(Code::NonCanonical);
    if proof.len() != PROOF_BYTES {
        return Err(malformed);
    }
    let mut header = Reader::new(proof);
    if header.u8() != Some(VERSION) {
        return Err(malformed);
    }
    let decision_id = header.fixed().ok_or(malformed)?;
    if header.u8() != Some(ACCEPT) {
        return Err(malformed);
    }
    let message = signing_message(&decision_id, expected)?;
    let (body, signature) = proof.split_at(UNSIGNED_BYTES);
    if body != &message[ACCEPT_DOMAIN.len()..] {
        return Err(MlsError::new(Code::InvalidEvidence));
    }
    if !verify_ed25519(
        &expected.sponsor,
        &message,
        signature.try_into().map_err(|_| malformed)?,
    ) {
        return Err(MlsError::new(Code::BadSignature));
    }
    Ok(decision_id)
}

/// Authenticated inputs from the commit's pre-state and the Add being applied.
/// The ordinary MLS check still verifies sponsor eligibility, expiry, and roster changes.
pub struct CommittedAdmission<'a> {
    pub context: &'a ChannelContext,
    pub current_generation: u32,
    pub invite_evidence: &'a AdmitEvidence,
    pub added_key_package: &'a CanonicalKeyPackage,
    pub request_type: SponsoredRequest,
}

/// Verify a detached attachment and its exact, invitation-signed request against an Add.
/// Receivers supply the current generation from their active namespace, never from the proof.
pub fn verify_attachment(
    crypto: &MlsContext,
    admission: &CommittedAdmission<'_>,
    canonical_request: &[u8],
    proof: &[u8],
) -> MlsResult<[u8; 16]> {
    let evidence = admission.invite_evidence;
    let channel_id = admission.context.channel_id;
    let invalid = MlsError::new(Code::InvalidEvidence);
    let candidate = InviteCandidate {
        invite_id: evidence.invite_id,
        invite_pk: evidence.invite_pk,
    };
    let request = crypto.join_verify(
        &channel_id,
        canonical_request,
        &[candidate],
        None,
        admission.current_generation,
    )?;
    let expected_request_type = match admission.request_type {
        SponsoredRequest::Join => RequestType::Join,
        SponsoredRequest::Restore => RequestType::Restore,
    };
    if request.request_type != expected_request_type
        || request.key_package.bytes != admission.added_key_package.bytes
        || request.key_package.kp_ref != evidence.kp_ref
        || request.auth
            != (JoinAuth::Invite {
                invite_id: evidence.invite_id,
                invite_sig: evidence.invite_sig,
            })
    {
        return Err(invalid);
    }
    let binding = AdmissionBinding {
        channel_id,
        generation: admission.current_generation,
        invite_id: evidence.invite_id,
        invite_pk: evidence.invite_pk,
        sponsor: evidence.sponsor,
        joiner: request.key_package.pseudonym,
        kp_ref: request.key_package.kp_ref.try_into().map_err(|_| invalid)?,
        request_hash: request_hash(canonical_request),
        request_type: admission.request_type,
        committers_digest: committers_digest(&channel_id, &admission.context.committers)
            .ok_or(invalid)?,
    };
    verify(proof, &binding)
}
