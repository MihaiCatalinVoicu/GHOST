//! Canonical, signed local opt-in exclusion-list snapshots (ADR-75, package B).
//!
//! This module only validates a snapshot.  It does not decide whether a user has
//! opted in, persist the snapshot, or activate filtering in a message path.

use sha2::{Digest, Sha256};

use crate::invite::verify_ed25519;

pub const EXCLUSION_LIST_VERSION: u8 = 1;
pub const EXCLUSION_LIST_DOMAIN: &[u8] = b"ghost/v1/ch/exclusion-list";
pub const MAX_EXCLUSION_LIST_BYTES: usize = 1 << 20;
pub const MAX_EXCLUSION_ENTRIES: usize = 4096;

const PUBLISHER_LEN: usize = 32;
const LIST_ID_LEN: usize = 16;
const CHANNEL_LEN: usize = 32;
const DIGEST_LEN: usize = 32;
const SIGNATURE_LEN: usize = 64;
const HEADER_LEN: usize = 1 + PUBLISHER_LEN + LIST_ID_LEN + CHANNEL_LEN + 8 + 2 + DIGEST_LEN;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExclusionEntry {
    Author([u8; 32]),
    Post {
        author: [u8; 32],
        operation: [u8; 16],
    },
}

impl ExclusionEntry {
    fn encoded_len(self) -> usize {
        match self {
            Self::Author(_) => 1 + 32,
            Self::Post { .. } => 1 + 32 + 16,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExclusionError {
    TooLarge,
    Truncated,
    TrailingBytes,
    UnknownVersion,
    ListVersionZero,
    CountTooLarge,
    WrongChannel,
    WrongPublisher,
    ZeroIdentity,
    ZeroOperation,
    UnknownKind,
    NonCanonical,
    DigestMismatch,
    BadSignature,
}

#[derive(Debug, Eq, PartialEq)]
pub struct ExclusionSnapshot {
    publisher: [u8; 32],
    list_id: [u8; 16],
    channel: [u8; 32],
    list_version: u64,
    entries: Vec<ExclusionEntry>,
}

impl ExclusionSnapshot {
    pub fn publisher(&self) -> &[u8; 32] {
        &self.publisher
    }

    pub fn list_id(&self) -> &[u8; 16] {
        &self.list_id
    }

    pub fn channel(&self) -> &[u8; 32] {
        &self.channel
    }

    pub fn list_version(&self) -> u64 {
        self.list_version
    }

    pub fn entries(&self) -> &[ExclusionEntry] {
        &self.entries
    }
}

/// Parse and strictly verify one complete exclusion-list snapshot.
///
/// `expected_channel` is a caller-supplied channel binding.  `pinned_publisher`
/// is an optional already-established publisher pin; this function never turns
/// a value from the snapshot into a new trust decision.
pub fn parse(
    input: &[u8],
    expected_channel: &[u8; 32],
    pinned_publisher: Option<&[u8; 32]>,
) -> Result<ExclusionSnapshot, ExclusionError> {
    if input.len() > MAX_EXCLUSION_LIST_BYTES {
        return Err(ExclusionError::TooLarge);
    }
    if input.len() < HEADER_LEN + SIGNATURE_LEN {
        return Err(ExclusionError::Truncated);
    }

    let version = input[0];
    if version != EXCLUSION_LIST_VERSION {
        return Err(ExclusionError::UnknownVersion);
    }

    let mut publisher = [0; 32];
    publisher.copy_from_slice(&input[1..33]);
    if publisher == [0; 32] {
        return Err(ExclusionError::ZeroIdentity);
    }
    if let Some(pinned) = pinned_publisher {
        if &publisher != pinned {
            return Err(ExclusionError::WrongPublisher);
        }
    }

    let mut list_id = [0; 16];
    list_id.copy_from_slice(&input[33..49]);
    let mut channel = [0; 32];
    channel.copy_from_slice(&input[49..81]);
    if &channel != expected_channel {
        return Err(ExclusionError::WrongChannel);
    }

    let list_version = u64::from_be_bytes(input[81..89].try_into().unwrap());
    if list_version == 0 {
        return Err(ExclusionError::ListVersionZero);
    }
    let count = u16::from_be_bytes(input[89..91].try_into().unwrap()) as usize;
    if count > MAX_EXCLUSION_ENTRIES {
        return Err(ExclusionError::CountTooLarge);
    }
    let expected_digest = &input[91..123];

    let mut entries = Vec::with_capacity(count);
    let mut raw_entries = Vec::new();
    let mut cursor = HEADER_LEN;
    let mut previous = [0u8; 49];
    let mut previous_len = 0;
    for index in 0..count {
        if cursor >= input.len().saturating_sub(SIGNATURE_LEN) {
            return Err(ExclusionError::Truncated);
        }
        let kind = input[cursor];
        let entry_len = match kind {
            1 => 33,
            2 => 49,
            _ => return Err(ExclusionError::UnknownKind),
        };
        let end = cursor
            .checked_add(entry_len)
            .ok_or(ExclusionError::TooLarge)?;
        if end > input.len().saturating_sub(SIGNATURE_LEN) {
            return Err(ExclusionError::Truncated);
        }
        let mut encoded = [0u8; 49];
        encoded[..entry_len].copy_from_slice(&input[cursor..end]);
        if index != 0 && encoded[..entry_len] <= previous[..previous_len] {
            return Err(ExclusionError::NonCanonical);
        }
        previous = encoded;
        previous_len = entry_len;

        let mut author = [0; 32];
        author.copy_from_slice(&input[cursor + 1..cursor + 33]);
        if author == [0; 32] {
            return Err(ExclusionError::ZeroIdentity);
        }
        let entry = if kind == 1 {
            ExclusionEntry::Author(author)
        } else {
            let mut operation = [0; 16];
            operation.copy_from_slice(&input[cursor + 33..cursor + 49]);
            if operation == [0; 16] {
                return Err(ExclusionError::ZeroOperation);
            }
            ExclusionEntry::Post { author, operation }
        };
        debug_assert_eq!(entry.encoded_len(), entry_len);
        entries.push(entry);
        raw_entries.extend_from_slice(&input[cursor..end]);
        cursor = end;
    }
    if input.len() != cursor + SIGNATURE_LEN {
        return Err(ExclusionError::TrailingBytes);
    }

    let digest = Sha256::digest(&raw_entries);
    if digest.as_slice() != expected_digest {
        return Err(ExclusionError::DigestMismatch);
    }
    let mut signed = Vec::with_capacity(EXCLUSION_LIST_DOMAIN.len() + cursor);
    signed.extend_from_slice(EXCLUSION_LIST_DOMAIN);
    signed.extend_from_slice(&input[..cursor]);
    let mut signature = [0; 64];
    signature.copy_from_slice(&input[cursor..]);
    if !verify_ed25519(&publisher, &signed, &signature) {
        return Err(ExclusionError::BadSignature);
    }

    Ok(ExclusionSnapshot {
        publisher,
        list_id,
        channel,
        list_version,
        entries,
    })
}
