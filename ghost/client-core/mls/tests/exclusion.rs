use ed25519_dalek::{Signer, SigningKey};
use ghost_client_mls::exclusion::{
    decide_import, parse, ExclusionEntry, ExclusionError, ImportDecision, EXCLUSION_LIST_DOMAIN,
};
use sha2::{Digest, Sha256};

fn wire(key: &SigningKey, channel: [u8; 32], entries: &[ExclusionEntry]) -> Vec<u8> {
    wire_version(key, channel, 9, entries)
}

fn wire_version(
    key: &SigningKey,
    channel: [u8; 32],
    list_version: u64,
    entries: &[ExclusionEntry],
) -> Vec<u8> {
    let mut raw = Vec::new();
    for entry in entries {
        match entry {
            ExclusionEntry::Author(author) => {
                raw.push(1);
                raw.extend_from_slice(author);
            }
            ExclusionEntry::Post { author, operation } => {
                raw.push(2);
                raw.extend_from_slice(author);
                raw.extend_from_slice(operation);
            }
        }
    }
    let mut out = Vec::new();
    out.push(1);
    out.extend_from_slice(&key.verifying_key().to_bytes());
    out.extend_from_slice(&[7; 16]);
    out.extend_from_slice(&channel);
    out.extend_from_slice(&list_version.to_be_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_be_bytes());
    out.extend_from_slice(&Sha256::digest(&raw));
    out.extend_from_slice(&raw);
    let mut signed = EXCLUSION_LIST_DOMAIN.to_vec();
    signed.extend_from_slice(&out);
    out.extend_from_slice(&key.sign(&signed).to_bytes());
    out
}

#[test]
fn valid_snapshot_exposes_read_only_data_and_pins() {
    let key = SigningKey::from_bytes(&[3; 32]);
    let channel = [4; 32];
    let entries = [
        ExclusionEntry::Author([1; 32]),
        ExclusionEntry::Post {
            author: [1; 32],
            operation: [2; 16],
        },
    ];
    let bytes = wire(&key, channel, &entries);
    let snapshot = parse(&bytes, &channel, Some(&key.verifying_key().to_bytes())).unwrap();
    assert_eq!(snapshot.list_version(), 9);
    assert_eq!(snapshot.entries(), &entries);
    assert_eq!(
        parse(&bytes, &channel, Some(&[8; 32])),
        Err(ExclusionError::WrongPublisher)
    );
}

#[test]
fn tampering_and_wrong_bindings_are_rejected() {
    let key = SigningKey::from_bytes(&[5; 32]);
    let channel = [6; 32];
    let mut bytes = wire(&key, channel, &[ExclusionEntry::Author([9; 32])]);
    bytes[81] ^= 1;
    assert_eq!(
        parse(&bytes, &channel, None),
        Err(ExclusionError::BadSignature)
    );
    let bytes = wire(&key, channel, &[ExclusionEntry::Author([9; 32])]);
    assert_eq!(
        parse(&bytes, &[7; 32], None),
        Err(ExclusionError::WrongChannel)
    );
}

#[test]
fn canonicality_zeroes_and_bounds_are_rejected() {
    let key = SigningKey::from_bytes(&[8; 32]);
    let channel = [9; 32];
    assert_eq!(
        parse(
            &wire(
                &key,
                channel,
                &[
                    ExclusionEntry::Author([1; 32]),
                    ExclusionEntry::Author([1; 32])
                ]
            ),
            &channel,
            None
        ),
        Err(ExclusionError::NonCanonical)
    );
    assert_eq!(
        parse(
            &wire(&key, channel, &[ExclusionEntry::Author([0; 32])]),
            &channel,
            None
        ),
        Err(ExclusionError::ZeroIdentity)
    );
    assert_eq!(
        parse(
            &wire(
                &key,
                channel,
                &[ExclusionEntry::Post {
                    author: [1; 32],
                    operation: [0; 16]
                }]
            ),
            &channel,
            None
        ),
        Err(ExclusionError::ZeroOperation)
    );
    let mut huge = vec![0u8; (1 << 20) + 1];
    huge[0] = 1;
    assert_eq!(parse(&huge, &channel, None), Err(ExclusionError::TooLarge));
}

#[test]
fn zero_list_id_and_channel_unknown_digest_and_trailing_are_rejected() {
    let key = SigningKey::from_bytes(&[10; 32]);
    let channel = [11; 32];
    let mut list_id_zero = wire(&key, channel, &[ExclusionEntry::Author([1; 32])]);
    list_id_zero[33..49].fill(0);
    assert_eq!(
        parse(&list_id_zero, &channel, None),
        Err(ExclusionError::ZeroListId)
    );
    let mut channel_zero = wire(&key, channel, &[ExclusionEntry::Author([1; 32])]);
    channel_zero[49..81].fill(0);
    assert_eq!(
        parse(&channel_zero, &channel, None),
        Err(ExclusionError::ZeroChannel)
    );
    let mut unknown = wire(&key, channel, &[ExclusionEntry::Author([1; 32])]);
    unknown[123] = 3;
    assert_eq!(
        parse(&unknown, &channel, None),
        Err(ExclusionError::UnknownKind)
    );
    let mut digest = wire(&key, channel, &[ExclusionEntry::Author([1; 32])]);
    digest[91] ^= 1;
    assert_eq!(
        parse(&digest, &channel, None),
        Err(ExclusionError::DigestMismatch)
    );
    let mut trailing = wire(&key, channel, &[ExclusionEntry::Author([1; 32])]);
    trailing.push(0);
    assert_eq!(
        parse(&trailing, &channel, None),
        Err(ExclusionError::TrailingBytes)
    );
    assert_eq!(
        parse(
            &wire(&key, channel, &[ExclusionEntry::Author([1; 32])]),
            &channel,
            Some(&[12; 32])
        ),
        Err(ExclusionError::WrongPublisher)
    );
}

#[test]
fn count_and_version_boundaries_and_import_verdicts_are_deterministic() {
    let key = SigningKey::from_bytes(&[13; 32]);
    let channel = [14; 32];
    let entries: Vec<_> = (1u32..=4096)
        .map(|n| {
            let mut author = [0; 32];
            author[28..].copy_from_slice(&n.to_be_bytes());
            ExclusionEntry::Author(author)
        })
        .collect();
    let first = parse(&wire(&key, channel, &entries), &channel, None).unwrap();
    let identity = first.identity();
    assert_eq!(first.entries().len(), 4096);
    assert_eq!(
        decide_import(&first, &identity, None),
        Ok(ImportDecision::First)
    );

    let mut too_many = entries.clone();
    let mut author = [0; 32];
    author[28..].copy_from_slice(&4097u32.to_be_bytes());
    too_many.push(ExclusionEntry::Author(author));
    assert_eq!(
        parse(&wire(&key, channel, &too_many), &channel, None),
        Err(ExclusionError::CountTooLarge)
    );

    let high = parse(
        &wire_version(&key, channel, 1u64 << 63, &[]),
        &channel,
        None,
    )
    .unwrap();
    assert_eq!(
        decide_import(&high, &identity, Some((1u64 << 63, *high.package_hash()))),
        Ok(ImportDecision::Replay)
    );
    assert_eq!(
        decide_import(&high, &identity, Some((1u64 << 63, [99; 32]))),
        Ok(ImportDecision::Equivocation)
    );
    assert_eq!(
        decide_import(&high, &identity, Some((u64::MAX, [99; 32]))),
        Ok(ImportDecision::Rollback)
    );
    let max = parse(&wire_version(&key, channel, u64::MAX, &[]), &channel, None).unwrap();
    assert_eq!(
        decide_import(&max, &identity, Some((1u64 << 63, *high.package_hash()))),
        Ok(ImportDecision::Update)
    );
    let mut other_identity = first.identity();
    other_identity.list_id[0] ^= 1;
    assert_eq!(
        decide_import(&max, &other_identity, None),
        Err(ExclusionError::IdentityMismatch)
    );
}
