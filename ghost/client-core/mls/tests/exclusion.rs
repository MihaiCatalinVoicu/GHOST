use ed25519_dalek::{Signer, SigningKey};
use ghost_client_mls::exclusion::{parse, ExclusionEntry, ExclusionError, EXCLUSION_LIST_DOMAIN};
use sha2::{Digest, Sha256};

fn wire(key: &SigningKey, channel: [u8; 32], entries: &[ExclusionEntry]) -> Vec<u8> {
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
    out.extend_from_slice(&9u64.to_be_bytes());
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
