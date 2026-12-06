use ghost_client_mls::derive::{committers_digest, PseudonymSeed, StateKey};
use ghost_client_mls::ext::AdmitEvidence;
use ghost_client_mls::join::{InviteCandidate, JoinAuth, RequestType};
use ghost_client_mls::sponsor_accept::{
    request_hash, sign, verify, verify_attachment, AdmissionBinding, CommittedAdmission,
    SponsoredRequest, PROOF_BYTES,
};
use ghost_client_mls::{ChannelHandle, Code, MlsContext, MlsError};

const DECISION: [u8; 16] = [9; 16];

fn sponsor(seed: u8) -> ChannelHandle {
    ChannelHandle::open([1; 32], &PseudonymSeed::from_bytes([seed; 32]))
}

fn binding(sponsor: &ChannelHandle, request_type: SponsoredRequest) -> AdmissionBinding {
    AdmissionBinding {
        channel_id: [1; 32],
        generation: 0x0102_0304,
        invite_id: [2; 16],
        invite_pk: [3; 32],
        sponsor: sponsor.pseudonym(),
        joiner: [4; 32],
        kp_ref: [5; 32],
        request_hash: request_hash(b"fixed synthetic request bytes"),
        request_type,
        committers_digest: [6; 32],
    }
}

#[test]
fn valid_join_and_restore_proofs_have_one_canonical_size() {
    let sponsor = sponsor(7);
    for (kind, tag) in [(SponsoredRequest::Join, 1), (SponsoredRequest::Restore, 3)] {
        let binding = binding(&sponsor, kind);
        let proof = sign(&sponsor, &DECISION, &binding).unwrap();
        assert_eq!(proof.len(), 327);
        assert_eq!(&proof[..2], &[1, DECISION[0]]);
        assert_eq!(&proof[50..54], &[1, 2, 3, 4]);
        assert_eq!(proof[230], tag);
        assert_eq!(verify(&proof, &binding), Ok(DECISION));
    }
}

#[test]
fn every_binding_value_is_required() {
    let other_sponsor = sponsor(8);
    let sponsor = sponsor(7);
    let expected = binding(&sponsor, SponsoredRequest::Join);
    let proof = sign(&sponsor, &DECISION, &expected).unwrap();
    assert_eq!(
        sign(&other_sponsor, &DECISION, &expected),
        Err(MlsError::new(Code::InvalidEvidence))
    );
    for wrong in [
        AdmissionBinding {
            channel_id: [8; 32],
            ..expected.clone()
        },
        AdmissionBinding {
            generation: 0,
            ..expected.clone()
        },
        AdmissionBinding {
            invite_id: [8; 16],
            ..expected.clone()
        },
        AdmissionBinding {
            invite_pk: [8; 32],
            ..expected.clone()
        },
        AdmissionBinding {
            sponsor: other_sponsor.pseudonym(),
            ..expected.clone()
        },
        AdmissionBinding {
            joiner: [8; 32],
            ..expected.clone()
        },
        AdmissionBinding {
            kp_ref: [8; 32],
            ..expected.clone()
        },
        AdmissionBinding {
            request_hash: request_hash(b"different request bytes"),
            ..expected.clone()
        },
        AdmissionBinding {
            request_type: SponsoredRequest::Restore,
            ..expected.clone()
        },
        AdmissionBinding {
            committers_digest: [8; 32],
            ..expected.clone()
        },
    ] {
        assert_eq!(
            verify(&proof, &wrong),
            Err(MlsError::new(Code::InvalidEvidence))
        );
    }
}

#[test]
fn no_truncation_trailing_bytes_or_unrecognized_decisions() {
    let sponsor = sponsor(7);
    let binding = binding(&sponsor, SponsoredRequest::Join);
    let mut proof = sign(&sponsor, &DECISION, &binding).unwrap().to_vec();
    let malformed = Err(MlsError::new(Code::NonCanonical));
    assert_eq!(verify(&proof[..proof.len() - 1], &binding), malformed);
    proof.push(0);
    assert_eq!(verify(&proof, &binding), malformed);
    proof.pop();
    proof[17] = 0;
    assert_eq!(verify(&proof, &binding), malformed);
    proof[17] = 1;
    proof[0] = 2;
    assert_eq!(verify(&proof, &binding), malformed);
    proof[0] = 1;
    proof[PROOF_BYTES - 1] ^= 1;
    assert_eq!(
        verify(&proof, &binding),
        Err(MlsError::new(Code::BadSignature))
    );
    assert_eq!(
        sign(&sponsor, &[0; 16], &binding),
        Err(MlsError::new(Code::NonCanonical))
    );
}

fn vector_field(text: &str, section: &str, name: &str) -> Vec<u8> {
    let heading = format!("[{section}]");
    let value = text
        .lines()
        .skip_while(|line| *line != heading)
        .skip(1)
        .take_while(|line| !line.starts_with('['))
        .filter_map(|line| line.split_once('='))
        .find(|(key, _)| key.trim() == name)
        .expect("committed vector field")
        .1;
    hex::decode(value.trim()).unwrap()
}

#[test]
fn independent_join_vector_matches_the_native_signer_and_verified_request() {
    let join = include_str!("../../../protocol/test-vectors/ch_join.txt");
    let expected = include_str!("../../../protocol/test-vectors/ch_sponsor_accept.txt");
    let channel_id = vector_field(join, "join_request", "channel_id")
        .try_into()
        .unwrap();
    let sponsor_seed = vector_field(join, "sponsor_sig", "sponsor_seed")
        .try_into()
        .unwrap();
    let channel = ChannelHandle::open(channel_id, &PseudonymSeed::from_bytes(sponsor_seed));
    let candidate = InviteCandidate {
        invite_id: vector_field(join, "join_request", "invite_id")
            .try_into()
            .unwrap(),
        invite_pk: vector_field(join, "sponsor_sig", "invite_pk")
            .try_into()
            .unwrap(),
    };
    let body = vector_field(join, "join_request", "body");
    let context = MlsContext::open(StateKey::from_bytes([7; 32])).unwrap();
    let verified = context
        .join_verify(&channel_id, &body, &[candidate], None, 0x0102_0304)
        .unwrap();
    assert_eq!(verified.request_type, RequestType::Join);
    assert!(
        matches!(verified.auth, JoinAuth::Invite { invite_id, .. } if invite_id == candidate.invite_id)
    );
    assert_eq!(
        request_hash(&body).as_slice(),
        vector_field(expected, "join", "request_hash")
    );
    let binding = AdmissionBinding {
        channel_id,
        generation: 0x0102_0304,
        invite_id: candidate.invite_id,
        invite_pk: candidate.invite_pk,
        sponsor: channel.pseudonym(),
        joiner: verified.key_package.pseudonym,
        kp_ref: verified.key_package.kp_ref.as_slice().try_into().unwrap(),
        request_hash: request_hash(&body),
        request_type: SponsoredRequest::Join,
        committers_digest: [6; 32],
    };
    let proof = vector_field(expected, "join", "proof");
    assert_eq!(
        sign(&channel, &DECISION, &binding).unwrap().as_slice(),
        proof
    );
    assert_eq!(verify(&proof, &binding), Ok(DECISION));

    let evidence = AdmitEvidence {
        kp_ref: binding.kp_ref.to_vec(),
        invite_id: binding.invite_id,
        invite_pk: binding.invite_pk,
        expiry_day: 20_732,
        sponsor: binding.sponsor,
        sponsor_sig: vector_field(join, "sponsor_sig", "sponsor_sig")
            .try_into()
            .unwrap(),
        invite_sig: vector_field(join, "join_request", "invite_sig")
            .try_into()
            .unwrap(),
    };
    let real_context = ghost_client_mls::ext::ChannelContext::decode(&vector_field(
        join,
        "channel_context",
        "initial",
    ))
    .expect("canonical channel context vector");
    let binding = AdmissionBinding {
        committers_digest: committers_digest(&channel_id, &real_context.committers).unwrap(),
        ..binding
    };
    let admitted_key_package = &verified.key_package;
    let mut admission = CommittedAdmission {
        context: &real_context,
        current_generation: binding.generation,
        invite_evidence: &evidence,
        added_key_package: admitted_key_package,
        request_type: SponsoredRequest::Join,
    };
    let proof = sign(&channel, &DECISION, &binding).unwrap();
    assert_eq!(
        verify_attachment(&context, &admission, &body, &proof),
        Ok(DECISION)
    );
    admission.current_generation += 1;
    assert_eq!(
        verify_attachment(&context, &admission, &body, &proof),
        Err(MlsError::new(Code::InvalidEvidence))
    );
}
