// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 ashroxy

//! Recovery capsules for a saved recipe: what goes in comes out, and older
//! capsules still open.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use zenv_core::capsule::{open_capsule, CredentialKind, SealedCapsule};
use zenv_core::error::ZenvError;
use zenv_core::kdf::SecretKey;
use zenv_core::password::PasswordPolicy;
use zenv_core::rpc::dispatch;
use ed25519_dalek::SigningKey;
use zenv_core::capsule::PolicyCapsule;
use zenv_core::recovery::{create_recovery_bundle, recover_capsule_from_shares, RecoveryBundle};

#[test]
fn a_capsule_from_before_the_profile_id_still_opens() {
    // The fields as they were. postcard writes them one after the other.
    #[derive(serde::Serialize)]
    struct Before {
        stable_id: [u8; 16],
        relying_party_id: String,
        account_hint: String,
        password_policy: PasswordPolicy,
        rotation_epoch: u32,
        preferred_credential: CredentialKind,
        passkey_credential_id: Option<Vec<u8>>,
        imported_secret: Option<Vec<u8>>,
        tombstone: bool,
    }
    let key = SecretKey::from_bytes([3u8; 32]);
    let stable_id = [7u8; 16];
    let plaintext = postcard::to_allocvec(&Before {
        stable_id,
        relying_party_id: "gitlab.com".into(),
        account_hint: "ashroxy".into(),
        password_policy: PasswordPolicy::default(),
        rotation_epoch: 4,
        preferred_credential: CredentialKind::DerivedPassword,
        passkey_credential_id: None,
        imported_secret: Some(vec![1, 2, 3]),
        tombstone: true,
    })
    .unwrap();
    let seal = |plaintext: &[u8]| {
        let nonce = [9u8; 24];
        let mut aad = b"zenv/v2/capsule:".to_vec();
        aad.extend_from_slice(&stable_id);
        let ciphertext = XChaCha20Poly1305::new(key.as_bytes().into())
            .encrypt(XNonce::from_slice(&nonce), Payload { msg: plaintext, aad: &aad })
            .unwrap();
        SealedCapsule { stable_id, nonce, ciphertext }
    };

    let capsule = open_capsule(&seal(&plaintext), &key).unwrap();
    assert_eq!(capsule.relying_party_id, "gitlab.com");
    assert_eq!(capsule.rotation_epoch, 4);
    assert_eq!(capsule.imported_secret.as_deref(), Some([1, 2, 3].as_slice()));
    assert!(capsule.tombstone);
    assert_eq!(capsule.profile_id, None);

    // One that really is cut off doesn't pass for an old one.
    let cut = seal(&plaintext[..plaintext.len() - 1]);
    assert!(matches!(open_capsule(&cut, &key), Err(ZenvError::Encoding(_))));
}

#[test]
fn a_recovery_bundle_can_carry_the_policy_of_a_recipe() {
    let call = |request: serde_json::Value| {
        let response: serde_json::Value = serde_json::from_str(&dispatch(&request.to_string())).unwrap();
        assert_eq!(response["ok"], true, "{response}");
        response["data"].clone()
    };
    let recover = |bundle: serde_json::Value| {
        let shares = [&bundle["shares"][0], &bundle["shares"][2]];
        let request = serde_json::json!({
            "op": "recover_from_shares", "sealed_capsule": bundle["sealed_capsule"], "shares": shares,
        });
        call(request)
    };
    let mut request = serde_json::json!({
        "op": "create_recovery_bundle", "relying_party_id": "github.com", "account_hint": "alice",
        "rotation_epoch": 3, "threshold": 2, "total_shares": 3, "share_epoch": 1,
    });

    // As before without the new fields.
    let plain = recover(call(request.clone()));
    assert_eq!(plain["password_policy"], serde_json::to_value(PasswordPolicy::default()).unwrap());
    assert_eq!(plain["preferred_credential"], "SshEd25519");
    assert_eq!(plain["profile_id"], serde_json::Value::Null);

    let policy = serde_json::json!({
        "length": 12, "lowercase": true, "uppercase": false, "numbers": true, "special": false, "version": 2,
    });
    request["policy"] = policy.clone();
    request["profile_id"] = "5f0c2a9e".into();
    let real = recover(call(request.clone()));
    assert_eq!(real["password_policy"], policy);
    assert_eq!(real["preferred_credential"], "DerivedPassword");
    assert_eq!(real["profile_id"], "5f0c2a9e");
    assert_eq!((&real["relying_party_id"], &real["rotation_epoch"]), (&"github.com".into(), &3.into()));

    // A policy that no password could have is refused.
    request["policy"]["length"] = 2.into();
    let refused: serde_json::Value = serde_json::from_str(&dispatch(&request.to_string())).unwrap();
    assert_eq!(refused["ok"], false);
}


fn recovery_fixture() -> (PolicyCapsule, SigningKey, RecoveryBundle) {
    let capsule = PolicyCapsule {
        stable_id: [42u8; 16],
        relying_party_id: "github.com".into(),
        account_hint: "alice".into(),
        password_policy: PasswordPolicy::default(),
        rotation_epoch: 3,
        preferred_credential: CredentialKind::DerivedPassword,
        passkey_credential_id: None,
        imported_secret: None,
        tombstone: false,
        profile_id: None,
    };
    let issuer = SigningKey::from_bytes(&[7u8; 32]);
    // 3-of-5, so "fewer than threshold" and "duplicate padded to threshold"
    // are distinct from the 2-of-3 cases already covered in core_tests.rs.
    let bundle = create_recovery_bundle(&capsule, 3, 5, 1, &issuer).unwrap();
    (capsule, issuer, bundle)
}

#[test]
fn exactly_threshold_shares_recover_the_capsule() {
    let (capsule, issuer, bundle) = recovery_fixture();
    let recovered = recover_capsule_from_shares(
        &bundle.sealed_capsule,
        &bundle.shares[..3],
        Some(&issuer.verifying_key().to_bytes()),
    )
    .unwrap();
    assert_eq!(recovered, capsule);
}

#[test]
fn fewer_than_threshold_shares_fail_cleanly() {
    let (_capsule, _issuer, bundle) = recovery_fixture();
    // Two distinct, valid shares are still below the threshold of three.
    assert_eq!(
        recover_capsule_from_shares(&bundle.sealed_capsule, &bundle.shares[..2], None),
        Err(ZenvError::InvalidRecoveryShare("insufficient shares"))
    );
    assert_eq!(
        recover_capsule_from_shares(&bundle.sealed_capsule, &[], None),
        Err(ZenvError::InvalidRecoveryShare("no shares provided"))
    );
}

#[test]
fn duplicate_participant_shares_cannot_pad_to_threshold() {
    let (_capsule, _issuer, bundle) = recovery_fixture();
    // Three entries, but only two distinct participants.
    let padded = [
        bundle.shares[0].clone(),
        bundle.shares[0].clone(),
        bundle.shares[1].clone(),
    ];
    assert_eq!(
        recover_capsule_from_shares(&bundle.sealed_capsule, &padded, None),
        Err(ZenvError::InvalidRecoveryShare(
            "invalid or duplicate participant id"
        ))
    );
}

#[test]
fn a_single_byte_flip_in_share_bytes_fails_signature_verification() {
    let (_capsule, _issuer, bundle) = recovery_fixture();
    let mut shares = bundle.shares[..3].to_vec();
    shares[1].share_bytes[0] ^= 0x01;
    assert_eq!(
        recover_capsule_from_shares(&bundle.sealed_capsule, &shares, None),
        Err(ZenvError::InvalidSignature)
    );
}

#[test]
fn a_single_byte_flip_in_the_commitment_hash_fails_cleanly() {
    let (_capsule, _issuer, bundle) = recovery_fixture();

    // Flip the same byte in every share so the set stays internally
    // consistent; the commitment is part of the signed share body, so
    // signature verification must reject it.
    let mut shares = bundle.shares[..3].to_vec();
    for share in &mut shares {
        share.commitment_hash[0] ^= 0x01;
    }
    assert_eq!(
        recover_capsule_from_shares(&bundle.sealed_capsule, &shares, None),
        Err(ZenvError::InvalidSignature)
    );

    // Flipping it in only one share is a metadata mismatch instead.
    let mut shares = bundle.shares[..3].to_vec();
    shares[1].commitment_hash[0] ^= 0x01;
    assert_eq!(
        recover_capsule_from_shares(&bundle.sealed_capsule, &shares, None),
        Err(ZenvError::InvalidRecoveryShare("share metadata mismatch"))
    );
}

#[test]
fn a_single_byte_flip_in_the_issuer_signature_fails_cleanly() {
    let (_capsule, _issuer, bundle) = recovery_fixture();
    let mut shares = bundle.shares[..3].to_vec();
    shares[1].issuer_signature[0] ^= 0x01;
    assert_eq!(
        recover_capsule_from_shares(&bundle.sealed_capsule, &shares, None),
        Err(ZenvError::InvalidSignature)
    );
}

#[test]
fn shares_mixed_from_two_recovery_sets_fail_cleanly() {
    let (capsule, issuer, bundle) = recovery_fixture();
    // Same capsule, issuer, threshold, total and epoch: only the recovery
    // set (set id, commitment, share bytes) differs.
    let other = create_recovery_bundle(&capsule, 3, 5, 1, &issuer).unwrap();
    let mixed = [
        bundle.shares[0].clone(),
        other.shares[1].clone(),
        bundle.shares[2].clone(),
    ];
    assert_eq!(
        recover_capsule_from_shares(&bundle.sealed_capsule, &mixed, None),
        Err(ZenvError::InvalidRecoveryShare("share metadata mismatch"))
    );
}
