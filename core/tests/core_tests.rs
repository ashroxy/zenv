// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 ashroxy

use ed25519_dalek::SigningKey;
use zenv_core::capsule::{open_capsule, seal_capsule, CredentialKind, PolicyCapsule};
use zenv_core::error::ZenvError;
use zenv_core::kdf::{derive_child_key, derive_root, DerivationPath, KdfParams};
use zenv_core::keys::{compute_totp, derive_age_x25519, derive_ssh_ed25519, derive_totp_secret};
use zenv_core::lease::{
    derive_authority_ca_public_key, issue_capability_lease, verify_lease, LeaseCredentialType,
    LeaseRequest,
};
use zenv_core::log::{BranchAction, EntryResolution, EventLog, EventPayload, SignedEvent};
use zenv_core::password::{project_password, PasswordPolicy};
use zenv_core::recovery::{create_recovery_bundle, recover_capsule_from_shares};

fn fast_kdf() -> KdfParams {
    // Low memory/iterations keeps unit tests fast while still exercising real Argon2id.
    KdfParams {
        memory_kib: 64,
        iterations: 1,
        parallelism: 1,
    }
}

fn test_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

#[test]
fn argon2id_root_rejects_short_secret_and_mixes_prf() {
    let err = derive_root(b"short", None, fast_kdf()).unwrap_err();
    assert!(matches!(err, ZenvError::WeakMasterSecret { .. }));

    let without_prf = derive_root(b"correct horse battery staple", None, fast_kdf()).unwrap();
    let with_prf =
        derive_root(b"correct horse battery staple", Some(b"yubikey-prf-32b"), fast_kdf()).unwrap();
    assert_ne!(without_prf.as_bytes(), with_prf.as_bytes());
    assert_eq!(format!("{without_prf:?}"), "SecretKey([REDACTED])");
}

#[test]
fn domain_separation_is_injective_across_paths() {
    let root = derive_root(b"correct horse battery staple", None, fast_kdf()).unwrap();

    // Non-injective concatenation would make ("ab", "c") collide with ("a", "bc").
    let k1 = derive_child_key(
        &root,
        DerivationPath::Password {
            relying_party: "ab",
            account: "c",
            epoch: 1,
        },
    )
    .unwrap();
    let k2 = derive_child_key(
        &root,
        DerivationPath::Password {
            relying_party: "a",
            account: "bc",
            epoch: 1,
        },
    )
    .unwrap();
    let k_epoch2 = derive_child_key(
        &root,
        DerivationPath::Password {
            relying_party: "ab",
            account: "c",
            epoch: 2,
        },
    )
    .unwrap();

    assert_ne!(k1.as_bytes(), k2.as_bytes());
    assert_ne!(k1.as_bytes(), k_epoch2.as_bytes());
}

#[test]
fn password_projection_respects_all_enabled_classes() {
    let root = derive_root(b"correct horse battery staple", None, fast_kdf()).unwrap();
    let child = derive_child_key(
        &root,
        DerivationPath::Password {
            relying_party: "example.org",
            account: "alice",
            epoch: 1,
        },
    )
    .unwrap();

    for len in 4u8..=32u8 {
        let policy = PasswordPolicy {
            length: len,
            lowercase: true,
            uppercase: true,
            numbers: true,
            special: true,
            version: 2,
        };
        let pw = project_password(&child, policy).unwrap();
        assert_eq!(pw.len(), usize::from(len));
        assert!(pw.chars().any(|c| c.is_ascii_lowercase()));
        assert!(pw.chars().any(|c| c.is_ascii_uppercase()));
        assert!(pw.chars().any(|c| c.is_ascii_digit()));
        assert!(pw.chars().any(|c| !c.is_ascii_alphanumeric()));
    }

    let pin = project_password(
        &child,
        PasswordPolicy {
            length: 6,
            lowercase: false,
            uppercase: false,
            numbers: true,
            special: false,
            version: 2,
        },
    )
    .unwrap();
    assert_eq!(pin.len(), 6);
    assert!(pin.chars().all(|c| c.is_ascii_digit()));
}

#[test]
fn ssh_age_and_totp_vectors_are_deterministic_and_spec_compliant() {
    let root = derive_root(b"correct horse battery staple", None, fast_kdf()).unwrap();

    let ssh1 = derive_ssh_ed25519(&root, "github", 1).unwrap();
    let ssh2 = derive_ssh_ed25519(&root, "github", 1).unwrap();
    let ssh_rot = derive_ssh_ed25519(&root, "github", 2).unwrap();
    assert_eq!(ssh1.public_openssh, ssh2.public_openssh);
    assert_eq!(
        ssh1.private_openssh_pem.as_str(),
        ssh2.private_openssh_pem.as_str()
    );
    assert!(ssh1.public_openssh.starts_with("ssh-ed25519 "));
    assert!(ssh1
        .private_openssh_pem
        .as_str()
        .starts_with("-----BEGIN OPENSSH PRIVATE KEY-----"));
    assert_ne!(ssh1.public_openssh, ssh_rot.public_openssh);

    let age = derive_age_x25519(&root, "backups", 1).unwrap();
    assert!(age.public_recipient.starts_with("age1"));
    assert!(age.secret_identity.as_str().starts_with("AGE-SECRET-KEY-1"));

    // RFC 6238 Appendix B SHA-1 test vector for T = 59s ("12345678901234567890") -> 94287082.
    let rfc_secret = b"12345678901234567890";
    assert_eq!(compute_totp(rfc_secret, 59, 30, 8).unwrap(), "94287082");

    let derived_totp = derive_totp_secret(&root, "GitLab", "ashroxy", 1).unwrap();
    assert_eq!(compute_totp(&derived_totp, 1_700_000_000, 30, 6).unwrap().len(), 6);
}

#[test]
fn capsule_aad_prevents_cross_slot_relocation() {
    let root = derive_root(b"correct horse battery staple", None, fast_kdf()).unwrap();
    let cap_key = derive_child_key(&root, DerivationPath::VaultCapsule { scope: "main" }).unwrap();

    let capsule = PolicyCapsule {
        stable_id: [7u8; 16],
        relying_party_id: "gitlab.com".into(),
        account_hint: "ashroxy".into(),
        password_policy: PasswordPolicy::default(),
        rotation_epoch: 1,
        preferred_credential: CredentialKind::DerivedPassword,
        passkey_credential_id: None,
        imported_secret: None,
        tombstone: false,
    };

    let mut sealed = seal_capsule(&capsule, &cap_key).unwrap();
    let opened = open_capsule(&sealed, &cap_key).unwrap();
    assert_eq!(opened, capsule);

    sealed.stable_id = [8u8; 16];
    assert!(matches!(
        open_capsule(&sealed, &cap_key),
        Err(ZenvError::CryptoFailure(_))
    ));
}

#[test]
fn crdt_log_preserves_competing_rotations_and_rejects_revoked_device() {
    let root = derive_root(b"correct horse battery staple", None, fast_kdf()).unwrap();
    let cap_key = derive_child_key(&root, DerivationPath::VaultCapsule { scope: "main" }).unwrap();

    let phone_key = test_key(1);
    let desktop_key = test_key(2);
    let rogue_key = test_key(99);

    let mut phone = EventLog::new();
    let genesis = SignedEvent::create(
        &phone_key,
        vec![],
        1,
        EventPayload::AuthorizeDevice {
            device: phone_key.verifying_key().to_bytes(),
            label: "Pixel".into(),
        },
    )
    .unwrap();
    phone.append(genesis).unwrap();

    let pair_desktop = SignedEvent::create(
        &phone_key,
        phone.heads(),
        2,
        EventPayload::AuthorizeDevice {
            device: desktop_key.verifying_key().to_bytes(),
            label: "ThinkPad".into(),
        },
    )
    .unwrap();
    phone.append(pair_desktop).unwrap();

    // Sync genesis + pairing to desktop.
    let mut desktop = EventLog::new();
    let initial_delta = phone.delta_since(&[]);
    desktop.apply_delta(initial_delta).unwrap();
    assert_eq!(phone.heads(), desktop.heads());

    // Offline concurrent rotation for the same account on both devices.
    let stable_id = [42u8; 16];
    let phone_capsule = seal_capsule(
        &PolicyCapsule {
            stable_id,
            relying_party_id: "github.com".into(),
            account_hint: "ashroxy".into(),
            password_policy: PasswordPolicy::default(),
            rotation_epoch: 2,
            preferred_credential: CredentialKind::DerivedPassword,
            passkey_credential_id: None,
            imported_secret: None,
            tombstone: false,
        },
        &cap_key,
    )
    .unwrap();
    let desktop_capsule = seal_capsule(
        &PolicyCapsule {
            stable_id,
            relying_party_id: "github.com".into(),
            account_hint: "ashroxy".into(),
            password_policy: PasswordPolicy::default(),
            rotation_epoch: 3,
            preferred_credential: CredentialKind::DerivedPassword,
            passkey_credential_id: None,
            imported_secret: None,
            tombstone: false,
        },
        &cap_key,
    )
    .unwrap();

    let ev_phone = SignedEvent::create(
        &phone_key,
        phone.heads(),
        3,
        EventPayload::UpsertCapsule {
            capsule: phone_capsule,
        },
    )
    .unwrap();
    let ev_desktop = SignedEvent::create(
        &desktop_key,
        desktop.heads(),
        3,
        EventPayload::UpsertCapsule {
            capsule: desktop_capsule,
        },
    )
    .unwrap();
    phone.append(ev_phone).unwrap();
    desktop.append(ev_desktop).unwrap();

    // Bidirectional delta exchange converges and surfaces an explicit conflict.
    let d_from_desktop = desktop.delta_since(&phone.heads());
    let d_from_phone = phone.delta_since(&desktop.heads());
    phone.apply_delta(d_from_desktop).unwrap();
    desktop.apply_delta(d_from_phone).unwrap();
    assert_eq!(phone.heads(), desktop.heads());

    let state = phone.materialize();
    match state.entries.get(&stable_id).unwrap() {
        EntryResolution::Conflict(branches) => {
            assert_eq!(branches.len(), 2);
            assert!(branches
                .iter()
                .all(|b| matches!(b.action, BranchAction::Upsert(_))));
        }
        other => panic!("expected Conflict, got {other:?}"),
    }

    // Resolving the conflict merges both heads as parents so the entry becomes Active.
    let resolved_capsule = seal_capsule(
        &PolicyCapsule {
            stable_id,
            relying_party_id: "github.com".into(),
            account_hint: "ashroxy".into(),
            password_policy: PasswordPolicy::default(),
            rotation_epoch: 3,
            preferred_credential: CredentialKind::DerivedPassword,
            passkey_credential_id: None,
            imported_secret: None,
            tombstone: false,
        },
        &cap_key,
    )
    .unwrap();
    let resolve_ev = SignedEvent::create(
        &phone_key,
        phone.heads(),
        4,
        EventPayload::UpsertCapsule {
            capsule: resolved_capsule,
        },
    )
    .unwrap();
    phone.append(resolve_ev).unwrap();
    assert!(matches!(
        phone.materialize().entries.get(&stable_id),
        Some(EntryResolution::Active(_))
    ));

    // Unauthorized device is rejected.
    let rogue_ev = SignedEvent::create(
        &rogue_key,
        phone.heads(),
        5,
        EventPayload::DeleteCapsule { stable_id },
    )
    .unwrap();
    assert!(matches!(
        phone.append(rogue_ev),
        Err(ZenvError::UnauthorizedDevice)
    ));

    // Revoking desktop prevents desktop from authoring subsequent events.
    let revoke_ev = SignedEvent::create(
        &phone_key,
        phone.heads(),
        5,
        EventPayload::RevokeDevice {
            device: desktop_key.verifying_key().to_bytes(),
            reason: "retired laptop".into(),
        },
    )
    .unwrap();
    phone.append(revoke_ev).unwrap();

    let post_revoke = SignedEvent::create(
        &desktop_key,
        phone.heads(),
        6,
        EventPayload::DeleteCapsule { stable_id },
    )
    .unwrap();
    assert!(matches!(
        phone.append(post_revoke),
        Err(ZenvError::UnauthorizedDevice)
    ));
}

#[test]
fn capability_lease_issues_openssh_cert_and_enforces_expiry_and_epoch() {
    let root = derive_root(b"correct horse battery staple", None, fast_kdf()).unwrap();
    let agent_ephemeral = test_key(7);
    let phone_key = test_key(1);

    let ca_pub = derive_authority_ca_public_key(&root, "prod-ssh", 1).unwrap();
    assert!(ca_pub.starts_with("ssh-ed25519 "));

    let req = LeaseRequest {
        lease_id: [11u8; 16],
        requester_device_id: phone_key.verifying_key().to_bytes(),
        subject_public_key: agent_ephemeral.verifying_key().to_bytes(),
        credential_type: LeaseCredentialType::SshCertificate,
        audience: "bastion.internal".into(),
        scope: "deploy".into(),
        requested_ttl_secs: 600,
        force_command: Some("git-receive-pack /srv/repo".into()),
    };

    let now = 1_700_000_000;
    let lease = issue_capability_lease(&root, "prod-ssh", 1, &req, now).unwrap();
    let cert = lease.certificate_openssh.as_deref().unwrap();
    assert!(cert.starts_with("ssh-ed25519-cert-v01@openssh.com "));

    assert!(verify_lease(&lease, 1, now + 300).is_ok());
    assert!(matches!(
        verify_lease(&lease, 1, now + 600),
        Err(ZenvError::LeaseExpired)
    ));
    assert!(matches!(
        verify_lease(&lease, 2, now + 300),
        Err(ZenvError::LeaseStaleEpoch)
    ));

    // Record lease and subsequent epoch bump in signed CRDT log.
    let mut log = EventLog::new();
    let genesis = SignedEvent::create(
        &phone_key,
        vec![],
        1,
        EventPayload::AuthorizeDevice {
            device: phone_key.verifying_key().to_bytes(),
            label: "Pixel".into(),
        },
    )
    .unwrap();
    log.append(genesis).unwrap();

    let ev_lease = SignedEvent::create(
        &phone_key,
        log.heads(),
        2,
        EventPayload::LeaseIssued {
            lease: lease.clone(),
        },
    )
    .unwrap();
    log.append(ev_lease).unwrap();
    assert!(log.materialize().active_leases.contains_key(&lease.lease_id));

    let ev_bump = SignedEvent::create(
        &phone_key,
        log.heads(),
        3,
        EventPayload::EpochBumped {
            authority_scope: "prod-ssh".into(),
            new_epoch: 2,
            reason: "agent session ended".into(),
        },
    )
    .unwrap();
    log.append(ev_bump).unwrap();
    let state = log.materialize();
    assert_eq!(state.authority_epochs.get("prod-ssh"), Some(&2));
    assert!(!state.active_leases.contains_key(&lease.lease_id));
}

#[test]
fn threshold_recovery_reconstructs_wrapping_key_and_rejects_tampering() {
    let phone_key = test_key(1);
    let capsule = PolicyCapsule {
        stable_id: [99u8; 16],
        relying_party_id: "recovery-root".into(),
        account_hint: "ashroxy".into(),
        password_policy: PasswordPolicy::default(),
        rotation_epoch: 4,
        preferred_credential: CredentialKind::SshEd25519,
        passkey_credential_id: None,
        imported_secret: Some(b"totp-seed-123".to_vec()),
        tombstone: false,
    };

    let bundle = create_recovery_bundle(&capsule, 2, 3, 1, &phone_key).unwrap();
    assert_eq!(bundle.shares.len(), 3);

    // Any 2 of 3 shares recover the capsule.
    let recovered = recover_capsule_from_shares(
        &bundle.sealed_capsule,
        &[bundle.shares[0].clone(), bundle.shares[2].clone()],
        Some(&phone_key.verifying_key().to_bytes()),
    )
    .unwrap();
    assert_eq!(recovered, capsule);

    // 1 share is rejected.
    assert!(matches!(
        recover_capsule_from_shares(&bundle.sealed_capsule, &bundle.shares[..1], None),
        Err(ZenvError::InvalidRecoveryShare(_))
    ));

    // Tampering with share payload fails signature verification before reconstruction.
    let mut tampered = bundle.shares[1].clone();
    tampered.share_bytes[0] ^= 0xFF;
    assert!(matches!(
        recover_capsule_from_shares(
            &bundle.sealed_capsule,
            &[bundle.shares[0].clone(), tampered],
            None
        ),
        Err(ZenvError::InvalidSignature)
    ));
}
