// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 ashroxy

use ed25519_dalek::SigningKey;
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use zenv_core::capsule::{open_capsule, seal_capsule, CredentialKind, PolicyCapsule};
use zenv_core::error::ZenvError;
use zenv_core::kdf::{derive_child_key, derive_root, DerivationPath, KdfParams};
use zenv_core::keys::{compute_totp, derive_age_x25519, derive_ssh_ed25519, derive_totp_secret};
use zenv_core::lease::{
    attenuate_lease, compute_plan_hash, derive_authority_ca_public_key, issue_capability_lease,
    verify_attenuated_lease, verify_lease, AttenuatedLease, CapabilityCaveat, LeaseCredentialType,
    LeaseRequest, MAX_DELEGATION_DEPTH, MAX_LEASE_TTL_SECS,
};
use zenv_core::log::{
    verify_receipt_bundle, BranchAction, EntryResolution, EventLog, EventPayload, SignedEvent,
};
use zenv_core::password::{project_password, PasswordPolicy};
use zenv_core::recovery::{
    create_recovery_bundle, generate_pq_hybrid_keypair, hybrid_open_pq, hybrid_seal_pq,
    recover_capsule_from_shares,
};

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

// The vector_* tests hold the values published in docs/test-vectors.md. If one of them
// changes, existing users get other passwords and keys from the same passphrase.
const VECTOR_SITE: DerivationPath = DerivationPath::Password {
    relying_party: "example.org",
    account: "alice",
    epoch: 1,
};

#[test]
fn vector_argon2id_root() {
    let root_hex = |prf: Option<&[u8]>, params| {
        let root = derive_root(b"correct horse battery staple", prf, params).unwrap();
        hex::encode(root.as_bytes())
    };

    assert_eq!(
        hex::encode(Sha256::digest(b"zenv/v2/argon2id-root")),
        "cdfd12f164e8ce7f33f022d5e37c659988fa1c3544b95af6e7f37823bdfd2f32"
    );
    assert_eq!(
        KdfParams::default(),
        KdfParams {
            memory_kib: 65_536,
            iterations: 3,
            parallelism: 1,
        }
    );
    assert_eq!(
        root_hex(None, KdfParams::default()),
        "2a739513ecb6fd44a05934f0631acd7bf0e5caf5d1f842079877ddd88100f58c"
    );
    assert_eq!(
        root_hex(None, fast_kdf()),
        "383abe923e1f70f766221b8f6316f65d4566962de5dba55e6aa2a47159082034"
    );
    assert_eq!(
        root_hex(Some(b"yubikey-prf-32b"), fast_kdf()),
        "cdbe546907e10da3fa1092745872fd0a239c3444e560db186e7e90f879ffb5de"
    );
}

#[test]
fn vector_hkdf_tree() {
    let root = derive_root(b"correct horse battery staple", None, fast_kdf()).unwrap();
    let key_hex = |path| hex::encode(derive_child_key(&root, path).unwrap().as_bytes());

    // Expanding the documented info bytes by hand has to give the same key.
    let info = "0000000a7a656e762f76322f7077\
                0000000b6578616d706c652e6f7267\
                00000005616c696365\
                00000001";
    let mut okm = [0u8; 32];
    Hkdf::<Sha256>::from_prk(root.as_bytes())
        .unwrap()
        .expand(&hex::decode(info).unwrap(), &mut okm)
        .unwrap();
    assert_eq!(hex::encode(okm), key_hex(VECTOR_SITE));

    assert_eq!(
        key_hex(VECTOR_SITE),
        "acd6cccdcc072ab3ef3f4726e40453815cabd75afe0ab1628b84fdab13f4cc83"
    );
    assert_eq!(
        key_hex(DerivationPath::SshEd25519 {
            label: "github",
            epoch: 1,
        }),
        "a878adaf9471cb202000deebe683eeb929104afd0c19bf1ec5df9d50d502e1c9"
    );
    assert_eq!(
        key_hex(DerivationPath::AgeX25519 {
            label: "backups",
            epoch: 1,
        }),
        "48be3650c4e23cbc5236815c25ed036b2ced5d6b69a82721bb713f5a6632bea9"
    );
    assert_eq!(
        key_hex(DerivationPath::VaultCapsule { scope: "main" }),
        "4e15519b8e6d8026d37ea81e910e3d0ac6dbc28c48b91c9619eba32b7fab4a0a"
    );
    assert_eq!(
        key_hex(DerivationPath::SshAuthorityCa {
            scope: "prod-ssh",
            epoch: 1,
        }),
        "78dc1fef312c4df8d4636b83234f9268fd6a3d4881bb147b4a095ea2c363d4d2"
    );
    assert_eq!(
        hex::encode(derive_totp_secret(&root, "GitLab", "ashroxy", 1).unwrap()),
        "89de120b621dc468185f0250aa55f83f10ecad35"
    );
}

#[test]
fn vector_core_passwords() {
    let site_key = |params| {
        let root = derive_root(b"correct horse battery staple", None, params).unwrap();
        derive_child_key(&root, VECTOR_SITE).unwrap()
    };
    let twenty = PasswordPolicy::default();
    let pin = PasswordPolicy {
        length: 6,
        lowercase: false,
        uppercase: false,
        special: false,
        ..twenty
    };

    assert_eq!(
        project_password(&site_key(KdfParams::default()), twenty).unwrap(),
        "b416-}Qt6s8o8Q.D6]Up"
    );
    assert_eq!(
        project_password(&site_key(fast_kdf()), twenty).unwrap(),
        "k}&>Q1Y{HMNX@KHb@4k("
    );
    assert_eq!(project_password(&site_key(fast_kdf()), pin).unwrap(), "912542");
}

#[test]
fn vector_ssh_age_and_totp() {
    let root = derive_root(b"correct horse battery staple", None, fast_kdf()).unwrap();

    let ssh = derive_ssh_ed25519(&root, "github", 1).unwrap();
    assert_eq!(
        ssh.public_openssh,
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOCodqCDJjVOou+j7IwLTakMeDTZGOrmmEg/GP5A0BaD zenv:github:e1"
    );
    assert_eq!(
        ssh.fingerprint_sha256,
        "SHA256:I+4+Rdt7iKHXXUVBNmZBkFmRwlXA90bPp3m+AQ5RcWA"
    );
    assert_eq!(
        derive_authority_ca_public_key(&root, "prod-ssh", 1).unwrap(),
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKloG7gGiUVtHsUXbu3wnHAHMXnKj8DA38sq6dNf4cR0 zenv-ca:prod-ssh:e1"
    );
    assert_eq!(
        derive_age_x25519(&root, "backups", 1).unwrap().public_recipient,
        "age1ztk7avc0058252ay7nxqqwqxqfh388xt44frtmuy6044xfp5svlsm4ersk"
    );

    let totp = derive_totp_secret(&root, "GitLab", "ashroxy", 1).unwrap();
    assert_eq!(compute_totp(&totp, 1_700_000_000, 30, 6).unwrap(), "019218");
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
        profile_id: None,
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
            profile_id: None,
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
            profile_id: None,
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
            profile_id: None,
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
        plan_hash_hex: None,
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
        profile_id: None,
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

#[test]
fn plan_hash_is_deterministic_injective_and_sensitive_to_every_field() {
    let h1 = compute_plan_hash("bastion.internal", "deploy", "git", "status --short");
    let h2 = compute_plan_hash("bastion.internal", "deploy", "git", "status --short");
    assert_eq!(h1, h2);
    assert_eq!(h1.len(), 64);
    assert!(h1.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f')));

    // Length-prefixed domain separation prevents boundary collisions.
    let h_split_a = compute_plan_hash("ab", "c", "cmd", "args");
    let h_split_b = compute_plan_hash("a", "bc", "cmd", "args");
    assert_ne!(h_split_a, h_split_b);

    assert_ne!(h1, compute_plan_hash("other.internal", "deploy", "git", "status --short"));
    assert_ne!(h1, compute_plan_hash("bastion.internal", "root", "git", "status --short"));
    assert_ne!(h1, compute_plan_hash("bastion.internal", "deploy", "rm", "status --short"));
    assert_ne!(h1, compute_plan_hash("bastion.internal", "deploy", "git", "status --long"));
}

#[test]
fn attenuated_lease_supports_multihop_narrowing_and_rejects_widening_or_tampering() {
    let root_secret = derive_root(b"correct horse battery staple", None, fast_kdf()).unwrap();
    let root_agent = test_key(10);
    let sub_agent_1 = test_key(11);
    let sub_agent_2 = test_key(12);
    let rogue_agent = test_key(99);

    let now = 1_700_000_000u64;
    let plan_hash = compute_plan_hash("bastion.internal", "deploy", "git", "status");

    let req = LeaseRequest {
        lease_id: [21u8; 16],
        requester_device_id: test_key(1).verifying_key().to_bytes(),
        subject_public_key: root_agent.verifying_key().to_bytes(),
        credential_type: LeaseCredentialType::AgentCapabilityToken,
        audience: "bastion.internal".into(),
        scope: "deploy".into(),
        requested_ttl_secs: 600,
        force_command: None,
        plan_hash_hex: Some(plan_hash.clone()),
    };
    let root_lease = issue_capability_lease(&root_secret, "prod-ssh", 1, &req, now).unwrap();

    // Tampering with root plan_hash_hex invalidates root signature.
    let mut tampered_root = root_lease.clone();
    tampered_root.plan_hash_hex = None;
    assert!(matches!(
        verify_lease(&tampered_root, 1, now + 10),
        Err(ZenvError::InvalidSignature)
    ));

    let root_chain = AttenuatedLease {
        root: root_lease,
        links: vec![],
    };

    // Hop 1: narrow expiry, command prefix, read_only, and depth=2.
    let hop1 = attenuate_lease(
        &root_chain,
        &root_agent.to_bytes(),
        sub_agent_1.verifying_key().to_bytes(),
        CapabilityCaveat {
            allowed_audience: Some("bastion.internal".into()),
            allowed_command_prefix: Some("git ".into()),
            plan_hash_hex: Some(plan_hash.clone()),
            read_only: true,
            max_expires_at: now + 300,
            max_delegation_depth: 2,
        },
        now + 10,
    )
    .unwrap();

    // Hop 2: narrow command prefix further and tighten expiry.
    let hop2 = attenuate_lease(
        &hop1,
        &sub_agent_1.to_bytes(),
        sub_agent_2.verifying_key().to_bytes(),
        CapabilityCaveat {
            allowed_audience: None,
            allowed_command_prefix: Some("git status".into()),
            plan_hash_hex: None,
            read_only: true,
            max_expires_at: now + 120,
            max_delegation_depth: 2,
        },
        now + 20,
    )
    .unwrap();

    let effective = verify_attenuated_lease(&hop2, 1, now + 30, Some(&plan_hash)).unwrap();
    assert_eq!(effective.allowed_audience.as_deref(), Some("bastion.internal"));
    assert_eq!(effective.allowed_command_prefix.as_deref(), Some("git status"));
    assert_eq!(effective.plan_hash_hex.as_deref(), Some(plan_hash.as_str()));
    assert!(effective.read_only);
    assert_eq!(effective.max_expires_at, now + 120);

    // Mismatched expected_plan_hash is rejected.
    let wrong_hash = compute_plan_hash("bastion.internal", "deploy", "git", "push");
    assert!(matches!(
        verify_attenuated_lease(&hop2, 1, now + 30, Some(&wrong_hash)),
        Err(ZenvError::HashMismatch)
    ));

    // Narrowed expiry is enforced even while root lease is still valid.
    assert!(matches!(
        verify_attenuated_lease(&hop2, 1, now + 120, None),
        Err(ZenvError::LeaseExpired)
    ));

    // Depth overflow (hop2 has max_delegation_depth = 2, so hop3 at depth 3 must fail).
    let depth_err = attenuate_lease(
        &hop2,
        &sub_agent_2.to_bytes(),
        rogue_agent.verifying_key().to_bytes(),
        CapabilityCaveat {
            allowed_audience: None,
            allowed_command_prefix: Some("git status".into()),
            plan_hash_hex: None,
            read_only: true,
            max_expires_at: now + 100,
            max_delegation_depth: 2,
        },
        now + 25,
    )
    .unwrap_err();
    assert!(matches!(depth_err, ZenvError::InvalidPolicy(_)));

    // Wrong delegator key is rejected.
    let wrong_key_err = attenuate_lease(
        &hop1,
        &rogue_agent.to_bytes(),
        sub_agent_2.verifying_key().to_bytes(),
        CapabilityCaveat {
            allowed_audience: None,
            allowed_command_prefix: Some("git status".into()),
            plan_hash_hex: None,
            read_only: true,
            max_expires_at: now + 120,
            max_delegation_depth: 2,
        },
        now + 20,
    )
    .unwrap_err();
    assert!(matches!(wrong_key_err, ZenvError::UnauthorizedDevice));

    // Privilege widening checks on hop1:
    // 1. Clearing read_only
    assert!(matches!(
        attenuate_lease(
            &hop1,
            &sub_agent_1.to_bytes(),
            sub_agent_2.verifying_key().to_bytes(),
            CapabilityCaveat {
                allowed_audience: None,
                allowed_command_prefix: Some("git status".into()),
                plan_hash_hex: None,
                read_only: false,
                max_expires_at: now + 120,
                max_delegation_depth: 2,
            },
            now + 20,
        ),
        Err(ZenvError::InvalidPolicy(_))
    ));

    // 2. Extending max_expires_at
    assert!(matches!(
        attenuate_lease(
            &hop1,
            &sub_agent_1.to_bytes(),
            sub_agent_2.verifying_key().to_bytes(),
            CapabilityCaveat {
                allowed_audience: None,
                allowed_command_prefix: Some("git status".into()),
                plan_hash_hex: None,
                read_only: true,
                max_expires_at: now + 400,
                max_delegation_depth: 2,
            },
            now + 20,
        ),
        Err(ZenvError::InvalidPolicy(_))
    ));

    // 3. Switching allowed_audience
    assert!(matches!(
        attenuate_lease(
            &hop1,
            &sub_agent_1.to_bytes(),
            sub_agent_2.verifying_key().to_bytes(),
            CapabilityCaveat {
                allowed_audience: Some("evil.internal".into()),
                allowed_command_prefix: Some("git status".into()),
                plan_hash_hex: None,
                read_only: true,
                max_expires_at: now + 120,
                max_delegation_depth: 2,
            },
            now + 20,
        ),
        Err(ZenvError::InvalidPolicy(_))
    ));

    // 4. Widening allowed_command_prefix
    assert!(matches!(
        attenuate_lease(
            &hop1,
            &sub_agent_1.to_bytes(),
            sub_agent_2.verifying_key().to_bytes(),
            CapabilityCaveat {
                allowed_audience: None,
                allowed_command_prefix: Some("rm -rf".into()),
                plan_hash_hex: None,
                read_only: true,
                max_expires_at: now + 120,
                max_delegation_depth: 2,
            },
            now + 20,
        ),
        Err(ZenvError::InvalidPolicy(_))
    ));

    // 5. Changing plan_hash_hex
    assert!(matches!(
        attenuate_lease(
            &hop1,
            &sub_agent_1.to_bytes(),
            sub_agent_2.verifying_key().to_bytes(),
            CapabilityCaveat {
                allowed_audience: None,
                allowed_command_prefix: Some("git status".into()),
                plan_hash_hex: Some(wrong_hash),
                read_only: true,
                max_expires_at: now + 120,
                max_delegation_depth: 2,
            },
            now + 20,
        ),
        Err(ZenvError::InvalidPolicy(_))
    ));

    // Tampered delegation link signature is rejected.
    let mut tampered_hop2 = hop2.clone();
    tampered_hop2.links[1].signature[0] ^= 0xFF;
    assert!(matches!(
        verify_attenuated_lease(&tampered_hop2, 1, now + 30, None),
        Err(ZenvError::InvalidSignature)
    ));
}

#[test]
fn verify_attenuated_lease_rejects_unpinned_lease_when_plan_hash_expected() {
    let root_secret = derive_root(b"correct horse battery staple", None, fast_kdf()).unwrap();
    let root_agent = test_key(15);
    let now = 1_700_000_000u64;

    let req = LeaseRequest {
        lease_id: [22u8; 16],
        requester_device_id: test_key(1).verifying_key().to_bytes(),
        subject_public_key: root_agent.verifying_key().to_bytes(),
        credential_type: LeaseCredentialType::AgentCapabilityToken,
        audience: "bastion.internal".into(),
        scope: "deploy".into(),
        requested_ttl_secs: 600,
        force_command: None,
        plan_hash_hex: None,
    };
    let root_lease = issue_capability_lease(&root_secret, "prod-ssh", 1, &req, now).unwrap();
    let chain = AttenuatedLease {
        root: root_lease,
        links: vec![],
    };

    assert!(matches!(
        verify_attenuated_lease(
            &chain,
            1,
            now + 10,
            Some("deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef")
        ),
        Err(ZenvError::HashMismatch)
    ));
}

#[test]
fn rpc_roundtrip_for_plan_hash_and_attenuated_lease() {
    let hash_resp: serde_json::Value = serde_json::from_str(&zenv_core::rpc::dispatch(
        &serde_json::json!({
            "op": "compute_plan_hash",
            "target": "bastion.internal",
            "principal": "deploy",
            "command": "git",
            "args_canonical": "status"
        })
        .to_string(),
    ))
    .unwrap();
    assert_eq!(hash_resp["ok"], true);
    let plan_hash_hex = hash_resp["data"]["plan_hash_hex"].as_str().unwrap().to_string();

    let now = 1_700_000_000u64;
    let issue_resp: serde_json::Value = serde_json::from_str(&zenv_core::rpc::dispatch(
        &serde_json::json!({
            "op": "issue_lease",
            "master_secret": "correct horse battery staple",
            "authority_scope": "prod-ssh",
            "authority_epoch": 1,
            "audience": "bastion.internal",
            "scope": "deploy",
            "ttl_secs": 600,
            "plan_hash_hex": plan_hash_hex,
            "now_unix": now,
            "memory_kib": 64,
            "iterations": 1
        })
        .to_string(),
    ))
    .unwrap();
    assert_eq!(issue_resp["ok"], true);
    let subject_signing_key_hex = issue_resp["data"]["subject_signing_key_hex"]
        .as_str()
        .unwrap()
        .to_string();
    let root_lease = issue_resp["data"]["lease"].clone();

    let delegate_pk_hex = hex::encode(test_key(33).verifying_key().to_bytes());
    let atten_resp: serde_json::Value = serde_json::from_str(&zenv_core::rpc::dispatch(
        &serde_json::json!({
            "op": "attenuate_lease",
            "chain": { "root": root_lease, "links": [] },
            "delegator_signing_key_hex": subject_signing_key_hex,
            "delegate_public_key_hex": delegate_pk_hex,
            "caveat": {
                "allowed_audience": "bastion.internal",
                "allowed_command_prefix": "git status",
                "plan_hash_hex": null,
                "read_only": true,
                "max_expires_at": now + 300,
                "max_delegation_depth": 4
            },
            "now_unix": now + 10
        })
        .to_string(),
    ))
    .unwrap();
    assert_eq!(atten_resp["ok"], true);

    let verify_resp: serde_json::Value = serde_json::from_str(&zenv_core::rpc::dispatch(
        &serde_json::json!({
            "op": "verify_attenuated_lease",
            "chain": atten_resp["data"],
            "current_epoch": 1,
            "now_unix": now + 20,
            "expected_plan_hash": plan_hash_hex
        })
        .to_string(),
    ))
    .unwrap();
    assert_eq!(verify_resp["ok"], true);
    assert_eq!(verify_resp["data"]["valid"], true);
    assert_eq!(verify_resp["data"]["depth"], 1);
    assert_eq!(verify_resp["data"]["effective_caveat"]["read_only"], true);
    assert_eq!(
        verify_resp["data"]["effective_caveat"]["plan_hash_hex"],
        plan_hash_hex
    );

    let mismatch_resp: serde_json::Value = serde_json::from_str(&zenv_core::rpc::dispatch(
        &serde_json::json!({
            "op": "verify_attenuated_lease",
            "chain": atten_resp["data"],
            "current_epoch": 1,
            "now_unix": now + 20,
            "expected_plan_hash": "0000000000000000000000000000000000000000000000000000000000000000"
        })
        .to_string(),
    ))
    .unwrap();
    assert_eq!(mismatch_resp["ok"], false);
}

#[test]
fn pq_hybrid_seal_and_open_roundtrip_and_rejects_tampering_or_wrong_keys() {
    let kp = generate_pq_hybrid_keypair().unwrap();
    let other_kp = generate_pq_hybrid_keypair().unwrap();

    let x25519_pk: [u8; 32] = hex::decode(&kp.x25519_public_hex).unwrap().try_into().unwrap();
    let x25519_sk: [u8; 32] = hex::decode(&kp.x25519_secret_hex).unwrap().try_into().unwrap();
    let ek_bytes = hex::decode(&kp.mlkem768_ek_hex).unwrap();
    let dk_bytes = hex::decode(&kp.mlkem768_dk_hex).unwrap();

    let plaintext = b"zenv post-quantum archive payload v2";
    let env = hybrid_seal_pq(&x25519_pk, &ek_bytes, plaintext).unwrap();
    let opened = hybrid_open_pq(&x25519_sk, &dk_bytes, &env).unwrap();
    assert_eq!(opened, plaintext);

    // Tampered ciphertext is rejected.
    let mut bad_ct = env.clone();
    bad_ct.ciphertext[0] ^= 0xFF;
    assert!(matches!(
        hybrid_open_pq(&x25519_sk, &dk_bytes, &bad_ct),
        Err(ZenvError::CryptoFailure(_))
    ));

    // Tampered ephemeral X25519 key (bound in AAD and ECDH) is rejected.
    let mut bad_eph = env.clone();
    bad_eph.x25519_ephemeral_pk[0] ^= 0x01;
    assert!(matches!(
        hybrid_open_pq(&x25519_sk, &dk_bytes, &bad_eph),
        Err(ZenvError::CryptoFailure(_))
    ));

    // Wrong X25519 secret key is rejected even with matching ML-KEM dk.
    let other_x25519_sk: [u8; 32] = hex::decode(&other_kp.x25519_secret_hex)
        .unwrap()
        .try_into()
        .unwrap();
    assert!(matches!(
        hybrid_open_pq(&other_x25519_sk, &dk_bytes, &env),
        Err(ZenvError::CryptoFailure(_))
    ));

    // Wrong ML-KEM decapsulation key is rejected even with matching X25519 sk.
    let other_dk_bytes = hex::decode(&other_kp.mlkem768_dk_hex).unwrap();
    assert!(matches!(
        hybrid_open_pq(&x25519_sk, &other_dk_bytes, &env),
        Err(ZenvError::CryptoFailure(_))
    ));
}

#[test]
fn verify_receipt_bundle_validates_dag_chain_and_rejects_tampered_event() {
    let authority_key = test_key(51);
    let delegate_pk = test_key(52).verifying_key().to_bytes();
    let lease_id = [77u8; 16];

    let ev1 = SignedEvent::create(
        &authority_key,
        vec![],
        1,
        EventPayload::AuthorizeDevice {
            device: authority_key.verifying_key().to_bytes(),
            label: "receipt-authority".into(),
        },
    )
    .unwrap();

    let ev2 = SignedEvent::create(
        &authority_key,
        vec![ev1.id],
        2,
        EventPayload::LeaseAttenuated {
            lease_id,
            depth: 1,
            delegate_pk,
            read_only: true,
        },
    )
    .unwrap();

    let ev3 = SignedEvent::create(
        &authority_key,
        vec![ev2.id],
        3,
        EventPayload::LeaseVerified {
            lease_id,
            depth: 1,
            valid: true,
        },
    )
    .unwrap();

    let ids = verify_receipt_bundle(&[ev1.clone(), ev2.clone(), ev3.clone()]).unwrap();
    assert_eq!(ids, vec![ev1.id, ev2.id, ev3.id]);

    // Tampered signature is rejected.
    let mut tampered = ev2.clone();
    tampered.signature[0] ^= 0xFF;
    assert!(matches!(
        verify_receipt_bundle(&[ev1.clone(), tampered, ev3.clone()]),
        Err(ZenvError::InvalidSignature)
    ));

    // Tampered payload breaks content hash.
    let mut tampered_payload = ev3;
    tampered_payload.lamport = 99;
    assert!(matches!(
        verify_receipt_bundle(&[ev1, ev2, tampered_payload]),
        Err(ZenvError::HashMismatch)
    ));
}

#[test]
fn rpc_roundtrip_for_receipt_log_and_pq_archive() {
    let master_secret = "correct horse battery staple";
    let device_label = "receipt-node-1";

    // 1. Append genesis AuthorizeDevice receipt event.
    let ev1_resp: serde_json::Value = serde_json::from_str(&zenv_core::rpc::dispatch(
        &serde_json::json!({
            "op": "append_receipt_event",
            "master_secret": master_secret,
            "device_label": device_label,
            "parents_hex": [],
            "lamport": 1,
            "payload": {
                "AuthorizeDevice": {
                    "device": vec![0u8; 32],
                    "label": device_label
                }
            },
            "memory_kib": 64,
            "iterations": 1
        })
        .to_string(),
    ))
    .unwrap();
    assert_eq!(ev1_resp["ok"], true);
    let author_hex = ev1_resp["data"]["author_hex"].as_str().unwrap().to_string();
    let author_bytes: Vec<u8> = hex::decode(&author_hex).unwrap();

    // Re-issue genesis with the actual derived author key so EventLog accepts it as self-authorized.
    let genesis_resp: serde_json::Value = serde_json::from_str(&zenv_core::rpc::dispatch(
        &serde_json::json!({
            "op": "append_receipt_event",
            "master_secret": master_secret,
            "device_label": device_label,
            "parents_hex": [],
            "lamport": 1,
            "payload": {
                "AuthorizeDevice": {
                    "device": author_bytes,
                    "label": device_label
                }
            },
            "memory_kib": 64,
            "iterations": 1
        })
        .to_string(),
    ))
    .unwrap();
    assert_eq!(genesis_resp["ok"], true);
    let genesis_id_hex = genesis_resp["data"]["event_id_hex"].as_str().unwrap().to_string();

    let ev2_resp: serde_json::Value = serde_json::from_str(&zenv_core::rpc::dispatch(
        &serde_json::json!({
            "op": "append_receipt_event",
            "master_secret": master_secret,
            "device_label": device_label,
            "parents_hex": [genesis_id_hex],
            "lamport": 2,
            "payload": {
                "LeaseVerified": {
                    "lease_id": vec![9u8; 16],
                    "depth": 1,
                    "valid": true
                }
            },
            "memory_kib": 64,
            "iterations": 1
        })
        .to_string(),
    ))
    .unwrap();
    assert_eq!(ev2_resp["ok"], true);
    let ev2_id_hex = ev2_resp["data"]["event_id_hex"].as_str().unwrap().to_string();

    let verify_resp: serde_json::Value = serde_json::from_str(&zenv_core::rpc::dispatch(
        &serde_json::json!({
            "op": "verify_receipt_log",
            "events": [
                genesis_resp["data"]["event"],
                ev2_resp["data"]["event"]
            ]
        })
        .to_string(),
    ))
    .unwrap();
    assert_eq!(verify_resp["ok"], true);
    assert_eq!(verify_resp["data"]["valid"], true);
    assert_eq!(verify_resp["data"]["count"], 2);
    assert_eq!(verify_resp["data"]["head_ids_hex"], serde_json::json!([ev2_id_hex]));

    // 2. PQ hybrid keygen -> seal -> open roundtrip.
    let kp_resp: serde_json::Value = serde_json::from_str(&zenv_core::rpc::dispatch(
        &serde_json::json!({ "op": "generate_pq_keypair" }).to_string(),
    ))
    .unwrap();
    assert_eq!(kp_resp["ok"], true);

    let seal_resp: serde_json::Value = serde_json::from_str(&zenv_core::rpc::dispatch(
        &serde_json::json!({
            "op": "seal_pq_archive",
            "x25519_public_hex": kp_resp["data"]["x25519_public_hex"],
            "mlkem768_ek_hex": kp_resp["data"]["mlkem768_ek_hex"],
            "plaintext": "sealed-pq-vault-backup"
        })
        .to_string(),
    ))
    .unwrap();
    assert_eq!(seal_resp["ok"], true);

    let open_resp: serde_json::Value = serde_json::from_str(&zenv_core::rpc::dispatch(
        &serde_json::json!({
            "op": "open_pq_archive",
            "x25519_secret_hex": kp_resp["data"]["x25519_secret_hex"],
            "mlkem768_dk_hex": kp_resp["data"]["mlkem768_dk_hex"],
            "envelope": seal_resp["data"]
        })
        .to_string(),
    ))
    .unwrap();
    assert_eq!(open_resp["ok"], true);
    assert_eq!(open_resp["data"]["plaintext"], "sealed-pq-vault-backup");
}

#[test]
fn attenuated_lease_enforces_16_hop_max_delegation_depth() {
    let root = derive_root(b"correct horse battery staple", None, fast_kdf()).unwrap();
    let now = 1_750_000_000u64;
    let initial_key = test_key(10);
    let req = LeaseRequest {
        lease_id: [11u8; 16],
        requester_device_id: [1u8; 32],
        subject_public_key: initial_key.verifying_key().to_bytes(),
        credential_type: LeaseCredentialType::AgentCapabilityToken,
        audience: "prod-api".into(),
        scope: "deploy:read".into(),
        requested_ttl_secs: 600,
        force_command: None,
        plan_hash_hex: None,
    };
    let issued = issue_capability_lease(&root, "ssh-ca", 1, &req, now).unwrap();
    let mut chain = AttenuatedLease {
        root: issued,
        links: vec![],
    };

    let mut current_key = initial_key;
    for hop in 1..=MAX_DELEGATION_DEPTH {
        let next_key = test_key(20 + hop);
        let caveat = CapabilityCaveat {
            allowed_audience: Some("prod-api".into()),
            allowed_command_prefix: Some("git status".into()),
            plan_hash_hex: None,
            read_only: true,
            max_expires_at: now + 600,
            max_delegation_depth: MAX_DELEGATION_DEPTH,
        };
        chain = attenuate_lease(
            &chain,
            &current_key.to_bytes(),
            next_key.verifying_key().to_bytes(),
            caveat,
            now + u64::from(hop),
        )
        .unwrap();
        current_key = next_key;
    }

    assert_eq!(chain.links.len(), usize::from(MAX_DELEGATION_DEPTH));
    let verified = verify_attenuated_lease(&chain, 1, now + 30, None).unwrap();
    assert_eq!(verified.max_delegation_depth, MAX_DELEGATION_DEPTH);

    let extra_key = test_key(99);
    let overflow_caveat = CapabilityCaveat {
        allowed_audience: Some("prod-api".into()),
        allowed_command_prefix: Some("git status".into()),
        plan_hash_hex: None,
        read_only: true,
        max_expires_at: now + 600,
        max_delegation_depth: MAX_DELEGATION_DEPTH,
    };
    let overflow = attenuate_lease(
        &chain,
        &current_key.to_bytes(),
        extra_key.verifying_key().to_bytes(),
        overflow_caveat,
        now + 31,
    );
    assert!(matches!(overflow, Err(ZenvError::InvalidPolicy(_))));
}

#[test]
fn issue_lease_rejects_invalid_ttl_and_expiry_overflow() {
    let root = derive_root(b"correct horse battery staple", None, fast_kdf()).unwrap();
    let subject_pk = test_key(42).verifying_key().to_bytes();

    let base_req = |ttl: u64| LeaseRequest {
        lease_id: [12u8; 16],
        requester_device_id: [2u8; 32],
        subject_public_key: subject_pk,
        credential_type: LeaseCredentialType::AgentCapabilityToken,
        audience: "prod-api".into(),
        scope: "deploy:read".into(),
        requested_ttl_secs: ttl,
        force_command: None,
        plan_hash_hex: None,
    };

    assert!(matches!(
        issue_capability_lease(&root, "ssh-ca", 1, &base_req(0), 1_750_000_000),
        Err(ZenvError::InvalidPolicy(_))
    ));
    assert!(matches!(
        issue_capability_lease(
            &root,
            "ssh-ca",
            1,
            &base_req(MAX_LEASE_TTL_SECS + 1),
            1_750_000_000
        ),
        Err(ZenvError::InvalidPolicy(_))
    ));
    assert!(matches!(
        issue_capability_lease(&root, "ssh-ca", 1, &base_req(60), u64::MAX),
        Err(ZenvError::InvalidPolicy(_))
    ));
}

#[test]
fn verify_receipt_bundle_rejects_empty_slice() {
    assert!(matches!(
        verify_receipt_bundle(&[]),
        Err(ZenvError::InvalidPolicy(_))
    ));
}

#[test]
fn pq_hybrid_handles_empty_and_64kib_plaintexts_and_rejects_bad_version_or_truncated_ct() {
    let kp = generate_pq_hybrid_keypair().unwrap();
    let x25519_pk: [u8; 32] = hex::decode(&kp.x25519_public_hex).unwrap().try_into().unwrap();
    let x25519_sk: [u8; 32] = hex::decode(&kp.x25519_secret_hex).unwrap().try_into().unwrap();
    let ek_bytes = hex::decode(&kp.mlkem768_ek_hex).unwrap();
    let dk_bytes = hex::decode(&kp.mlkem768_dk_hex).unwrap();

    let empty_env = hybrid_seal_pq(&x25519_pk, &ek_bytes, b"").unwrap();
    let empty_pt = hybrid_open_pq(&x25519_sk, &dk_bytes, &empty_env).unwrap();
    assert!(empty_pt.is_empty());

    let large_pt = vec![0x5Au8; 64 * 1024];
    let large_env = hybrid_seal_pq(&x25519_pk, &ek_bytes, &large_pt).unwrap();
    let opened_large = hybrid_open_pq(&x25519_sk, &dk_bytes, &large_env).unwrap();
    assert_eq!(opened_large, large_pt);

    let mut bad_version = empty_env.clone();
    bad_version.version = 1;
    assert!(matches!(
        hybrid_open_pq(&x25519_sk, &dk_bytes, &bad_version),
        Err(ZenvError::Encoding(_))
    ));

    let mut truncated_ct = empty_env;
    truncated_ct.mlkem768_ct.truncate(16);
    assert!(matches!(
        hybrid_open_pq(&x25519_sk, &dk_bytes, &truncated_ct),
        Err(ZenvError::Encoding(_))
    ));
}

#[test]
fn rpc_session_cache_reuses_root_and_lock_session_clears_it() {
    let req = serde_json::json!({
        "op": "derive_ssh",
        "master_secret": "correct horse battery staple",
        "label": "laptop-main",
        "epoch": 1,
        "memory_kib": 64,
        "iterations": 1
    })
    .to_string();

    let first: serde_json::Value = serde_json::from_str(&zenv_core::rpc::dispatch(&req)).unwrap();
    assert_eq!(first["ok"], true);

    let second: serde_json::Value = serde_json::from_str(&zenv_core::rpc::dispatch(&req)).unwrap();
    assert_eq!(second["ok"], true);
    assert_eq!(first["data"]["public_openssh"], second["data"]["public_openssh"]);
    assert_eq!(
        first["data"]["fingerprint_sha256"],
        second["data"]["fingerprint_sha256"]
    );

    let other_secret_req = serde_json::json!({
        "op": "derive_ssh",
        "master_secret": "different horse battery staple",
        "label": "laptop-main",
        "epoch": 1,
        "memory_kib": 64,
        "iterations": 1
    })
    .to_string();
    let other: serde_json::Value =
        serde_json::from_str(&zenv_core::rpc::dispatch(&other_secret_req)).unwrap();
    assert_eq!(other["ok"], true);
    assert_ne!(
        first["data"]["public_openssh"],
        other["data"]["public_openssh"]
    );

    let lock_resp: serde_json::Value = serde_json::from_str(&zenv_core::rpc::dispatch(
        &serde_json::json!({ "op": "lock_session" }).to_string(),
    ))
    .unwrap();
    assert_eq!(lock_resp["ok"], true);
    assert_eq!(lock_resp["data"]["locked"], true);

    let after_lock: serde_json::Value =
        serde_json::from_str(&zenv_core::rpc::dispatch(&req)).unwrap();
    assert_eq!(after_lock["ok"], true);
    assert_eq!(
        first["data"]["public_openssh"],
        after_lock["data"]["public_openssh"]
    );
}

fn issue_lease_rpc(subject_public_key_hex: Option<&str>) -> serde_json::Value {
    let mut req = serde_json::json!({
        "op": "issue_lease",
        "master_secret": "correct horse battery staple",
        "authority_scope": "prod-ssh",
        "authority_epoch": 1,
        "audience": "bastion.internal",
        "scope": "deploy",
        "ttl_secs": 600,
        "now_unix": 1_700_000_000u64,
        "memory_kib": 64,
        "iterations": 1
    });
    if let Some(key) = subject_public_key_hex {
        req["subject_public_key_hex"] = key.into();
    }
    serde_json::from_str(&zenv_core::rpc::dispatch(&req.to_string())).unwrap()
}

#[test]
fn issue_lease_certifies_a_caller_supplied_public_key_without_a_private_key() {
    let public_key = test_key(41).verifying_key().to_bytes();
    let resp = issue_lease_rpc(Some(&hex::encode(public_key)));

    assert_eq!(resp["ok"], true);
    assert!(resp["data"].get("subject_signing_key_hex").is_none());
    assert_eq!(
        resp["data"]["lease"]["subject_public_key"],
        serde_json::json!(public_key)
    );
}

#[test]
fn issue_lease_without_a_public_key_returns_the_matching_private_key() {
    let resp = issue_lease_rpc(None);

    assert_eq!(resp["ok"], true);
    let mut seed = [0u8; 32];
    hex::decode_to_slice(
        resp["data"]["subject_signing_key_hex"].as_str().unwrap(),
        &mut seed,
    )
    .unwrap();
    assert_eq!(
        resp["data"]["lease"]["subject_public_key"],
        serde_json::json!(SigningKey::from_bytes(&seed).verifying_key().to_bytes())
    );
}

#[test]
fn issue_lease_rejects_an_invalid_caller_supplied_public_key() {
    // Neutral element: a valid curve point of small order.
    let small_order = format!("01{}", "00".repeat(31));
    // y = 2 has no matching x, so this is not a point on the curve.
    let off_curve = format!("02{}", "00".repeat(31));
    let bad_keys = [
        String::new(),
        "zz".repeat(32),
        "ab".repeat(31),
        "ab".repeat(33),
        small_order,
        off_curve,
    ];

    for key in &bad_keys {
        let resp = issue_lease_rpc(Some(key));
        assert_eq!(resp["ok"], false, "accepted {key:?}");
        assert!(resp.get("data").is_none_or(serde_json::Value::is_null));
    }
}
