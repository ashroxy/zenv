// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 ashroxy

pub mod capsule;
pub mod error;
pub mod kdf;
pub mod keys;
pub mod lease;
pub mod log;
pub mod password;
pub mod recovery;
pub mod rpc;

pub use capsule::{open_capsule, seal_capsule, CredentialKind, PolicyCapsule, SealedCapsule};
pub use error::ZenvError;
pub use kdf::{derive_child_bytes, derive_child_key, derive_root, DerivationPath, KdfParams, SecretKey};
pub use keys::{compute_totp, derive_age_x25519, derive_ssh_ed25519, derive_totp_secret, AgeIdentity, SecretString, SshKeypair};
pub use lease::{derive_authority_ca_public_key, issue_capability_lease, verify_lease, IssuedLease, LeaseCredentialType, LeaseRequest};
pub use log::{BranchAction, BranchCandidate, EntryResolution, EventLog, EventPayload, MaterializedState, SignedEvent};
pub use password::{project_password, PasswordPolicy};
pub use recovery::{create_recovery_bundle, recover_capsule_from_shares, RecoveryBundle, RecoveryShare};
