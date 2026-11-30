// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 ashroxy

use core::fmt;

use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::ZenvError;

pub const MIN_MASTER_SECRET_BYTES: usize = 8;

/// Salt domain for root derivation. Because deterministic derivation may run
/// before any device state exists, the base salt is public and fixed; security
/// rests on Argon2id memory cost and master-secret entropy.
const ROOT_SALT_DOMAIN: &[u8] = b"zenv/v2/argon2id-root";
const ROOT_MIX_INFO: &[u8] = b"zenv/v2/root-prf-mix";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        // 64 MiB balances mobile RAM budgets with OWASP Argon2id guidance.
        Self {
            memory_kib: 65_536,
            iterations: 3,
            parallelism: 1,
        }
    }
}

impl KdfParams {
    pub fn validate(&self) -> Result<(), ZenvError> {
        if self.memory_kib < 8 {
            return Err(ZenvError::InvalidKdfParams("memory_kib must be at least 8"));
        }
        if self.iterations < 1 {
            return Err(ZenvError::InvalidKdfParams("iterations must be at least 1"));
        }
        if self.parallelism < 1 {
            return Err(ZenvError::InvalidKdfParams("parallelism must be at least 1"));
        }
        Ok(())
    }
}

/// 32-byte key material cleared on drop and masked from Debug formatting.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretKey([u8; 32]);

impl SecretKey {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKey([REDACTED])")
    }
}

/// Domain-separated child derivation paths in the identity tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DerivationPath<'a> {
    Password {
        relying_party: &'a str,
        account: &'a str,
        epoch: u32,
    },
    SshEd25519 {
        label: &'a str,
        epoch: u32,
    },
    AgeX25519 {
        label: &'a str,
        epoch: u32,
    },
    TotpSeed {
        issuer: &'a str,
        account: &'a str,
        epoch: u32,
    },
    VaultCapsule {
        scope: &'a str,
    },
    SshAuthorityCa {
        scope: &'a str,
        epoch: u32,
    },
}

/// Derives the 32-byte identity root using Argon2id and optionally mixes a
/// hardware/WebAuthn PRF factor via HKDF-SHA256.
pub fn derive_root(
    master_secret: &[u8],
    device_prf: Option<&[u8]>,
    params: KdfParams,
) -> Result<SecretKey, ZenvError> {
    if master_secret.len() < MIN_MASTER_SECRET_BYTES {
        return Err(ZenvError::WeakMasterSecret {
            min_bytes: MIN_MASTER_SECRET_BYTES,
            actual_bytes: master_secret.len(),
        });
    }
    params.validate()?;

    let argon_params = Params::new(params.memory_kib, params.iterations, params.parallelism, Some(32))
        .map_err(|_| ZenvError::InvalidKdfParams("out-of-range Argon2 parameters"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);

    let salt = Sha256::digest(ROOT_SALT_DOMAIN);
    let mut base_root = [0u8; 32];
    argon2
        .hash_password_into(master_secret, &salt, &mut base_root)
        .map_err(|_| ZenvError::CryptoFailure("argon2id"))?;

    let final_root = match device_prf {
        Some(prf) if !prf.is_empty() => {
            let hk = Hkdf::<Sha256>::new(Some(prf), &base_root);
            let mut mixed = [0u8; 32];
            hk.expand(ROOT_MIX_INFO, &mut mixed)
                .map_err(|_| ZenvError::CryptoFailure("hkdf-root-mix"))?;
            base_root.zeroize();
            mixed
        }
        _ => base_root,
    };

    Ok(SecretKey(final_root))
}

/// Derives a fixed-length subkey for a typed node in the identity tree.
/// Uses length-prefixed canonical encoding so `("ab", "c")` cannot collide with `("a", "bc")`.
pub fn derive_child_bytes<const N: usize>(
    root: &SecretKey,
    path: DerivationPath<'_>,
) -> Result<[u8; N], ZenvError> {
    let mut info = Vec::with_capacity(96);
    match path {
        DerivationPath::Password {
            relying_party,
            account,
            epoch,
        } => {
            push_len_prefixed(&mut info, b"zenv/v2/pw");
            push_len_prefixed(&mut info, relying_party.as_bytes());
            push_len_prefixed(&mut info, account.as_bytes());
            info.extend_from_slice(&epoch.to_be_bytes());
        }
        DerivationPath::SshEd25519 { label, epoch } => {
            push_len_prefixed(&mut info, b"zenv/v2/ssh-ed25519");
            push_len_prefixed(&mut info, label.as_bytes());
            info.extend_from_slice(&epoch.to_be_bytes());
        }
        DerivationPath::AgeX25519 { label, epoch } => {
            push_len_prefixed(&mut info, b"zenv/v2/age-x25519");
            push_len_prefixed(&mut info, label.as_bytes());
            info.extend_from_slice(&epoch.to_be_bytes());
        }
        DerivationPath::TotpSeed {
            issuer,
            account,
            epoch,
        } => {
            push_len_prefixed(&mut info, b"zenv/v2/totp");
            push_len_prefixed(&mut info, issuer.as_bytes());
            push_len_prefixed(&mut info, account.as_bytes());
            info.extend_from_slice(&epoch.to_be_bytes());
        }
        DerivationPath::VaultCapsule { scope } => {
            push_len_prefixed(&mut info, b"zenv/v2/capsule");
            push_len_prefixed(&mut info, scope.as_bytes());
        }
        DerivationPath::SshAuthorityCa { scope, epoch } => {
            push_len_prefixed(&mut info, b"zenv/v2/ssh-ca");
            push_len_prefixed(&mut info, scope.as_bytes());
            info.extend_from_slice(&epoch.to_be_bytes());
        }
    }

    let hk = Hkdf::<Sha256>::from_prk(root.as_bytes())
        .map_err(|_| ZenvError::CryptoFailure("hkdf-prk"))?;
    let mut out = [0u8; N];
    let result = hk
        .expand(&info, &mut out)
        .map_err(|_| ZenvError::CryptoFailure("hkdf-expand"));
    info.zeroize();
    result?;
    Ok(out)
}

pub fn derive_child_key(root: &SecretKey, path: DerivationPath<'_>) -> Result<SecretKey, ZenvError> {
    let bytes = derive_child_bytes::<32>(root, path)?;
    Ok(SecretKey(bytes))
}

fn push_len_prefixed(buf: &mut Vec<u8>, slice: &[u8]) {
    let len = slice.len() as u32;
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(slice);
}
