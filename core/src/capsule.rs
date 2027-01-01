// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 ashroxy

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::error::ZenvError;
use crate::kdf::SecretKey;
use crate::password::PasswordPolicy;

const CAPSULE_AAD_PREFIX: &[u8] = b"zenv/v2/capsule:";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CredentialKind {
    DerivedPassword,
    DerivedTotp,
    ImportedTotp,
    SshEd25519,
    AgeX25519,
    PlatformPasskey,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyCapsule {
    pub stable_id: [u8; 16],
    pub relying_party_id: String,
    pub account_hint: String,
    pub password_policy: PasswordPolicy,
    pub rotation_epoch: u32,
    pub preferred_credential: CredentialKind,
    /// Reference ID for a platform-bound WebAuthn credential (never treated as a secret).
    pub passkey_credential_id: Option<Vec<u8>>,
    /// Encrypted storage slot for third-party issued TOTP secrets that cannot be derived.
    pub imported_secret: Option<Vec<u8>>,
    pub tombstone: bool,
    /// The profile whose id is in the salt of a v2 password. `None` for a v1
    /// password, which has no profile in it, and in capsules from before this.
    #[serde(default)]
    pub profile_id: Option<String>,
}

impl Drop for PolicyCapsule {
    fn drop(&mut self) {
        if let Some(secret) = &mut self.imported_secret {
            secret.zeroize();
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedCapsule {
    pub stable_id: [u8; 16],
    pub nonce: [u8; 24],
    pub ciphertext: Vec<u8>,
}

fn build_aad(stable_id: &[u8; 16]) -> [u8; 32] {
    let mut aad = [0u8; 32];
    aad[..16].copy_from_slice(CAPSULE_AAD_PREFIX);
    aad[16..].copy_from_slice(stable_id);
    aad
}

/// Seals a policy capsule with XChaCha20-Poly1305 bound to `stable_id` AAD.
pub fn seal_capsule(capsule: &PolicyCapsule, key: &SecretKey) -> Result<SealedCapsule, ZenvError> {
    if capsule.relying_party_id.trim().is_empty() {
        return Err(ZenvError::InvalidPolicy("relying_party_id cannot be empty"));
    }
    capsule.password_policy.validate()?;

    let mut plaintext =
        postcard::to_allocvec(capsule).map_err(|_| ZenvError::Encoding("serialize capsule"))?;
    let mut nonce_bytes = [0u8; 24];
    OsRng.fill_bytes(&mut nonce_bytes);

    let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
    let aad = build_aad(&capsule.stable_id);
    let result = cipher.encrypt(
        XNonce::from_slice(&nonce_bytes),
        Payload {
            msg: &plaintext,
            aad: &aad,
        },
    );
    plaintext.zeroize();

    let ciphertext = result.map_err(|_| ZenvError::CryptoFailure("seal-capsule"))?;
    Ok(SealedCapsule {
        stable_id: capsule.stable_id,
        nonce: nonce_bytes,
        ciphertext,
    })
}

/// postcard stores no field names, so `serde(default)` can't fill in what an
/// older capsule doesn't have: it just ends where the tag of `profile_id` would
/// be. A zero there means `None`.
fn decode_capsule(plaintext: &[u8]) -> Result<PolicyCapsule, postcard::Error> {
    postcard::from_bytes(plaintext).or_else(|_| {
        let mut padded = Zeroizing::new(Vec::with_capacity(plaintext.len() + 1));
        padded.extend_from_slice(plaintext);
        padded.push(0);
        postcard::from_bytes(&padded)
    })
}

/// Opens and authenticates a sealed policy capsule, verifying its `stable_id` matches AAD.
pub fn open_capsule(sealed: &SealedCapsule, key: &SecretKey) -> Result<PolicyCapsule, ZenvError> {
    let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
    let aad = build_aad(&sealed.stable_id);
    let mut plaintext = cipher
        .decrypt(
            XNonce::from_slice(&sealed.nonce),
            Payload {
                msg: &sealed.ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| ZenvError::CryptoFailure("open-capsule"))?;

    let decoded =
        decode_capsule(&plaintext).map_err(|_| ZenvError::Encoding("deserialize capsule"));
    plaintext.zeroize();

    let capsule = decoded?;
    if capsule.stable_id != sealed.stable_id {
        return Err(ZenvError::CryptoFailure("capsule id mismatch"));
    }
    Ok(capsule)
}
