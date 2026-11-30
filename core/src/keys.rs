// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 ashroxy

use core::fmt;

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use base64::Engine;
use bech32::{Bech32, Hrp};
use ed25519_dalek::SigningKey;
use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::ZenvError;
use crate::kdf::{derive_child_bytes, DerivationPath, SecretKey};

/// UTF-8 secret wrapper cleared on drop and masked in Debug output.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct SecretString(String);

impl SecretString {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString([REDACTED])")
    }
}

#[derive(Debug, Clone)]
pub struct SshKeypair {
    pub public_openssh: String,
    pub private_openssh_pem: SecretString,
    pub fingerprint_sha256: String,
}

#[derive(Debug, Clone)]
pub struct AgeIdentity {
    pub public_recipient: String,
    pub secret_identity: SecretString,
}

/// Derives an Ed25519 SSH keypair formatted in standard OpenSSH wire + PEM formats.
pub fn derive_ssh_ed25519(
    root: &SecretKey,
    label: &str,
    epoch: u32,
) -> Result<SshKeypair, ZenvError> {
    let mut seed = derive_child_bytes::<32>(root, DerivationPath::SshEd25519 { label, epoch })?;
    let signing = SigningKey::from_bytes(&seed);
    let verifying = signing.verifying_key();
    let pub_bytes = verifying.to_bytes();

    // Wire encoding for `ssh-ed25519`: string("ssh-ed25519") || string(pubkey_32)
    let mut pub_blob = Vec::with_capacity(51);
    push_ssh_bytes(&mut pub_blob, b"ssh-ed25519");
    push_ssh_bytes(&mut pub_blob, &pub_bytes);

    let pub_b64 = STANDARD.encode(&pub_blob);
    let public_openssh = format!("ssh-ed25519 {pub_b64} zenv:{label}:e{epoch}");

    let fp_digest = Sha256::digest(&pub_blob);
    let fingerprint_sha256 = format!("SHA256:{}", STANDARD_NO_PAD.encode(fp_digest));

    let private_openssh_pem = encode_openssh_private_key(&seed, &pub_bytes, &pub_blob, label, epoch);
    seed.zeroize();

    Ok(SshKeypair {
        public_openssh,
        private_openssh_pem,
        fingerprint_sha256,
    })
}

fn encode_openssh_private_key(
    seed: &[u8; 32],
    pub_bytes: &[u8; 32],
    pub_blob: &[u8],
    label: &str,
    epoch: u32,
) -> SecretString {
    // Deterministic checkint derived from public key bytes keeps PEM output reproducible.
    let checkint: [u8; 4] = [pub_bytes[0], pub_bytes[1], pub_bytes[2], pub_bytes[3]];
    let comment = format!("zenv:{label}:e{epoch}");

    let mut priv_section = Vec::with_capacity(160);
    priv_section.extend_from_slice(&checkint);
    priv_section.extend_from_slice(&checkint);
    push_ssh_bytes(&mut priv_section, b"ssh-ed25519");
    push_ssh_bytes(&mut priv_section, pub_bytes);

    // OpenSSH stores 64 bytes: 32-byte seed || 32-byte pubkey.
    let mut keypair_64 = [0u8; 64];
    keypair_64[..32].copy_from_slice(seed);
    keypair_64[32..].copy_from_slice(pub_bytes);
    push_ssh_bytes(&mut priv_section, &keypair_64);
    keypair_64.zeroize();

    push_ssh_bytes(&mut priv_section, comment.as_bytes());
    let mut pad = 1u8;
    while priv_section.len() % 8 != 0 {
        priv_section.push(pad);
        pad = pad.wrapping_add(1);
    }

    let mut raw = Vec::with_capacity(256);
    raw.extend_from_slice(b"openssh-key-v1\0");
    push_ssh_bytes(&mut raw, b"none");
    push_ssh_bytes(&mut raw, b"none");
    push_ssh_bytes(&mut raw, b"");
    raw.extend_from_slice(&1u32.to_be_bytes());
    push_ssh_bytes(&mut raw, pub_blob);
    push_ssh_bytes(&mut raw, &priv_section);
    priv_section.zeroize();

    let b64 = STANDARD.encode(&raw);
    raw.zeroize();

    let mut pem = String::with_capacity(b64.len() + 96);
    pem.push_str("-----BEGIN OPENSSH PRIVATE KEY-----\n");
    for chunk in b64.as_bytes().chunks(70) {
        if let Ok(line) = core::str::from_utf8(chunk) {
            pem.push_str(line);
            pem.push('\n');
        }
    }
    pem.push_str("-----END OPENSSH PRIVATE KEY-----\n");
    SecretString(pem)
}

fn push_ssh_bytes(out: &mut Vec<u8>, slice: &[u8]) {
    let len = slice.len() as u32;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(slice);
}

/// Derives an X25519 Age identity (`age1...` / `AGE-SECRET-KEY-1...`).
pub fn derive_age_x25519(
    root: &SecretKey,
    label: &str,
    epoch: u32,
) -> Result<AgeIdentity, ZenvError> {
    let mut seed = derive_child_bytes::<32>(root, DerivationPath::AgeX25519 { label, epoch })?;
    let secret = StaticSecret::from(seed);
    seed.zeroize();

    let public = X25519PublicKey::from(&secret);
    let pub_hrp = Hrp::parse("age").map_err(|_| ZenvError::Encoding("age hrp"))?;
    let sec_hrp =
        Hrp::parse("age-secret-key-").map_err(|_| ZenvError::Encoding("age-secret hrp"))?;

    let public_recipient = bech32::encode::<Bech32>(pub_hrp, public.as_bytes())
        .map_err(|_| ZenvError::Encoding("age public bech32"))?;

    let mut sec_bytes = secret.to_bytes();
    let encoded_sec = bech32::encode::<Bech32>(sec_hrp, &sec_bytes)
        .map_err(|_| ZenvError::Encoding("age secret bech32"))?
        .to_ascii_uppercase();
    sec_bytes.zeroize();

    Ok(AgeIdentity {
        public_recipient,
        secret_identity: SecretString(encoded_sec),
    })
}

/// Derives a 20-byte TOTP secret for newly provisioned application-controlled accounts.
pub fn derive_totp_secret(
    root: &SecretKey,
    issuer: &str,
    account: &str,
    epoch: u32,
) -> Result<[u8; 20], ZenvError> {
    derive_child_bytes::<20>(
        root,
        DerivationPath::TotpSeed {
            issuer,
            account,
            epoch,
        },
    )
}

/// Computes an RFC 6238 / RFC 4226 HMAC-SHA1 TOTP code.
pub fn compute_totp(
    secret: &[u8],
    unix_secs: u64,
    period: u64,
    digits: u32,
) -> Result<String, ZenvError> {
    if secret.is_empty() {
        return Err(ZenvError::InvalidPolicy("TOTP secret cannot be empty"));
    }
    if period == 0 {
        return Err(ZenvError::InvalidPolicy("TOTP period must be non-zero"));
    }
    if !(6..=8).contains(&digits) {
        return Err(ZenvError::InvalidPolicy("TOTP digits must be 6..=8"));
    }

    let counter = unix_secs / period;
    let mut mac =
        Hmac::<Sha1>::new_from_slice(secret).map_err(|_| ZenvError::CryptoFailure("hmac-sha1"))?;
    mac.update(&counter.to_be_bytes());
    let digest = mac.finalize().into_bytes();

    let offset = usize::from(digest[19] & 0x0f);
    let bin_code = (u32::from(digest[offset] & 0x7f) << 24)
        | (u32::from(digest[offset + 1]) << 16)
        | (u32::from(digest[offset + 2]) << 8)
        | u32::from(digest[offset + 3]);

    let modulo = 10u32.pow(digits);
    let otp = bin_code % modulo;
    Ok(format!("{otp:0width$}", width = digits as usize))
}
