// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 ashroxy

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::error::ZenvError;
use crate::kdf::{derive_child_bytes, DerivationPath, SecretKey};

pub const MAX_LEASE_TTL_SECS: u64 = 24 * 60 * 60;
const SSH_CERT_TYPE_USER: u32 = 1;
const SSH_CERT_ALGO: &[u8] = b"ssh-ed25519-cert-v01@openssh.com";
const LEASE_TOKEN_DOMAIN: &[u8] = b"zenv/v2/lease-token:";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LeaseCredentialType {
    SshCertificate,
    AgentCapabilityToken,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseRequest {
    pub lease_id: [u8; 16],
    pub requester_device_id: [u8; 32],
    pub subject_public_key: [u8; 32],
    pub credential_type: LeaseCredentialType,
    pub audience: String,
    pub scope: String,
    pub requested_ttl_secs: u64,
    pub force_command: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssuedLease {
    pub lease_id: [u8; 16],
    pub authority_scope: String,
    pub authority_public_key: [u8; 32],
    pub subject_public_key: [u8; 32],
    pub credential_type: LeaseCredentialType,
    pub audience: String,
    pub scope: String,
    pub issued_at: u64,
    pub expires_at: u64,
    pub revocation_epoch: u32,
    pub certificate_openssh: Option<String>,
    pub token_signature: Vec<u8>,
}

#[derive(Serialize)]
struct LeaseClaimRef<'a> {
    lease_id: &'a [u8; 16],
    authority_scope: &'a str,
    subject_public_key: &'a [u8; 32],
    credential_type: LeaseCredentialType,
    audience: &'a str,
    scope: &'a str,
    issued_at: u64,
    expires_at: u64,
    revocation_epoch: u32,
}

/// Derives the Authority CA public key for a scope + epoch so remote SSH servers
/// or local verifiers can pin the CA without touching private key material.
pub fn derive_authority_ca_public_key(
    root: &SecretKey,
    authority_scope: &str,
    authority_epoch: u32,
) -> Result<String, ZenvError> {
    let mut ca_seed = derive_child_bytes::<32>(
        root,
        DerivationPath::SshAuthorityCa {
            scope: authority_scope,
            epoch: authority_epoch,
        },
    )?;
    let signing = SigningKey::from_bytes(&ca_seed);
    ca_seed.zeroize();

    let mut pub_blob = Vec::with_capacity(51);
    push_ssh_string(&mut pub_blob, b"ssh-ed25519");
    push_ssh_string(&mut pub_blob, &signing.verifying_key().to_bytes());
    Ok(format!(
        "ssh-ed25519 {} zenv-ca:{authority_scope}:e{authority_epoch}",
        STANDARD.encode(&pub_blob)
    ))
}

/// Issues a bounded, epoch-pinned capability lease (and an OpenSSH user certificate
/// when requested) from the phone's authority root without exporting long-lived secrets.
pub fn issue_capability_lease(
    root: &SecretKey,
    authority_scope: &str,
    authority_epoch: u32,
    req: &LeaseRequest,
    now_unix: u64,
) -> Result<IssuedLease, ZenvError> {
    if authority_scope.trim().is_empty() || req.audience.trim().is_empty() || req.scope.trim().is_empty() {
        return Err(ZenvError::InvalidPolicy("authority scope, audience, and scope cannot be empty"));
    }
    if req.requested_ttl_secs == 0 || req.requested_ttl_secs > MAX_LEASE_TTL_SECS {
        return Err(ZenvError::InvalidPolicy("lease TTL must be between 1s and 24h"));
    }

    let expires_at = now_unix
        .checked_add(req.requested_ttl_secs)
        .ok_or(ZenvError::InvalidPolicy("lease expiry overflow"))?;

    let mut ca_seed = derive_child_bytes::<32>(
        root,
        DerivationPath::SshAuthorityCa {
            scope: authority_scope,
            epoch: authority_epoch,
        },
    )?;
    let ca_signing = SigningKey::from_bytes(&ca_seed);
    ca_seed.zeroize();
    let authority_public_key = ca_signing.verifying_key().to_bytes();

    let certificate_openssh = match req.credential_type {
        LeaseCredentialType::SshCertificate => Some(encode_ssh_user_cert(
            &ca_signing,
            req,
            authority_epoch,
            now_unix,
            expires_at,
        )),
        LeaseCredentialType::AgentCapabilityToken => None,
    };

    let claim_bytes = canonical_claim_bytes(
        &req.lease_id,
        authority_scope,
        &req.subject_public_key,
        req.credential_type,
        &req.audience,
        &req.scope,
        now_unix,
        expires_at,
        authority_epoch,
    )?;
    let sig: Signature = ca_signing.sign(&claim_bytes);

    Ok(IssuedLease {
        lease_id: req.lease_id,
        authority_scope: authority_scope.to_string(),
        authority_public_key,
        subject_public_key: req.subject_public_key,
        credential_type: req.credential_type,
        audience: req.audience.clone(),
        scope: req.scope.clone(),
        issued_at: now_unix,
        expires_at,
        revocation_epoch: authority_epoch,
        certificate_openssh,
        token_signature: sig.to_bytes().to_vec(),
    })
}

/// Verifies signature, current revocation epoch, and lease expiry window.
pub fn verify_lease(
    lease: &IssuedLease,
    current_epoch: u32,
    now_unix: u64,
) -> Result<(), ZenvError> {
    if lease.revocation_epoch != current_epoch {
        return Err(ZenvError::LeaseStaleEpoch);
    }
    if now_unix < lease.issued_at || now_unix >= lease.expires_at {
        return Err(ZenvError::LeaseExpired);
    }

    let claim_bytes = canonical_claim_bytes(
        &lease.lease_id,
        &lease.authority_scope,
        &lease.subject_public_key,
        lease.credential_type,
        &lease.audience,
        &lease.scope,
        lease.issued_at,
        lease.expires_at,
        lease.revocation_epoch,
    )?;

    let vk = VerifyingKey::from_bytes(&lease.authority_public_key)
        .map_err(|_| ZenvError::InvalidSignature)?;
    let sig_bytes: [u8; 64] = lease
        .token_signature
        .as_slice()
        .try_into()
        .map_err(|_| ZenvError::InvalidSignature)?;
    let sig = Signature::from_bytes(&sig_bytes);
    vk.verify(&claim_bytes, &sig)
        .map_err(|_| ZenvError::InvalidSignature)
}

#[allow(clippy::too_many_arguments)]
fn canonical_claim_bytes(
    lease_id: &[u8; 16],
    authority_scope: &str,
    subject_public_key: &[u8; 32],
    credential_type: LeaseCredentialType,
    audience: &str,
    scope: &str,
    issued_at: u64,
    expires_at: u64,
    revocation_epoch: u32,
) -> Result<Vec<u8>, ZenvError> {
    let encoded = postcard::to_allocvec(&LeaseClaimRef {
        lease_id,
        authority_scope,
        subject_public_key,
        credential_type,
        audience,
        scope,
        issued_at,
        expires_at,
        revocation_epoch,
    })
    .map_err(|_| ZenvError::Encoding("encode lease claim"))?;

    let mut out = Vec::with_capacity(LEASE_TOKEN_DOMAIN.len() + encoded.len());
    out.extend_from_slice(LEASE_TOKEN_DOMAIN);
    out.extend_from_slice(&encoded);
    Ok(out)
}

fn encode_ssh_user_cert(
    ca_signing: &SigningKey,
    req: &LeaseRequest,
    authority_epoch: u32,
    valid_after: u64,
    valid_before: u64,
) -> String {
    let mut nonce = [0u8; 32];
    OsRng.fill_bytes(&mut nonce);

    let mut principals = Vec::with_capacity(32);
    push_ssh_string(&mut principals, req.scope.as_bytes());

    let mut critical_options = Vec::new();
    if let Some(cmd) = &req.force_command {
        push_ssh_string(&mut critical_options, b"force-command");
        let mut cmd_wrapped = Vec::with_capacity(cmd.len() + 4);
        push_ssh_string(&mut cmd_wrapped, cmd.as_bytes());
        push_ssh_string(&mut critical_options, &cmd_wrapped);
    }

    let mut extensions = Vec::with_capacity(32);
    push_ssh_string(&mut extensions, b"permit-pty");
    push_ssh_string(&mut extensions, b"");

    let mut ca_pub_blob = Vec::with_capacity(51);
    push_ssh_string(&mut ca_pub_blob, b"ssh-ed25519");
    push_ssh_string(&mut ca_pub_blob, &ca_signing.verifying_key().to_bytes());

    let key_id = format!(
        "zenv:{}:e{authority_epoch}",
        hex_short(&req.lease_id)
    );

    let mut cert = Vec::with_capacity(320);
    push_ssh_string(&mut cert, SSH_CERT_ALGO);
    push_ssh_string(&mut cert, &nonce);
    push_ssh_string(&mut cert, &req.subject_public_key);
    cert.extend_from_slice(&valid_after.to_be_bytes());
    cert.extend_from_slice(&SSH_CERT_TYPE_USER.to_be_bytes());
    push_ssh_string(&mut cert, key_id.as_bytes());
    push_ssh_string(&mut cert, &principals);
    cert.extend_from_slice(&valid_after.to_be_bytes());
    cert.extend_from_slice(&valid_before.to_be_bytes());
    push_ssh_string(&mut cert, &critical_options);
    push_ssh_string(&mut cert, &extensions);
    push_ssh_string(&mut cert, b"");
    push_ssh_string(&mut cert, &ca_pub_blob);

    let sig: Signature = ca_signing.sign(&cert);
    let mut sig_blob = Vec::with_capacity(83);
    push_ssh_string(&mut sig_blob, b"ssh-ed25519");
    push_ssh_string(&mut sig_blob, &sig.to_bytes());
    push_ssh_string(&mut cert, &sig_blob);

    format!(
        "ssh-ed25519-cert-v01@openssh.com {} zenv:{}",
        STANDARD.encode(&cert),
        req.audience
    )
}

fn push_ssh_string(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = bytes.len() as u32;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
}

fn hex_short(bytes: &[u8; 16]) -> String {
    let mut out = String::with_capacity(16);
    for b in &bytes[..8] {
        use core::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}
