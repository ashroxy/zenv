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
pub const MAX_DELEGATION_DEPTH: u8 = 16;
const SSH_CERT_TYPE_USER: u32 = 1;
const SSH_CERT_ALGO: &[u8] = b"ssh-ed25519-cert-v01@openssh.com";
const LEASE_TOKEN_DOMAIN: &[u8] = b"zenv/v2/lease-token:";
const PLAN_HASH_DOMAIN: &[u8] = b"zenv/v2/plan-hash:";
const DELEGATION_LINK_DOMAIN: &[u8] = b"zenv/v2/delegation:";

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
    #[serde(default)]
    pub plan_hash_hex: Option<String>,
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
    #[serde(default)]
    pub plan_hash_hex: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityCaveat {
    pub allowed_audience: Option<String>,
    pub allowed_command_prefix: Option<String>,
    pub plan_hash_hex: Option<String>,
    pub read_only: bool,
    pub max_expires_at: u64,
    pub max_delegation_depth: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DelegationLink {
    pub link_id: [u8; 16],
    pub delegator_public_key: [u8; 32],
    pub delegate_public_key: [u8; 32],
    pub caveat: CapabilityCaveat,
    pub issued_at: u64,
    pub signature: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttenuatedLease {
    pub root: IssuedLease,
    pub links: Vec<DelegationLink>,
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
    plan_hash_hex: Option<&'a str>,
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
        req.plan_hash_hex.as_deref(),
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
        plan_hash_hex: req.plan_hash_hex.clone(),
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
        lease.plan_hash_hex.as_deref(),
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

/// Computes a domain-separated BLAKE3 plan hash over length-prefixed execution fields.
pub fn compute_plan_hash(
    target: &str,
    principal: &str,
    command: &str,
    args_canonical: &str,
) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(PLAN_HASH_DOMAIN);
    for field in [target, principal, command, args_canonical] {
        hasher.update(&(field.len() as u64).to_le_bytes());
        hasher.update(field.as_bytes());
    }
    let hash = hasher.finalize();
    hex::encode(hash.as_bytes())
}

/// Appends an offline-attenuated delegation link signed by the current leaf key.
pub fn attenuate_lease(
    chain: &AttenuatedLease,
    delegator_signing_key_bytes: &[u8; 32],
    delegate_public_key: [u8; 32],
    caveat: CapabilityCaveat,
    now_unix: u64,
) -> Result<AttenuatedLease, ZenvError> {
    let parent_caveat =
        verify_attenuated_lease(chain, chain.root.revocation_epoch, now_unix, None)?;

    if caveat.max_expires_at <= now_unix {
        return Err(ZenvError::LeaseExpired);
    }

    let _ = narrow_caveat(&parent_caveat, &caveat, chain.links.len() + 1)?;

    let mut key_copy = *delegator_signing_key_bytes;
    let signing_key = SigningKey::from_bytes(&key_copy);
    key_copy.zeroize();
    let delegator_pk = signing_key.verifying_key().to_bytes();

    let expected_leaf_pk = chain
        .links
        .last()
        .map_or(chain.root.subject_public_key, |link| link.delegate_public_key);
    if delegator_pk != expected_leaf_pk {
        return Err(ZenvError::UnauthorizedDevice);
    }

    let link_index = u32::try_from(chain.links.len())
        .map_err(|_| ZenvError::InvalidPolicy("delegation chain index overflow"))?;
    let msg = canonical_delegation_bytes(
        &chain.root.lease_id,
        link_index,
        &delegator_pk,
        &delegate_public_key,
        &caveat,
        now_unix,
    )?;
    let sig: Signature = signing_key.sign(&msg);

    let mut link_id = [0u8; 16];
    OsRng.fill_bytes(&mut link_id);

    let mut links = chain.links.clone();
    links.push(DelegationLink {
        link_id,
        delegator_public_key: delegator_pk,
        delegate_public_key,
        caveat,
        issued_at: now_unix,
        signature: sig.to_bytes().to_vec(),
    });

    Ok(AttenuatedLease {
        root: chain.root.clone(),
        links,
    })
}

/// Verifies the root lease, every delegation signature, monotonic narrowing, and optional plan-hash pinning.
pub fn verify_attenuated_lease(
    chain: &AttenuatedLease,
    current_epoch: u32,
    now_unix: u64,
    expected_plan_hash: Option<&str>,
) -> Result<CapabilityCaveat, ZenvError> {
    verify_lease(&chain.root, current_epoch, now_unix)?;

    if let (Some(expected), Some(pinned)) = (expected_plan_hash, chain.root.plan_hash_hex.as_deref()) {
        if pinned != expected {
            return Err(ZenvError::HashMismatch);
        }
    }

    let mut effective = root_caveat(&chain.root);
    let mut expected_delegator_pk = chain.root.subject_public_key;

    for (idx, link) in chain.links.iter().enumerate() {
        if link.delegator_public_key != expected_delegator_pk {
            return Err(ZenvError::UnauthorizedDevice);
        }

        let link_index = u32::try_from(idx)
            .map_err(|_| ZenvError::InvalidPolicy("delegation chain index overflow"))?;
        let msg = canonical_delegation_bytes(
            &chain.root.lease_id,
            link_index,
            &link.delegator_public_key,
            &link.delegate_public_key,
            &link.caveat,
            link.issued_at,
        )?;
        let vk = VerifyingKey::from_bytes(&link.delegator_public_key)
            .map_err(|_| ZenvError::InvalidSignature)?;
        let sig_bytes: [u8; 64] = link
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| ZenvError::InvalidSignature)?;
        let sig = Signature::from_bytes(&sig_bytes);
        vk.verify(&msg, &sig)
            .map_err(|_| ZenvError::InvalidSignature)?;

        effective = narrow_caveat(&effective, &link.caveat, idx + 1)?;
        if now_unix < link.issued_at || now_unix >= effective.max_expires_at {
            return Err(ZenvError::LeaseExpired);
        }

        expected_delegator_pk = link.delegate_public_key;
    }

    if let Some(expected) = expected_plan_hash {
        if effective.plan_hash_hex.as_deref() != Some(expected) {
            return Err(ZenvError::HashMismatch);
        }
    }

    Ok(effective)
}

fn root_caveat(root: &IssuedLease) -> CapabilityCaveat {
    CapabilityCaveat {
        allowed_audience: (!root.audience.is_empty()).then(|| root.audience.clone()),
        allowed_command_prefix: None,
        plan_hash_hex: root.plan_hash_hex.clone(),
        read_only: false,
        max_expires_at: root.expires_at,
        max_delegation_depth: MAX_DELEGATION_DEPTH,
    }
}

fn narrow_caveat(
    parent: &CapabilityCaveat,
    child: &CapabilityCaveat,
    link_depth: usize,
) -> Result<CapabilityCaveat, ZenvError> {
    if child.max_delegation_depth > MAX_DELEGATION_DEPTH {
        return Err(ZenvError::InvalidPolicy("delegation depth exceeds maximum"));
    }
    if link_depth > usize::from(parent.max_delegation_depth)
        || child.max_delegation_depth > parent.max_delegation_depth
    {
        return Err(ZenvError::InvalidPolicy("delegation depth exceeds parent limit"));
    }
    if child.max_expires_at > parent.max_expires_at {
        return Err(ZenvError::InvalidPolicy("caveat extends lease expiry"));
    }
    if parent.read_only && !child.read_only {
        return Err(ZenvError::InvalidPolicy("cannot clear read_only caveat"));
    }

    let allowed_audience = match (&parent.allowed_audience, &child.allowed_audience) {
        (Some(p_aud), None) => Some(p_aud.clone()),
        (Some(p_aud), Some(c_aud)) if c_aud == p_aud => Some(p_aud.clone()),
        (Some(_), Some(_)) => {
            return Err(ZenvError::InvalidPolicy("cannot switch pinned audience"));
        }
        (None, Some(c_aud)) => {
            if c_aud.trim().is_empty() {
                return Err(ZenvError::InvalidPolicy("allowed_audience cannot be empty"));
            }
            Some(c_aud.clone())
        }
        (None, None) => None,
    };

    let allowed_command_prefix = match (&parent.allowed_command_prefix, &child.allowed_command_prefix) {
        (Some(p_cmd), None) => Some(p_cmd.clone()),
        (Some(p_cmd), Some(c_cmd)) if c_cmd.starts_with(p_cmd.as_str()) => Some(c_cmd.clone()),
        (Some(_), Some(_)) => {
            return Err(ZenvError::InvalidPolicy("cannot widen command prefix"));
        }
        (None, Some(c_cmd)) => Some(c_cmd.clone()),
        (None, None) => None,
    };

    let plan_hash_hex = match (&parent.plan_hash_hex, &child.plan_hash_hex) {
        (Some(p_hash), None) => Some(p_hash.clone()),
        (Some(p_hash), Some(c_hash)) if c_hash == p_hash => Some(p_hash.clone()),
        (Some(_), Some(_)) => {
            return Err(ZenvError::InvalidPolicy("cannot alter pinned plan hash"));
        }
        (None, Some(c_hash)) => Some(c_hash.clone()),
        (None, None) => None,
    };

    Ok(CapabilityCaveat {
        allowed_audience,
        allowed_command_prefix,
        plan_hash_hex,
        read_only: parent.read_only || child.read_only,
        max_expires_at: child.max_expires_at,
        max_delegation_depth: child.max_delegation_depth,
    })
}

fn canonical_delegation_bytes(
    lease_id: &[u8; 16],
    link_index: u32,
    delegator_pk: &[u8; 32],
    delegate_pk: &[u8; 32],
    caveat: &CapabilityCaveat,
    issued_at: u64,
) -> Result<Vec<u8>, ZenvError> {
    postcard::to_allocvec(&(
        DELEGATION_LINK_DOMAIN,
        lease_id,
        link_index,
        delegator_pk,
        delegate_pk,
        caveat,
        issued_at,
    ))
    .map_err(|_| ZenvError::Encoding("encode delegation link"))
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
    plan_hash_hex: Option<&str>,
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
        plan_hash_hex,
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
