// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 ashroxy

use ed25519_dalek::SigningKey;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::capsule::{CredentialKind, PolicyCapsule, SealedCapsule};
use crate::error::ZenvError;
use crate::kdf::{derive_child_key, derive_root, DerivationPath, KdfParams, SecretKey};
use crate::keys::{compute_totp, derive_age_x25519, derive_ssh_ed25519, derive_totp_secret};
use crate::lease::{
    derive_authority_ca_public_key, issue_capability_lease, verify_lease, IssuedLease,
    LeaseCredentialType, LeaseRequest,
};
use crate::password::{project_password, PasswordPolicy};
use crate::recovery::{
    create_recovery_bundle, recover_capsule_from_shares, RecoveryBundle, RecoveryShare,
};

#[derive(Debug, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum RpcRequest {
    DerivePassword {
        master_secret: String,
        device_prf_hex: Option<String>,
        relying_party: String,
        account: String,
        epoch: u32,
        policy: PasswordPolicy,
        memory_kib: Option<u32>,
        iterations: Option<u32>,
    },
    DeriveSsh {
        master_secret: String,
        device_prf_hex: Option<String>,
        label: String,
        epoch: u32,
        memory_kib: Option<u32>,
        iterations: Option<u32>,
    },
    DeriveAge {
        master_secret: String,
        device_prf_hex: Option<String>,
        label: String,
        epoch: u32,
        memory_kib: Option<u32>,
        iterations: Option<u32>,
    },
    DeriveTotp {
        master_secret: String,
        device_prf_hex: Option<String>,
        issuer: String,
        account: String,
        epoch: u32,
        unix_secs: u64,
        period: u64,
        digits: u32,
        memory_kib: Option<u32>,
        iterations: Option<u32>,
    },
    IssueLease {
        master_secret: String,
        device_prf_hex: Option<String>,
        authority_scope: String,
        authority_epoch: u32,
        audience: String,
        scope: String,
        ttl_secs: u64,
        force_command: Option<String>,
        now_unix: u64,
        memory_kib: Option<u32>,
        iterations: Option<u32>,
    },
    VerifyLease {
        lease: IssuedLease,
        current_epoch: u32,
        now_unix: u64,
    },
    CreateRecoveryBundle {
        relying_party_id: String,
        account_hint: String,
        rotation_epoch: u32,
        threshold: u8,
        total_shares: u8,
        share_epoch: u32,
    },
    RecoverFromShares {
        sealed_capsule: SealedCapsule,
        shares: Vec<RecoveryShare>,
    },
}

#[derive(Debug, Serialize)]
struct RpcEnvelope<T: Serialize> {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    data: Option<T>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

/// Dispatches a JSON RPC request against `zenv-core` and returns a JSON response.
/// Shared by WASM and JNI bridges so serialization and error mapping live in one place.
pub fn dispatch(request_json: &str) -> String {
    match dispatch_inner(request_json) {
        Ok(json) => json,
        Err(err) => serde_json::to_string(&RpcEnvelope::<()> {
            ok: false,
            data: None,
            error: Some(err.to_string()),
        })
        .unwrap_or_else(|_| r#"{"ok":false,"error":"serialization failed"}"#.to_string()),
    }
}

fn dispatch_inner(request_json: &str) -> Result<String, ZenvError> {
    let req: RpcRequest = serde_json::from_str(request_json)
        .map_err(|_| ZenvError::Encoding("invalid rpc request json"))?;

    match req {
        RpcRequest::DerivePassword {
            master_secret,
            device_prf_hex,
            relying_party,
            account,
            epoch,
            policy,
            memory_kib,
            iterations,
        } => {
            let root = open_root(&master_secret, device_prf_hex.as_deref(), memory_kib, iterations)?;
            let child = derive_child_key(
                &root,
                DerivationPath::Password {
                    relying_party: &relying_party,
                    account: &account,
                    epoch,
                },
            )?;
            let password = project_password(&child, policy)?;
            ok_json(serde_json::json!({ "password": password }))
        }
        RpcRequest::DeriveSsh {
            master_secret,
            device_prf_hex,
            label,
            epoch,
            memory_kib,
            iterations,
        } => {
            let root = open_root(&master_secret, device_prf_hex.as_deref(), memory_kib, iterations)?;
            let kp = derive_ssh_ed25519(&root, &label, epoch)?;
            ok_json(serde_json::json!({
                "public_openssh": kp.public_openssh,
                "private_openssh_pem": kp.private_openssh_pem.as_str(),
                "fingerprint_sha256": kp.fingerprint_sha256,
            }))
        }
        RpcRequest::DeriveAge {
            master_secret,
            device_prf_hex,
            label,
            epoch,
            memory_kib,
            iterations,
        } => {
            let root = open_root(&master_secret, device_prf_hex.as_deref(), memory_kib, iterations)?;
            let age = derive_age_x25519(&root, &label, epoch)?;
            ok_json(serde_json::json!({
                "public_recipient": age.public_recipient,
                "secret_identity": age.secret_identity.as_str(),
            }))
        }
        RpcRequest::DeriveTotp {
            master_secret,
            device_prf_hex,
            issuer,
            account,
            epoch,
            unix_secs,
            period,
            digits,
            memory_kib,
            iterations,
        } => {
            let root = open_root(&master_secret, device_prf_hex.as_deref(), memory_kib, iterations)?;
            let mut secret = derive_totp_secret(&root, &issuer, &account, epoch)?;
            let code = compute_totp(&secret, unix_secs, period, digits)?;
            secret.zeroize();
            ok_json(serde_json::json!({ "code": code }))
        }
        RpcRequest::IssueLease {
            master_secret,
            device_prf_hex,
            authority_scope,
            authority_epoch,
            audience,
            scope,
            ttl_secs,
            force_command,
            now_unix,
            memory_kib,
            iterations,
        } => {
            let root = open_root(&master_secret, device_prf_hex.as_deref(), memory_kib, iterations)?;
            let ca_pub = derive_authority_ca_public_key(&root, &authority_scope, authority_epoch)?;

            let mut eph_seed = [0u8; 32];
            OsRng.fill_bytes(&mut eph_seed);
            let eph_signing = SigningKey::from_bytes(&eph_seed);
            eph_seed.zeroize();

            let mut lease_id = [0u8; 16];
            OsRng.fill_bytes(&mut lease_id);

            let lease_req = LeaseRequest {
                lease_id,
                requester_device_id: [0u8; 32],
                subject_public_key: eph_signing.verifying_key().to_bytes(),
                credential_type: LeaseCredentialType::SshCertificate,
                audience,
                scope,
                requested_ttl_secs: ttl_secs,
                force_command,
            };

            let lease = issue_capability_lease(
                &root,
                &authority_scope,
                authority_epoch,
                &lease_req,
                now_unix,
            )?;
            ok_json(serde_json::json!({
                "lease_id_hex": hex::encode(lease.lease_id),
                "authority_ca_public_key": ca_pub,
                "certificate_openssh": lease.certificate_openssh,
                "expires_at": lease.expires_at,
                "revocation_epoch": lease.revocation_epoch,
                "lease": lease,
            }))
        }
        RpcRequest::VerifyLease {
            lease,
            current_epoch,
            now_unix,
        } => {
            verify_lease(&lease, current_epoch, now_unix)?;
            ok_json(serde_json::json!({ "valid": true }))
        }
        RpcRequest::CreateRecoveryBundle {
            relying_party_id,
            account_hint,
            rotation_epoch,
            threshold,
            total_shares,
            share_epoch,
        } => {
            let mut stable_id = [0u8; 16];
            OsRng.fill_bytes(&mut stable_id);
            let mut issuer_seed = [0u8; 32];
            OsRng.fill_bytes(&mut issuer_seed);
            let issuer = SigningKey::from_bytes(&issuer_seed);
            issuer_seed.zeroize();

            let capsule = PolicyCapsule {
                stable_id,
                relying_party_id,
                account_hint,
                password_policy: PasswordPolicy::default(),
                rotation_epoch,
                preferred_credential: CredentialKind::SshEd25519,
                passkey_credential_id: None,
                imported_secret: None,
                tombstone: false,
            };

            let bundle: RecoveryBundle =
                create_recovery_bundle(&capsule, threshold, total_shares, share_epoch, &issuer)?;
            ok_json(bundle)
        }
        RpcRequest::RecoverFromShares {
            sealed_capsule,
            shares,
        } => {
            let capsule = recover_capsule_from_shares(&sealed_capsule, &shares, None)?;
            ok_json(capsule)
        }
    }
}

fn open_root(
    master_secret: &str,
    device_prf_hex: Option<&str>,
    memory_kib: Option<u32>,
    iterations: Option<u32>,
) -> Result<SecretKey, ZenvError> {
    let prf_bytes = match device_prf_hex {
        Some(h) if !h.trim().is_empty() => {
            Some(hex::decode(h.trim()).map_err(|_| ZenvError::Encoding("invalid prf hex"))?)
        }
        _ => None,
    };

    let defaults = KdfParams::default();
    let params = KdfParams {
        memory_kib: memory_kib.unwrap_or(defaults.memory_kib),
        iterations: iterations.unwrap_or(defaults.iterations),
        parallelism: defaults.parallelism,
    };

    derive_root(master_secret.as_bytes(), prf_bytes.as_deref(), params)
}

fn ok_json<T: Serialize>(data: T) -> Result<String, ZenvError> {
    serde_json::to_string(&RpcEnvelope {
        ok: true,
        data: Some(data),
        error: None,
    })
    .map_err(|_| ZenvError::Encoding("serialize rpc response"))
}
