// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 ashroxy

use std::cell::RefCell;
use std::collections::HashSet;

use ed25519_dalek::{SigningKey, VerifyingKey};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::capsule::{CredentialKind, PolicyCapsule, SealedCapsule};
use crate::error::ZenvError;
use crate::kdf::{derive_child_key, derive_root, DerivationPath, KdfParams, SecretKey};
use crate::keys::{compute_totp, derive_age_x25519, derive_ssh_ed25519, derive_totp_secret};
use crate::lease::{
    attenuate_lease, compute_plan_hash, derive_authority_ca_public_key, issue_capability_lease,
    verify_attenuated_lease, verify_lease, AttenuatedLease, CapabilityCaveat, IssuedLease,
    LeaseCredentialType, LeaseRequest,
};
use crate::log::{verify_receipt_bundle, EventId, EventPayload, SignedEvent};
use crate::password::{project_password, PasswordPolicy};
use crate::recovery::{
    create_recovery_bundle, generate_pq_hybrid_keypair, hybrid_open_pq, hybrid_seal_pq,
    recover_capsule_from_shares, PqHybridEnvelope, RecoveryBundle, RecoveryShare,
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
        #[serde(default)]
        plan_hash_hex: Option<String>,
        /// Ed25519 public key to certify. When set, no private key is generated
        /// or returned.
        #[serde(default)]
        subject_public_key_hex: Option<String>,
        now_unix: u64,
        memory_kib: Option<u32>,
        iterations: Option<u32>,
    },
    VerifyLease {
        lease: IssuedLease,
        current_epoch: u32,
        now_unix: u64,
    },
    ComputePlanHash {
        target: String,
        principal: String,
        command: String,
        args_canonical: String,
    },
    AttenuateLease {
        chain: AttenuatedLease,
        delegator_signing_key_hex: String,
        delegate_public_key_hex: String,
        caveat: CapabilityCaveat,
        now_unix: u64,
    },
    VerifyAttenuatedLease {
        chain: AttenuatedLease,
        current_epoch: u32,
        now_unix: u64,
        #[serde(default)]
        expected_plan_hash: Option<String>,
    },
    CreateRecoveryBundle {
        relying_party_id: String,
        account_hint: String,
        rotation_epoch: u32,
        threshold: u8,
        total_shares: u8,
        share_epoch: u32,
        /// The policy of the password that the capsule is for. Without it, the
        /// capsule says how the core derives one by default.
        policy: Option<PasswordPolicy>,
        /// See `PolicyCapsule::profile_id`.
        profile_id: Option<String>,
    },
    RecoverFromShares {
        sealed_capsule: SealedCapsule,
        shares: Vec<RecoveryShare>,
    },
    AppendReceiptEvent {
        master_secret: String,
        device_prf_hex: Option<String>,
        device_label: String,
        parents_hex: Vec<String>,
        lamport: u64,
        payload: EventPayload,
        memory_kib: Option<u32>,
        iterations: Option<u32>,
    },
    VerifyReceiptLog {
        events: Vec<SignedEvent>,
    },
    GeneratePqKeypair,
    SealPqArchive {
        x25519_public_hex: String,
        mlkem768_ek_hex: String,
        plaintext: String,
    },
    OpenPqArchive {
        x25519_secret_hex: String,
        mlkem768_dk_hex: String,
        envelope: PqHybridEnvelope,
    },
    LockSession,
}

const SESSION_CACHE_DOMAIN: &[u8] = b"zenv/v2/rpc-session-root:";

struct CachedRoot {
    digest: [u8; 32],
    root: SecretKey,
}

thread_local! {
    static SESSION_ROOT: RefCell<Option<CachedRoot>> = const { RefCell::new(None) };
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
            plan_hash_hex,
            subject_public_key_hex,
            now_unix,
            memory_kib,
            iterations,
        } => {
            let supplied_key = subject_public_key_hex
                .as_deref()
                .map(decode_subject_public_key)
                .transpose()?;
            let root = open_root(&master_secret, device_prf_hex.as_deref(), memory_kib, iterations)?;
            let ca_pub = derive_authority_ca_public_key(&root, &authority_scope, authority_epoch)?;

            let (subject_public_key, subject_signing_key_hex) = match supplied_key {
                Some(public_key) => (public_key, None),
                None => {
                    let mut eph_seed = [0u8; 32];
                    OsRng.fill_bytes(&mut eph_seed);
                    let eph_signing = SigningKey::from_bytes(&eph_seed);
                    let mut eph_bytes = eph_seed;
                    eph_seed.zeroize();
                    let signing_key_hex = hex::encode(eph_bytes);
                    eph_bytes.zeroize();
                    (eph_signing.verifying_key().to_bytes(), Some(signing_key_hex))
                }
            };

            let mut lease_id = [0u8; 16];
            OsRng.fill_bytes(&mut lease_id);

            let lease_req = LeaseRequest {
                lease_id,
                requester_device_id: [0u8; 32],
                subject_public_key,
                credential_type: LeaseCredentialType::SshCertificate,
                audience,
                scope,
                requested_ttl_secs: ttl_secs,
                force_command,
                plan_hash_hex,
            };

            let lease = issue_capability_lease(
                &root,
                &authority_scope,
                authority_epoch,
                &lease_req,
                now_unix,
            )?;
            let mut data = serde_json::json!({
                "lease_id_hex": hex::encode(lease.lease_id),
                "authority_ca_public_key": ca_pub,
                "certificate_openssh": lease.certificate_openssh,
                "expires_at": lease.expires_at,
                "revocation_epoch": lease.revocation_epoch,
                "lease": lease,
            });
            if let Some(signing_key_hex) = subject_signing_key_hex {
                data["subject_signing_key_hex"] = signing_key_hex.into();
            }
            ok_json(data)
        }
        RpcRequest::VerifyLease {
            lease,
            current_epoch,
            now_unix,
        } => {
            verify_lease(&lease, current_epoch, now_unix)?;
            ok_json(serde_json::json!({ "valid": true }))
        }
        RpcRequest::ComputePlanHash {
            target,
            principal,
            command,
            args_canonical,
        } => {
            let plan_hash_hex = compute_plan_hash(&target, &principal, &command, &args_canonical);
            ok_json(serde_json::json!({ "plan_hash_hex": plan_hash_hex }))
        }
        RpcRequest::AttenuateLease {
            chain,
            delegator_signing_key_hex,
            delegate_public_key_hex,
            caveat,
            now_unix,
        } => {
            let mut delegator_key = decode_hex_32(&delegator_signing_key_hex)?;
            let delegate_pk = decode_hex_32(&delegate_public_key_hex)?;
            let res = attenuate_lease(&chain, &delegator_key, delegate_pk, caveat, now_unix);
            delegator_key.zeroize();
            ok_json(res?)
        }
        RpcRequest::VerifyAttenuatedLease {
            chain,
            current_epoch,
            now_unix,
            expected_plan_hash,
        } => {
            let effective_caveat = verify_attenuated_lease(
                &chain,
                current_epoch,
                now_unix,
                expected_plan_hash.as_deref(),
            )?;
            ok_json(serde_json::json!({
                "valid": true,
                "effective_caveat": effective_caveat,
                "depth": chain.links.len(),
            }))
        }
        RpcRequest::CreateRecoveryBundle {
            relying_party_id,
            account_hint,
            rotation_epoch,
            threshold,
            total_shares,
            share_epoch,
            policy,
            profile_id,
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
                password_policy: policy.unwrap_or_default(),
                rotation_epoch,
                preferred_credential: if policy.is_some() {
                    CredentialKind::DerivedPassword
                } else {
                    CredentialKind::SshEd25519
                },
                passkey_credential_id: None,
                imported_secret: None,
                tombstone: false,
                profile_id,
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
        RpcRequest::AppendReceiptEvent {
            master_secret,
            device_prf_hex,
            device_label,
            parents_hex,
            lamport,
            payload,
            memory_kib,
            iterations,
        } => {
            let root = open_root(&master_secret, device_prf_hex.as_deref(), memory_kib, iterations)?;
            let device_seed = derive_child_key(
                &root,
                DerivationPath::SshAuthorityCa {
                    scope: &device_label,
                    epoch: 1,
                },
            )?;
            let signing_key = SigningKey::from_bytes(device_seed.as_bytes());
            let parents: Vec<EventId> = parents_hex
                .iter()
                .map(|h| decode_hex_32(h))
                .collect::<Result<Vec<_>, _>>()?;
            let event = SignedEvent::create(&signing_key, parents, lamport, payload)?;
            let event_id_hex = hex::encode(event.id);
            let author_hex = hex::encode(event.author);
            ok_json(serde_json::json!({
                "event": event,
                "event_id_hex": event_id_hex,
                "author_hex": author_hex,
            }))
        }
        RpcRequest::VerifyReceiptLog { events } => {
            let verified_ids = verify_receipt_bundle(&events)?;
            let parent_set: HashSet<EventId> = events
                .iter()
                .flat_map(|e| e.parents.iter().copied())
                .collect();
            let mut heads: Vec<EventId> = verified_ids
                .into_iter()
                .filter(|id| !parent_set.contains(id))
                .collect();
            heads.sort_unstable();
            heads.dedup();
            let head_ids_hex: Vec<String> = heads.into_iter().map(hex::encode).collect();
            ok_json(serde_json::json!({
                "valid": true,
                "count": events.len(),
                "head_ids_hex": head_ids_hex,
            }))
        }
        RpcRequest::GeneratePqKeypair => {
            let kp = generate_pq_hybrid_keypair()?;
            ok_json(kp)
        }
        RpcRequest::SealPqArchive {
            x25519_public_hex,
            mlkem768_ek_hex,
            plaintext,
        } => {
            let x25519_pk = decode_hex_32(&x25519_public_hex)?;
            let ek_bytes = hex::decode(mlkem768_ek_hex.trim())
                .map_err(|_| ZenvError::Encoding("invalid mlkem768 ek hex"))?;
            let env = hybrid_seal_pq(&x25519_pk, &ek_bytes, plaintext.as_bytes())?;
            ok_json(env)
        }
        RpcRequest::OpenPqArchive {
            x25519_secret_hex,
            mlkem768_dk_hex,
            envelope,
        } => {
            let mut x25519_sk = decode_hex_32(&x25519_secret_hex)?;
            let mut dk_bytes = hex::decode(mlkem768_dk_hex.trim())
                .map_err(|_| ZenvError::Encoding("invalid mlkem768 dk hex"))?;
            let pt_res = hybrid_open_pq(&x25519_sk, &dk_bytes, &envelope);
            x25519_sk.zeroize();
            dk_bytes.zeroize();
            let pt_bytes = pt_res?;
            let plaintext = String::from_utf8(pt_bytes)
                .map_err(|_| ZenvError::Encoding("plaintext is not valid utf-8"))?;
            ok_json(serde_json::json!({ "plaintext": plaintext }))
        }
        RpcRequest::LockSession => {
            SESSION_ROOT.with(|slot| {
                *slot.borrow_mut() = None;
            });
            ok_json(serde_json::json!({ "locked": true }))
        }
    }
}

fn session_root_digest(
    master_secret: &str,
    device_prf_hex: Option<&str>,
    memory_kib: u32,
    iterations: u32,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(SESSION_CACHE_DOMAIN);
    hasher.update(&(master_secret.len() as u64).to_le_bytes());
    hasher.update(master_secret.as_bytes());
    match device_prf_hex {
        Some(h) if !h.trim().is_empty() => {
            let trimmed = h.trim();
            hasher.update(&[1u8]);
            hasher.update(&(trimmed.len() as u64).to_le_bytes());
            hasher.update(trimmed.as_bytes());
        }
        _ => {
            hasher.update(&[0u8]);
        }
    }
    hasher.update(&memory_kib.to_le_bytes());
    hasher.update(&iterations.to_le_bytes());
    *hasher.finalize().as_bytes()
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

    let digest = session_root_digest(
        master_secret,
        device_prf_hex,
        params.memory_kib,
        params.iterations,
    );

    if let Some(cached) = SESSION_ROOT.with(|slot| {
        slot.borrow()
            .as_ref()
            .filter(|entry| entry.digest == digest)
            .map(|entry| entry.root.clone())
    }) {
        return Ok(cached);
    }

    let root = derive_root(master_secret.as_bytes(), prf_bytes.as_deref(), params)?;
    SESSION_ROOT.with(|slot| {
        *slot.borrow_mut() = Some(CachedRoot {
            digest,
            root: root.clone(),
        });
    });
    Ok(root)
}

/// Rejects bytes that are not a curve point, and small-order points, for which
/// signatures can be forged without a private key.
fn decode_subject_public_key(hex_str: &str) -> Result<[u8; 32], ZenvError> {
    let bytes = decode_hex_32(hex_str)?;
    match VerifyingKey::from_bytes(&bytes) {
        Ok(key) if !key.is_weak() => Ok(bytes),
        _ => Err(ZenvError::Encoding("invalid Ed25519 public key")),
    }
}

fn decode_hex_32(hex_str: &str) -> Result<[u8; 32], ZenvError> {
    let mut bytes = hex::decode(hex_str.trim()).map_err(|_| ZenvError::Encoding("invalid key hex"))?;
    if bytes.len() != 32 {
        bytes.zeroize();
        return Err(ZenvError::Encoding("expected 32-byte hex key"));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    bytes.zeroize();
    Ok(out)
}

fn ok_json<T: Serialize>(data: T) -> Result<String, ZenvError> {
    serde_json::to_string(&RpcEnvelope {
        ok: true,
        data: Some(data),
        error: None,
    })
    .map_err(|_| ZenvError::Encoding("serialize rpc response"))
}
