// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 ashroxy

use std::collections::HashSet;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hkdf::Hkdf;
use ml_kem::kem::{Decapsulate, DecapsulationKey, Encapsulate, EncapsulationKey};
use ml_kem::{Ciphertext, Encoded, EncodedSizeUser, KemCore, MlKem768, MlKem768Params};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use x25519_dalek::{EphemeralSecret, PublicKey as X25519PublicKey, StaticSecret};
use zeroize::Zeroize;

use crate::capsule::{open_capsule, seal_capsule, PolicyCapsule, SealedCapsule};
use crate::error::ZenvError;
use crate::kdf::SecretKey;

const RECOVERY_COMMIT_DOMAIN: &[u8] = b"zenv/v2/recovery-commit:";
const RECOVERY_SHARE_DOMAIN: &[u8] = b"zenv/v2/recovery-share:";
const PQ_HYBRID_SEAL_SALT: &[u8] = b"zenv/v2/pq-hybrid-seal:";
const PQ_HYBRID_SEAL_INFO: &[u8] = b"x25519+mlkem768+xchacha20poly1305";
const PQ_HYBRID_VERSION: u8 = 2;
const MAX_SHARES: u8 = 16;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryShare {
    pub recovery_set_id: [u8; 16],
    pub threshold: u8,
    pub total_shares: u8,
    pub participant_id: u8,
    pub share_generation_epoch: u32,
    pub commitment_hash: [u8; 32],
    pub share_bytes: Vec<u8>,
    pub issuer_pk: [u8; 32],
    pub issuer_signature: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryBundle {
    pub sealed_capsule: SealedCapsule,
    pub shares: Vec<RecoveryShare>,
}

#[derive(Serialize)]
struct ShareBodyRef<'a> {
    recovery_set_id: &'a [u8; 16],
    threshold: u8,
    total_shares: u8,
    participant_id: u8,
    share_generation_epoch: u32,
    commitment_hash: &'a [u8; 32],
    share_bytes: &'a [u8],
    issuer_pk: &'a [u8; 32],
}

/// Seals a portable recovery capsule under a fresh random wrapping key and splits
/// that wrapping key (never the raw Argon2id identity root) into verified t-of-n shares.
pub fn create_recovery_bundle(
    capsule: &PolicyCapsule,
    threshold: u8,
    total_shares: u8,
    share_generation_epoch: u32,
    issuer_key: &SigningKey,
) -> Result<RecoveryBundle, ZenvError> {
    if threshold < 2 || total_shares < threshold || total_shares > MAX_SHARES {
        return Err(ZenvError::InvalidRecoveryShare(
            "threshold must satisfy 2 <= t <= n <= 16",
        ));
    }

    let mut wrapping_bytes = [0u8; 32];
    OsRng.fill_bytes(&mut wrapping_bytes);
    let wrapping_key = SecretKey::from_bytes(wrapping_bytes);
    let commitment_hash = compute_commitment(&wrapping_bytes);

    let sealed_capsule = seal_capsule(capsule, &wrapping_key)?;

    let mut recovery_set_id = [0u8; 16];
    OsRng.fill_bytes(&mut recovery_set_id);

    let raw_shares = split_secret(&wrapping_bytes, threshold, total_shares)?;
    wrapping_bytes.zeroize();

    let issuer_pk = issuer_key.verifying_key().to_bytes();
    let mut shares = Vec::with_capacity(usize::from(total_shares));

    for (idx, share_bytes) in raw_shares.into_iter().enumerate() {
        let participant_id = (idx + 1) as u8;
        let msg = canonical_share_message(
            &recovery_set_id,
            threshold,
            total_shares,
            participant_id,
            share_generation_epoch,
            &commitment_hash,
            &share_bytes,
            &issuer_pk,
        )?;
        let sig: Signature = issuer_key.sign(&msg);
        shares.push(RecoveryShare {
            recovery_set_id,
            threshold,
            total_shares,
            participant_id,
            share_generation_epoch,
            commitment_hash,
            share_bytes,
            issuer_pk,
            issuer_signature: sig.to_bytes().to_vec(),
        });
    }

    Ok(RecoveryBundle {
        sealed_capsule,
        shares,
    })
}

/// Verifies share signatures, set consistency, and BLAKE3 commitment before
/// unsealing the recovery capsule.
pub fn recover_capsule_from_shares(
    sealed: &SealedCapsule,
    shares: &[RecoveryShare],
    expected_issuer_pk: Option<&[u8; 32]>,
) -> Result<PolicyCapsule, ZenvError> {
    let first = shares
        .first()
        .ok_or(ZenvError::InvalidRecoveryShare("no shares provided"))?;

    if first.threshold < 2 || shares.len() < usize::from(first.threshold) {
        return Err(ZenvError::InvalidRecoveryShare("insufficient shares"));
    }

    let mut seen_ids = HashSet::with_capacity(shares.len());
    for share in shares {
        if share.recovery_set_id != first.recovery_set_id
            || share.threshold != first.threshold
            || share.total_shares != first.total_shares
            || share.share_generation_epoch != first.share_generation_epoch
            || share.commitment_hash != first.commitment_hash
        {
            return Err(ZenvError::InvalidRecoveryShare("share metadata mismatch"));
        }
        if share.participant_id == 0
            || share.participant_id > share.total_shares
            || !seen_ids.insert(share.participant_id)
        {
            return Err(ZenvError::InvalidRecoveryShare("invalid or duplicate participant id"));
        }
        if share.share_bytes.len() != 32 {
            return Err(ZenvError::InvalidRecoveryShare("share length must be 32 bytes"));
        }
        if let Some(expected) = expected_issuer_pk {
            if &share.issuer_pk != expected {
                return Err(ZenvError::UnauthorizedDevice);
            }
        }
        verify_share_signature(share)?;
    }

    let threshold_slice = &shares[..usize::from(first.threshold)];
    let mut reconstructed = reconstruct_secret(threshold_slice)?;
    let actual_commit = compute_commitment(&reconstructed);
    if actual_commit != first.commitment_hash {
        reconstructed.zeroize();
        return Err(ZenvError::InvalidRecoveryShare(
            "reconstructed key failed commitment check",
        ));
    }

    let wrapping_key = SecretKey::from_bytes(reconstructed);
    reconstructed.zeroize();
    open_capsule(sealed, &wrapping_key)
}

fn verify_share_signature(share: &RecoveryShare) -> Result<(), ZenvError> {
    let msg = canonical_share_message(
        &share.recovery_set_id,
        share.threshold,
        share.total_shares,
        share.participant_id,
        share.share_generation_epoch,
        &share.commitment_hash,
        &share.share_bytes,
        &share.issuer_pk,
    )?;
    let vk = VerifyingKey::from_bytes(&share.issuer_pk).map_err(|_| ZenvError::InvalidSignature)?;
    let sig_bytes: [u8; 64] = share
        .issuer_signature
        .as_slice()
        .try_into()
        .map_err(|_| ZenvError::InvalidSignature)?;
    let sig = Signature::from_bytes(&sig_bytes);
    vk.verify(&msg, &sig)
        .map_err(|_| ZenvError::InvalidSignature)
}

#[allow(clippy::too_many_arguments)]
fn canonical_share_message(
    recovery_set_id: &[u8; 16],
    threshold: u8,
    total_shares: u8,
    participant_id: u8,
    share_generation_epoch: u32,
    commitment_hash: &[u8; 32],
    share_bytes: &[u8],
    issuer_pk: &[u8; 32],
) -> Result<Vec<u8>, ZenvError> {
    let encoded = postcard::to_allocvec(&ShareBodyRef {
        recovery_set_id,
        threshold,
        total_shares,
        participant_id,
        share_generation_epoch,
        commitment_hash,
        share_bytes,
        issuer_pk,
    })
    .map_err(|_| ZenvError::Encoding("encode recovery share"))?;

    let mut out = Vec::with_capacity(RECOVERY_SHARE_DOMAIN.len() + encoded.len());
    out.extend_from_slice(RECOVERY_SHARE_DOMAIN);
    out.extend_from_slice(&encoded);
    Ok(out)
}

fn compute_commitment(wrapping_key: &[u8; 32]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(RECOVERY_COMMIT_DOMAIN);
    hasher.update(wrapping_key);
    *hasher.finalize().as_bytes()
}

fn split_secret(secret: &[u8; 32], threshold: u8, total: u8) -> Result<Vec<Vec<u8>>, ZenvError> {
    let degree = usize::from(threshold - 1);
    let mut coeffs = vec![0u8; 32 * degree];
    OsRng.fill_bytes(&mut coeffs);

    let mut shares = vec![vec![0u8; 32]; usize::from(total)];
    for (byte_idx, &secret_byte) in secret.iter().enumerate() {
        for (share_idx, share) in shares.iter_mut().enumerate() {
            let x = (share_idx + 1) as u8;
            let mut y = secret_byte;
            let mut x_pow = x;
            for d in 0..degree {
                let coeff = coeffs[byte_idx * degree + d];
                y ^= gf_mul(coeff, x_pow);
                x_pow = gf_mul(x_pow, x);
            }
            share[byte_idx] = y;
        }
    }

    coeffs.zeroize();
    Ok(shares)
}

fn reconstruct_secret(shares: &[RecoveryShare]) -> Result<[u8; 32], ZenvError> {
    let mut secret = [0u8; 32];
    for (byte_idx, out_byte) in secret.iter_mut().enumerate() {
        let mut acc = 0u8;
        for (i, si) in shares.iter().enumerate() {
            let xi = si.participant_id;
            let yi = si.share_bytes[byte_idx];
            let mut basis = 1u8;
            for (j, sj) in shares.iter().enumerate() {
                if i == j {
                    continue;
                }
                let xj = sj.participant_id;
                let denom = xi ^ xj;
                if denom == 0 {
                    return Err(ZenvError::InvalidRecoveryShare("duplicate x coordinate"));
                }
                basis = gf_mul(basis, gf_mul(xj, gf_inv(denom)));
            }
            acc ^= gf_mul(yi, basis);
        }
        *out_byte = acc;
    }
    Ok(secret)
}

/// GF(2^8) multiplication modulo the AES irreducible polynomial x^8 + x^4 + x^3 + x + 1.
fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut acc = 0u8;
    for _ in 0..8 {
        if (b & 1) != 0 {
            acc ^= a;
        }
        let hi = (a & 0x80) != 0;
        a <<= 1;
        if hi {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    acc
}

fn gf_inv(a: u8) -> u8 {
    // Fermat's little theorem in GF(2^8): a^254 = a^-1.
    let mut result = 1u8;
    let mut base = a;
    let mut exp = 254u8;
    while exp > 0 {
        if (exp & 1) != 0 {
            result = gf_mul(result, base);
        }
        base = gf_mul(base, base);
        exp >>= 1;
    }
    result
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqHybridKeypair {
    pub x25519_public_hex: String,
    pub x25519_secret_hex: String,
    pub mlkem768_ek_hex: String,
    pub mlkem768_dk_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqHybridEnvelope {
    pub version: u8,
    pub x25519_ephemeral_pk: [u8; 32],
    pub mlkem768_ct: Vec<u8>,
    pub nonce: [u8; 24],
    pub ciphertext: Vec<u8>,
}

/// Generates an X25519 + ML-KEM-768 hybrid keypair for post-quantum archive sealing.
pub fn generate_pq_hybrid_keypair() -> Result<PqHybridKeypair, ZenvError> {
    let x25519_sk = StaticSecret::random_from_rng(OsRng);
    let x25519_pk = X25519PublicKey::from(&x25519_sk);
    let mut x25519_sk_bytes = x25519_sk.to_bytes();

    let (dk, ek) = MlKem768::generate(&mut OsRng);
    let mut dk_bytes = dk.as_bytes();
    let ek_bytes = ek.as_bytes();

    let kp = PqHybridKeypair {
        x25519_public_hex: hex::encode(x25519_pk.as_bytes()),
        x25519_secret_hex: hex::encode(x25519_sk_bytes),
        mlkem768_ek_hex: hex::encode(ek_bytes.as_slice()),
        mlkem768_dk_hex: hex::encode(dk_bytes.as_slice()),
    };

    x25519_sk_bytes.zeroize();
    dk_bytes.as_mut_slice().zeroize();
    Ok(kp)
}

fn derive_pq_hybrid_key(
    classical_ss: &[u8; 32],
    pq_ss: &[u8],
) -> Result<[u8; 32], ZenvError> {
    if pq_ss.len() != 32 {
        return Err(ZenvError::CryptoFailure("invalid ml-kem shared secret length"));
    }
    let mut ikm = [0u8; 64];
    ikm[..32].copy_from_slice(classical_ss);
    ikm[32..].copy_from_slice(pq_ss);

    let hk = Hkdf::<Sha256>::new(Some(PQ_HYBRID_SEAL_SALT), &ikm);
    let mut key = [0u8; 32];
    let res = hk.expand(PQ_HYBRID_SEAL_INFO, &mut key);
    ikm.zeroize();
    res.map_err(|_| ZenvError::CryptoFailure("pq-hybrid-hkdf"))?;
    Ok(key)
}

fn build_pq_aad(x25519_ephemeral_pk: &[u8; 32], mlkem768_ct: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(32 + mlkem768_ct.len());
    aad.extend_from_slice(x25519_ephemeral_pk);
    aad.extend_from_slice(mlkem768_ct);
    aad
}

/// Seals `plaintext` using ephemeral X25519 ECDH + ML-KEM-768 KEM combined via HKDF-SHA256
/// and authenticated with XChaCha20-Poly1305.
pub fn hybrid_seal_pq(
    x25519_pk: &[u8; 32],
    mlkem768_ek_bytes: &[u8],
    plaintext: &[u8],
) -> Result<PqHybridEnvelope, ZenvError> {
    let ek_encoded = Encoded::<EncapsulationKey<MlKem768Params>>::try_from(mlkem768_ek_bytes)
        .map_err(|_| ZenvError::Encoding("invalid ml-kem-768 encapsulation key length"))?;
    let ek = EncapsulationKey::<MlKem768Params>::from_bytes(&ek_encoded);

    let (ct, mut pq_ss) = ek
        .encapsulate(&mut OsRng)
        .map_err(|_| ZenvError::CryptoFailure("ml-kem-768 encapsulate"))?;

    let eph_sk = EphemeralSecret::random_from_rng(OsRng);
    let eph_pk = X25519PublicKey::from(&eph_sk);
    let recipient_pk = X25519PublicKey::from(*x25519_pk);
    let classical_ss = eph_sk.diffie_hellman(&recipient_pk);

    let key_res = derive_pq_hybrid_key(classical_ss.as_bytes(), pq_ss.as_slice());
    pq_ss.as_mut_slice().zeroize();
    let mut aead_key = key_res?;

    let mut nonce = [0u8; 24];
    OsRng.fill_bytes(&mut nonce);

    let mlkem768_ct = ct.as_slice().to_vec();
    let x25519_ephemeral_pk = *eph_pk.as_bytes();
    let aad = build_pq_aad(&x25519_ephemeral_pk, &mlkem768_ct);

    let cipher = XChaCha20Poly1305::new((&aead_key).into());
    let enc_res = cipher.encrypt(
        XNonce::from_slice(&nonce),
        Payload {
            msg: plaintext,
            aad: &aad,
        },
    );
    aead_key.zeroize();

    let ciphertext = enc_res.map_err(|_| ZenvError::CryptoFailure("pq-hybrid-seal"))?;
    Ok(PqHybridEnvelope {
        version: PQ_HYBRID_VERSION,
        x25519_ephemeral_pk,
        mlkem768_ct,
        nonce,
        ciphertext,
    })
}

/// Opens a `PqHybridEnvelope` using the recipient's X25519 secret and ML-KEM-768 decapsulation key.
pub fn hybrid_open_pq(
    x25519_sk: &[u8; 32],
    mlkem768_dk_bytes: &[u8],
    env: &PqHybridEnvelope,
) -> Result<Vec<u8>, ZenvError> {
    if env.version != PQ_HYBRID_VERSION {
        return Err(ZenvError::Encoding("unsupported pq-hybrid envelope version"));
    }

    let mut dk_encoded = Encoded::<DecapsulationKey<MlKem768Params>>::try_from(mlkem768_dk_bytes)
        .map_err(|_| ZenvError::Encoding("invalid ml-kem-768 decapsulation key length"))?;
    let dk = DecapsulationKey::<MlKem768Params>::from_bytes(&dk_encoded);
    dk_encoded.as_mut_slice().zeroize();

    let ct = Ciphertext::<MlKem768>::try_from(env.mlkem768_ct.as_slice())
        .map_err(|_| ZenvError::Encoding("invalid ml-kem-768 ciphertext length"))?;

    let mut pq_ss = dk
        .decapsulate(&ct)
        .map_err(|_| ZenvError::CryptoFailure("ml-kem-768 decapsulate"))?;

    let static_sk = StaticSecret::from(*x25519_sk);
    let eph_pk = X25519PublicKey::from(env.x25519_ephemeral_pk);
    let classical_ss = static_sk.diffie_hellman(&eph_pk);

    let key_res = derive_pq_hybrid_key(classical_ss.as_bytes(), pq_ss.as_slice());
    pq_ss.as_mut_slice().zeroize();
    let mut aead_key = key_res?;

    let aad = build_pq_aad(&env.x25519_ephemeral_pk, &env.mlkem768_ct);
    let cipher = XChaCha20Poly1305::new((&aead_key).into());
    let dec_res = cipher.decrypt(
        XNonce::from_slice(&env.nonce),
        Payload {
            msg: &env.ciphertext,
            aad: &aad,
        },
    );
    aead_key.zeroize();

    dec_res.map_err(|_| ZenvError::CryptoFailure("pq-hybrid-open"))
}
