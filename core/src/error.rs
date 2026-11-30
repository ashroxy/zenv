// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 ashroxy

use core::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZenvError {
    WeakMasterSecret { min_bytes: usize, actual_bytes: usize },
    InvalidKdfParams(&'static str),
    InvalidPolicy(&'static str),
    CryptoFailure(&'static str),
    Encoding(&'static str),
    InvalidSignature,
    HashMismatch,
    UnauthorizedDevice,
    MissingParent,
    LeaseExpired,
    LeaseStaleEpoch,
    InvalidRecoveryShare(&'static str),
}

impl fmt::Display for ZenvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WeakMasterSecret { min_bytes, actual_bytes } => write!(
                f,
                "master secret too short ({actual_bytes} bytes, minimum {min_bytes})"
            ),
            Self::InvalidKdfParams(reason) => write!(f, "invalid KDF parameters: {reason}"),
            Self::InvalidPolicy(reason) => write!(f, "invalid password policy: {reason}"),
            Self::CryptoFailure(op) => write!(f, "cryptographic operation failed: {op}"),
            Self::Encoding(reason) => write!(f, "encoding error: {reason}"),
            Self::InvalidSignature => f.write_str("event signature verification failed"),
            Self::HashMismatch => f.write_str("event content hash does not match payload"),
            Self::UnauthorizedDevice => f.write_str("device is not authorized in event lineage"),
            Self::MissingParent => f.write_str("event references an unknown parent hash"),
            Self::LeaseExpired => f.write_str("capability lease has expired"),
            Self::LeaseStaleEpoch => f.write_str("capability lease epoch has been revoked"),
            Self::InvalidRecoveryShare(reason) => write!(f, "invalid recovery share: {reason}"),
        }
    }
}

impl std::error::Error for ZenvError {}
