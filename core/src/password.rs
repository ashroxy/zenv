// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 ashroxy

use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroize;

use crate::error::ZenvError;
use crate::kdf::SecretKey;

pub const MIN_PASSWORD_LENGTH: u8 = 4;
pub const MAX_PASSWORD_LENGTH: u8 = 128;
pub const CURRENT_POLICY_VERSION: u8 = 2;

const LOWER: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
const UPPER: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const NUMBERS: &[u8] = b"0123456789";
/// Excludes quotes, backslashes, and whitespace so outputs work unescaped in shells/URLs.
const SPECIAL: &[u8] = b"!@#$%^&*()_+-=[]{}|;:,.<>?";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasswordPolicy {
    pub length: u8,
    pub lowercase: bool,
    pub uppercase: bool,
    pub numbers: bool,
    pub special: bool,
    pub version: u8,
}

impl Default for PasswordPolicy {
    fn default() -> Self {
        Self {
            length: 20,
            lowercase: true,
            uppercase: true,
            numbers: true,
            special: true,
            version: CURRENT_POLICY_VERSION,
        }
    }
}

impl PasswordPolicy {
    pub fn validate(&self) -> Result<Vec<&'static [u8]>, ZenvError> {
        if self.length < MIN_PASSWORD_LENGTH || self.length > MAX_PASSWORD_LENGTH {
            return Err(ZenvError::InvalidPolicy("length must be between 4 and 128"));
        }
        if self.version != CURRENT_POLICY_VERSION {
            return Err(ZenvError::InvalidPolicy("unsupported policy version"));
        }

        let mut classes = Vec::with_capacity(4);
        if self.lowercase {
            classes.push(LOWER);
        }
        if self.uppercase {
            classes.push(UPPER);
        }
        if self.numbers {
            classes.push(NUMBERS);
        }
        if self.special {
            classes.push(SPECIAL);
        }

        if classes.is_empty() {
            return Err(ZenvError::InvalidPolicy(
                "at least one character class must be enabled",
            ));
        }
        if usize::from(self.length) < classes.len() {
            return Err(ZenvError::InvalidPolicy(
                "length cannot be smaller than enabled character classes",
            ));
        }
        Ok(classes)
    }
}

struct EntropyStream {
    hk: Hkdf<Sha256>,
    counter: u32,
    buf: [u8; 64],
    pos: usize,
}

impl EntropyStream {
    fn new(child_key: &SecretKey) -> Result<Self, ZenvError> {
        let hk = Hkdf::<Sha256>::from_prk(child_key.as_bytes())
            .map_err(|_| ZenvError::CryptoFailure("pw-stream-init"))?;
        Ok(Self {
            hk,
            counter: 0,
            buf: [0u8; 64],
            pos: 64,
        })
    }

    fn next_byte(&mut self) -> Result<u8, ZenvError> {
        if self.pos >= self.buf.len() {
            let mut info = [0u8; 20];
            info[..16].copy_from_slice(b"zenv/v2/pw-strm:");
            info[16..20].copy_from_slice(&self.counter.to_be_bytes());
            self.hk
                .expand(&info, &mut self.buf)
                .map_err(|_| ZenvError::CryptoFailure("pw-stream-expand"))?;
            self.counter = self.counter.wrapping_add(1);
            self.pos = 0;
        }
        let b = self.buf[self.pos];
        self.pos += 1;
        Ok(b)
    }

    /// Rejection sampling avoids modulo bias across arbitrary pool lengths.
    fn sample_index(&mut self, bound: usize) -> Result<usize, ZenvError> {
        debug_assert!(bound > 0 && bound <= 256);
        let limit = (256 / bound) * bound;
        loop {
            let byte = usize::from(self.next_byte()?);
            if byte < limit {
                return Ok(byte % bound);
            }
        }
    }
}

impl Drop for EntropyStream {
    fn drop(&mut self) {
        self.buf.zeroize();
    }
}

/// Projects a 32-byte derived password seed into a printable password matching `policy`.
pub fn project_password(
    child_key: &SecretKey,
    policy: PasswordPolicy,
) -> Result<String, ZenvError> {
    let classes = policy.validate()?;
    let target_len = usize::from(policy.length);
    let mut pool = Vec::with_capacity(96);
    for class in &classes {
        pool.extend_from_slice(class);
    }

    let mut stream = EntropyStream::new(child_key)?;
    let mut out = Vec::with_capacity(target_len);

    for class in &classes {
        let idx = stream.sample_index(class.len())?;
        out.push(class[idx]);
    }
    while out.len() < target_len {
        let idx = stream.sample_index(pool.len())?;
        out.push(pool[idx]);
    }

    // Fisher-Yates shuffle so guaranteed-class characters are not pinned to a prefix.
    for i in (1..out.len()).rev() {
        let j = stream.sample_index(i + 1)?;
        out.swap(i, j);
    }

    String::from_utf8(out).map_err(|_| ZenvError::CryptoFailure("non-utf8 password byte"))
}
