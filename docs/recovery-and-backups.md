# Recovery and encrypted backups

ZenV has two complementary ways to preserve the settings needed to reproduce
credentials. They protect different pieces of state and neither one is a
replacement for the master passphrase.

## What can be recreated from memory

For a deterministic credential, the same master passphrase, profile and device
factor (when enabled), relying-party or service identifier, account identifier,
derivation version, rotation epoch, and policy produce the same result. The
default policy is a convenient starting point for this case. If you never
change the policy or rotation settings, there may be no per-site state to
restore.

Custom settings are state. A saved recipe can include the service name,
username, password length, rotation counter, character-class choices, color,
notes, and derivation version. The Rust policy capsule can also carry a
relying-party ID, account hint, password policy, rotation epoch, preferred
credential, and optional credential metadata. Keep an encrypted backup or a
recovery bundle whenever those settings matter. The recovery flows do not
recover a forgotten master passphrase.

## `.cvx` encrypted backups

The Settings page exports the current profile's recipes as a `.cvx` file. The
inner document has this shape:

```json
{
  "version": 2,
  "timestamp": 1700000000000,
  "data": [
    {
      "id": "...",
      "serviceName": "example.com",
      "username": "alice",
      "length": 16,
      "counter": 1,
      "useUppercase": true,
      "useLowercase": true,
      "useNumbers": true,
      "useSpecial": true,
      "color": "#fff",
      "derivationVersion": 2
    }
  ]
}
```

Before writing the file, ZenV encrypts this JSON with an AES-GCM-256 key
derived from the backup passphrase. The portable envelope records version `1`,
`PBKDF2-SHA256`, the hash name, `310,000` iterations, a fresh 16-byte salt, a
fresh 12-byte IV, and the authenticated ciphertext. The whole envelope is
base64-encoded so it can be stored as a text `.cvx` file. The suggested file
name is `Zenv_<profile>_<YYYY-MM-DD>.cvx`.

To restore a backup, select the `.cvx` file in Settings and enter the same
backup passphrase. ZenV validates the envelope before decrypting it, rejects a
future envelope or recipe schema version, and drops malformed recipe entries
with a count shown to the user. The backup passphrase is separate from the
master passphrase. If it is lost, the authenticated backup cannot be opened.
The file contains recipe and policy data, not the raw Argon2id root or a set of
recovery shares.

Treat a `.cvx` file and its passphrase as a pair. Keep them in separate safe
places, and test a restore before relying on the backup. An exported backup is
not cloud synchronization, and importing it does not prove that a forgotten
master passphrase can be recovered.

## Threshold recovery shares

The Authority recovery flow creates a sealed policy capsule and splits a fresh
random 32-byte wrapping key into signed Shamir shares over `GF(256)`. The raw
Argon2id root is never split or exported. The shares only reconstruct the
wrapping key needed to authenticate and open the sealed policy capsule.

The current implementation accepts exactly these parameter limits:

- `2 <= threshold <= total_shares <= 16`
- every share is 32 bytes and has a participant ID from `1` through
  `total_shares`
- a recovery set has one shared set ID, threshold, total count, generation
  epoch, commitment hash, and issuer public key
- every share has an Ed25519 signature over those fields and its share bytes

Recovery needs at least `threshold` distinct, valid shares from the same set.
Extra shares may be supplied, but the implementation reconstructs from the
first `threshold` shares after validation. Duplicate participant IDs, mixed
metadata, invalid signatures, an unexpected issuer key, a wrong share length,
or a failed commitment check cause recovery to fail. The commitment check
protects against reconstructing a key that does not match the sealed capsule.

The default UI example is a 2-of-3 set. Any two valid shares from that set can
open the capsule. One share alone cannot. A 3-of-3 set needs all three shares.
The `2-of-3` wording is a policy choice, not a promise that every future
configuration has the same threshold.

The recovered object is a `PolicyCapsule`. It contains the policy and identity
metadata needed by the core, and it can include an imported credential secret
slot. It does not contain the master passphrase and it does not regenerate a
raw Argon2id root. A person who has lost both the master passphrase and the
needed policy information cannot use shares as a password reset.

## Choosing a recovery plan

Use a `.cvx` backup when the goal is to move or archive a profile's recipe data.
Use threshold shares when the goal is to distribute authority to reopen a core
policy capsule. For customized sites, keeping both provides different recovery
paths, but each still requires its own secret material and should be tested
before the original device is discarded.
