# Test vectors

Fixed inputs, parameters and outputs for the code that turns a master passphrase into passwords and keys. If a build prints something else for the same input, its users get different passwords and keys from the same passphrase.

All inputs are made up. Do not use them for a real account. Backups (`.cvx`) and the encrypted local storage are not on this page: every write uses a new random IV, so they have no fixed output.

There are two separate derivations, and they do not give the same password for the same site.

| Code | Derives | Steps |
| :--- | :--- | :--- |
| [`services/cryptoUtils.ts`](../services/cryptoUtils.ts) | Site passwords in the Vault and Gen screens | PBKDF2-HMAC-SHA-512, then HKDF-SHA-512 |
| [`core/src`](../core/src) (`zenv-core`) | SSH, Age and TOTP keys, the SSH lease authority, and passwords through its `derive_password` call | Argon2id, then HKDF-SHA-256 |

Every output on this page is a literal in a test. To check them all, run this from the repository root:

```bash
npm ci
npm run test -- services/cryptoUtils.test.ts -t "published test vectors"
cargo test --manifest-path core/Cargo.toml vector
```

Both derivations pick characters the same way. A byte `b` becomes an index below `n` with `b % n`, and bytes at or above the largest multiple of `n` that fits in 256 are skipped. The sets, in this order, are lowercase, uppercase, digits and the 26 symbols `!@#$%^&*()_+-=[]{}|;:,.<>?`, 88 characters together. The first characters are one from each enabled set, the rest come from all enabled sets together.

## Vault passwords

Master key for this section: `Tr0ub4dor-and-3-quick-brown-foxes`. All four sets are enabled.

### Version 2 (current)

```bash
npm run test -- services/cryptoUtils.test.ts -t "published test vectors v2"
```

1. Salt: the fields `zenv/pw/v2`, `2`, profile id, service and username, each written as `<length in UTF-8 bytes>:<text>` and joined with `|`. Service and username are trimmed, NFKC normalised and lowercased first. The profile id is used as it is.
2. PBKDF2-HMAC-SHA-512, 600,000 iterations, 64 bytes.
3. HKDF-SHA-512, extract and expand: the PBKDF2 output as key, `zenv/pw/v2` as salt, `pw|<counter>` as info, and `2 * length + 32` bytes of output.
4. Characters as described above. There is no shuffle, so the first four characters always follow the order of the sets.

Profile id `profile-a`, service `github.com`, username `alice@example.com`, 24 characters, counter 1:

```text
Salt
10:zenv/pw/v2|1:2|9:profile-a|10:github.com|17:alice@example.com

PBKDF2 output, 64 bytes
3eb5b049cbcda16b4d1a13f94f3aa8b83c09c6a6e9d77c7c51f5b2b1f7a68f23
6e424b5574de80081a644d125740862f805ed9482719889c55d56dc928a542f5

HKDF output, 80 bytes
b8a164003274bb19aa789c7f1351c63afd956521eb3a8cc8db713b12816b2739
fd3d266322a0a17db0362b9a6857294d9d1210509ca87a3868f03d38e49a0845
3802e85202e8c7520ddf5ecc43819e33
```

| Counter | Password |
| :--- | :--- |
| 1 | `cF0!YCz:G&Nt;69nH60z7sPt` |
| 2 | `hG8;*O0$B$$E[[--$vEs;cid` |

### Version 1 (old recipes only)

```bash
npm run test -- services/cryptoUtils.test.ts -t "published test vectors v1"
```

1. Salt: the lowercased service directly followed by the lowercased username.
2. PBKDF2-HMAC-SHA-512, 100,000 iterations, 64 bytes.
3. SHA-512 of the text `<step 2 as lowercase hex>|<counter>`.
4. Character `i` is `pool[digest[i % 64] % 88]`, where `digest` is step 3 and `pool` is all four sets together. Version 1 does not skip bytes and does not reserve a character per set.
5. The sets are then checked in order. If one is missing, character `r` becomes `set[digest[63 - r] % set.length]`, where `r` is 0 for the first replacement, 1 for the next and so on.

| Service | Username | Length | Counter | Password |
| :--- | :--- | :--- | :--- | :--- |
| `github.com` | `alice` | 16 | 1 | `MSFNF_&3M%T6rt34` |
| `mail.google.com` | `bob@example.com` | 32 | 3 | `E{<zPa4e%a9.}rg(xGgA6J.CGe+Y3+Sc` |
| `x.io` | `c` | 24 | 7 | `YQ5pZ-vHnP_Z{hxQ.x&RXqZL` |
| `ab` | `c` | 20 | 2 | `TfD_JNHk3UDLM4Fq6[0s` |
| `github.com` | `alice` | 6 | 1 | `k2FNF_` |

The last row needs step 5. It starts like the first row with `MSFNF_`, which has no lowercase letter and no digit, so the first two characters are replaced.

## zenv-core

Master passphrase for this section: `correct horse battery staple`.

### Root key

```bash
cargo test --manifest-path core/Cargo.toml vector_argon2id_root
```

- Argon2id version 0x13, 32 bytes of output.
- Salt: the SHA-256 of `zenv/v2/argon2id-root`, which is `cdfd12f164e8ce7f33f022d5e37c659988fa1c3544b95af6e7f37823bdfd2f32`. It is the same for everyone, because the keys have to come back from the passphrase alone on a new device.
- Device factor, if there is one: HKDF-SHA-256 with the factor as salt, the Argon2id output as key and `zenv/v2/root-prf-mix` as info.

| Memory | Iterations | Lanes | Device factor | Root key |
| :--- | :--- | :--- | :--- | :--- |
| 65,536 KiB | 3 | 1 | none | `2a739513ecb6fd44a05934f0631acd7bf0e5caf5d1f842079877ddd88100f58c` |
| 64 KiB | 1 | 1 | none | `383abe923e1f70f766221b8f6316f65d4566962de5dba55e6aa2a47159082034` |
| 64 KiB | 1 | 1 | `yubikey-prf-32b` | `cdbe546907e10da3fa1092745872fd0a239c3444e560db186e7e90f879ffb5de` |

The first row is what the app uses. The 64 KiB cost only keeps the unit tests fast.

### Key tree

```bash
cargo test --manifest-path core/Cargo.toml vector_hkdf_tree
```

Each key is HKDF-SHA-256, expand only: the root key is the PRK and the path is the info. Every text in the path has its length in front as a 4-byte big-endian number, and the epoch follows as a 4-byte big-endian number. The first path of the table is:

```text
0000000a 7a656e762f76322f7077     zenv/v2/pw
0000000b 6578616d706c652e6f7267   example.org
00000005 616c696365               alice
00000001                          epoch 1
```

Root key for this table: 64 KiB, no device factor.

| Label | Rest of the path | Key |
| :--- | :--- | :--- |
| `zenv/v2/pw` | `example.org`, `alice`, epoch 1 | `acd6cccdcc072ab3ef3f4726e40453815cabd75afe0ab1628b84fdab13f4cc83` |
| `zenv/v2/ssh-ed25519` | `github`, epoch 1 | `a878adaf9471cb202000deebe683eeb929104afd0c19bf1ec5df9d50d502e1c9` |
| `zenv/v2/age-x25519` | `backups`, epoch 1 | `48be3650c4e23cbc5236815c25ed036b2ced5d6b69a82721bb713f5a6632bea9` |
| `zenv/v2/totp` | `GitLab`, `ashroxy`, epoch 1 | `89de120b621dc468185f0250aa55f83f10ecad35` (20 bytes) |
| `zenv/v2/capsule` | `main`, no epoch | `4e15519b8e6d8026d37ea81e910e3d0ac6dbc28c48b91c9619eba32b7fab4a0a` |
| `zenv/v2/ssh-ca` | `prod-ssh`, epoch 1 | `78dc1fef312c4df8d4636b83234f9268fd6a3d4881bb147b4a095ea2c363d4d2` |

### Passwords

```bash
cargo test --manifest-path core/Cargo.toml vector_core_passwords
```

1. Bytes: HKDF-SHA-256, expand only, 64 bytes at a time, with the `zenv/v2/pw` key as PRK. The info is `zenv/v2/pw-strm:` and a 4-byte big-endian block number that starts at 0.
2. Characters as described at the top.
3. Fisher-Yates shuffle: for `i` from the last index down to 1, swap `i` with an index below `i + 1` picked from the same bytes.

Path: `example.org`, `alice`, epoch 1.

| Root key | Policy | Password |
| :--- | :--- | :--- |
| 65,536 KiB | 20 characters, all sets | `b416-}Qt6s8o8Q.D6]Up` |
| 64 KiB | 20 characters, all sets | `k}&>Q1Y{HMNX@KHb@4k(` |
| 64 KiB | 6 digits | `912542` |

### SSH, Age and TOTP

```bash
cargo test --manifest-path core/Cargo.toml ssh_age_and_totp
```

These use the keys from the key tree: the 32 bytes are the Ed25519 seed or the X25519 secret, the 20 bytes are the TOTP secret for HMAC-SHA-1.

| Output | Value |
| :--- | :--- |
| SSH public key | `ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOCodqCDJjVOou+j7IwLTakMeDTZGOrmmEg/GP5A0BaD zenv:github:e1` |
| SSH fingerprint | `SHA256:I+4+Rdt7iKHXXUVBNmZBkFmRwlXA90bPp3m+AQ5RcWA` |
| SSH lease authority | `ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKloG7gGiUVtHsUXbu3wnHAHMXnKj8DA38sq6dNf4cR0 zenv-ca:prod-ssh:e1` |
| Age recipient | `age1ztk7avc0058252ay7nxqqwqxqfh388xt44frtmuy6044xfp5svlsm4ersk` |
| TOTP code at Unix time 1700000000, 30 seconds, 6 digits | `019218` |

The code function also gives the RFC 6238 value: secret `12345678901234567890`, time 59, 30 seconds, 8 digits is `94287082`.

## Check them without ZenV

The root key with OpenSSL 3.2 or newer:

```bash
openssl kdf -keylen 32 -kdfopt pass:"correct horse battery staple" \
  -kdfopt hexsalt:cdfd12f164e8ce7f33f022d5e37c659988fa1c3544b95af6e7f37823bdfd2f32 \
  -kdfopt memcost:65536 -kdfopt iter:3 -kdfopt lanes:1 ARGON2ID
```

The two stages of a version 2 password and the first key of the tree with Python, standard library only:

```python
import hashlib, hmac

def expand(name, prk, info, size):
    out, block, n = b"", b"", 1
    while len(out) < size:
        block = hmac.digest(prk, block + info + bytes([n]), name)
        out, n = out + block, n + 1
    return out[:size]

salt = b"10:zenv/pw/v2|1:2|9:profile-a|10:github.com|17:alice@example.com"
prf = hashlib.pbkdf2_hmac("sha512", b"Tr0ub4dor-and-3-quick-brown-foxes", salt, 600_000, 64)
print(prf.hex())
print(expand("sha512", hmac.digest(b"zenv/pw/v2", prf, "sha512"), b"pw|1", 80).hex())

root = bytes.fromhex("383abe923e1f70f766221b8f6316f65d4566962de5dba55e6aa2a47159082034")
path = bytes.fromhex("0000000a7a656e762f76322f70770000000b6578616d706c652e6f726700000005616c69636500000001")
print(expand("sha256", root, path, 32).hex())
```
