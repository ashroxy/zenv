# Quickstart: 15-Minute AI Agent SSH Leases with `agentd`

This guide walks through issuing a short-lived OpenSSH user certificate (`ssh-ed25519-cert-v01@openssh.com`) in ZenV, pinning its CA public key in `sshd`, inspecting expiry and `force-command` enforcement, and verifying the matching capability lease chain with `agentd`.

> **Trust boundary:** `agentd` runs on your workstation's loopback interface (`127.0.0.1`) and trusts the local OS, user account, filesystem, and SSH configuration. See [docs/threat-model.md](threat-model.md) for full trust boundaries and residual risks.

## Prerequisites

- ZenV web app (or Android app) unlocked with a test master passphrase
- Rust toolchain (to run `agentd` from source with `cargo run --manifest-path agentd/Cargo.toml -- ...`)
- OpenSSH (`ssh-keygen` and `sshd`) on the target host

If you install `zenv-agentd` on your `PATH`, you can invoke `zenv-agentd` directly instead of `cargo run --manifest-path agentd/Cargo.toml --`.

## 1. Build a capability request with `agentd` (optional)

On the workstation where the agent runs, generate a canonical capability request JSON (including its domain-separated BLAKE3 `plan_hash_hex`):

```sh
cargo run --manifest-path agentd/Cargo.toml -- request \
  --target bastion.internal \
  --principal deploy \
  --command systemctl \
  --args 'status api.service' \
  --ttl 900 \
  --read-only
```

- `--ttl` defaults to `900` seconds (15 minutes). `core/src/lease.rs` accepts TTLs from `1` second up to `86400` seconds (`MAX_LEASE_TTL_SECS`, 24 hours).
- `--read-only` marks the request as read-only (`false` unless supplied).
- To compute only the plan hash without creating a request wrapper, use `plan-hash` with the same `--target`, `--principal`, `--command`, and optional `--args` flags.

You can paste the output JSON into ZenV under **Auth -> Leases -> Import Request JSON -> Apply Request**.

## 2. Issue a 15-minute SSH lease and view the CA identity

Open ZenV and navigate to **Auth -> Leases** (`components/authority/LeasePanel.tsx`).

1. Configure the lease fields:
   - **CA Scope:** domain-separates the derived CA keypair (default: `prod-ssh`).
   - **Principal:** OpenSSH principal allowed to log in (default: `deploy`).
   - **Audience Host:** target host label embedded in the certificate comment (default: `bastion.internal`).
   - **Force Command (optional):** written into the certificate's OpenSSH `force-command` critical option, e.g., `git-receive-pack /srv/repo` or `systemctl status api.service`.
   - **TTL:** select `5m` (`300s`), **`15m`** (`900s`, default), `1h` (`3600s`), or `24h` (`86400s`).
   - **Bind Canonical Plan Hash (BLAKE3)** (optional): pins `target`, `principal`, `command`, and `args_canonical` into the signed lease claim.
2. Click **Issue Lease**.
3. Expand **Cryptographic Proof & CLI** on the issued lease card to view and copy:
   - **CA public key** (`CA: ssh-ed25519 <base64> zenv-ca:<authority_scope>:e<authority_epoch>`), derived deterministically by `derive_authority_ca_public_key` in `core/src/lease.rs` for that scope and epoch.
   - **OpenSSH User Certificate** (`Copy Cert`), formatted as `ssh-ed25519-cert-v01@openssh.com <base64> zenv:<audience>` with key ID `zenv:<first-8-bytes-of-lease-id>:e<authority_epoch>` and the `permit-pty` extension.
   - **CLI dry-run hint** for `zenv-agentd exec`.
4. Click **Download chain.json** (or **Copy Chain JSON**) to save the lease chain for verification with `agentd`.

> **Note:** ZenV does not currently have a standalone "Export CA" button — the CA public key is shown inside **Cryptographic Proof & CLI** after issuing a lease. Because the CA key is derived deterministically from your root secret, scope, and epoch, issuing another lease with the same scope and epoch produces the same CA public key.

## 3. Configure `sshd` with `TrustedUserCAKeys`

On the target SSH host, save the CA public key line (without the `CA: ` prefix displayed in the UI) to a root-owned file:

```sh
sudo tee /etc/ssh/zenv_user_ca.pub > /dev/null <<'EOF'
ssh-ed25519 <BASE64_CA_KEY> zenv-ca:prod-ssh:e1
EOF
sudo chmod 0644 /etc/ssh/zenv_user_ca.pub
```

Reference that file in `/etc/ssh/sshd_config` (or a drop-in under `/etc/ssh/sshd_config.d/`):

```sshdconfig
TrustedUserCAKeys /etc/ssh/zenv_user_ca.pub
```

Validate the configuration and reload `sshd`:

```sh
sudo sshd -t && sudo systemctl reload sshd
```

For production hosts, keep separate `CA Scope` values per environment (for example, `staging-ssh` vs. `prod-ssh`) so each host only trusts the CA scope it needs.

## 4. Inspect the certificate and verify scope & expiry

### Inspect the OpenSSH certificate

Save the copied certificate as `agent-cert.pub` and inspect its fields with `ssh-keygen`:

```sh
ssh-keygen -L -f agent-cert.pub
```

Check that the output shows:
- `Type: ssh-ed25519-cert-v01@openssh.com user certificate`
- `Key ID: "zenv:<id>:e1"`
- `Valid: from <issued_at> to <expires_at>` (15-minute window when `15m` was selected)
- `Principals:` contains only your configured principal (e.g., `deploy`)
- `Critical Options:` contains `force-command <your-command>` if you set one
- `Extensions:` contains `permit-pty`

When an agent presents a certificate with `force-command` to `sshd`, OpenSSH runs that forced command instead of an arbitrary shell command requested by the client. After `valid_before` passes, `sshd` rejects new authentication attempts with that certificate.

### Verify the lease chain with `agentd`

Use `verify` to check the signature, revocation epoch, expiry window, and optional caveats:

```sh
cargo run --manifest-path agentd/Cargo.toml -- verify \
  --chain chain.json \
  --epoch 1 \
  --command systemctl
```

- `--epoch` is required (`u32`). If the lease was issued at epoch `1` and you pass `--epoch 2`, verification fails with a stale-epoch error.
- `--command` checks the effective `allowed_command_prefix` against the supplied command string.
- `--require-write` rejects leases that have `read_only = true`.
- `--expected-plan-hash <hex>` requires the lease chain to match a specific BLAKE3 plan hash.
- `--now <u64>` overrides the system UNIX timestamp (useful for testing expiry deterministically).

Use `exec --dry-run` to verify target, principal, command, and canonical args without spawning a subprocess:

```sh
cargo run --manifest-path agentd/Cargo.toml -- exec \
  --chain chain.json \
  --epoch 1 \
  --target bastion.internal \
  --principal deploy \
  --command systemctl \
  --args 'status api.service' \
  --dry-run
```

If you need programmatic checks from a local agent wrapper, start the loopback HTTP daemon:

```sh
cargo run --manifest-path agentd/Cargo.toml -- serve --port 7482 --epoch 1
```

`GET /health`, `POST /request`, `POST /verify`, and `POST /verify-receipt` are documented in [agentd/README.md](../agentd/README.md).

## 5. Sub-agent attenuation and receipt verification

- **Attenuation:** In **Auth -> Leases**, **Attenuate for Sub-Agent** appends a signed delegation link that can only narrow the parent lease (shorter expiry, `read_only = true`, narrower command prefix, smaller `max_delegation_depth`). From the CLI, `zenv-agentd attenuate` requires `--chain`, `--key-hex`, `--delegate-pk-hex`, and `--max-expires-at` (see [agentd/README.md](../agentd/README.md) for all flags).
- **Receipts:** To audit a signed receipt event bundle exported as JSON, run:

  ```sh
  cargo run --manifest-path agentd/Cargo.toml -- verify-receipt --receipt receipt.json
  ```

## 6. Limitations

Know these constraints before relying on short-lived leases in production:

- **Expiry does not kill active sessions.** `sshd` checks certificate validity at authentication time. Once a session is open, certificate expiry does not disconnect it. To end an active session immediately, terminate it on the host.
- **Epoch bumps are not pushed to `sshd`.** Clicking **Bump Epoch** in ZenV increments the epoch used to derive future CA keys and verify leases locally via `agentd`. `sshd` continues trusting any CA public key listed in `TrustedUserCAKeys` until you remove or rotate that entry on the server.
- **Ephemeral subject keys in the UI.** The UI does not yet import an agent's existing SSH public key or export an OpenSSH private key file: issuing a lease there generates a fresh random Ed25519 subject keypair and returns `subject_signing_key_hex`. Callers of the `IssueLease` RPC in `core/src/rpc.rs` can pass `subject_public_key_hex` (the raw 32-byte Ed25519 public key as hex) to have that key certified instead, in which case no private key is returned.
- **Single-host `agentd` trust.** `agentd` does not isolate a compromised local user account, OS, or SSH client configuration.
- **Independent audit status.** ZenV has automated unit, Rust, Clippy, and manifest checks, but has not yet undergone an independent third-party security audit.
