# ZenV AI Agent SSH Quickstart

Issue short-lived, scoped OpenSSH certificates for local CLI / AI agents using ZenV, then verify them with `sshd`. Everything runs locally — no cloud vault, no standing keys.

This guide walks through:
1. Generating / viewing the CA authority identity in ZenV
2. Issuing a 15-minute `ssh-ed25519-cert-v01@openssh.com` lease with an optional `force-command`
3. Configuring `sshd` (`TrustedUserCAKeys`) and verifying expiry / scope enforcement
4. Known limitations

## Prerequisites

- A machine running ZenV (web app or local build: `npm install && npm run dev`)
- Your ZenV master passphrase
- OpenSSH client and server installed on the target host (`ssh`, `sshd`)
- `sudo` / root access on the target host to edit `sshd_config` and restart `sshd`

## Step 1 — Generate / view the CA authority identity in ZenV

Open ZenV and go to **Auth → Authority**, then select the **Leases** section (the `Authority` component's `leases` tab).

1. Choose an **authority scope**, e.g. `prod-ssh`.
2. Choose an **authority epoch**, e.g. `1`.
3. Reveal the **CA public key**. ZenV derives it from your master passphrase + scope + epoch — nothing is uploaded.

The key prints in OpenSSH form:

```
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKloG7gGiUVtHsUXbu3wnHAHMXnKj8DA38sq6dNf4cR0 zenv-ca:prod-ssh:e1
```

Save it to `zenv-ca.pub` on the target host. You will add it to `sshd`'s `TrustedUserCAKeys` in Step 3.

Under the hood this is `core/src/lease.rs:102` `derive_authority_ca_public_key(root, scope, epoch)`, exposed through ZenV's `IssueLease` RPC (`core/src/rpc.rs:69`, handler at `core/src/rpc.rs:263`).

## Step 2 — Issue a short-lived SSH certificate lease

Still in ZenV (**Auth → Authority → Leases**):

| Field | Example value | Notes |
| :--- | :--- | :--- |
| Authority scope | `prod-ssh` | Matches Step 1 |
| Authority epoch | `1` | Matches Step 1 |
| Audience | `bastion.internal` | Logical trust boundary for the lease |
| Principal / target username | `deploy` | The SSH login name on the target host |
| Scope (certificate principal) | `deploy` | Set to the principal; becomes the cert principal |
| TTL | `900` (15 min) | Must be between 1s and 24h (`86400s`) |
| Force command | `git status --short` | Optional; restricts the agent to this command |
| Plan hash | (optional) | Pins the intended action; computed via `compute_plan_hash` |

ZenV derives an ephemeral Ed25519 subject key, signs it with the authority CA key, and returns:

- `certificate_openssh` — the `ssh-ed25519-cert-v01@openssh.com ...` certificate string
- `authority_ca_public_key` — the CA public key (same as Step 1)
- `expires_at` — Unix seconds when the lease expires
- `revocation_epoch` — the epoch that revokes this lease

Save the certificate to `agent-cert.pub` on the machine that will run the agent:

```
ssh-ed25519-cert-v01@openssh.com AAAA... zenv:prod-ssh
```

Record `expires_at` and `revocation_epoch` — you'll need them to verify expiry later.

The underlying call is `issue_capability_lease` in `core/src/lease.rs:128` with `LeaseCredentialType::SshCertificate`. The TTL limit (`MAX_LEASE_TTL_SECS = 86400`) and the README presets (`5m` / `15m` / `1h` / `24h`) apply.

### Optional: compute a plan hash

If you want to pin the lease to a specific action (target, principal, command, args), compute the plan hash:

```bash
cargo run --manifest-path agentd/Cargo.toml -- \
  plan-hash --target workstation --principal alice --command git --args 'status --short'
```

This matches `agentd`'s `plan-hash` subcommand (`agentd/README.md:17`) and `core/src/lease.rs:238` `compute_plan_hash`. Pass the resulting hex as `plan_hash_hex` when issuing the lease.

## Step 3 — Configure sshd to trust the CA

On the target host:

1. Copy `zenv-ca.pub` to a system location, e.g. `/etc/ssh/zenv-ca.pub`.
2. Add (or append) to `/etc/ssh/sshd_config`:

   ```
   TrustedUserCAKeys /etc/ssh/zenv-ca.pub
   ```

   Optionally restrict which principals may authenticate with CA-signed certs:

   ```
   AuthorizedPrincipalsFile /etc/ssh/zenv-principals
   ```

   and create `/etc/ssh/zenv-principals` containing `alice` (the certificate principal).
3. Restart sshd:

   ```bash
   sudo systemctl restart sshd
   ```

4. On the agent machine, test authentication:

   ```bash
   ssh -i agent-cert.pub -o CertificateFile=agent-cert.pub alice@<target-host> whoami
   ```

   `sshd` checks the certificate's validity window, principal, and signature against the trusted CA at authentication time.

## Step 4 — Verify expiry and scope enforcement

### Expiry

- Before `expires_at`: new SSH connections with `agent-cert.pub` succeed.
- After `expires_at`: new connections are rejected by `sshd`.

Note: expiry blocks **new** authentications only. An already-open SSH session is **not** terminated when the certificate expires. See "Limitations" below.

### Scope (`force-command`)

If you issued the lease with `force-command`:

```bash
ssh -i agent-cert.pub -o CertificateFile=agent-cert.pub alice@<target-host> git status --short
# succeeds (matches force-command)

ssh -i agent-cert.pub -o CertificateFile=agent-cert.pub alice@<target-host> cat /etc/passwd
# rejected: sshd enforces the force-command restriction
```

### Re-verifying the lease (optional)

You can re-verify the issued lease against the current epoch and clock using `agentd`'s `verify` subcommand (`agentd/README.md:41`). ZenV returns an `IssuedLease`; wrap it as an `AttenuatedLease` (`{root: lease, links: []}`) before passing to `agentd verify`:

```bash
echo '{"root": <issued-lease-json>, "links": []}' > lease.json
zenv-agentd verify --chain lease.json --epoch 1 --command git
```

or ZenV's `VerifyLease` RPC (`core/src/rpc.rs:84`, handler at `core/src/rpc.rs:320`). A lease whose `revocation_epoch` differs from the current epoch, or whose `expires_at` has passed, is rejected (`core/src/lease.rs:200`).

## Limitations

- **Cert expiry does not kill an already-open SSH session.** It blocks new authentications only. Earlier invalidation requires stopping the session separately, rotating/removing the trusted CA, or bumping the authority epoch (`docs/threat-model.md:28`).
- **Revocation is epoch-based.** Moving the authority epoch forward invalidates all leases issued under the old epoch. There is no per-lease revocation list checked by `sshd`.
- **TTL is capped at 24h.** ZenV rejects lease TTLs above `86400` seconds (`core/src/lease.rs:139`).
- **ZenV has automated tests but has not undergone an independent third-party security audit.** See `SECURITY.md` and `README.md`.
- The subject key is ephemeral (generated per lease). Keep the issued certificate file safe; anyone with it can authenticate as the principal until expiry.

## Related

- `agentd/README.md` — local capability daemon (plan-hash / request / verify / exec / serve)
- `docs/threat-model.md` — SSH certificate expiry vs. revocation and trust boundaries
- `README.md` — Short-Lived SSH Leases for Agents (`Auth → Leases`)
