# agentd CLI and local daemon

`agentd` creates and verifies capability requests and lease chains, verifies receipt bundles, and can expose the same policy operations over a local HTTP API. The daemon binds to loopback (`127.0.0.1`) only.

## Build and run

From the repository root:

```sh
cargo run --manifest-path agentd/Cargo.toml -- --help
```

The top-level `--help`, `-h`, and `help` forms print the command overview. Add `--help` or `-h` after a subcommand for its usage; all help forms exit 0. The examples below use the installed `zenv-agentd` binary. Prefix them with `cargo run --manifest-path agentd/Cargo.toml --` when running from source.

## Commands

### `plan-hash`

Required: `--target <t>`, `--principal <p>`, `--command <c>`. Optional: `--args <a>` (default empty). Prints JSON containing `plan_hash_hex`, the inputs, and `args_canonical`.

```sh
zenv-agentd plan-hash --target workstation --principal alice --command git --args 'status --short'
```

### `request`

Build canonical capability request JSON for phone approval. Required: `--target <t>`, `--principal <p>`, `--command <c>`. Optional: `--args <a>` (empty), `--ttl <secs>` (900), `--read-only` (false unless supplied). Output includes version 1 and the corresponding plan hash.

```sh
zenv-agentd request --target workstation --principal alice --command git --args 'status --short' --ttl 600 --read-only
```

### `attenuate`

Append an offline delegation link to lease-chain JSON. Required: `--chain <path>`, `--key-hex <hex>`, `--delegate-pk-hex <hex>`, `--max-expires-at <u64>`. Each hex key must decode to 32 bytes. Optional caveats: `--read-only`, `--prefix <cmd>`, `--audience <aud>`, `--plan-hash <hex>`, `--max-depth <u8>`. `--now <u64>` overrides the clock; `--out <path>` writes the new JSON to a file (otherwise stdout).

```sh
zenv-agentd attenuate --chain lease.json --key-hex <32-byte-hex> --delegate-pk-hex <32-byte-hex> --max-expires-at <unix-seconds> --read-only --out delegated.json
```

### `verify`

Required: `--chain <path>`, `--epoch <u32>`. Optional: `--now <u64>`, `--expected-plan-hash <hex>`, `--command <cmd>` (enforces the effective command prefix), `--require-write` (rejects a read-only lease). Prints `valid`, depth, and effective caveat as JSON.

```sh
zenv-agentd verify --chain delegated.json --epoch 1 --command git --require-write
```

### `exec`

Authorize and execute a command. Required: `--chain <path>`, `--epoch <u32>`, `--target <t>`, `--principal <p>`, `--command <c>`. Optional: `--args <a>` (empty), `--require-write`, `--now <u64>`, `--dry-run`. Dry-run prints authorization JSON without spawning the command. Otherwise arguments are split on whitespace. The process returns the child's exit code, or 1 if the child exits without a numeric code.

```sh
zenv-agentd exec --chain delegated.json --epoch 1 --target workstation --principal alice --command git --args 'status --short' --dry-run
```

### `verify-receipt`

Read a JSON array of signed receipt events from required `--receipt <path>`. A valid bundle prints `valid: true` and `verified_events`.

```sh
zenv-agentd verify-receipt --receipt receipt.json
```

### `policy explain`

Print a human-readable summary of an `IssuedLease` or `AttenuatedLease` JSON file from required `--chain <path>`. Displays target host, principal, effective command prefix, `read_only` flag, delegation depth (`used / max`), expiry timestamp (UNIX and ISO-8601 UTC), issuer epoch, and caveats that are not enforced automatically (such as active SSH sessions persisting past expiry).

This command inspects declared policy fields without verifying signatures or revocation state; run `zenv-agentd verify` for cryptographic validation.

```sh
zenv-agentd policy explain --chain delegated.json
```

### `serve`

Start the loopback HTTP/1.1 JSON daemon. Optional: `--port <u16>` (7482), `--epoch <u32>` (1), `--max-requests <usize>` (unlimited). Startup prints the listening address and epoch. A limit of zero binds, prints the banner, then exits.

```sh
zenv-agentd serve --port 7482 --epoch 1 --max-requests 10
```

## Exit codes

- Help exits 0. Missing a subcommand prints top-level help and exits 1.
- Invalid options, missing values, parse errors, file errors, and lease verification errors print to stderr and exit 1.
- `exec` returns the child exit code after successful authorization; a signal-only child exit maps to 1.
- `serve` exits 0 after its request limit (including zero). Startup failures exit 1; accept errors are logged and serving continues.

## Local HTTP API

One request is handled per connection; the connection closes after the JSON response. Query strings are ignored for route matching. Headers are limited to 64 KiB and bodies to 1 MiB.

| Method and path | Request | Success response |
| --- | --- | --- |
| `GET /health` | No body | `200`: `{ "ok": true, "service": "zenv-agentd", "epoch": 1 }` (epoch reflects server configuration). |
| `POST /request` | JSON fields below | `200`: canonical capability request. |
| `POST /verify` | JSON fields below | `200`: `authorized: true`, depth, effective caveat, plan hash. |
| `POST /verify-receipt` | JSON array of signed events | `200`: `valid: true` and `verified_events`. |

Other method/path pairs return `404`. Malformed HTTP/JSON or invalid fields return `400`; bodies over 1 MiB return `413`. Unauthorized leases and invalid receipt bundles return `403`; a clock failure during verification returns `500`.

### `POST /request`

Required string fields: `target`, `principal`, `command`. Optional: `args_canonical` (string, default empty), `ttl_secs` (unsigned integer, default 900), `read_only` (boolean, default false).

```sh
curl -sS http://127.0.0.1:7482/request \
  -H 'content-type: application/json' \
  -d '{"target":"workstation","principal":"alice","command":"git","args_canonical":"status --short","ttl_secs":600,"read_only":true}'
```

### `POST /verify`

Required: `chain` (issued lease or attenuated lease-chain JSON), plus string `target`, `principal`, and `command`. Optional: `args_canonical` (string, empty), `require_write` (boolean, false), `now_unix` (unsigned integer; system clock by default). A denied check returns `403`, `authorized: false`, and an error.

```sh
curl -sS http://127.0.0.1:7482/verify \
  -H 'content-type: application/json' \
  -d '{"chain":{},"target":"workstation","principal":"alice","command":"git","args_canonical":"status --short"}'
```

Replace the empty example chain with a real issued lease or attenuated chain.

### `POST /verify-receipt`

Send the signed receipt event bundle as a JSON array. Invalid JSON returns `400`; a bundle that fails verification returns `403`.

```sh
curl -sS http://127.0.0.1:7482/verify-receipt \
  -H 'content-type: application/json' \
  -d '[{"event":"..."}]'
```

Replace the illustrative body with actual signed event objects from a receipt bundle.
