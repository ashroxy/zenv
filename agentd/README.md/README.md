# agentd CLI and local daemon

`agentd` builds capability requests, attenuates and verifies lease chains, verifies receipt bundles, and can serve the same policy operations over a local HTTP API. The daemon binds only to `127.0.0.1`.

## Build and run

From the repository root:

```sh
cargo run --manifest-path agentd/Cargo.toml -- --help
```

Replace `cargo run --manifest-path agentd/Cargo.toml --` below with the installed `zenv-agentd` binary when available. Add `--help` to any subcommand to print its usage. Help exits successfully.

## Commands

### `plan-hash`

Compute the domain-separated BLAKE3 hash for a target, principal, command, and canonical arguments. Required: `--target <t>`, `--principal <p>`, and `--command <c>`. Optional: `--args <a>` (default empty string). Prints JSON with `plan_hash_hex`, `target`, `principal`, `command`, and `args_canonical`.

```sh
zenv-agentd plan-hash --target workstation --principal alice --command git --args 'status --short'
```

### `request`

Build canonical JSON for phone approval. Required: `--target <t>`, `--principal <p>`, and `--command <c>`. Optional: `--args <a>` (empty), `--ttl <secs>` (900), and `--read-only` (false unless present). Output includes version 1, those values, and the matching `plan_hash_hex`.

```sh
zenv-agentd request --target workstation --principal alice --command git --args 'status --short' --ttl 600 --read-only
```

### `attenuate`

Append an offline delegation link to an issued or attenuated lease-chain JSON file. Required: `--chain <path>`, `--key-hex <hex>`, `--delegate-pk-hex <hex>`, and `--max-expires-at <unix-seconds>`. Both hex keys must decode to 32 bytes. Optional caveats: `--read-only`, `--prefix <cmd>`, `--audience <aud>`, `--plan-hash <hex>`, and `--max-depth <u8>`. `--now <u64>` overrides the clock; `--out <path>` writes JSON there instead of stdout. Without `--out`, the updated chain is printed as JSON.

```sh
zenv-agentd attenuate --chain lease.json --key-hex <32-byte-hex> --delegate-pk-hex <32-byte-hex> --max-expires-at <unix-seconds> --read-only --out delegated.json
```

### `verify`

Verify the lease chain and print its effective caveat. Required: `--chain <path>`, `--epoch <u32>`. Optional: `--now <u64>`, `--expected-plan-hash <hex>`, `--command <cmd>` (checks the effective allowed command prefix), and `--require-write` (rejects a read-only lease). A valid result is JSON with `valid: true`, chain depth, and `effective_caveat`.

```sh
zenv-agentd verify --chain delegated.json --epoch 1 --command git --require-write
```

### `exec`

Authorize a command against a lease chain, then run it. Required: `--chain <path>`, `--epoch <u32>`, `--target <t>`, `--principal <p>`, and `--command <c>`. Optional: `--args <a>` (empty), `--require-write`, `--now <u64>`, and `--dry-run`. Dry-run prints authorization JSON without spawning the command. Otherwise arguments are split on whitespace and passed to the command. The process exits with the child command's exit code (or 1 if it has no numeric exit code).

```sh
zenv-agentd exec --chain delegated.json --epoch 1 --target workstation --principal alice --command git --args 'status --short' --dry-run
```

### `verify-receipt`

Read a JSON array of signed receipt events from `--receipt <path>`. A valid bundle prints `valid: true` and the number of verified events.

```sh
zenv-agentd verify-receipt --receipt receipt.json
```

### `serve`

Run the local HTTP/1.1 JSON policy daemon. Optional: `--port <u16>` (7482), `--epoch <u32>` (1), and `--max-requests <usize>` (unlimited). It prints the listening address and epoch on startup. A max request count of zero exits immediately after binding and printing the banner.

```sh
zenv-agentd serve --port 7482 --epoch 1 --max-requests 10
```

## Exit behavior

- Top-level or subcommand help exits 0.
- Missing subcommand prints top-level help and exits 1.
- Invalid options, missing values, parse errors, file errors, and lease verification errors print an error to stderr and exit 1.
- `exec` returns the child process exit code after successful authorization and execution; a signaled child without a numeric code maps to 1.
- `serve` exits 0 after its request limit (or immediately for zero); startup/bind failures exit 1. Individual accept errors are logged and the daemon continues.

## Local HTTP API

The daemon accepts one request per connection and closes the connection after returning JSON. It ignores query strings when matching paths. Headers are limited to 64 KiB; request bodies are limited to 1 MiB.

| Method and path | Request | Success |
| --- | --- | --- |
| `GET /health` | No body | `200` with `{ "ok": true, "service": "zenv-agentd", "epoch": 1 }` (epoch is the server's configured epoch). |
| `POST /request` | JSON described below | `200` with a canonical capability request. |
| `POST /verify` | JSON described below | `200` with `authorized: true`, depth, effective caveat, and plan hash. |
| `POST /verify-receipt` | JSON array of signed events | `200` with `valid: true` and `verified_events`. |

Other method/path pairs return `404`. Malformed HTTP or JSON and invalid fields return `400`; a body over 1 MiB returns `413`. A validly formed but unauthorized lease, or an invalid receipt bundle, returns `403`. A clock failure while verifying returns `500`.

### `POST /request`

Required string fields: `target`, `principal`, `command`. Optional fields: `args_canonical` (string, default `""`), `ttl_secs` (unsigned integer, default 900), and `read_only` (boolean, default false).

```sh
curl -sS http://127.0.0.1:7482/request \
  -H 'content-type: application/json' \
  -d '{"target":"workstation","principal":"alice","command":"git","args_canonical":"status --short","ttl_secs":600,"read_only":true}'
```

### `POST /verify`

Required: `chain` (an issued lease or an attenuated lease-chain JSON object), and string fields `target`, `principal`, `command`. Optional: `args_canonical` (string, default empty), `require_write` (boolean, default false), and `now_unix` (unsigned integer; defaults to the system clock). Authorization failures return `403` with `authorized: false` and an error message.

```sh
curl -sS http://127.0.0.1:7482/verify \
  -H 'content-type: application/json' \
  -d '{"chain":{},"target":"workstation","principal":"alice","command":"git","args_canonical":"status --short"}'
```

Replace the example's empty chain with a real issued lease or attenuated chain.

### `POST /verify-receipt`

Send the signed event bundle as a JSON array. Invalid JSON returns `400`; a bundle that fails verification returns `403`.

```sh
curl -sS http://127.0.0.1:7482/verify-receipt \
  -H 'content-type: application/json' \
  -d '[{"event":"..."}]'
```

Use the actual signed event objects from a receipt bundle in place of the illustrative body above.
