# Troubleshooting FAQ

This guide covers common issues when building the WASM module and setting up `agentd` locally.

## 1. Missing `wasm32-unknown-unknown` Rust target

**Problem:** Building `zenv-wasm` fails because the WebAssembly compilation target is not installed.

**Solution:** Install the required Rust target:

```bash
rustup target add wasm32-unknown-unknown
```

Then build the WASM module:

```bash
cargo build -p zenv-wasm --target wasm32-unknown-unknown --release
```

## 2. Missing or stale `public/zenv_wasm.wasm`

**Problem:** WASM tests fail because the generated WASM file is missing or outdated.

**Solution:** Rebuild the module and copy the latest artifact into `public/`:

```bash
cargo build -p zenv-wasm --target wasm32-unknown-unknown --release
mkdir -p public
cp target/wasm32-unknown-unknown/release/zenv_wasm.wasm public/zenv_wasm.wasm
```

Run the test suite again:

```bash
npm test
```

## 3. `cargo test --workspace` fails on the host target

**Problem:** Testing the entire workspace on the host target may fail because `zenv-wasm` cannot be linked for that target.

**Solution:** Run tests for the native crates:

```bash
cargo test -p zenv-core -p zenv-agentd
```

Build `zenv-wasm` separately using the `wasm32-unknown-unknown` target.

## 4. `agentd serve` fails because the port is already in use

**Problem:** The default loopback port `7482` is already occupied by another process.

**Solution:** Start `agentd` using another available port:

```bash
zenv-agentd serve --port 7483
```

Alternatively, stop the process using port `7482` and restart the daemon.

## 5. `verify` fails because of a stale epoch or expired lease

**Problem:** Lease verification fails because the supplied epoch does not match the lease's expected epoch, or the lease has expired.

**Solution:**

- Check the epoch associated with the lease.
- Supply the matching value using `--epoch`.
- Ensure the lease has not expired.
- Avoid reusing an outdated `--now` timestamp. This option overrides the system clock and expects Unix time in seconds.

Example:

```bash
zenv-agentd verify --chain delegated.json --epoch 1
```

If you explicitly provide `--now`, use an appropriate current Unix timestamp in seconds.

For more details about available commands and options, see the [agentd README](../agentd/README.md).