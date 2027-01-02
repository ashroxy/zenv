// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 ashroxy

mod daemon;

use std::env;
use std::fs;
use std::process;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::json;
use zenv_core::lease::{
    attenuate_lease, compute_plan_hash, verify_attenuated_lease, AttenuatedLease, CapabilityCaveat,
    IssuedLease, MAX_DELEGATION_DEPTH,
};
use zenv_core::log::{verify_receipt_bundle, SignedEvent};

const TOP_HELP: &str = "\
zenv-agentd - ZenV desktop companion CLI

USAGE:
  zenv-agentd <SUBCOMMAND> [OPTIONS]

SUBCOMMANDS:
  plan-hash       Compute a domain-separated BLAKE3 plan hash
  request         Build a canonical CapabilityRequest JSON for phone approval
  attenuate       Append an offline-attenuated delegation link to a lease chain
  verify          Verify an attenuated lease chain and its effective caveats
  exec            Verify an attenuated lease chain and execute the authorized command
  verify-receipt  Verify a signed receipt event bundle
  policy          Inspect lease policies in human-readable form
  serve           Run a local loopback HTTP/1.1 JSON policy daemon

Run `zenv-agentd <SUBCOMMAND> --help` for subcommand options.";

const PLAN_HASH_HELP: &str = "\
USAGE:
  zenv-agentd plan-hash --target <t> --principal <p> --command <c> [--args <a>]";

const REQUEST_HELP: &str = "\
USAGE:
  zenv-agentd request --target <t> --principal <p> --command <c> [OPTIONS]

OPTIONS:
  --args <a>       Canonical command arguments (default: \"\")
  --ttl <secs>     Requested lease TTL in seconds (default: 900)
  --read-only      Request a read-only capability lease";

const ATTENUATE_HELP: &str = "\
USAGE:
  zenv-agentd attenuate --chain <path> --key-hex <hex> --delegate-pk-hex <hex> --max-expires-at <u64> [OPTIONS]

OPTIONS:
  --read-only          Pin read_only = true on the delegation link
  --prefix <cmd>       Restrict allowed command prefix
  --audience <aud>     Restrict allowed audience
  --plan-hash <hex>    Pin expected BLAKE3 plan hash
  --max-depth <u8>     Maximum remaining delegation depth
  --now <u64>          Current UNIX timestamp in seconds (defaults to system clock)
  --out <path>         Write output JSON to file instead of stdout";

const VERIFY_HELP: &str = "\
USAGE:
  zenv-agentd verify --chain <path> --epoch <u32> [OPTIONS]

OPTIONS:
  --now <u64>                  Current UNIX timestamp in seconds (defaults to system clock)
  --expected-plan-hash <hex>   Require lease chain to match this BLAKE3 plan hash
  --command <cmd>              Enforce allowed_command_prefix against <cmd>
  --require-write              Reject if the effective lease is read-only";

const EXEC_HELP: &str = "\
USAGE:
  zenv-agentd exec --chain <path> --epoch <u32> --target <t> --principal <p> --command <c> [OPTIONS]

OPTIONS:
  --args <a>       Canonical command arguments (default: \"\")
  --require-write  Reject if the effective lease is read-only
  --now <u64>      Current UNIX timestamp in seconds (defaults to system clock)
  --dry-run        Verify authorization and print JSON without spawning the command";

const VERIFY_RECEIPT_HELP: &str = "\
USAGE:
  zenv-agentd verify-receipt --receipt <path>";

const POLICY_HELP: &str = "\
USAGE:
  zenv-agentd policy <ACTION> [OPTIONS]

ACTIONS:
  explain         Print a human-readable summary of a lease chain

Run `zenv-agentd policy <ACTION> --help` for action options.";

const POLICY_EXPLAIN_HELP: &str = "\
USAGE:
  zenv-agentd policy explain --chain <path>

OPTIONS:
  --chain <path>  Path to an IssuedLease or AttenuatedLease JSON file";

const SERVE_HELP: &str = "\
USAGE:
  zenv-agentd serve [--port <u16>] [--epoch <u32>] [--max-requests <usize>]

OPTIONS:
  --port <u16>            Loopback TCP port on 127.0.0.1 (default: 7482)
  --epoch <u32>           Revocation epoch enforced by /health and /verify (default: 1)
  --max-requests <usize>  Exit cleanly after serving N requests";

fn main() {
    if let Err(err) = run() {
        eprintln!("error: {err}");
        process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some(cmd) = args.first().map(String::as_str) else {
        eprintln!("{TOP_HELP}");
        process::exit(1);
    };

    if matches!(cmd, "--help" | "-h" | "help") {
        println!("{TOP_HELP}");
        return Ok(());
    }

    let rest = &args[1..];
    match cmd {
        "plan-hash" => cmd_plan_hash(rest),
        "request" => cmd_request(rest),
        "attenuate" => cmd_attenuate(rest),
        "verify" => cmd_verify(rest),
        "exec" => cmd_exec(rest),
        "verify-receipt" => cmd_verify_receipt(rest),
        "policy" => cmd_policy(rest),
        "serve" => cmd_serve(rest),
        other => Err(format!("unknown subcommand '{other}' (try --help)")),
    }
}

fn cmd_plan_hash(args: &[String]) -> Result<(), String> {
    if wants_help(args) {
        println!("{PLAN_HASH_HELP}");
        return Ok(());
    }

    let mut target = None;
    let mut principal = None;
    let mut command = None;
    let mut cmd_args = String::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--target" => target = Some(take_value(args, &mut i, "--target")?),
            "--principal" => principal = Some(take_value(args, &mut i, "--principal")?),
            "--command" => command = Some(take_value(args, &mut i, "--command")?),
            "--args" => cmd_args = take_value(args, &mut i, "--args")?,
            flag => return Err(format!("unknown option '{flag}'")),
        }
        i += 1;
    }

    let target = target.ok_or("missing required --target")?;
    let principal = principal.ok_or("missing required --principal")?;
    let command = command.ok_or("missing required --command")?;
    if command.trim().is_empty() {
        return Err("--command must not be empty".to_string());
    }

    let plan_hash_hex = compute_plan_hash(&target, &principal, &command, &cmd_args);
    let out = json!({
        "plan_hash_hex": plan_hash_hex,
        "target": target,
        "principal": principal,
        "command": command,
        "args_canonical": cmd_args,
    });
    println!(
        "{}",
        serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
    );
    Ok(())
}

fn cmd_request(args: &[String]) -> Result<(), String> {
    if wants_help(args) {
        println!("{REQUEST_HELP}");
        return Ok(());
    }

    let mut target = None;
    let mut principal = None;
    let mut command = None;
    let mut cmd_args = String::new();
    let mut ttl_secs: u64 = 900;
    let mut read_only = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--target" => target = Some(take_value(args, &mut i, "--target")?),
            "--principal" => principal = Some(take_value(args, &mut i, "--principal")?),
            "--command" => command = Some(take_value(args, &mut i, "--command")?),
            "--args" => cmd_args = take_value(args, &mut i, "--args")?,
            "--ttl" => {
                let raw = take_value(args, &mut i, "--ttl")?;
                ttl_secs = parse_u64(&raw, "--ttl")?;
                if ttl_secs == 0 {
                    return Err("--ttl must be greater than zero".to_string());
                }
            }
            "--read-only" => read_only = true,
            flag => return Err(format!("unknown option '{flag}'")),
        }
        i += 1;
    }

    let target = target.ok_or("missing required --target")?;
    let principal = principal.ok_or("missing required --principal")?;
    let command = command.ok_or("missing required --command")?;
    if command.trim().is_empty() {
        return Err("--command must not be empty".to_string());
    }

    let out = build_capability_request(
        &target, &principal, &command, &cmd_args, ttl_secs, read_only,
    );
    println!(
        "{}",
        serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
    );
    Ok(())
}

pub(crate) fn build_capability_request(
    target: &str,
    principal: &str,
    command: &str,
    args_canonical: &str,
    ttl_secs: u64,
    read_only: bool,
) -> serde_json::Value {
    let plan_hash_hex = compute_plan_hash(target, principal, command, args_canonical);
    json!({
        "version": 1,
        "target": target,
        "principal": principal,
        "command": command,
        "args_canonical": args_canonical,
        "ttl_secs": ttl_secs,
        "read_only": read_only,
        "plan_hash_hex": plan_hash_hex,
    })
}

fn cmd_attenuate(args: &[String]) -> Result<(), String> {
    if wants_help(args) {
        println!("{ATTENUATE_HELP}");
        return Ok(());
    }

    let mut chain_path = None;
    let mut key_hex = None;
    let mut delegate_pk_hex = None;
    let mut max_expires_at = None;
    let mut read_only = false;
    let mut prefix = None;
    let mut audience = None;
    let mut plan_hash = None;
    let mut max_depth = None;
    let mut now = None;
    let mut out_path = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--chain" => chain_path = Some(take_value(args, &mut i, "--chain")?),
            "--key-hex" => key_hex = Some(take_value(args, &mut i, "--key-hex")?),
            "--delegate-pk-hex" => {
                delegate_pk_hex = Some(take_value(args, &mut i, "--delegate-pk-hex")?);
            }
            "--max-expires-at" => {
                let raw = take_value(args, &mut i, "--max-expires-at")?;
                max_expires_at = Some(parse_u64(&raw, "--max-expires-at")?);
            }
            "--read-only" => read_only = true,
            "--prefix" => prefix = Some(take_value(args, &mut i, "--prefix")?),
            "--audience" => audience = Some(take_value(args, &mut i, "--audience")?),
            "--plan-hash" => plan_hash = Some(take_value(args, &mut i, "--plan-hash")?),
            "--max-depth" => {
                let raw = take_value(args, &mut i, "--max-depth")?;
                let val: u8 = raw
                    .parse()
                    .map_err(|_| format!("invalid u8 for --max-depth: '{raw}'"))?;
                max_depth = Some(val);
            }
            "--now" => {
                let raw = take_value(args, &mut i, "--now")?;
                now = Some(parse_u64(&raw, "--now")?);
            }
            "--out" => out_path = Some(take_value(args, &mut i, "--out")?),
            flag => return Err(format!("unknown option '{flag}'")),
        }
        i += 1;
    }

    let chain_path = chain_path.ok_or("missing required --chain")?;
    let key_hex = key_hex.ok_or("missing required --key-hex")?;
    let delegate_pk_hex = delegate_pk_hex.ok_or("missing required --delegate-pk-hex")?;
    let max_expires_at = max_expires_at.ok_or("missing required --max-expires-at")?;

    let chain = read_lease_chain(&chain_path)?;
    let key_bytes = decode_hex_32(&key_hex, "--key-hex")?;
    let delegate_pk = decode_hex_32(&delegate_pk_hex, "--delegate-pk-hex")?;
    let now_unix = match now {
        Some(ts) => ts,
        None => current_unix_secs()?,
    };

    let default_depth = chain
        .links
        .last()
        .map_or(MAX_DELEGATION_DEPTH, |l| l.caveat.max_delegation_depth);

    let caveat = CapabilityCaveat {
        allowed_audience: audience,
        allowed_command_prefix: prefix,
        plan_hash_hex: plan_hash,
        read_only,
        max_expires_at,
        max_delegation_depth: max_depth.unwrap_or(default_depth),
    };

    let updated = attenuate_lease(&chain, &key_bytes, delegate_pk, caveat, now_unix)
        .map_err(|e| e.to_string())?;
    let json_out = serde_json::to_string_pretty(&updated).map_err(|e| e.to_string())?;

    if let Some(path) = out_path {
        fs::write(&path, format!("{json_out}\n"))
            .map_err(|e| format!("failed to write '{path}': {e}"))?;
    } else {
        println!("{json_out}");
    }
    Ok(())
}

fn cmd_verify(args: &[String]) -> Result<(), String> {
    if wants_help(args) {
        println!("{VERIFY_HELP}");
        return Ok(());
    }

    let mut chain_path = None;
    let mut epoch = None;
    let mut now = None;
    let mut expected_plan_hash = None;
    let mut command = None;
    let mut require_write = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--chain" => chain_path = Some(take_value(args, &mut i, "--chain")?),
            "--epoch" => {
                let raw = take_value(args, &mut i, "--epoch")?;
                let val: u32 = raw
                    .parse()
                    .map_err(|_| format!("invalid u32 for --epoch: '{raw}'"))?;
                epoch = Some(val);
            }
            "--now" => {
                let raw = take_value(args, &mut i, "--now")?;
                now = Some(parse_u64(&raw, "--now")?);
            }
            "--expected-plan-hash" => {
                let raw = take_value(args, &mut i, "--expected-plan-hash")?;
                let _ = decode_hex_32(&raw, "--expected-plan-hash")?;
                expected_plan_hash = Some(raw);
            }
            "--command" => command = Some(take_value(args, &mut i, "--command")?),
            "--require-write" => require_write = true,
            flag => return Err(format!("unknown option '{flag}'")),
        }
        i += 1;
    }

    let chain_path = chain_path.ok_or("missing required --chain")?;
    let epoch = epoch.ok_or("missing required --epoch")?;
    let now_unix = match now {
        Some(ts) => ts,
        None => current_unix_secs()?,
    };

    let chain = read_lease_chain(&chain_path)?;
    let effective = verify_attenuated_lease(&chain, epoch, now_unix, expected_plan_hash.as_deref())
        .map_err(|e| e.to_string())?;

    if require_write && effective.read_only {
        return Err("lease is read-only; write access denied".to_string());
    }

    if let Some(ref cmd) = command {
        if let Some(ref prefix) = effective.allowed_command_prefix {
            if !cmd.starts_with(prefix.as_str()) {
                return Err(format!(
                    "command '{cmd}' does not match allowed prefix '{prefix}'"
                ));
            }
        }
    }

    let out = json!({
        "valid": true,
        "depth": chain.links.len(),
        "effective_caveat": effective,
    });
    println!(
        "{}",
        serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
    );
    Ok(())
}

fn cmd_exec(args: &[String]) -> Result<(), String> {
    if wants_help(args) {
        println!("{EXEC_HELP}");
        return Ok(());
    }

    let mut chain_path = None;
    let mut epoch = None;
    let mut target = None;
    let mut principal = None;
    let mut command = None;
    let mut cmd_args = String::new();
    let mut require_write = false;
    let mut now = None;
    let mut dry_run = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--chain" => chain_path = Some(take_value(args, &mut i, "--chain")?),
            "--epoch" => {
                let raw = take_value(args, &mut i, "--epoch")?;
                let val: u32 = raw
                    .parse()
                    .map_err(|_| format!("invalid u32 for --epoch: '{raw}'"))?;
                epoch = Some(val);
            }
            "--target" => target = Some(take_value(args, &mut i, "--target")?),
            "--principal" => principal = Some(take_value(args, &mut i, "--principal")?),
            "--command" => command = Some(take_value(args, &mut i, "--command")?),
            "--args" => cmd_args = take_value(args, &mut i, "--args")?,
            "--require-write" => require_write = true,
            "--now" => {
                let raw = take_value(args, &mut i, "--now")?;
                now = Some(parse_u64(&raw, "--now")?);
            }
            "--dry-run" => dry_run = true,
            flag => return Err(format!("unknown option '{flag}'")),
        }
        i += 1;
    }

    let chain_path = chain_path.ok_or("missing required --chain")?;
    let epoch = epoch.ok_or("missing required --epoch")?;
    let target = target.ok_or("missing required --target")?;
    let principal = principal.ok_or("missing required --principal")?;
    let command = command.ok_or("missing required --command")?;
    if command.trim().is_empty() {
        return Err("--command must not be empty".to_string());
    }
    let now_unix = match now {
        Some(ts) => ts,
        None => current_unix_secs()?,
    };

    let chain = read_lease_chain(&chain_path)?;
    let auth = authorize_chain_for_command(
        &chain,
        epoch,
        &target,
        &principal,
        &command,
        &cmd_args,
        require_write,
        now_unix,
    )?;

    if dry_run {
        let out = json!({
            "authorized": true,
            "dry_run": true,
            "command": command,
            "args": cmd_args,
            "plan_hash_hex": auth.plan_hash_hex,
            "depth": auth.depth,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
        );
        return Ok(());
    }

    let mut child_cmd = process::Command::new(&command);
    if !cmd_args.is_empty() {
        child_cmd.args(cmd_args.split_whitespace());
    }
    let status = child_cmd
        .status()
        .map_err(|e| format!("failed to execute '{command}': {e}"))?;
    process::exit(status.code().unwrap_or(1));
}

fn cmd_verify_receipt(args: &[String]) -> Result<(), String> {
    if wants_help(args) {
        println!("{VERIFY_RECEIPT_HELP}");
        return Ok(());
    }

    let mut receipt_path = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--receipt" => receipt_path = Some(take_value(args, &mut i, "--receipt")?),
            flag => return Err(format!("unknown option '{flag}'")),
        }
        i += 1;
    }

    let receipt_path = receipt_path.ok_or("missing required --receipt")?;
    let raw = fs::read_to_string(&receipt_path)
        .map_err(|e| format!("failed to read '{receipt_path}': {e}"))?;
    let events: Vec<SignedEvent> =
        serde_json::from_str(&raw).map_err(|e| format!("invalid receipt JSON: {e}"))?;

    let verified_ids = verify_receipt_bundle(&events).map_err(|e| e.to_string())?;
    let out = json!({
        "valid": true,
        "verified_events": verified_ids.len(),
    });
    println!(
        "{}",
        serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
    );
    Ok(())
}

fn cmd_serve(args: &[String]) -> Result<(), String> {
    if wants_help(args) {
        println!("{SERVE_HELP}");
        return Ok(());
    }

    let mut port: u16 = 7482;
    let mut epoch: u32 = 1;
    let mut max_requests: Option<usize> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--port" => {
                let raw = take_value(args, &mut i, "--port")?;
                port = raw
                    .parse()
                    .map_err(|_| format!("invalid u16 for --port: '{raw}'"))?;
            }
            "--epoch" => {
                let raw = take_value(args, &mut i, "--epoch")?;
                epoch = raw
                    .parse()
                    .map_err(|_| format!("invalid u32 for --epoch: '{raw}'"))?;
            }
            "--max-requests" => {
                let raw = take_value(args, &mut i, "--max-requests")?;
                let val: usize = raw
                    .parse()
                    .map_err(|_| format!("invalid usize for --max-requests: '{raw}'"))?;
                max_requests = Some(val);
            }
            flag => return Err(format!("unknown option '{flag}'")),
        }
        i += 1;
    }

    daemon::serve_daemon(port, epoch, max_requests)
}

pub(crate) struct CommandAuthResult {
    pub(crate) depth: usize,
    pub(crate) effective_caveat: CapabilityCaveat,
    pub(crate) plan_hash_hex: String,
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn authorize_chain_for_command(
    chain: &AttenuatedLease,
    epoch: u32,
    target: &str,
    principal: &str,
    command: &str,
    cmd_args: &str,
    require_write: bool,
    now_unix: u64,
) -> Result<CommandAuthResult, String> {
    let expected_plan_hash = compute_plan_hash(target, principal, command, cmd_args);
    let effective = verify_attenuated_lease(chain, epoch, now_unix, Some(&expected_plan_hash))
        .map_err(|e| e.to_string())?;

    if let Some(ref aud) = effective.allowed_audience {
        if aud != target {
            return Err(format!(
                "target '{target}' does not match allowed audience '{aud}'"
            ));
        }
    }

    if chain.root.scope != principal {
        return Err(format!(
            "principal '{principal}' does not match lease scope '{}'",
            chain.root.scope
        ));
    }

    if let Some(ref prefix) = effective.allowed_command_prefix {
        let full_cmd = if cmd_args.is_empty() {
            command.to_string()
        } else {
            format!("{command} {cmd_args}")
        };
        if !full_cmd.starts_with(prefix.as_str()) {
            return Err(format!(
                "command '{full_cmd}' does not match allowed prefix '{prefix}'"
            ));
        }
    }

    if require_write && effective.read_only {
        return Err("lease is read-only; write access denied".to_string());
    }

    Ok(CommandAuthResult {
        depth: chain.links.len(),
        effective_caveat: effective,
        plan_hash_hex: expected_plan_hash,
    })
}

fn cmd_policy(args: &[String]) -> Result<(), String> {
    let Some(action) = args.first().map(String::as_str) else {
        eprintln!("{POLICY_HELP}");
        process::exit(1);
    };

    if matches!(action, "--help" | "-h" | "help") {
        println!("{POLICY_HELP}");
        return Ok(());
    }

    let rest = &args[1..];
    match action {
        "explain" => cmd_policy_explain(rest),
        other => Err(format!("unknown policy action '{other}' (try --help)")),
    }
}

fn cmd_policy_explain(args: &[String]) -> Result<(), String> {
    if wants_help(args) {
        println!("{POLICY_EXPLAIN_HELP}");
        return Ok(());
    }

    let mut chain_path = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--chain" => chain_path = Some(take_value(args, &mut i, "--chain")?),
            flag => return Err(format!("unknown option '{flag}'")),
        }
        i += 1;
    }

    let chain_path = chain_path.ok_or("missing required --chain")?;
    let chain = read_lease_chain(&chain_path)?;
    print!("{}", format_policy_explanation(&chain));
    Ok(())
}

fn format_policy_explanation(chain: &AttenuatedLease) -> String {
    let mut target_host = chain.root.audience.as_str();
    let mut command_prefix: Option<&str> = None;
    let mut read_only = false;
    let mut expires_at = chain.root.expires_at;
    let mut max_depth = MAX_DELEGATION_DEPTH as usize;

    for (idx, link) in chain.links.iter().enumerate() {
        if let Some(ref aud) = link.caveat.allowed_audience {
            target_host = aud.as_str();
        }
        if let Some(ref prefix) = link.caveat.allowed_command_prefix {
            command_prefix = Some(prefix.as_str());
        }
        if link.caveat.read_only {
            read_only = true;
        }
        expires_at = expires_at.min(link.caveat.max_expires_at);
        let hop_limit = idx
            .saturating_add(1)
            .saturating_add(link.caveat.max_delegation_depth as usize);
        max_depth = max_depth.min(hop_limit);
    }

    let depth_used = chain.links.len();
    let prefix_display = command_prefix.unwrap_or("(unrestricted)");
    let expiry_utc = format_unix_utc(expires_at);

    format!(
        "\
Policy Summary
  Target host      : {target_host}
  Principal        : {principal}
  Command prefix   : {prefix_display}
  Read-only        : {read_only}
  Delegation depth : {depth_used} / {max_depth}
  Expires at       : {expires_at} ({expiry_utc})
  Issuer epoch     : {epoch} (scope: {scope})

Not enforced automatically:
  - Active SSH sessions persist past expiry (OpenSSH validates certificates at authentication time only).
  - This summary inspects declared fields only; run `zenv-agentd verify` to check signatures, expiry, and revocation epoch.
",
        principal = chain.root.scope,
        epoch = chain.root.revocation_epoch,
        scope = chain.root.authority_scope,
    )
}

/// Formats a UNIX timestamp (seconds since 1970-01-01T00:00:00Z) as ISO-8601 UTC.
fn format_unix_utc(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let secs_of_day = unix_secs % 86_400;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    // Howard Hinnant's civil_from_days algorithm (proleptic Gregorian calendar).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(month <= 2);

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

fn wants_help(args: &[String]) -> bool {
    args.iter().any(|a| a == "--help" || a == "-h")
}

fn take_value(args: &[String], index: &mut usize, flag: &str) -> Result<String, String> {
    *index += 1;
    args.get(*index)
        .cloned()
        .ok_or_else(|| format!("missing value for {flag}"))
}

fn parse_u64(raw: &str, flag: &str) -> Result<u64, String> {
    raw.parse()
        .map_err(|_| format!("invalid u64 for {flag}: '{raw}'"))
}

fn decode_hex_32(raw: &str, flag: &str) -> Result<[u8; 32], String> {
    let bytes = hex::decode(raw.trim()).map_err(|e| format!("invalid hex for {flag}: {e}"))?;
    bytes
        .try_into()
        .map_err(|v: Vec<u8>| format!("{flag} must be 32 bytes (got {})", v.len()))
}

fn read_lease_chain(path: &str) -> Result<AttenuatedLease, String> {
    let raw = fs::read_to_string(path).map_err(|e| format!("failed to read '{path}': {e}"))?;
    if let Ok(chain) = serde_json::from_str::<AttenuatedLease>(&raw) {
        return Ok(chain);
    }
    if let Ok(root) = serde_json::from_str::<IssuedLease>(&raw) {
        return Ok(AttenuatedLease {
            root,
            links: Vec::new(),
        });
    }
    Err(format!(
        "'{path}' is neither a valid AttenuatedLease nor IssuedLease JSON"
    ))
}

pub(crate) fn current_unix_secs() -> Result<u64, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|e| format!("system clock before UNIX epoch: {e}"))
}
