// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 ashroxy

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use zenv_core::kdf::SecretKey;
use zenv_core::lease::{
    attenuate_lease, compute_plan_hash, issue_capability_lease, AttenuatedLease, CapabilityCaveat,
    LeaseCredentialType, LeaseRequest,
};
use zenv_core::log::{EventPayload, SignedEvent};

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_zenv-agentd")
}

fn temp_file(name: &str) -> PathBuf {
    let pid = std::process::id();
    std::env::temp_dir().join(format!("zenv_agentd_test_{pid}_{name}"))
}

fn test_signing_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

#[test]
fn plan_hash_outputs_expected_blake3_digest_and_fields() {
    let output = Command::new(bin_path())
        .args([
            "plan-hash",
            "--target",
            "prod-bastion",
            "--principal",
            "deploy",
            "--command",
            "systemctl",
            "--args",
            "status nginx",
        ])
        .output()
        .expect("failed to run zenv-agentd");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let parsed: Value = serde_json::from_slice(&output.stdout).expect("invalid JSON output");
    let expected = compute_plan_hash("prod-bastion", "deploy", "systemctl", "status nginx");
    assert_eq!(parsed["plan_hash_hex"], expected);
    assert_eq!(parsed["target"], "prod-bastion");
    assert_eq!(parsed["principal"], "deploy");
    assert_eq!(parsed["command"], "systemctl");
    assert_eq!(parsed["args_canonical"], "status nginx");
}

#[test]
fn attenuate_and_verify_round_trip_and_reject_tamper_or_plan_mismatch() {
    let now = 1_700_000_000u64;
    let root_secret = SecretKey::from_bytes([11u8; 32]);
    let agent_key = test_signing_key(22);
    let delegate_key = test_signing_key(33);
    let plan_hash = compute_plan_hash("prod-bastion", "deploy", "git", "status");

    let req = LeaseRequest {
        lease_id: [5u8; 16],
        requester_device_id: [6u8; 32],
        subject_public_key: agent_key.verifying_key().to_bytes(),
        credential_type: LeaseCredentialType::AgentCapabilityToken,
        audience: "bastion.internal".into(),
        scope: "deploy".into(),
        requested_ttl_secs: 600,
        force_command: None,
        plan_hash_hex: Some(plan_hash.clone()),
    };
    let root_lease = issue_capability_lease(&root_secret, "prod-ssh", 1, &req, now).unwrap();

    let root_path = temp_file("root_lease.json");
    let hop1_path = temp_file("hop1_lease.json");
    let tampered_path = temp_file("tampered_lease.json");

    fs::write(&root_path, serde_json::to_vec(&root_lease).unwrap()).unwrap();

    let att_out = Command::new(bin_path())
        .args([
            "attenuate",
            "--chain",
            root_path.to_str().unwrap(),
            "--key-hex",
            &hex::encode(agent_key.to_bytes()),
            "--delegate-pk-hex",
            &hex::encode(delegate_key.verifying_key().to_bytes()),
            "--max-expires-at",
            &(now + 300).to_string(),
            "--read-only",
            "--prefix",
            "git status",
            "--audience",
            "bastion.internal",
            "--plan-hash",
            &plan_hash,
            "--max-depth",
            "2",
            "--now",
            &(now + 10).to_string(),
            "--out",
            hop1_path.to_str().unwrap(),
        ])
        .output()
        .expect("failed to run attenuate");

    assert!(
        att_out.status.success(),
        "attenuate failed: {}",
        String::from_utf8_lossy(&att_out.stderr)
    );

    let verify_ok = Command::new(bin_path())
        .args([
            "verify",
            "--chain",
            hop1_path.to_str().unwrap(),
            "--epoch",
            "1",
            "--now",
            &(now + 20).to_string(),
            "--expected-plan-hash",
            &plan_hash,
        ])
        .output()
        .expect("failed to run verify");

    assert!(
        verify_ok.status.success(),
        "verify failed: {}",
        String::from_utf8_lossy(&verify_ok.stderr)
    );
    let verified: Value = serde_json::from_slice(&verify_ok.stdout).unwrap();
    assert_eq!(verified["valid"], true);
    assert_eq!(verified["depth"], 1);
    assert_eq!(verified["effective_caveat"]["read_only"], true);
    assert_eq!(
        verified["effective_caveat"]["allowed_command_prefix"],
        "git status"
    );

    let wrong_hash = Command::new(bin_path())
        .args([
            "verify",
            "--chain",
            hop1_path.to_str().unwrap(),
            "--epoch",
            "1",
            "--now",
            &(now + 20).to_string(),
            "--expected-plan-hash",
            "0000000000000000000000000000000000000000000000000000000000000000",
        ])
        .output()
        .expect("failed to run verify with wrong hash");
    assert!(!wrong_hash.status.success());

    let mut tampered: AttenuatedLease =
        serde_json::from_slice(&fs::read(&hop1_path).unwrap()).unwrap();
    tampered.links[0].caveat.allowed_command_prefix = Some("rm -rf /".into());
    fs::write(&tampered_path, serde_json::to_vec(&tampered).unwrap()).unwrap();

    let verify_tampered = Command::new(bin_path())
        .args([
            "verify",
            "--chain",
            tampered_path.to_str().unwrap(),
            "--epoch",
            "1",
            "--now",
            &(now + 20).to_string(),
        ])
        .output()
        .expect("failed to run verify on tampered chain");
    assert!(!verify_tampered.status.success());

    let _ = fs::remove_file(root_path);
    let _ = fs::remove_file(hop1_path);
    let _ = fs::remove_file(tampered_path);
}

#[test]
fn verify_enforces_command_prefix_and_require_write() {
    let now = 1_700_000_000u64;
    let root_secret = SecretKey::from_bytes([12u8; 32]);
    let agent_key = test_signing_key(23);
    let delegate_key = test_signing_key(34);

    let req = LeaseRequest {
        lease_id: [8u8; 16],
        requester_device_id: [9u8; 32],
        subject_public_key: agent_key.verifying_key().to_bytes(),
        credential_type: LeaseCredentialType::AgentCapabilityToken,
        audience: "bastion.internal".into(),
        scope: "deploy".into(),
        requested_ttl_secs: 600,
        force_command: None,
        plan_hash_hex: None,
    };
    let root_lease = issue_capability_lease(&root_secret, "prod-ssh", 1, &req, now).unwrap();

    let root_path = temp_file("enforce_root.json");
    let hop1_path = temp_file("enforce_hop1.json");
    fs::write(&root_path, serde_json::to_vec(&root_lease).unwrap()).unwrap();

    let att_out = Command::new(bin_path())
        .args([
            "attenuate",
            "--chain",
            root_path.to_str().unwrap(),
            "--key-hex",
            &hex::encode(agent_key.to_bytes()),
            "--delegate-pk-hex",
            &hex::encode(delegate_key.verifying_key().to_bytes()),
            "--max-expires-at",
            &(now + 300).to_string(),
            "--read-only",
            "--prefix",
            "git status",
            "--now",
            &(now + 10).to_string(),
            "--out",
            hop1_path.to_str().unwrap(),
        ])
        .output()
        .expect("failed to run attenuate");
    assert!(att_out.status.success());

    let cmd_ok = Command::new(bin_path())
        .args([
            "verify",
            "--chain",
            hop1_path.to_str().unwrap(),
            "--epoch",
            "1",
            "--now",
            &(now + 20).to_string(),
            "--command",
            "git status --short",
        ])
        .output()
        .expect("failed to run verify with allowed command");
    assert!(
        cmd_ok.status.success(),
        "expected allowed command to pass: {}",
        String::from_utf8_lossy(&cmd_ok.stderr)
    );

    let cmd_bad = Command::new(bin_path())
        .args([
            "verify",
            "--chain",
            hop1_path.to_str().unwrap(),
            "--epoch",
            "1",
            "--now",
            &(now + 20).to_string(),
            "--command",
            "rm -rf /",
        ])
        .output()
        .expect("failed to run verify with disallowed command");
    assert!(!cmd_bad.status.success());

    let write_bad = Command::new(bin_path())
        .args([
            "verify",
            "--chain",
            hop1_path.to_str().unwrap(),
            "--epoch",
            "1",
            "--now",
            &(now + 20).to_string(),
            "--require-write",
        ])
        .output()
        .expect("failed to run verify with --require-write");
    assert!(!write_bad.status.success());
    let stderr = String::from_utf8_lossy(&write_bad.stderr);
    assert!(
        stderr.contains("lease is read-only; write access denied"),
        "unexpected stderr: {stderr}"
    );

    let _ = fs::remove_file(root_path);
    let _ = fs::remove_file(hop1_path);
}

#[test]
fn verify_receipt_accepts_valid_bundle_and_rejects_tampered_bundle() {
    let authority_key = test_signing_key(51);
    let delegate_pk = test_signing_key(52).verifying_key().to_bytes();
    let lease_id = [77u8; 16];

    let ev1 = SignedEvent::create(
        &authority_key,
        vec![],
        1,
        EventPayload::AuthorizeDevice {
            device: authority_key.verifying_key().to_bytes(),
            label: "receipt-authority".into(),
        },
    )
    .unwrap();

    let ev2 = SignedEvent::create(
        &authority_key,
        vec![ev1.id],
        2,
        EventPayload::LeaseAttenuated {
            lease_id,
            depth: 1,
            delegate_pk,
            read_only: true,
        },
    )
    .unwrap();

    let ev3 = SignedEvent::create(
        &authority_key,
        vec![ev2.id],
        3,
        EventPayload::LeaseVerified {
            lease_id,
            depth: 1,
            valid: true,
        },
    )
    .unwrap();

    let receipt_path = temp_file("receipt_valid.json");
    let bad_receipt_path = temp_file("receipt_tampered.json");

    fs::write(
        &receipt_path,
        serde_json::to_vec(&vec![ev1.clone(), ev2.clone(), ev3.clone()]).unwrap(),
    )
    .unwrap();

    let ok_out = Command::new(bin_path())
        .args([
            "verify-receipt",
            "--receipt",
            receipt_path.to_str().unwrap(),
        ])
        .output()
        .expect("failed to run verify-receipt");

    assert!(
        ok_out.status.success(),
        "verify-receipt failed: {}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let parsed: Value = serde_json::from_slice(&ok_out.stdout).unwrap();
    assert_eq!(parsed["valid"], true);
    assert_eq!(parsed["verified_events"], 3);

    let mut tampered_ev2 = ev2;
    tampered_ev2.signature[0] ^= 0xFF;
    fs::write(
        &bad_receipt_path,
        serde_json::to_vec(&vec![ev1, tampered_ev2, ev3]).unwrap(),
    )
    .unwrap();

    let bad_out = Command::new(bin_path())
        .args([
            "verify-receipt",
            "--receipt",
            bad_receipt_path.to_str().unwrap(),
        ])
        .output()
        .expect("failed to run verify-receipt on tampered bundle");
    assert!(!bad_out.status.success());

    let _ = fs::remove_file(receipt_path);
    let _ = fs::remove_file(bad_receipt_path);
}

#[test]
fn plan_hash_handles_unicode_and_whitespace_args() {
    let args = "  --filter=\"café naïve 日本語\"   --dry-run \t ";
    let output = Command::new(bin_path())
        .args([
            "plan-hash",
            "--target",
            "eu-west-bastion",
            "--principal",
            "ops-bot",
            "--command",
            "journalctl",
            "--args",
            args,
        ])
        .output()
        .expect("failed to run zenv-agentd");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let parsed: Value = serde_json::from_slice(&output.stdout).expect("invalid JSON output");
    let expected = compute_plan_hash("eu-west-bastion", "ops-bot", "journalctl", args);
    assert_eq!(parsed["plan_hash_hex"], expected);
    assert_eq!(parsed["args_canonical"], args);
}

#[test]
fn verify_receipt_rejects_empty_array() {
    let empty_path = temp_file("receipt_empty.json");
    fs::write(&empty_path, "[]").unwrap();

    let out = Command::new(bin_path())
        .args(["verify-receipt", "--receipt", empty_path.to_str().unwrap()])
        .output()
        .expect("failed to run verify-receipt on empty array");
    assert!(!out.status.success());

    let _ = fs::remove_file(empty_path);
}

#[test]
fn request_outputs_canonical_capability_request_json() {
    let default_out = Command::new(bin_path())
        .args([
            "request",
            "--target",
            "prod-bastion",
            "--principal",
            "deploy",
            "--command",
            "systemctl",
        ])
        .output()
        .expect("failed to run zenv-agentd request");

    assert!(
        default_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&default_out.stderr)
    );

    let parsed: Value = serde_json::from_slice(&default_out.stdout).expect("invalid JSON output");
    assert_eq!(parsed["version"], 1);
    assert_eq!(parsed["target"], "prod-bastion");
    assert_eq!(parsed["principal"], "deploy");
    assert_eq!(parsed["command"], "systemctl");
    assert_eq!(parsed["args_canonical"], "");
    assert_eq!(parsed["ttl_secs"], 900);
    assert_eq!(parsed["read_only"], false);
    assert_eq!(
        parsed["plan_hash_hex"],
        compute_plan_hash("prod-bastion", "deploy", "systemctl", "")
    );

    let custom_out = Command::new(bin_path())
        .args([
            "request",
            "--target",
            "prod-bastion",
            "--principal",
            "deploy",
            "--command",
            "git",
            "--args",
            "status --short",
            "--ttl",
            "300",
            "--read-only",
        ])
        .output()
        .expect("failed to run zenv-agentd request with options");

    assert!(
        custom_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&custom_out.stderr)
    );

    let custom: Value = serde_json::from_slice(&custom_out.stdout).expect("invalid JSON output");
    assert_eq!(custom["version"], 1);
    assert_eq!(custom["args_canonical"], "status --short");
    assert_eq!(custom["ttl_secs"], 300);
    assert_eq!(custom["read_only"], true);
    assert_eq!(
        custom["plan_hash_hex"],
        compute_plan_hash("prod-bastion", "deploy", "git", "status --short")
    );
}

#[test]
fn exec_dry_run_authorizes_valid_chain_and_rejects_tampered_inputs() {
    let now = 1_700_000_000u64;
    let root_secret = SecretKey::from_bytes([15u8; 32]);
    let agent_key = test_signing_key(25);
    let delegate_key = test_signing_key(35);
    let plan_hash = compute_plan_hash("prod-bastion", "deploy", "git", "status");

    let req = LeaseRequest {
        lease_id: [12u8; 16],
        requester_device_id: [13u8; 32],
        subject_public_key: agent_key.verifying_key().to_bytes(),
        credential_type: LeaseCredentialType::AgentCapabilityToken,
        audience: "prod-bastion".into(),
        scope: "deploy".into(),
        requested_ttl_secs: 600,
        force_command: None,
        plan_hash_hex: Some(plan_hash.clone()),
    };
    let root_lease = issue_capability_lease(&root_secret, "prod-ssh", 1, &req, now).unwrap();

    let root_path = temp_file("exec_root.json");
    let hop1_path = temp_file("exec_hop1.json");
    fs::write(&root_path, serde_json::to_vec(&root_lease).unwrap()).unwrap();

    let att_out = Command::new(bin_path())
        .args([
            "attenuate",
            "--chain",
            root_path.to_str().unwrap(),
            "--key-hex",
            &hex::encode(agent_key.to_bytes()),
            "--delegate-pk-hex",
            &hex::encode(delegate_key.verifying_key().to_bytes()),
            "--max-expires-at",
            &(now + 300).to_string(),
            "--read-only",
            "--prefix",
            "git status",
            "--audience",
            "prod-bastion",
            "--plan-hash",
            &plan_hash,
            "--now",
            &(now + 10).to_string(),
            "--out",
            hop1_path.to_str().unwrap(),
        ])
        .output()
        .expect("failed to run attenuate");
    assert!(
        att_out.status.success(),
        "attenuate failed: {}",
        String::from_utf8_lossy(&att_out.stderr)
    );

    let ok_out = Command::new(bin_path())
        .args([
            "exec",
            "--chain",
            hop1_path.to_str().unwrap(),
            "--epoch",
            "1",
            "--target",
            "prod-bastion",
            "--principal",
            "deploy",
            "--command",
            "git",
            "--args",
            "status",
            "--now",
            &(now + 20).to_string(),
            "--dry-run",
        ])
        .output()
        .expect("failed to run exec --dry-run");
    assert!(
        ok_out.status.success(),
        "exec --dry-run failed: {}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let parsed: Value = serde_json::from_slice(&ok_out.stdout).expect("invalid JSON output");
    assert_eq!(parsed["authorized"], true);
    assert_eq!(parsed["dry_run"], true);
    assert_eq!(parsed["command"], "git");
    assert_eq!(parsed["args"], "status");
    assert_eq!(parsed["plan_hash_hex"], plan_hash);
    assert_eq!(parsed["depth"], 1);

    let bad_cmd = Command::new(bin_path())
        .args([
            "exec",
            "--chain",
            hop1_path.to_str().unwrap(),
            "--epoch",
            "1",
            "--target",
            "prod-bastion",
            "--principal",
            "deploy",
            "--command",
            "rm",
            "--args",
            "status",
            "--now",
            &(now + 20).to_string(),
            "--dry-run",
        ])
        .output()
        .expect("failed to run exec with tampered command");
    assert!(!bad_cmd.status.success());

    let bad_args = Command::new(bin_path())
        .args([
            "exec",
            "--chain",
            hop1_path.to_str().unwrap(),
            "--epoch",
            "1",
            "--target",
            "prod-bastion",
            "--principal",
            "deploy",
            "--command",
            "git",
            "--args",
            "push --force",
            "--now",
            &(now + 20).to_string(),
            "--dry-run",
        ])
        .output()
        .expect("failed to run exec with tampered args");
    assert!(!bad_args.status.success());

    let bad_write = Command::new(bin_path())
        .args([
            "exec",
            "--chain",
            hop1_path.to_str().unwrap(),
            "--epoch",
            "1",
            "--target",
            "prod-bastion",
            "--principal",
            "deploy",
            "--command",
            "git",
            "--args",
            "status",
            "--require-write",
            "--now",
            &(now + 20).to_string(),
            "--dry-run",
        ])
        .output()
        .expect("failed to run exec with --require-write");
    assert!(!bad_write.status.success());
    let stderr = String::from_utf8_lossy(&bad_write.stderr);
    assert!(
        stderr.contains("lease is read-only; write access denied"),
        "unexpected stderr: {stderr}"
    );

    let _ = fs::remove_file(root_path);
    let _ = fs::remove_file(hop1_path);
}

fn send_http_request(addr: &str, method: &str, path: &str, body: Option<&Value>) -> (u16, Value) {
    let mut stream = TcpStream::connect(addr).expect("failed to connect to daemon");
    let body_bytes = body
        .map(|v| serde_json::to_vec(v).expect("failed to serialize request body"))
        .unwrap_or_default();

    let raw = if body.is_some() {
        format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body_bytes.len()
        )
    } else {
        format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n")
    };

    stream
        .write_all(raw.as_bytes())
        .expect("failed to write HTTP headers");
    if !body_bytes.is_empty() {
        stream
            .write_all(&body_bytes)
            .expect("failed to write HTTP body");
    }
    stream.flush().expect("failed to flush request");

    let mut resp = Vec::new();
    stream
        .read_to_end(&mut resp)
        .expect("failed to read HTTP response");
    let resp_str = String::from_utf8(resp).expect("non-UTF-8 HTTP response");
    let (head, resp_body) = resp_str
        .split_once("\r\n\r\n")
        .expect("missing HTTP header/body separator");
    let status_line = head.lines().next().expect("missing HTTP status line");
    let status_code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .expect("missing HTTP status code")
        .parse()
        .expect("invalid HTTP status code");
    let parsed: Value = serde_json::from_str(resp_body).expect("invalid JSON response body");
    (status_code, parsed)
}

#[test]
fn serve_daemon_handles_health_request_and_verify_endpoints() {
    let mut child = Command::new(bin_path())
        .args([
            "serve",
            "--port",
            "0",
            "--epoch",
            "1",
            "--max-requests",
            "4",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn zenv-agentd serve");

    let stdout = child.stdout.take().expect("missing child stdout");
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .expect("failed to read listening banner");
    let banner: Value = serde_json::from_str(line.trim()).expect("invalid listening banner JSON");
    assert_eq!(banner["epoch"], 1);
    let addr = banner["listening"]
        .as_str()
        .expect("missing listening address")
        .to_string();

    let (status, health) = send_http_request(&addr, "GET", "/health", None);
    assert_eq!(status, 200);
    assert_eq!(health["ok"], true);
    assert_eq!(health["service"], "zenv-agentd");
    assert_eq!(health["epoch"], 1);

    let (status, req_json) = send_http_request(
        &addr,
        "POST",
        "/request",
        Some(&json!({
            "target": "prod-bastion",
            "principal": "deploy",
            "command": "git",
            "args_canonical": "status",
            "ttl_secs": 300,
            "read_only": true
        })),
    );
    assert_eq!(status, 200);
    let expected_hash = compute_plan_hash("prod-bastion", "deploy", "git", "status");
    assert_eq!(req_json["version"], 1);
    assert_eq!(req_json["plan_hash_hex"], expected_hash);
    assert_eq!(req_json["read_only"], true);

    let now = 1_700_000_000u64;
    let root_secret = SecretKey::from_bytes([19u8; 32]);
    let agent_key = test_signing_key(29);
    let delegate_key = test_signing_key(39);

    let lease_req = LeaseRequest {
        lease_id: [15u8; 16],
        requester_device_id: [16u8; 32],
        subject_public_key: agent_key.verifying_key().to_bytes(),
        credential_type: LeaseCredentialType::AgentCapabilityToken,
        audience: "prod-bastion".into(),
        scope: "deploy".into(),
        requested_ttl_secs: 600,
        force_command: None,
        plan_hash_hex: Some(expected_hash.clone()),
    };
    let root_lease = issue_capability_lease(&root_secret, "prod-ssh", 1, &lease_req, now).unwrap();
    let root_chain = AttenuatedLease {
        root: root_lease,
        links: Vec::new(),
    };
    let caveat = CapabilityCaveat {
        allowed_audience: Some("prod-bastion".into()),
        allowed_command_prefix: Some("git status".into()),
        plan_hash_hex: Some(expected_hash.clone()),
        read_only: true,
        max_expires_at: now + 300,
        max_delegation_depth: 2,
    };
    let hop1 = attenuate_lease(
        &root_chain,
        &agent_key.to_bytes(),
        delegate_key.verifying_key().to_bytes(),
        caveat,
        now + 10,
    )
    .unwrap();

    let (status, verify_ok) = send_http_request(
        &addr,
        "POST",
        "/verify",
        Some(&json!({
            "chain": hop1,
            "target": "prod-bastion",
            "principal": "deploy",
            "command": "git",
            "args_canonical": "status",
            "now_unix": now + 20
        })),
    );
    assert_eq!(status, 200);
    assert_eq!(verify_ok["authorized"], true);
    assert_eq!(verify_ok["depth"], 1);
    assert_eq!(verify_ok["plan_hash_hex"], expected_hash);
    assert_eq!(verify_ok["effective_caveat"]["read_only"], true);

    let (status, verify_bad) = send_http_request(
        &addr,
        "POST",
        "/verify",
        Some(&json!({
            "chain": hop1,
            "target": "prod-bastion",
            "principal": "deploy",
            "command": "rm",
            "args_canonical": "status",
            "now_unix": now + 20
        })),
    );
    assert_eq!(status, 403);
    assert_eq!(verify_bad["authorized"], false);
    assert!(verify_bad["error"].as_str().is_some());

    let output = child.wait_with_output().expect("failed to wait on daemon");
    assert!(
        output.status.success(),
        "daemon exited with failure: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn request_rejects_invalid_zero_and_overflow_ttl() {
    for bad_ttl in ["0", "-10", "abc", "18446744073709551616"] {
        let output = Command::new(bin_path())
            .args([
                "request",
                "--target",
                "prod-bastion",
                "--principal",
                "deploy",
                "--command",
                "git",
                "--ttl",
                bad_ttl,
            ])
            .output()
            .expect("failed to run request");
        assert!(
            !output.status.success(),
            "expected failure for --ttl {bad_ttl}"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("--ttl"),
            "stderr for --ttl {bad_ttl} missing flag context: {stderr}"
        );
    }
}

#[test]
fn subcommands_reject_empty_or_whitespace_command() {
    for bad_cmd in ["", "   \t "] {
        let plan_out = Command::new(bin_path())
            .args([
                "plan-hash",
                "--target",
                "prod-bastion",
                "--principal",
                "deploy",
                "--command",
                bad_cmd,
            ])
            .output()
            .expect("failed to run plan-hash");
        assert!(
            !plan_out.status.success(),
            "expected plan-hash failure for --command {bad_cmd:?}"
        );
        assert!(
            String::from_utf8_lossy(&plan_out.stderr).contains("--command"),
            "plan-hash stderr should mention --command"
        );

        let req_out = Command::new(bin_path())
            .args([
                "request",
                "--target",
                "prod-bastion",
                "--principal",
                "deploy",
                "--command",
                bad_cmd,
            ])
            .output()
            .expect("failed to run request");
        assert!(
            !req_out.status.success(),
            "expected request failure for --command {bad_cmd:?}"
        );
        assert!(
            String::from_utf8_lossy(&req_out.stderr).contains("--command"),
            "request stderr should mention --command"
        );
    }
}

#[test]
fn attenuate_rejects_truncated_and_non_hex_keys() {
    let now = 1_700_000_000u64;
    let root_secret = SecretKey::from_bytes([41u8; 32]);
    let agent_key = test_signing_key(42);
    let valid_key_hex = hex::encode(agent_key.to_bytes());
    let valid_pk_hex = hex::encode(agent_key.verifying_key().to_bytes());

    let req = LeaseRequest {
        lease_id: [1u8; 16],
        requester_device_id: [2u8; 32],
        subject_public_key: agent_key.verifying_key().to_bytes(),
        credential_type: LeaseCredentialType::AgentCapabilityToken,
        audience: "bastion.internal".into(),
        scope: "deploy".into(),
        requested_ttl_secs: 600,
        force_command: None,
        plan_hash_hex: None,
    };
    let root_lease = issue_capability_lease(&root_secret, "prod-ssh", 1, &req, now).unwrap();
    let root_path = temp_file("neg_keys_root.json");
    fs::write(&root_path, serde_json::to_vec(&root_lease).unwrap()).unwrap();

    let bad_key_cases = [
        ("abcd", valid_pk_hex.as_str(), "--key-hex"),
        ("zzzz", valid_pk_hex.as_str(), "--key-hex"),
        (valid_key_hex.as_str(), "deadbeef", "--delegate-pk-hex"),
        (
            valid_key_hex.as_str(),
            "not-hex-at-all!",
            "--delegate-pk-hex",
        ),
    ];

    for (key_hex, delegate_pk_hex, expected_flag) in bad_key_cases {
        let out = Command::new(bin_path())
            .args([
                "attenuate",
                "--chain",
                root_path.to_str().unwrap(),
                "--key-hex",
                key_hex,
                "--delegate-pk-hex",
                delegate_pk_hex,
                "--max-expires-at",
                &(now + 300).to_string(),
                "--now",
                &(now + 10).to_string(),
            ])
            .output()
            .expect("failed to run attenuate");
        assert!(
            !out.status.success(),
            "expected failure for {expected_flag} ({key_hex}, {delegate_pk_hex})"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains(expected_flag),
            "stderr missing {expected_flag}: {stderr}"
        );
    }

    let _ = fs::remove_file(root_path);
}

#[test]
fn verify_rejects_invalid_expected_plan_hash_encoding_and_length() {
    let now = 1_700_000_000u64;
    let root_secret = SecretKey::from_bytes([51u8; 32]);
    let agent_key = test_signing_key(52);
    let req = LeaseRequest {
        lease_id: [3u8; 16],
        requester_device_id: [4u8; 32],
        subject_public_key: agent_key.verifying_key().to_bytes(),
        credential_type: LeaseCredentialType::AgentCapabilityToken,
        audience: "bastion.internal".into(),
        scope: "deploy".into(),
        requested_ttl_secs: 600,
        force_command: None,
        plan_hash_hex: None,
    };
    let root_lease = issue_capability_lease(&root_secret, "prod-ssh", 1, &req, now).unwrap();
    let root_path = temp_file("neg_hash_root.json");
    fs::write(&root_path, serde_json::to_vec(&root_lease).unwrap()).unwrap();

    for bad_hash in ["abcd", "g".repeat(64).as_str(), "00".repeat(31).as_str()] {
        let out = Command::new(bin_path())
            .args([
                "verify",
                "--chain",
                root_path.to_str().unwrap(),
                "--epoch",
                "1",
                "--now",
                &(now + 10).to_string(),
                "--expected-plan-hash",
                bad_hash,
            ])
            .output()
            .expect("failed to run verify");
        assert!(
            !out.status.success(),
            "expected failure for --expected-plan-hash {bad_hash}"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("--expected-plan-hash"),
            "stderr missing --expected-plan-hash: {stderr}"
        );
    }

    let _ = fs::remove_file(root_path);
}

#[test]
fn policy_explain_prints_summary_for_attenuated_chain_and_root_lease() {
    let now = 1_700_000_000u64; // 2023-11-14T22:13:20Z
    let root_secret = SecretKey::from_bytes([12u8; 32]);
    let agent_key = test_signing_key(24);
    let delegate_key = test_signing_key(36);

    let req = LeaseRequest {
        lease_id: [9u8; 16],
        requester_device_id: [8u8; 32],
        subject_public_key: agent_key.verifying_key().to_bytes(),
        credential_type: LeaseCredentialType::SshCertificate,
        audience: "staging.internal".into(),
        scope: "deploy".into(),
        requested_ttl_secs: 900,
        force_command: None,
        plan_hash_hex: None,
    };
    let root_lease = issue_capability_lease(&root_secret, "staging-ssh", 3, &req, now).unwrap();
    let root_path = temp_file("policy_explain_root.json");
    let chain_path = temp_file("policy_explain_chain.json");

    fs::write(&root_path, serde_json::to_vec(&root_lease).unwrap()).unwrap();

    let root_out = Command::new(bin_path())
        .args(["policy", "explain", "--chain", root_path.to_str().unwrap()])
        .output()
        .expect("failed to run policy explain on root lease");
    assert!(
        root_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&root_out.stderr)
    );
    let root_stdout = String::from_utf8_lossy(&root_out.stdout);
    assert!(root_stdout.contains("Target host      : staging.internal"));
    assert!(root_stdout.contains("Principal        : deploy"));
    assert!(root_stdout.contains("Command prefix   : (unrestricted)"));
    assert!(root_stdout.contains("Read-only        : false"));
    assert!(root_stdout.contains("Delegation depth : 0 / 16"));
    assert!(root_stdout.contains("Expires at       : 1700000900 (2023-11-14T22:28:20Z)"));
    assert!(root_stdout.contains("Issuer epoch     : 3 (scope: staging-ssh)"));
    assert!(root_stdout.contains("Active SSH sessions persist past expiry"));

    let base_chain = AttenuatedLease {
        root: root_lease,
        links: Vec::new(),
    };
    let attenuated = attenuate_lease(
        &base_chain,
        &agent_key.to_bytes(),
        delegate_key.verifying_key().to_bytes(),
        CapabilityCaveat {
            allowed_audience: Some("staging.internal".into()),
            allowed_command_prefix: Some("git status".into()),
            plan_hash_hex: None,
            read_only: true,
            max_expires_at: now + 300,
            max_delegation_depth: 2,
        },
        now + 10,
    )
    .unwrap();
    fs::write(&chain_path, serde_json::to_vec(&attenuated).unwrap()).unwrap();

    let chain_out = Command::new(bin_path())
        .args(["policy", "explain", "--chain", chain_path.to_str().unwrap()])
        .output()
        .expect("failed to run policy explain on attenuated chain");
    assert!(
        chain_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&chain_out.stderr)
    );
    let chain_stdout = String::from_utf8_lossy(&chain_out.stdout);
    assert!(chain_stdout.contains("Target host      : staging.internal"));
    assert!(chain_stdout.contains("Principal        : deploy"));
    assert!(chain_stdout.contains("Command prefix   : git status"));
    assert!(chain_stdout.contains("Read-only        : true"));
    assert!(chain_stdout.contains("Delegation depth : 1 / 3"));
    assert!(chain_stdout.contains("Expires at       : 1700000300 (2023-11-14T22:18:20Z)"));
    assert!(chain_stdout.contains("Issuer epoch     : 3 (scope: staging-ssh)"));
    assert!(chain_stdout.contains("Active SSH sessions persist past expiry"));
    assert!(chain_stdout.contains("zenv-agentd verify"));

    let _ = fs::remove_file(&root_path);
    let _ = fs::remove_file(&chain_path);
}

#[test]
fn policy_explain_help_and_error_paths() {
    for args in [
        &["policy", "--help"][..],
        &["policy", "explain", "--help"][..],
    ] {
        let out = Command::new(bin_path()).args(args).output().unwrap();
        assert!(out.status.success(), "help failed for {args:?}");
    }

    let missing_chain = Command::new(bin_path())
        .args(["policy", "explain"])
        .output()
        .unwrap();
    assert!(!missing_chain.status.success());
    assert!(String::from_utf8_lossy(&missing_chain.stderr).contains("missing required --chain"));

    let bad_action = Command::new(bin_path())
        .args(["policy", "bogus"])
        .output()
        .unwrap();
    assert!(!bad_action.status.success());
    assert!(String::from_utf8_lossy(&bad_action.stderr).contains("unknown policy action"));
}
