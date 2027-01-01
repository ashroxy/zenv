// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 ashroxy

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::process::{Child, Command, Stdio};

use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use zenv_core::kdf::SecretKey;
use zenv_core::lease::{
    attenuate_lease, compute_plan_hash, issue_capability_lease, AttenuatedLease,
    CapabilityCaveat, LeaseCredentialType, LeaseRequest,
};

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_zenv-agentd")
}

struct DaemonGuard {
    child: Option<Child>,
    addr: String,
}

impl DaemonGuard {
    fn spawn(epoch: u32, max_requests: usize) -> Self {
        let mut child = Command::new(bin_path())
            .args([
                "serve",
                "--port",
                "0",
                "--epoch",
                &epoch.to_string(),
                "--max-requests",
                &max_requests.to_string(),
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
        let banner: Value =
            serde_json::from_str(line.trim()).expect("invalid listening banner JSON");
        let addr = banner["listening"]
            .as_str()
            .expect("missing listening address")
            .to_string();

        Self {
            child: Some(child),
            addr,
        }
    }

    fn wait_success(mut self) {
        if let Some(child) = self.child.take() {
            let output = child.wait_with_output().expect("failed to wait on daemon");
            assert!(
                output.status.success(),
                "daemon exited with failure: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn send_raw_bytes(addr: &str, raw: &[u8]) -> (u16, Value) {
    let mut stream = TcpStream::connect(addr).expect("failed to connect to daemon");
    stream
        .write_all(raw)
        .expect("failed to write raw HTTP request");
    stream.flush().expect("failed to flush request");
    let _ = stream.shutdown(Shutdown::Write);

    let mut resp = Vec::new();
    stream
        .read_to_end(&mut resp)
        .expect("failed to read HTTP response");
    let resp_str = String::from_utf8(resp).expect("non-UTF-8 HTTP response");
    let (head, body) = resp_str
        .split_once("\r\n\r\n")
        .expect("missing HTTP header/body separator");
    let status_line = head.lines().next().expect("missing HTTP status line");
    let status_code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .expect("missing HTTP status code")
        .parse()
        .expect("invalid HTTP status code");
    let parsed: Value = serde_json::from_str(body).expect("invalid JSON response body");
    (status_code, parsed)
}

fn send_post_bytes(addr: &str, path: &str, body: &[u8]) -> (u16, Value) {
    let mut raw = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    raw.extend_from_slice(body);
    send_raw_bytes(addr, &raw)
}

fn send_post_json(addr: &str, path: &str, body: &Value) -> (u16, Value) {
    let bytes = serde_json::to_vec(body).expect("failed to serialize JSON");
    send_post_bytes(addr, path, &bytes)
}

fn build_test_chain(now: u64, ttl_secs: u64, max_expires_at: u64, epoch: u32) -> AttenuatedLease {
    let root_secret = SecretKey::from_bytes([19u8; 32]);
    let agent_key = SigningKey::from_bytes(&[29u8; 32]);
    let delegate_key = SigningKey::from_bytes(&[39u8; 32]);
    let plan_hash = compute_plan_hash("prod-bastion", "deploy", "git", "status");

    let lease_req = LeaseRequest {
        lease_id: [15u8; 16],
        requester_device_id: [16u8; 32],
        subject_public_key: agent_key.verifying_key().to_bytes(),
        credential_type: LeaseCredentialType::AgentCapabilityToken,
        audience: "prod-bastion".into(),
        scope: "deploy".into(),
        requested_ttl_secs: ttl_secs,
        force_command: None,
        plan_hash_hex: Some(plan_hash.clone()),
    };
    let root = issue_capability_lease(&root_secret, "prod-ssh", epoch, &lease_req, now).unwrap();
    let root_chain = AttenuatedLease {
        root,
        links: Vec::new(),
    };
    let caveat = CapabilityCaveat {
        allowed_audience: Some("prod-bastion".into()),
        allowed_command_prefix: Some("git status".into()),
        plan_hash_hex: Some(plan_hash),
        read_only: true,
        max_expires_at,
        max_delegation_depth: 2,
    };
    attenuate_lease(
        &root_chain,
        &agent_key.to_bytes(),
        delegate_key.verifying_key().to_bytes(),
        caveat,
        now + 10,
    )
    .unwrap()
}

#[test]
fn daemon_rejects_malformed_http_headers_and_oversized_payloads() {
    let oversized_headers = format!(
        "GET /health HTTP/1.1\r\nX-Pad: {}\r\n\r\n",
        "a".repeat(65 * 1024)
    );
    let cases: Vec<(&str, Vec<u8>, u16, &str)> = vec![
        ("missing target", b"GET\r\n\r\n".to_vec(), 400, "missing HTTP request target"),
        (
            "extra request line token",
            b"GET /health HTTP/1.1 extra\r\n\r\n".to_vec(),
            400,
            "malformed HTTP request line",
        ),
        (
            "header without colon",
            b"GET /health HTTP/1.1\r\nMalformedHeader\r\n\r\n".to_vec(),
            400,
            "malformed HTTP header",
        ),
        (
            "invalid content-length",
            b"POST /request HTTP/1.1\r\nContent-Length: notanumber\r\n\r\n".to_vec(),
            400,
            "invalid Content-Length",
        ),
        (
            "incomplete body",
            b"POST /request HTTP/1.1\r\nContent-Length: 50\r\n\r\n{\"a\":1}".to_vec(),
            400,
            "incomplete request body",
        ),
        (
            "oversized headers",
            oversized_headers.into_bytes(),
            400,
            "HTTP headers exceed 64 KiB",
        ),
        (
            "oversized body content-length",
            b"POST /request HTTP/1.1\r\nContent-Length: 1048577\r\n\r\n".to_vec(),
            413,
            "exceeds 1 MiB limit",
        ),
        (
            "unknown route",
            b"GET /does-not-exist HTTP/1.1\r\nHost: localhost\r\n\r\n".to_vec(),
            404,
            "not found",
        ),
    ];

    let daemon = DaemonGuard::spawn(1, cases.len());
    for (name, raw, expected_status, expected_substr) in cases {
        let (status, body) = send_raw_bytes(&daemon.addr, &raw);
        assert_eq!(status, expected_status, "case '{name}' status mismatch: {body}");
        let err = body["error"].as_str().unwrap_or("");
        assert!(
            err.contains(expected_substr),
            "case '{name}' expected '{expected_substr}' in '{err}'"
        );
    }
    daemon.wait_success();
}

#[test]
fn daemon_rejects_invalid_json_and_missing_or_wrong_type_fields() {
    let valid_chain = build_test_chain(1_700_000_000, 600, 1_700_000_300, 1);
    let cases: Vec<(&str, &str, Vec<u8>, u16, &str)> = vec![
        ("request invalid json", "/request", b"{bad json".to_vec(), 400, "invalid JSON"),
        (
            "request missing target",
            "/request",
            serde_json::to_vec(&json!({"principal": "deploy", "command": "git"})).unwrap(),
            400,
            "missing required field 'target'",
        ),
        (
            "request non-string principal",
            "/request",
            serde_json::to_vec(&json!({"target": "prod", "principal": 42, "command": "git"})).unwrap(),
            400,
            "field 'principal' must be a string",
        ),
        (
            "request invalid ttl_secs type",
            "/request",
            serde_json::to_vec(&json!({"target": "prod", "principal": "deploy", "command": "git", "ttl_secs": "fast"})).unwrap(),
            400,
            "field 'ttl_secs' must be an unsigned integer",
        ),
        ("verify invalid json", "/verify", b"[1, 2".to_vec(), 400, "invalid JSON"),
        (
            "verify missing chain",
            "/verify",
            serde_json::to_vec(&json!({"target": "prod", "principal": "deploy", "command": "git"})).unwrap(),
            400,
            "missing required field 'chain'",
        ),
        (
            "verify invalid chain object",
            "/verify",
            serde_json::to_vec(&json!({"chain": {"bogus": true}, "target": "prod", "principal": "deploy", "command": "git"})).unwrap(),
            400,
            "neither a valid AttenuatedLease nor IssuedLease",
        ),
        (
            "verify missing command",
            "/verify",
            serde_json::to_vec(&json!({"chain": valid_chain, "target": "prod-bastion", "principal": "deploy"})).unwrap(),
            400,
            "missing required field 'command'",
        ),
        (
            "verify non-bool require_write",
            "/verify",
            serde_json::to_vec(&json!({"chain": valid_chain, "target": "prod-bastion", "principal": "deploy", "command": "git", "require_write": "yes"})).unwrap(),
            400,
            "field 'require_write' must be a boolean",
        ),
        (
            "verify-receipt invalid json",
            "/verify-receipt",
            b"not-json".to_vec(),
            400,
            "invalid receipt JSON",
        ),
        (
            "verify-receipt empty array",
            "/verify-receipt",
            b"[]".to_vec(),
            403,
            "",
        ),
    ];

    let daemon = DaemonGuard::spawn(1, cases.len());
    for (name, path, payload, expected_status, expected_substr) in cases {
        let (status, body) = send_post_bytes(&daemon.addr, path, &payload);
        assert_eq!(status, expected_status, "case '{name}' status mismatch: {body}");
        let err = body["error"].as_str().expect("missing error string");
        if !expected_substr.is_empty() {
            assert!(
                err.contains(expected_substr),
                "case '{name}' expected '{expected_substr}' in '{err}'"
            );
        }
        if path == "/verify-receipt" {
            assert_eq!(body["valid"], false, "case '{name}' expected valid=false");
        }
    }
    daemon.wait_success();
}

#[test]
fn daemon_rejects_expired_and_revoked_epoch_chains() {
    let now = 1_700_000_000u64;
    let chain_epoch1 = build_test_chain(now, 600, now + 300, 1);

    // Daemon running at epoch 2 treats epoch 1 chains as revoked/invalid.
    let daemon = DaemonGuard::spawn(2, 2);

    // 1. Expired chain (now_unix past max_expires_at = now + 300)
    let (status, expired_body) = send_post_json(
        &daemon.addr,
        "/verify",
        &json!({
            "chain": chain_epoch1,
            "target": "prod-bastion",
            "principal": "deploy",
            "command": "git",
            "args_canonical": "status",
            "now_unix": now + 400
        }),
    );
    assert_eq!(status, 403, "expected 403 for expired chain: {expired_body}");
    assert_eq!(expired_body["authorized"], false);
    assert!(expired_body["error"].as_str().is_some());

    // 2. Revoked / stale epoch chain (issued at epoch 1, daemon at epoch 2)
    let (status, revoked_body) = send_post_json(
        &daemon.addr,
        "/verify",
        &json!({
            "chain": chain_epoch1,
            "target": "prod-bastion",
            "principal": "deploy",
            "command": "git",
            "args_canonical": "status",
            "now_unix": now + 20
        }),
    );
    assert_eq!(status, 403, "expected 403 for revoked epoch chain: {revoked_body}");
    assert_eq!(revoked_body["authorized"], false);
    assert!(revoked_body["error"].as_str().is_some());

    daemon.wait_success();
}
