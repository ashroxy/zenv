// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 ashroxy

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};

use serde_json::{json, Value};
use zenv_core::lease::{AttenuatedLease, IssuedLease};
use zenv_core::log::{verify_receipt_bundle, SignedEvent};

use crate::{authorize_chain_for_command, build_capability_request, current_unix_secs};

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_BODY_BYTES: usize = 1024 * 1024;

pub fn serve_daemon(port: u16, epoch: u32, max_requests: Option<usize>) -> Result<(), String> {
    let listener = TcpListener::bind(("127.0.0.1", port))
        .map_err(|e| format!("failed to bind 127.0.0.1:{port}: {e}"))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| format!("failed to read local address: {e}"))?;

    let banner = json!({
        "listening": local_addr.to_string(),
        "epoch": epoch,
    });
    println!("{banner}");
    std::io::stdout()
        .flush()
        .map_err(|e| format!("failed to flush stdout: {e}"))?;

    if max_requests == Some(0) {
        return Ok(());
    }

    let mut handled = 0usize;
    for incoming in listener.incoming() {
        let stream = match incoming {
            Ok(s) => s,
            Err(e) => {
                eprintln!("accept error: {e}");
                continue;
            }
        };

        handle_connection(stream, epoch);
        handled += 1;
        if let Some(limit) = max_requests {
            if handled >= limit {
                break;
            }
        }
    }

    Ok(())
}

struct HttpRequest {
    method: String,
    path: String,
    body: Vec<u8>,
}

enum ParseError {
    BadRequest(String),
    PayloadTooLarge,
    Io,
}

fn handle_connection(mut stream: TcpStream, epoch: u32) {
    let (status, reason, payload) = match read_http_request(&mut stream) {
        Ok(req) => dispatch_request(&req, epoch),
        Err(ParseError::PayloadTooLarge) => (
            413,
            "Payload Too Large",
            json!({ "error": "request body exceeds 1 MiB limit" }),
        ),
        Err(ParseError::BadRequest(msg)) => (400, "Bad Request", json!({ "error": msg })),
        Err(ParseError::Io) => return,
    };

    let _ = write_json_response(&mut stream, status, reason, &payload);
}

fn read_http_request(stream: &mut TcpStream) -> Result<HttpRequest, ParseError> {
    let mut reader = BufReader::new(stream);
    let mut raw_headers = Vec::new();
    let mut line = String::new();

    loop {
        line.clear();
        let n = reader
            .read_line(&mut line)
            .map_err(|_| ParseError::Io)?;
        if n == 0 {
            return Err(ParseError::BadRequest("unexpected EOF in headers".into()));
        }
        raw_headers.extend_from_slice(line.as_bytes());
        if raw_headers.len() > MAX_HEADER_BYTES {
            return Err(ParseError::BadRequest("HTTP headers exceed 64 KiB".into()));
        }
        if line == "\r\n" || line == "\n" {
            break;
        }
    }

    let header_text = std::str::from_utf8(&raw_headers)
        .map_err(|_| ParseError::BadRequest("non-UTF-8 HTTP headers".into()))?;
    let mut lines = header_text.lines();

    let request_line = lines
        .next()
        .ok_or_else(|| ParseError::BadRequest("missing HTTP request line".into()))?;
    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| ParseError::BadRequest("missing HTTP method".into()))?
        .to_string();
    let raw_target = parts
        .next()
        .ok_or_else(|| ParseError::BadRequest("missing HTTP request target".into()))?;
    let _version = parts
        .next()
        .ok_or_else(|| ParseError::BadRequest("missing HTTP version".into()))?;
    if parts.next().is_some() {
        return Err(ParseError::BadRequest("malformed HTTP request line".into()));
    }

    let path = raw_target
        .split('?')
        .next()
        .unwrap_or(raw_target)
        .to_string();

    let mut content_length: usize = 0;
    for header in lines {
        if header.is_empty() {
            continue;
        }
        let Some((name, value)) = header.split_once(':') else {
            return Err(ParseError::BadRequest("malformed HTTP header".into()));
        };
        if name.trim().eq_ignore_ascii_case("content-length") {
            let parsed: usize = value
                .trim()
                .parse()
                .map_err(|_| ParseError::BadRequest("invalid Content-Length".into()))?;
            if parsed > MAX_BODY_BYTES {
                return Err(ParseError::PayloadTooLarge);
            }
            content_length = parsed;
        }
    }

    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        reader
            .read_exact(&mut body)
            .map_err(|e| ParseError::BadRequest(format!("incomplete request body: {e}")))?;
    }

    Ok(HttpRequest { method, path, body })
}

fn dispatch_request(req: &HttpRequest, epoch: u32) -> (u16, &'static str, Value) {
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/health") => (
            200,
            "OK",
            json!({
                "ok": true,
                "service": "zenv-agentd",
                "epoch": epoch,
            }),
        ),
        ("POST", "/request") => handle_request(&req.body),
        ("POST", "/verify") => handle_verify(&req.body, epoch),
        ("POST", "/verify-receipt") => handle_verify_receipt(&req.body),
        _ => (404, "Not Found", json!({ "error": "not found" })),
    }
}

fn handle_request(body: &[u8]) -> (u16, &'static str, Value) {
    let payload: Value = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(e) => return (400, "Bad Request", json!({ "error": format!("invalid JSON: {e}") })),
    };

    let target = match required_str(&payload, "target") {
        Ok(v) => v,
        Err(msg) => return (400, "Bad Request", json!({ "error": msg })),
    };
    let principal = match required_str(&payload, "principal") {
        Ok(v) => v,
        Err(msg) => return (400, "Bad Request", json!({ "error": msg })),
    };
    let command = match required_str(&payload, "command") {
        Ok(v) => v,
        Err(msg) => return (400, "Bad Request", json!({ "error": msg })),
    };

    let args_canonical = match optional_str(&payload, "args_canonical") {
        Ok(v) => v.unwrap_or(""),
        Err(msg) => return (400, "Bad Request", json!({ "error": msg })),
    };
    let ttl_secs = match optional_u64(&payload, "ttl_secs") {
        Ok(v) => v.unwrap_or(900),
        Err(msg) => return (400, "Bad Request", json!({ "error": msg })),
    };
    let read_only = match optional_bool(&payload, "read_only") {
        Ok(v) => v.unwrap_or(false),
        Err(msg) => return (400, "Bad Request", json!({ "error": msg })),
    };

    (
        200,
        "OK",
        build_capability_request(target, principal, command, args_canonical, ttl_secs, read_only),
    )
}

fn handle_verify(body: &[u8], epoch: u32) -> (u16, &'static str, Value) {
    let payload: Value = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(e) => return (400, "Bad Request", json!({ "error": format!("invalid JSON: {e}") })),
    };

    let Some(chain_val) = payload.get("chain") else {
        return (400, "Bad Request", json!({ "error": "missing required field 'chain'" }));
    };
    let chain = match parse_chain_value(chain_val) {
        Ok(c) => c,
        Err(msg) => return (400, "Bad Request", json!({ "error": msg })),
    };

    let target = match required_str(&payload, "target") {
        Ok(v) => v,
        Err(msg) => return (400, "Bad Request", json!({ "error": msg })),
    };
    let principal = match required_str(&payload, "principal") {
        Ok(v) => v,
        Err(msg) => return (400, "Bad Request", json!({ "error": msg })),
    };
    let command = match required_str(&payload, "command") {
        Ok(v) => v,
        Err(msg) => return (400, "Bad Request", json!({ "error": msg })),
    };

    let args_canonical = match optional_str(&payload, "args_canonical") {
        Ok(v) => v.unwrap_or(""),
        Err(msg) => return (400, "Bad Request", json!({ "error": msg })),
    };
    let require_write = match optional_bool(&payload, "require_write") {
        Ok(v) => v.unwrap_or(false),
        Err(msg) => return (400, "Bad Request", json!({ "error": msg })),
    };
    let now_unix = match optional_u64(&payload, "now_unix") {
        Ok(Some(ts)) => ts,
        Ok(None) => match current_unix_secs() {
            Ok(ts) => ts,
            Err(msg) => {
                return (
                    500,
                    "Internal Server Error",
                    json!({ "authorized": false, "error": msg }),
                )
            }
        },
        Err(msg) => return (400, "Bad Request", json!({ "error": msg })),
    };

    match authorize_chain_for_command(
        &chain,
        epoch,
        target,
        principal,
        command,
        args_canonical,
        require_write,
        now_unix,
    ) {
        Ok(auth) => (
            200,
            "OK",
            json!({
                "authorized": true,
                "depth": auth.depth,
                "effective_caveat": auth.effective_caveat,
                "plan_hash_hex": auth.plan_hash_hex,
            }),
        ),
        Err(err) => (
            403,
            "Forbidden",
            json!({
                "authorized": false,
                "error": err,
            }),
        ),
    }
}

fn handle_verify_receipt(body: &[u8]) -> (u16, &'static str, Value) {
    let events: Vec<SignedEvent> = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(e) => {
            return (
                400,
                "Bad Request",
                json!({ "valid": false, "error": format!("invalid receipt JSON: {e}") }),
            )
        }
    };

    match verify_receipt_bundle(&events) {
        Ok(verified_ids) => (
            200,
            "OK",
            json!({
                "valid": true,
                "verified_events": verified_ids.len(),
            }),
        ),
        Err(e) => (
            403,
            "Forbidden",
            json!({
                "valid": false,
                "error": e.to_string(),
            }),
        ),
    }
}

fn parse_chain_value(val: &Value) -> Result<AttenuatedLease, String> {
    if let Ok(chain) = serde_json::from_value::<AttenuatedLease>(val.clone()) {
        return Ok(chain);
    }
    if let Ok(root) = serde_json::from_value::<IssuedLease>(val.clone()) {
        return Ok(AttenuatedLease {
            root,
            links: Vec::new(),
        });
    }
    Err("'chain' is neither a valid AttenuatedLease nor IssuedLease JSON".into())
}

fn required_str<'a>(obj: &'a Value, field: &str) -> Result<&'a str, String> {
    let Some(val) = obj.get(field) else {
        return Err(format!("missing required field '{field}'"));
    };
    val.as_str()
        .ok_or_else(|| format!("field '{field}' must be a string"))
}

fn optional_str<'a>(obj: &'a Value, field: &str) -> Result<Option<&'a str>, String> {
    match obj.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_str()
            .map(Some)
            .ok_or_else(|| format!("field '{field}' must be a string")),
    }
}

fn optional_u64(obj: &Value, field: &str) -> Result<Option<u64>, String> {
    match obj.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_u64()
            .map(Some)
            .ok_or_else(|| format!("field '{field}' must be an unsigned integer")),
    }
}

fn optional_bool(obj: &Value, field: &str) -> Result<Option<bool>, String> {
    match obj.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_bool()
            .map(Some)
            .ok_or_else(|| format!("field '{field}' must be a boolean")),
    }
}

fn write_json_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    payload: &Value,
) -> std::io::Result<()> {
    let body = serde_json::to_vec(payload)
        .unwrap_or_else(|_| b"{\"error\":\"serialization failure\"}".to_vec());
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes())?;
    stream.write_all(&body)?;
    stream.flush()
}
