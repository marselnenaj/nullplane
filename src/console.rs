//! Local Zero-Crate "Agent Flight Recorder" Control Plane (`nullplane console`).
//!
//! Serves an air-gapped, zero-egress HTTP control plane bound strictly to loopback (`127.0.0.1` /
//! `[::1]`) by default, providing live cryptographic verification of `AuditLedger` chains
//! (`audit::verify_audit_chain`), interactive receipt inspection (including CaMeL provenance
//! violations and Hardware TPM 2.0 `PCR 16` digests), and optional live Config Exposure Posture
//! (`scan::run_scan`) when `--scan-path` is supplied.
//!
//! Hard Security Invariants (`#![forbid(unsafe_code)]`, `0` External Crates):
//! - Loopback-only fail-closed bind default (rejects non-loopback unless `--allow-non-loopback`).
//! - Anti-DNS-rebinding `Host` / `Origin` / `Sec-Fetch-Site` enforcement on loopback requests.
//! - Anti-symlink (`symlink_metadata` + `O_NOFOLLOW | O_NONBLOCK`) and bounded reads on `--audit-log`.
//! - Zero external assets (no CDNs, no external fonts/scripts) + exact SHA-256 CSP on `<style>` and `<script>`.
//! - Zero XSS: embedded UI constructs DOM strictly via `createElement`, `textContent`, `setAttribute`, `classList`.

use crate::audit::{self, AuditVerifyOptions, AuditVerifyReport};
use crate::mcp_wrap;
use crate::platform;
use crate::scan::{self, ScanOptions, ScanReport, ScanSeverity};
use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

const DEFAULT_CONSOLE_BIND: &str = "127.0.0.1:8787";
const MAX_CONSOLE_AUDIT_BYTES: u64 = 64 * 1024 * 1024;
const MAX_CONSOLE_LINE_BYTES: usize = 65_536;
const MAX_CONSOLE_PARSED_EVENTS: usize = 100_000;
const MAX_HTTP_REQ_BYTES: usize = 8_192;
const MAX_POST_BODY_BYTES: usize = 4_096;
const MAX_CONCURRENT_CONNS: usize = 32;
const DEFAULT_EVENTS_LIMIT: usize = 200;
const MAX_EVENTS_LIMIT: usize = 1_000;

const CONSOLE_CSP: &str = "default-src 'none'; style-src 'sha256-d9cRAW6IvpoE4gzhICWlge4xys5MI63joO4/NmV+7kw='; script-src 'sha256-LdZO3HF5tEKlTPzZjJRqeZO2XjDIVD7Xhv2aRx7RC9Y='; connect-src 'self'; img-src 'self' data:; form-action 'none'; frame-ancestors 'none'; base-uri 'none'";

pub fn console_usage_line() -> &'static str {
    "  nullplane console      [--audit-log <audit.jsonl>] [--scan-path <dir>] [--bind 127.0.0.1:8787] [--allow-non-loopback]"
}

fn print_console_help() {
    println!("nullplane v{} - Agent Flight Recorder Control Plane (Zero-Egress)", env!("CARGO_PKG_VERSION"));
    println!("Usage:");
    println!("{}", console_usage_line());
    println!();
    println!("Options:");
    println!("  --audit-log <path>       Optional path to hash-chained AuditLedger JSONL file (regular file, O_NOFOLLOW; omitted or not-yet-created opens Empty Ledger + Config Posture mode)");
    println!("  --scan-path <path>       Optional file or directory for live Config Exposure Posture (repeatable, read-only)");
    println!("  --bind <ip:port>         Bind address (default: 127.0.0.1:8787; loopback-only unless --allow-non-loopback)");
    println!("  --allow-non-loopback     Permit binding on non-loopback interfaces (disabled by default; warns loudly)");
    println!("  -h, --help               Show this help message");
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsoleConfig {
    pub audit_log: Option<PathBuf>,
    pub scan_paths: Vec<PathBuf>,
    pub scan_default_paths: bool,
    pub bind_addr: SocketAddr,
    pub allow_non_loopback: bool,
}

fn is_strict_loopback(ip: IpAddr) -> bool {
    ip == IpAddr::V4(Ipv4Addr::LOCALHOST) || ip == IpAddr::V6(Ipv6Addr::LOCALHOST)
}

/// Validates `--bind` address fail-closed: only `127.0.0.1:<port>` or `[::1]:<port>` (port != 0)
/// unless explicit `allow_non_loopback == true`.
pub fn validate_console_bind_addr(bind: &str, allow_non_loopback: bool) -> Result<SocketAddr, String> {
    let addr: SocketAddr = bind.trim().parse().map_err(|_| {
        format!(
            "invalid console --bind '{bind}' (expected numeric IP:port, e.g. 127.0.0.1:8787 or [::1]:8787)"
        )
    })?;
    if addr.port() == 0 {
        return Err(format!("console --bind '{bind}' port must be non-zero (1..=65535)"));
    }
    if !allow_non_loopback && !is_strict_loopback(addr.ip()) {
        return Err(format!(
            "refusing non-loopback console --bind '{bind}' (loopback 127.0.0.1 / [::1] enforced by default; pass --allow-non-loopback explicitly to override)"
        ));
    }
    Ok(addr)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AuditFileState {
    Present(u64),
    Missing,
    EmptyFile,
}

fn validate_audit_file_state(path: &Path) -> Result<AuditFileState, String> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(AuditFileState::Missing);
        }
        Err(e) => {
            return Err(format!("lstat audit log {}: {e}", path.display()));
        }
    };
    if !meta.file_type().is_file() {
        return Err(format!(
            "audit log {} is not a regular file (symlink/FIFO/directory/special rejected)",
            path.display()
        ));
    }
    let f = platform::open_read_nofollow_nonblock(path)
        .map_err(|e| format!("open audit log {} with O_NOFOLLOW: {e}", path.display()))?;
    let fmeta = f
        .metadata()
        .map_err(|e| format!("fstat audit log {}: {e}", path.display()))?;
    if !fmeta.is_file() {
        return Err(format!(
            "audit log {} is not a regular file after O_NOFOLLOW open",
            path.display()
        ));
    }
    if fmeta.len() > MAX_CONSOLE_AUDIT_BYTES {
        return Err(format!(
            "audit log {} exceeds {} MiB console safety cap ({} bytes)",
            path.display(),
            MAX_CONSOLE_AUDIT_BYTES / (1024 * 1024),
            fmeta.len()
        ));
    }
    if fmeta.len() == 0 {
        Ok(AuditFileState::EmptyFile)
    } else {
        Ok(AuditFileState::Present(fmeta.len()))
    }
}

fn validate_regular_audit_file(path: &Path) -> Result<u64, String> {
    match validate_audit_file_state(path)? {
        AuditFileState::Present(len) => Ok(len),
        AuditFileState::EmptyFile => Ok(0),
        AuditFileState::Missing => Err(format!(
            "lstat audit log {}: No such file or directory",
            path.display()
        )),
    }
}

pub fn parse_console_args(args: &[String]) -> Result<Option<ConsoleConfig>, String> {
    let mut audit_log: Option<PathBuf> = None;
    let mut scan_paths: Vec<PathBuf> = Vec::new();
    let mut bind_str: Option<String> = None;
    let mut allow_non_loopback = false;

    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "-h" || arg == "--help" {
            print_console_help();
            return Ok(None);
        } else if arg == "--audit-log" {
            if audit_log.is_some() {
                return Err("duplicate --audit-log flag".into());
            }
            i += 1;
            let v = args.get(i).ok_or("missing path after --audit-log")?;
            if v.is_empty() || v.starts_with('-') {
                return Err(format!("invalid path '{v}' after --audit-log"));
            }
            audit_log = Some(PathBuf::from(v));
        } else if let Some(v) = arg.strip_prefix("--audit-log=") {
            if audit_log.is_some() {
                return Err("duplicate --audit-log flag".into());
            }
            if v.is_empty() || v.starts_with('-') {
                return Err(format!("invalid path '{v}' after --audit-log="));
            }
            audit_log = Some(PathBuf::from(v));
        } else if arg == "--scan-path" {
            i += 1;
            let v = args.get(i).ok_or("missing path after --scan-path")?;
            if v.is_empty() || v.starts_with('-') {
                return Err(format!("invalid path '{v}' after --scan-path"));
            }
            scan_paths.push(PathBuf::from(v));
        } else if let Some(v) = arg.strip_prefix("--scan-path=") {
            if v.is_empty() || v.starts_with('-') {
                return Err(format!("invalid path '{v}' after --scan-path="));
            }
            scan_paths.push(PathBuf::from(v));
        } else if arg == "--bind" {
            if bind_str.is_some() {
                return Err("duplicate --bind flag".into());
            }
            i += 1;
            let v = args.get(i).ok_or("missing address after --bind")?;
            if v.is_empty() || v.starts_with('-') {
                return Err(format!("invalid address '{v}' after --bind"));
            }
            bind_str = Some(v.clone());
        } else if let Some(v) = arg.strip_prefix("--bind=") {
            if bind_str.is_some() {
                return Err("duplicate --bind flag".into());
            }
            if v.is_empty() || v.starts_with('-') {
                return Err(format!("invalid address '{v}' after --bind="));
            }
            bind_str = Some(v.to_string());
        } else if arg == "--allow-non-loopback" {
            allow_non_loopback = true;
        } else {
            let safe_other = match arg.split_once('=') {
                Some((lhs, _)) => format!("{lhs}=<REDACTED>"),
                None => arg.to_string(),
            };
            return Err(format!("unknown console flag '{safe_other}'"));
        }
        i += 1;
    }

    let bind_raw = bind_str.as_deref().unwrap_or(DEFAULT_CONSOLE_BIND);
    let bind_addr = validate_console_bind_addr(bind_raw, allow_non_loopback)?;
    let scan_default_paths = audit_log.is_none() && scan_paths.is_empty();

    Ok(Some(ConsoleConfig {
        audit_log,
        scan_paths,
        scan_default_paths,
        bind_addr,
        allow_non_loopback,
    }))
}

pub fn cmd_console(args: &[String]) -> Result<(), String> {
    let Some(mut cfg) = parse_console_args(args)? else {
        return Ok(());
    };

    let audit_status_note = match cfg.audit_log {
        Some(ref p) => match validate_audit_file_state(p)? {
            AuditFileState::Present(_) => p.display().to_string(),
            AuditFileState::EmptyFile => {
                if cfg.scan_paths.is_empty() {
                    cfg.scan_default_paths = true;
                }
                format!("{} (empty — Empty Ledger + Config Posture mode)", p.display())
            }
            AuditFileState::Missing => {
                if cfg.scan_paths.is_empty() {
                    cfg.scan_default_paths = true;
                }
                format!(
                    "{} (not yet created — Empty Ledger + Config Posture mode; live-polls once created)",
                    p.display()
                )
            }
        },
        None => {
            if cfg.scan_paths.is_empty() {
                cfg.scan_default_paths = true;
            }
            "none (Empty Ledger + Config Exposure Posture mode; pass --audit-log <file.jsonl> to attach a live ledger)"
                .to_string()
        }
    };

    if cfg.allow_non_loopback && !is_strict_loopback(cfg.bind_addr.ip()) {
        eprintln!(
            "WARNING: --allow-non-loopback enabled; binding Agent Flight Recorder Control Plane on non-loopback address {} (ensure network/TLS isolation!)",
            cfg.bind_addr
        );
    }

    let listener = TcpListener::bind(cfg.bind_addr)
        .map_err(|e| format!("bind console listener on {}: {e}", cfg.bind_addr))?;
    let local_addr = listener.local_addr().unwrap_or(cfg.bind_addr);

    println!(
        "nullplane v{} Agent Flight Recorder Control Plane (Zero-Egress)",
        env!("CARGO_PKG_VERSION")
    );
    println!("  URL        : http://{local_addr}/");
    println!("  Audit Log  : {audit_status_note}");
    if !cfg.scan_paths.is_empty() {
        let joined: Vec<String> = cfg
            .scan_paths
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        println!("  Scan Path  : {}", joined.join(", "));
    } else if cfg.scan_default_paths {
        println!("  Scan Path  : local default AI agent & MCP config paths (read-only)");
    } else {
        println!("  Scan Path  : disabled (pass --scan-path <dir> to enable Config Exposure Posture)");
    }
    println!("  Isolation  : zero external crates · zero CDN · strict SHA-256 CSP · 0 bytes egress");

    let state = Arc::new(ConsoleState::try_new(cfg)?);
    serve_console_listener(listener, state)
}

fn generate_session_token() -> Result<String, String> {
    let mut raw = [0u8; 32];
    platform::fill_os_random(&mut raw)?;
    Ok(audit::encode_sha256_hex(&raw))
}

fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

struct ConsoleState {
    audit_log: Option<PathBuf>,
    scan_paths: Vec<PathBuf>,
    scan_default_paths: bool,
    allow_non_loopback: bool,
    session_token: String,
    active_conns: AtomicUsize,
    #[cfg(test)]
    agent_base_dir: Option<PathBuf>,
}

impl ConsoleState {
    fn try_new(cfg: ConsoleConfig) -> Result<Self, String> {
        let session_token = generate_session_token()?;
        Ok(Self {
            audit_log: cfg.audit_log,
            scan_paths: cfg.scan_paths,
            scan_default_paths: cfg.scan_default_paths,
            allow_non_loopback: cfg.allow_non_loopback,
            session_token,
            active_conns: AtomicUsize::new(0),
            #[cfg(test)]
            agent_base_dir: None,
        })
    }
}

struct ActiveConnGuard {
    state: Arc<ConsoleState>,
}

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.state.active_conns.fetch_sub(1, Ordering::AcqRel);
    }
}

fn serve_console_listener(listener: TcpListener, state: Arc<ConsoleState>) -> Result<(), String> {
    for incoming in listener.incoming() {
        let stream = match incoming {
            Ok(s) => s,
            Err(_) => continue,
        };
        let prev = state.active_conns.fetch_add(1, Ordering::AcqRel);
        if prev >= MAX_CONCURRENT_CONNS {
            state.active_conns.fetch_sub(1, Ordering::AcqRel);
            let mut s = stream;
            let _ = s.set_write_timeout(Some(Duration::from_secs(2)));
            let _ = write_http_response(
                &mut s,
                &ConsoleHttpResponse::json(503, r#"{"error":"too_many_connections"}"#.into()),
                false,
            );
            continue;
        }
        let st = Arc::clone(&state);
        std::thread::spawn(move || {
            let _guard = ActiveConnGuard { state: Arc::clone(&st) };
            handle_tcp_connection(stream, &st);
        });
    }
    Ok(())
}

fn handle_tcp_connection(mut stream: TcpStream, state: &ConsoleState) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let peer_ip = stream
        .peer_addr()
        .map(|a| a.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));

    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    let mut header_end = None;
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if buf.len() + n > MAX_HTTP_REQ_BYTES {
                    let _ = write_http_response(
                        &mut stream,
                        &ConsoleHttpResponse::json(413, r#"{"error":"request_too_large"}"#.into()),
                        false,
                    );
                    return;
                }
                buf.extend_from_slice(&chunk[..n]);
                if let Some(pos) = find_crlf_crlf(&buf) {
                    header_end = Some(pos);
                    break;
                }
            }
            Err(_) => return,
        }
    }

    let Some(hdr_end) = header_end else {
        let _ = write_http_response(
            &mut stream,
            &ConsoleHttpResponse::json(400, r#"{"error":"malformed_http_request"}"#.into()),
            false,
        );
        return;
    };

    // If this is a POST with Content-Length, read any remaining body bytes bounded by MAX_POST_BODY_BYTES.
    let body_start = hdr_end + 4;
    if let Ok(Some(expected_cl)) = peek_post_content_length(&buf[..body_start]) {
        if expected_cl > MAX_POST_BODY_BYTES {
            let _ = write_http_response(
                &mut stream,
                &ConsoleHttpResponse::json(413, r#"{"error":"payload_too_large"}"#.into()),
                false,
            );
            return;
        }
        let target_total = body_start.saturating_add(expected_cl);
        if target_total > MAX_HTTP_REQ_BYTES {
            let _ = write_http_response(
                &mut stream,
                &ConsoleHttpResponse::json(413, r#"{"error":"request_too_large"}"#.into()),
                false,
            );
            return;
        }
        while buf.len() < target_total {
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    if buf.len() + n > MAX_HTTP_REQ_BYTES {
                        let _ = write_http_response(
                            &mut stream,
                            &ConsoleHttpResponse::json(413, r#"{"error":"request_too_large"}"#.into()),
                            false,
                        );
                        return;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                Err(_) => return,
            }
        }
    }

    let (resp, is_head) = match parse_console_http_request(&buf[..body_start], &buf[body_start..], peer_ip) {
        Ok(req) => {
            let head = req.method == "HEAD";
            (handle_console_request(state, &req), head)
        }
        Err((status, msg)) => (
            ConsoleHttpResponse::json(status, format!(r#"{{"error":"{}"}}"#, escape_json(msg))),
            false,
        ),
    };
    let _ = write_http_response(&mut stream, &resp, is_head);
}

fn peek_post_content_length(raw_headers: &[u8]) -> Result<Option<usize>, ()> {
    let text = std::str::from_utf8(raw_headers).map_err(|_| ())?;
    let mut lines = text.split("\r\n");
    let req_line = lines.next().ok_or(())?;
    if !req_line.starts_with("POST ") {
        return Ok(None);
    }
    let mut cl: Option<usize> = None;
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((name, val)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("content-length") {
                if cl.is_some() {
                    return Err(());
                }
                cl = Some(val.trim().parse::<usize>().map_err(|_| ())?);
            }
        }
    }
    Ok(cl)
}

fn find_crlf_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

#[derive(Debug)]
struct ParsedConsoleReq {
    method: String,
    target: String,
    peer_is_loopback: bool,
    host_header: Option<String>,
    origin_header: Option<String>,
    sec_fetch_site: Option<String>,
    session_token_header: Option<String>,
    has_proxy_headers: bool,
    body: String,
}

fn parse_console_http_request(
    raw_headers: &[u8],
    trailing: &[u8],
    peer_ip: IpAddr,
) -> Result<ParsedConsoleReq, (u16, &'static str)> {
    let text = std::str::from_utf8(raw_headers).map_err(|_| (400, "invalid_utf8_headers"))?;
    let mut lines = text.split("\r\n");
    let req_line = lines.next().ok_or((400, "empty_request"))?;
    let mut parts = req_line.split(' ');
    let method = parts.next().ok_or((400, "missing_method"))?;
    let target = parts.next().ok_or((400, "missing_target"))?;
    let version = parts.next().ok_or((400, "missing_http_version"))?;
    if parts.next().is_some() {
        return Err((400, "malformed_request_line"));
    }
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err((400, "unsupported_http_version"));
    }
    let is_post = method == "POST";
    if method != "GET"
        && method != "HEAD"
        && !(is_post
            && (target == "/api/agents/protect" || target == "/api/agents/unprotect"))
    {
        return Err((405, "method_not_allowed"));
    }
    if !target.starts_with('/')
        || target.len() > 1024
        || target.bytes().any(|b| b <= 0x20 || b >= 0x7F)
    {
        return Err((400, "invalid_request_target"));
    }
    if !is_post && !trailing.is_empty() {
        return Err((400, "unexpected_request_body"));
    }

    let mut host_header: Option<String> = None;
    let mut origin_header: Option<String> = None;
    let mut sec_fetch_site: Option<String> = None;
    let mut session_token_header: Option<String> = None;
    let mut content_length: Option<usize> = None;
    let mut has_proxy_headers = false;

    for line in lines {
        if line.is_empty() {
            break;
        }
        let Some((name, val)) = line.split_once(':') else {
            return Err((400, "malformed_header"));
        };
        // Pass-3 whole-repo sweep: Enforce strict RFC 9110 tchar header field-name BEFORE trimming!
        if name.is_empty()
            || !name.bytes().all(|b| {
                b.is_ascii_alphanumeric()
                    || matches!(
                        b,
                        b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'
                    )
            })
        {
            return Err((400, "malformed_header"));
        }
        let n = name;
        let v = val.trim();
        if n.eq_ignore_ascii_case("host") {
            if host_header.is_some() {
                return Err((400, "duplicate_host_header"));
            }
            host_header = Some(v.to_string());
        } else if n.eq_ignore_ascii_case("origin") {
            if origin_header.is_some() {
                return Err((400, "duplicate_origin_header"));
            }
            origin_header = Some(v.to_string());
        } else if n.eq_ignore_ascii_case("sec-fetch-site") {
            if sec_fetch_site.is_some() {
                return Err((400, "duplicate_sec_fetch_site_header"));
            }
            sec_fetch_site = Some(v.to_string());
        } else if n.eq_ignore_ascii_case("x-nullplane-token") {
            if session_token_header.is_some() {
                return Err((400, "duplicate_session_token_header"));
            }
            session_token_header = Some(v.to_string());
        } else if n.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                return Err((400, "duplicate_content_length"));
            }
            let cl: usize = v.parse().map_err(|_| (400, "invalid_content_length"))?;
            if !is_post && cl > 0 {
                return Err((400, "request_body_not_allowed"));
            }
            if cl > MAX_POST_BODY_BYTES {
                return Err((413, "payload_too_large"));
            }
            content_length = Some(cl);
        } else if n.eq_ignore_ascii_case("transfer-encoding") {
            return Err((400, "transfer_encoding_not_supported"));
        } else if n.eq_ignore_ascii_case("content-encoding")
            && !v.is_empty()
            && !v.eq_ignore_ascii_case("identity")
        {
            return Err((400, "content_encoding_not_supported"));
        } else if n.eq_ignore_ascii_case("forwarded")
            || n.eq_ignore_ascii_case("x-forwarded-for")
            || n.eq_ignore_ascii_case("x-forwarded-host")
            || n.eq_ignore_ascii_case("x-real-ip")
        {
            has_proxy_headers = true;
        }
    }

    let body = if is_post {
        let expected = content_length.unwrap_or(0);
        if trailing.len() < expected {
            return Err((400, "incomplete_request_body"));
        }
        if trailing.len() > expected {
            return Err((400, "unexpected_trailing_bytes"));
        }
        std::str::from_utf8(trailing)
            .map_err(|_| (400, "invalid_utf8_body"))?
            .to_string()
    } else {
        String::new()
    };

    Ok(ParsedConsoleReq {
        method: method.to_string(),
        target: target.to_string(),
        peer_is_loopback: is_strict_loopback(peer_ip),
        host_header,
        origin_header,
        sec_fetch_site,
        session_token_header,
        has_proxy_headers,
        body,
    })
}

fn is_loopback_host(host: &str) -> bool {
    let h = host.trim().to_ascii_lowercase();
    if let Some(rest) = h.strip_prefix("[::1]") {
        return rest.is_empty()
            || rest
                .strip_prefix(':')
                .is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
    }
    let name = match h.split_once(':') {
        Some((n, p)) => {
            if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                return false;
            }
            n
        }
        None => h.as_str(),
    };
    name == "localhost" || name == "127.0.0.1"
}

fn is_safe_loopback_console_request(req: &ParsedConsoleReq) -> bool {
    if !req.peer_is_loopback || req.has_proxy_headers {
        return false;
    }
    let Some(ref host) = req.host_header else {
        return false;
    };
    if !is_loopback_host(host) {
        return false;
    }
    if let Some(ref origin) = req.origin_header {
        let ok = origin
            .strip_prefix("http://")
            .or_else(|| origin.strip_prefix("https://"))
            .is_some_and(is_loopback_host);
        if !ok {
            return false;
        }
    }
    if let Some(ref sfs) = req.sec_fetch_site {
        if !sfs.eq_ignore_ascii_case("same-origin") && !sfs.eq_ignore_ascii_case("none") {
            return false;
        }
    }
    true
}

fn is_strict_same_origin_loopback_request(req: &ParsedConsoleReq) -> bool {
    if !is_safe_loopback_console_request(req) {
        return false;
    }
    let Some(ref host) = req.host_header else {
        return false;
    };
    if let Some(ref origin) = req.origin_header {
        let Some(origin_host) = origin
            .strip_prefix("http://")
            .or_else(|| origin.strip_prefix("https://"))
        else {
            return false;
        };
        if !origin_host.eq_ignore_ascii_case(host.trim()) {
            return false;
        }
    }
    true
}

#[derive(Debug)]
struct ConsoleHttpResponse {
    status: u16,
    content_type: &'static str,
    csp: Option<&'static str>,
    body: String,
}

impl ConsoleHttpResponse {
    fn html(body: String) -> Self {
        Self {
            status: 200,
            content_type: "text/html; charset=utf-8",
            csp: Some(CONSOLE_CSP),
            body,
        }
    }

    fn json(status: u16, body: String) -> Self {
        Self {
            status,
            content_type: "application/json; charset=utf-8",
            csp: None,
            body,
        }
    }
}

fn status_reason(code: u16) -> &'static str {
    match code {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Error",
    }
}

fn write_http_response(
    stream: &mut TcpStream,
    resp: &ConsoleHttpResponse,
    is_head: bool,
) -> std::io::Result<()> {
    let mut head = String::with_capacity(512);
    head.push_str(&format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\n",
        resp.status,
        status_reason(resp.status),
        resp.content_type
    ));
    if let Some(csp) = resp.csp {
        head.push_str("Content-Security-Policy: ");
        head.push_str(csp);
        head.push_str("\r\n");
    }
    head.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        resp.body.len()
    ));
    stream.write_all(head.as_bytes())?;
    if !is_head {
        stream.write_all(resp.body.as_bytes())?;
    }
    stream.flush()
}

fn handle_console_request(state: &ConsoleState, req: &ParsedConsoleReq) -> ConsoleHttpResponse {
    if !state.allow_non_loopback && !is_safe_loopback_console_request(req) {
        return ConsoleHttpResponse::json(
            403,
            r#"{"error":"loopback_host_or_origin_rejected"}"#.to_string(),
        );
    }

    let (path, query) = match req.target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (req.target.as_str(), None),
    };

    match path {
        "/" | "/index.html" => ConsoleHttpResponse::html(
            CONSOLE_HTML.replace("__NULLPLANE_SESSION_TOKEN__", &state.session_token),
        ),
        "/health" => ConsoleHttpResponse::json(
            200,
            r#"{"status":"ok","engine":"nullplane-console","zero_egress":true}"#.to_string(),
        ),
        "/api/session-token" => {
            if !is_strict_same_origin_loopback_request(req) {
                return ConsoleHttpResponse::json(
                    403,
                    r#"{"error":"loopback_origin_rejected"}"#.to_string(),
                );
            }
            ConsoleHttpResponse::json(
                200,
                format!(r#"{{"token":"{}"}}"#, escape_json(&state.session_token)),
            )
        }
        "/api/agents" => {
            let body = build_agents_json(state);
            ConsoleHttpResponse::json(200, body)
        }
        "/api/agents/protect" => handle_agents_protect(state, req),
        "/api/agents/unprotect" => handle_agents_unprotect(state, req),
        "/api/summary" => {
            let body = build_summary_json(
                state.audit_log.as_deref(),
                &state.scan_paths,
                state.scan_default_paths,
            );
            ConsoleHttpResponse::json(200, body)
        }
        "/api/events" => match parse_events_query(query) {
            Ok((limit, filter)) => {
                let body = build_events_json(state.audit_log.as_deref(), limit, filter);
                ConsoleHttpResponse::json(200, body)
            }
            Err(msg) => ConsoleHttpResponse::json(
                400,
                format!(r#"{{"error":"{}"}}"#, escape_json(&msg)),
            ),
        },
        "/api/verify" => {
            let body = build_verify_json(state.audit_log.as_deref());
            ConsoleHttpResponse::json(200, body)
        }
        "/api/scan" => {
            if state.scan_paths.is_empty() && !state.scan_default_paths {
                ConsoleHttpResponse::json(
                    200,
                    r#"{"enabled":false,"message":"Start nullplane console with --scan-path <dir> (or omit --audit-log) to enable live Config Exposure Posture"}"#.to_string(),
                )
            } else {
                let rep = run_console_scan(&state.scan_paths, state.scan_default_paths);
                ConsoleHttpResponse::json(200, scan::render_json_report(&rep))
            }
        }
        _ => ConsoleHttpResponse::json(404, r#"{"error":"not_found"}"#.to_string()),
    }
}

const KNOWN_AGENTS: &[(&str, &str, &str)] = &[
    ("claude-code", "Claude Code", "claude-code"),
    ("claude-desktop", "Claude Desktop", "claude-desktop"),
    ("codex", "Codex CLI", "codex"),
    ("openclaw", "OpenClaw", "openclaw"),
    ("vscode", "VS Code", "vscode"),
    ("grok", "Grok Code", "grok"),
    ("grok-build", "Grok Build", "grok-build"),
    ("antigravity", "Antigravity", "antigravity"),
];

fn agent_candidate_paths(id: &str, home: Option<&Path>, cwd: Option<&Path>) -> Vec<PathBuf> {
    match mcp_wrap::InitAgent::parse(id) {
        Ok(agent) => mcp_wrap::agent_candidate_paths(agent, home, cwd),
        Err(_) => Vec::new(),
    }
}

fn console_agent_dirs(state: &ConsoleState) -> (Option<PathBuf>, Option<PathBuf>) {
    #[cfg(test)]
    {
        if let Some(ref base) = state.agent_base_dir {
            return (Some(base.clone()), Some(base.clone()));
        }
    }
    let _ = state;
    (platform::home_dir(), std::env::current_dir().ok())
}

fn build_agents_json(state: &ConsoleState) -> String {
    let (home_opt, cwd_opt) = console_agent_dirs(state);

    let mut out = String::with_capacity(768);
    out.push('[');
    for (idx, &(id, name, _)) in KNOWN_AGENTS.iter().enumerate() {
        if idx > 0 { out.push(','); }
        let cands = agent_candidate_paths(id, home_opt.as_deref(), cwd_opt.as_deref());
        let existing: Vec<PathBuf> = cands.iter()
            .filter(|p| std::fs::symlink_metadata(p).map(|m| m.file_type().is_file()).unwrap_or(false))
            .cloned().collect();
        let exists = !existing.is_empty();
        let display_path = existing.first().or_else(|| cands.first()).map(|p| p.display().to_string()).unwrap_or_default();
        let (server_count, exposed_count, protected) = if exists {
            let rep = scan::run_scan(&ScanOptions { paths: existing, no_default_paths: true, json: true, html_out: None, sarif_out: None, fail_on: None });
            let (t, e) = (rep.servers.len(), rep.unwrapped_servers_count());
            (t, e, t > 0 && e == 0)
        } else { (0, 0, false) };
        out.push_str(&format!(
            r#"{{"id":"{}","name":"{}","config_path":"{}","exists":{},"protected":{},"server_count":{},"exposed_count":{}}}"#,
            escape_json(id), escape_json(name), escape_json(&display_path), exists, protected, server_count, exposed_count,
        ));
    }
    out.push(']');
    out
}

fn validate_console_server_name(raw: &str) -> Result<String, &'static str> {
    let t = raw.trim();
    if t.is_empty() || t.len() > 128 || t.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err("invalid_server_name");
    }
    Ok(t.to_ascii_lowercase())
}

fn handle_agents_protect(state: &ConsoleState, req: &ParsedConsoleReq) -> ConsoleHttpResponse {
    if req.method != "POST" {
        return ConsoleHttpResponse::json(405, r#"{"ok":false,"error":"method_not_allowed"}"#.into());
    }
    if !is_strict_same_origin_loopback_request(req) {
        return ConsoleHttpResponse::json(403, r#"{"ok":false,"error":"loopback_origin_rejected"}"#.into());
    }
    if !req.session_token_header.as_deref().is_some_and(|h| ct_eq_bytes(h.as_bytes(), state.session_token.as_bytes())) {
        return ConsoleHttpResponse::json(403, r#"{"ok":false,"error":"invalid_session_token"}"#.into());
    }
    let Ok(crate::mcp::JsonValue::Object(pairs)) = crate::mcp::parse_json_strict(req.body.trim()) else {
        return ConsoleHttpResponse::json(400, r#"{"ok":false,"error":"invalid_json_body"}"#.into());
    };
    let mut agent_id: Option<String> = None;
    let mut mode = mcp_wrap::WrapMode::Enforce;
    let mut allow_write = false;
    let mut exclude: Vec<String> = Vec::new();
    for (k, v) in pairs {
        match k.as_str() {
            "agent" if agent_id.is_none() => match v {
                crate::mcp::JsonValue::Str(s) => agent_id = Some(s),
                _ => return ConsoleHttpResponse::json(400, r#"{"ok":false,"error":"agent_must_be_string"}"#.into()),
            },
            "mode" => match v {
                crate::mcp::JsonValue::Str(s) => match s.trim().to_ascii_lowercase().as_str() {
                    "enforce" => mode = mcp_wrap::WrapMode::Enforce,
                    "shadow" => mode = mcp_wrap::WrapMode::Shadow,
                    _ => return ConsoleHttpResponse::json(400, r#"{"ok":false,"error":"invalid_mode"}"#.into()),
                },
                _ => return ConsoleHttpResponse::json(400, r#"{"ok":false,"error":"mode_must_be_string"}"#.into()),
            },
            "allow_write" => match v {
                crate::mcp::JsonValue::Bool(b) => allow_write = b,
                _ => return ConsoleHttpResponse::json(400, r#"{"ok":false,"error":"allow_write_must_be_bool"}"#.into()),
            },
            "exclude" => match v {
                crate::mcp::JsonValue::Array(items) => {
                    if items.len() > 64 {
                        return ConsoleHttpResponse::json(400, r#"{"ok":false,"error":"exclude_limit_exceeded"}"#.into());
                    }
                    for item in items {
                        let crate::mcp::JsonValue::Str(s) = item else {
                            return ConsoleHttpResponse::json(400, r#"{"ok":false,"error":"exclude_items_must_be_strings"}"#.into());
                        };
                        let Ok(norm) = validate_console_server_name(&s) else {
                            return ConsoleHttpResponse::json(400, r#"{"ok":false,"error":"invalid_exclude_server"}"#.into());
                        };
                        if !exclude.contains(&norm) {
                            exclude.push(norm);
                        }
                    }
                }
                crate::mcp::JsonValue::Str(s) => {
                    for part in s.split(',').map(str::trim).filter(|p| !p.is_empty()) {
                        let Ok(norm) = validate_console_server_name(part) else {
                            return ConsoleHttpResponse::json(400, r#"{"ok":false,"error":"invalid_exclude_server"}"#.into());
                        };
                        if !exclude.contains(&norm) {
                            exclude.push(norm);
                        }
                    }
                }
                _ => return ConsoleHttpResponse::json(400, r#"{"ok":false,"error":"exclude_must_be_array_or_string"}"#.into()),
            },
            _ => return ConsoleHttpResponse::json(400, r#"{"ok":false,"error":"invalid_request_field"}"#.into()),
        }
    }
    let Some(agent_raw) = agent_id else {
        return ConsoleHttpResponse::json(400, r#"{"ok":false,"error":"missing_agent_field"}"#.into());
    };
    let (home_opt, cwd_opt) = console_agent_dirs(state);

    if agent_raw.eq_ignore_ascii_case("all") {
        return match mcp_wrap::protect_all_agent_configs_in_dirs(
            allow_write,
            mode,
            &exclude,
            None,
            None,
            home_opt.as_deref(),
            cwd_opt.as_deref(),
        ) {
            Ok(res) => ConsoleHttpResponse::json(200, res.render_json().trim_end().to_string()),
            Err(e) => ConsoleHttpResponse::json(
                500,
                format!(r#"{{"ok":false,"agent":"all","message":"{}"}}"#, escape_json(&e)),
            ),
        };
    }

    let Some(&(id, name, init_target)) = KNOWN_AGENTS.iter().find(|&&(i, _, _)| i == agent_raw) else {
        return ConsoleHttpResponse::json(400, format!(r#"{{"ok":false,"agent":"{}","error":"unknown_agent"}}"#, escape_json(&agent_raw)));
    };
    let Ok(agent) = mcp_wrap::InitAgent::parse(init_target) else {
        return ConsoleHttpResponse::json(
            400,
            format!(r#"{{"ok":false,"agent":"{}","error":"unknown_agent"}}"#, escape_json(&agent_raw)),
        );
    };

    let cands = agent_candidate_paths(id, home_opt.as_deref(), cwd_opt.as_deref());
    let existing: Vec<PathBuf> = cands
        .into_iter()
        .filter(|p| std::fs::symlink_metadata(p).map(|m| m.file_type().is_file()).unwrap_or(false))
        .collect();
    if existing.is_empty() {
        return ConsoleHttpResponse::json(
            404,
            format!(
                r#"{{"ok":false,"agent":"{}","message":"No existing {} MCP config found to protect"}}"#,
                escape_json(id),
                escape_json(name)
            ),
        );
    }

    let mut wrapped_total = 0usize;
    let mut excluded_total = 0usize;
    let mut backups: Vec<String> = Vec::new();
    for cfg_path in existing {
        match mcp_wrap::protect_agent_config(&mcp_wrap::ProtectConfig {
            agent,
            path: Some(cfg_path),
            write: allow_write,
            mode,
            exclude: exclude.clone(),
            policy_path: None,
            audit_log_path: None,
            json: true,
        }) {
            Ok(res) => {
                wrapped_total += res.wrapped.len();
                excluded_total += res.excluded.len();
                if let Some(bak) = res.backup_path {
                    backups.push(bak.display().to_string());
                }
            }
            Err(e) => {
                return ConsoleHttpResponse::json(
                    500,
                    format!(
                        r#"{{"ok":false,"agent":"{}","message":"{}"}}"#,
                        escape_json(id),
                        escape_json(&e)
                    ),
                );
            }
        }
    }
    let backup_json = match backups.first() {
        Some(b) => format!("\"{}\"", escape_json(b)),
        None => "null".to_string(),
    };
    ConsoleHttpResponse::json(
        200,
        format!(
            r#"{{"ok":true,"agent":"{}","mode":"{}","allow_write":{},"wrapped_count":{},"excluded_count":{},"backup_path":{},"message":"Protected {} MCP config ({} server(s) wrapped with nullplane mcp-wrap)"}}"#,
            escape_json(id),
            mode.as_str(),
            allow_write,
            wrapped_total,
            excluded_total,
            backup_json,
            escape_json(name),
            wrapped_total
        ),
    )
}

fn handle_agents_unprotect(state: &ConsoleState, req: &ParsedConsoleReq) -> ConsoleHttpResponse {
    if req.method != "POST" {
        return ConsoleHttpResponse::json(405, r#"{"ok":false,"error":"method_not_allowed"}"#.into());
    }
    if !is_strict_same_origin_loopback_request(req) {
        return ConsoleHttpResponse::json(403, r#"{"ok":false,"error":"loopback_origin_rejected"}"#.into());
    }
    if !req.session_token_header.as_deref().is_some_and(|h| ct_eq_bytes(h.as_bytes(), state.session_token.as_bytes())) {
        return ConsoleHttpResponse::json(403, r#"{"ok":false,"error":"invalid_session_token"}"#.into());
    }
    let Ok(crate::mcp::JsonValue::Object(pairs)) = crate::mcp::parse_json_strict(req.body.trim()) else {
        return ConsoleHttpResponse::json(400, r#"{"ok":false,"error":"invalid_json_body"}"#.into());
    };
    let mut agent_id: Option<String> = None;
    let mut servers: Vec<String> = Vec::new();
    let mut restore = false;
    for (k, v) in pairs {
        match k.as_str() {
            "agent" if agent_id.is_none() => match v {
                crate::mcp::JsonValue::Str(s) => agent_id = Some(s),
                _ => return ConsoleHttpResponse::json(400, r#"{"ok":false,"error":"agent_must_be_string"}"#.into()),
            },
            "server" => match v {
                crate::mcp::JsonValue::Str(s) => {
                    let Ok(norm) = validate_console_server_name(&s) else {
                        return ConsoleHttpResponse::json(400, r#"{"ok":false,"error":"invalid_server_name"}"#.into());
                    };
                    if !servers.contains(&norm) {
                        servers.push(norm);
                    }
                }
                _ => return ConsoleHttpResponse::json(400, r#"{"ok":false,"error":"server_must_be_string"}"#.into()),
            },
            "restore" => match v {
                crate::mcp::JsonValue::Bool(b) => restore = b,
                _ => return ConsoleHttpResponse::json(400, r#"{"ok":false,"error":"restore_must_be_bool"}"#.into()),
            },
            _ => return ConsoleHttpResponse::json(400, r#"{"ok":false,"error":"invalid_request_field"}"#.into()),
        }
    }
    if restore && !servers.is_empty() {
        return ConsoleHttpResponse::json(400, r#"{"ok":false,"error":"cannot_combine_restore_and_server"}"#.into());
    }
    let Some(agent_raw) = agent_id else {
        return ConsoleHttpResponse::json(400, r#"{"ok":false,"error":"missing_agent_field"}"#.into());
    };
    let (home_opt, cwd_opt) = console_agent_dirs(state);

    if agent_raw.eq_ignore_ascii_case("all") {
        return match mcp_wrap::unprotect_all_agent_configs_in_dirs(
            &servers,
            restore,
            home_opt.as_deref(),
            cwd_opt.as_deref(),
        ) {
            Ok(res) => ConsoleHttpResponse::json(200, res.render_json().trim_end().to_string()),
            Err(e) => ConsoleHttpResponse::json(
                500,
                format!(r#"{{"ok":false,"agent":"all","message":"{}"}}"#, escape_json(&e)),
            ),
        };
    }

    let Some(&(id, name, init_target)) = KNOWN_AGENTS.iter().find(|&&(i, _, _)| i == agent_raw) else {
        return ConsoleHttpResponse::json(400, format!(r#"{{"ok":false,"agent":"{}","error":"unknown_agent"}}"#, escape_json(&agent_raw)));
    };
    let Ok(agent) = mcp_wrap::InitAgent::parse(init_target) else {
        return ConsoleHttpResponse::json(
            400,
            format!(r#"{{"ok":false,"agent":"{}","error":"unknown_agent"}}"#, escape_json(&agent_raw)),
        );
    };

    let cands = agent_candidate_paths(id, home_opt.as_deref(), cwd_opt.as_deref());
    let existing: Vec<PathBuf> = cands
        .into_iter()
        .filter(|p| std::fs::symlink_metadata(p).map(|m| m.file_type().is_file()).unwrap_or(false))
        .collect();
    if existing.is_empty() {
        return ConsoleHttpResponse::json(
            404,
            format!(
                r#"{{"ok":false,"agent":"{}","message":"No existing {} MCP config found to unprotect"}}"#,
                escape_json(id),
                escape_json(name)
            ),
        );
    }

    let mut unwrapped_total = 0usize;
    let mut restored_total = 0usize;
    let mut backups: Vec<String> = Vec::new();
    for cfg_path in existing {
        match mcp_wrap::unprotect_agent_config(&mcp_wrap::UnprotectConfig {
            agent,
            path: Some(cfg_path),
            servers: servers.clone(),
            restore,
            json: true,
        }) {
            Ok(res) => {
                unwrapped_total += res.unwrapped.len();
                if res.restored_from.is_some() {
                    restored_total += 1;
                }
                if let Some(bak) = res.backup_path {
                    backups.push(bak.display().to_string());
                }
            }
            Err(e) => {
                return ConsoleHttpResponse::json(
                    500,
                    format!(
                        r#"{{"ok":false,"agent":"{}","message":"{}"}}"#,
                        escape_json(id),
                        escape_json(&e)
                    ),
                );
            }
        }
    }
    let backup_json = match backups.first() {
        Some(b) => format!("\"{}\"", escape_json(b)),
        None => "null".to_string(),
    };
    ConsoleHttpResponse::json(
        200,
        format!(
            r#"{{"ok":true,"agent":"{}","unwrapped_count":{},"restored_count":{},"backup_path":{},"message":"Unprotected {} MCP config ({} server(s) unwrapped)"}}"#,
            escape_json(id),
            unwrapped_total,
            restored_total,
            backup_json,
            escape_json(name),
            unwrapped_total
        ),
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EventFilter {
    All,
    Blocked,
    Camel,
    Warn,
    Allow,
}

fn parse_events_query(query: Option<&str>) -> Result<(usize, EventFilter), String> {
    let mut limit = DEFAULT_EVENTS_LIMIT;
    let mut filter = EventFilter::All;

    let Some(q) = query else {
        return Ok((limit, filter));
    };
    if q.is_empty() {
        return Ok((limit, filter));
    }

    for pair in q.split('&') {
        if pair.is_empty() {
            continue;
        }
        let Some((k, v)) = pair.split_once('=') else {
            return Err(format!("invalid query parameter '{pair}'"));
        };
        match k {
            "limit" => {
                let parsed: usize = v
                    .parse()
                    .map_err(|_| format!("invalid limit '{v}' (expected 1..={MAX_EVENTS_LIMIT})"))?;
                if parsed == 0 {
                    return Err(format!("limit must be >= 1 (max {MAX_EVENTS_LIMIT})"));
                }
                limit = parsed.min(MAX_EVENTS_LIMIT);
            }
            "filter" => {
                filter = match v.to_ascii_lowercase().as_str() {
                    "all" => EventFilter::All,
                    "blocked" | "block" => EventFilter::Blocked,
                    "camel" | "camel_violation" => EventFilter::Camel,
                    "warn" | "shadow" => EventFilter::Warn,
                    "allow" => EventFilter::Allow,
                    _ => {
                        return Err(format!(
                            "invalid filter '{v}' (expected all|blocked|camel|warn|allow)"
                        ));
                    }
                };
            }
            _ => return Err(format!("unknown query parameter '{k}'")),
        }
    }
    Ok((limit, filter))
}

#[derive(Clone, Debug)]
struct ConsoleEvent {
    index: usize,
    seq: u64,
    boot_epoch: u64,
    enclave_id: u64,
    ts_ms: u128,
    kind: String,
    domain: String,
    method: String,
    path: String,
    action: String,
    threat: String,
    severity: u8,
    prev_entry_sha256: String,
    entry_sha256: String,
    receipt_sha256: String,
    tpm2_pcr16: String,
    origin: String,
    sink_class: String,
    source_tool: String,
    sink_tool: String,
    value_match: Option<bool>,
    provenance_sha256: String,
    model_sha256: String,
    attestation_mode: String,
    reason: String,
}

impl ConsoleEvent {
    fn is_blocked(&self) -> bool {
        self.action.eq_ignore_ascii_case("BLOCK")
            && matches!(
                self.kind.as_str(),
                "verdict" | "deterministic_block" | "camel_violation"
            )
    }

    fn is_camel(&self) -> bool {
        self.kind == "camel_violation"
    }

    fn is_warn(&self) -> bool {
        matches!(
            self.action.as_str(),
            "WARN" | "WOULD_BLOCK" | "AUDIT" | "BYPASS_ALLOW"
        ) || self.kind == "safety_bypass"
    }

    fn is_allow(&self) -> bool {
        self.action.eq_ignore_ascii_case("ALLOW") && self.kind == "verdict"
    }

    fn matches_filter(&self, filter: EventFilter) -> bool {
        match filter {
            EventFilter::All => true,
            EventFilter::Blocked => self.is_blocked(),
            EventFilter::Camel => self.is_camel(),
            EventFilter::Warn => self.is_warn(),
            EventFilter::Allow => self.is_allow(),
        }
    }

    fn to_json(&self) -> String {
        let vm = match self.value_match {
            Some(true) => "true",
            Some(false) => "false",
            None => "null",
        };
        format!(
            r#"{{"index":{},"seq":{},"boot_epoch":{},"enclave_id":{},"ts_ms":{},"kind":"{}","domain":"{}","method":"{}","path":"{}","action":"{}","threat":"{}","severity":{},"prev_entry_sha256":"{}","entry_sha256":"{}","receipt_sha256":"{}","tpm2_pcr16":"{}","origin":"{}","sink_class":"{}","source_tool":"{}","sink_tool":"{}","value_match":{},"provenance_sha256":"{}","model_sha256":"{}","attestation_mode":"{}","reason":"{}"}}"#,
            self.index,
            self.seq,
            self.boot_epoch,
            self.enclave_id,
            self.ts_ms,
            escape_json(&self.kind),
            escape_json(&self.domain),
            escape_json(&self.method),
            escape_json(&self.path),
            escape_json(&self.action),
            escape_json(&self.threat),
            self.severity,
            escape_json(&self.prev_entry_sha256),
            escape_json(&self.entry_sha256),
            escape_json(&self.receipt_sha256),
            escape_json(&self.tpm2_pcr16),
            escape_json(&self.origin),
            escape_json(&self.sink_class),
            escape_json(&self.source_tool),
            escape_json(&self.sink_tool),
            vm,
            escape_json(&self.provenance_sha256),
            escape_json(&self.model_sha256),
            escape_json(&self.attestation_mode),
            escape_json(&self.reason),
        )
    }
}

#[derive(Clone, Debug)]
enum FlatJsonVal {
    Str(String),
    Num(String),
    Bool(bool),
    Null,
}

fn parse_flat_json_line(line: &str) -> Result<Vec<(String, FlatJsonVal)>, String> {
    let b = line.as_bytes();
    let mut p = 0usize;

    let skip_ws = |p: &mut usize| {
        while *p < b.len() && matches!(b[*p], b' ' | b'\t' | b'\r' | b'\n') {
            *p += 1;
        }
    };

    let read_str = |p: &mut usize| -> Result<String, String> {
        if *p >= b.len() || b[*p] != b'"' {
            return Err("expected '\"'".into());
        }
        *p += 1;
        let mut out = String::new();
        while *p < b.len() {
            let c = b[*p];
            if c == b'"' {
                *p += 1;
                return Ok(out);
            }
            if c == b'\\' {
                *p += 1;
                if *p >= b.len() {
                    return Err("unterminated escape".into());
                }
                match b[*p] {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        if *p + 4 >= b.len() {
                            return Err("truncated \\uXXXX escape".into());
                        }
                        let hex = std::str::from_utf8(&b[*p + 1..*p + 5])
                            .map_err(|_| "invalid UTF-8 in \\uXXXX")?;
                        let code = u16::from_str_radix(hex, 16)
                            .map_err(|_| "invalid hex in \\uXXXX")?;
                        *p += 4;
                        if let Some(ch) = char::from_u32(code as u32) {
                            out.push(ch);
                        } else {
                            out.push('\u{FFFD}');
                        }
                    }
                    _ => return Err("unsupported JSON escape".into()),
                }
                *p += 1;
            } else if c < 0x20 {
                return Err("unescaped control character in JSON string".into());
            } else {
                let s = std::str::from_utf8(&b[*p..]).map_err(|_| "invalid UTF-8")?;
                let ch = s.chars().next().ok_or("truncated UTF-8")?;
                out.push(ch);
                *p += ch.len_utf8();
            }
        }
        Err("unterminated JSON string".into())
    };

    skip_ws(&mut p);
    if p >= b.len() || b[p] != b'{' {
        return Err("expected '{'".into());
    }
    p += 1;

    let mut pairs = Vec::with_capacity(16);
    loop {
        skip_ws(&mut p);
        if p < b.len() && b[p] == b'}' {
            p += 1;
            break;
        }
        let key = read_str(&mut p)?;
        skip_ws(&mut p);
        if p >= b.len() || b[p] != b':' {
            return Err("expected ':'".into());
        }
        p += 1;
        skip_ws(&mut p);
        if p >= b.len() {
            return Err("truncated JSON value".into());
        }
        let val = if b[p] == b'"' {
            FlatJsonVal::Str(read_str(&mut p)?)
        } else if b[p..].starts_with(b"true") {
            p += 4;
            FlatJsonVal::Bool(true)
        } else if b[p..].starts_with(b"false") {
            p += 5;
            FlatJsonVal::Bool(false)
        } else if b[p..].starts_with(b"null") {
            p += 4;
            FlatJsonVal::Null
        } else {
            let start = p;
            while p < b.len()
                && !matches!(b[p], b',' | b'}' | b' ' | b'\t' | b'\r' | b'\n')
            {
                if matches!(b[p], b'{' | b'[' | b'"') {
                    return Err("nested container in flat audit JSON".into());
                }
                p += 1;
            }
            if p == start {
                return Err("empty value".into());
            }
            let num_s = std::str::from_utf8(&b[start..p])
                .map_err(|_| "invalid numeric UTF-8")?
                .to_string();
            FlatJsonVal::Num(num_s)
        };
        pairs.push((key, val));
        skip_ws(&mut p);
        if p < b.len() && b[p] == b',' {
            p += 1;
            continue;
        }
        if p < b.len() && b[p] == b'}' {
            p += 1;
            break;
        }
        return Err("expected ',' or '}'".into());
    }
    skip_ws(&mut p);
    if p != b.len() {
        return Err("trailing bytes after JSON object".into());
    }
    Ok(pairs)
}

fn parse_console_event(index: usize, line: &str) -> ConsoleEvent {
    let Ok(pairs) = parse_flat_json_line(line) else {
        return ConsoleEvent {
            index,
            seq: 0,
            boot_epoch: 0,
            enclave_id: 0,
            ts_ms: 0,
            kind: "corrupt_line".to_string(),
            domain: "audit_ledger".to_string(),
            method: "PARSE".to_string(),
            path: format!("line:{index}"),
            action: "TAMPERED".to_string(),
            threat: "malformed_json_entry".to_string(),
            severity: 10,
            prev_entry_sha256: String::new(),
            entry_sha256: String::new(),
            receipt_sha256: String::new(),
            tpm2_pcr16: String::new(),
            origin: String::new(),
            sink_class: String::new(),
            source_tool: String::new(),
            sink_tool: String::new(),
            value_match: None,
            provenance_sha256: String::new(),
            model_sha256: String::new(),
            attestation_mode: String::new(),
            reason: "line failed strict JSON parsing".to_string(),
        };
    };

    let get_str = |key: &str| -> String {
        pairs
            .iter()
            .find(|(k, _)| k == key)
            .and_then(|(_, v)| match v {
                FlatJsonVal::Str(s) => Some(s.clone()),
                _ => None,
            })
            .unwrap_or_default()
    };
    let get_u64 = |key: &str| -> u64 {
        pairs
            .iter()
            .find(|(k, _)| k == key)
            .and_then(|(_, v)| match v {
                FlatJsonVal::Num(n) => n.parse::<u64>().ok(),
                _ => None,
            })
            .unwrap_or(0)
    };
    let get_u128 = |key: &str| -> u128 {
        pairs
            .iter()
            .find(|(k, _)| k == key)
            .and_then(|(_, v)| match v {
                FlatJsonVal::Num(n) => n.parse::<u128>().ok(),
                _ => None,
            })
            .unwrap_or(0)
    };
    let get_bool = |key: &str| -> Option<bool> {
        pairs
            .iter()
            .find(|(k, _)| k == key)
            .and_then(|(_, v)| match v {
                FlatJsonVal::Bool(b) => Some(*b),
                _ => None,
            })
    };

    let kind = get_str("kind");
    let seq = get_u64("seq");
    let boot_epoch = get_u64("boot_epoch");
    let enclave_id = get_u64("enclave_id");
    let ts_ms = get_u128("ts_ms");
    let prev_entry_sha256 = get_str("prev_entry_sha256");
    let entry_sha256 = get_str("entry_sha256");
    let tpm2_pcr16 = get_str("tpm2_pcr16");
    let origin = get_str("origin");
    let sink_class = get_str("sink_class");
    let source_tool = get_str("source_tool");
    let sink_tool = get_str("sink_tool");
    let value_match = get_bool("value_match");
    let provenance_sha256 = get_str("provenance_sha256");
    let model_sha256 = get_str("model_sha256");
    let attestation_mode = get_str("attestation_mode");
    let reason = get_str("reason");

    let mut domain = get_str("domain");
    let mut method = get_str("method");
    let mut path = get_str("path");
    let mut action = get_str("action");
    let mut threat = get_str("threat");
    let mut severity = get_u64("severity").min(10) as u8;
    let mut receipt_sha256 = get_str("receipt_sha256");

    match kind.as_str() {
        "boot" => {
            if domain.is_empty() {
                domain = "enclave_boot".to_string();
            }
            if method.is_empty() {
                method = "BOOT".to_string();
            }
            if path.is_empty() {
                let short_model = if model_sha256.len() >= 12 {
                    &model_sha256[..12]
                } else {
                    model_sha256.as_str()
                };
                path = format!("genesis:{short_model}");
            }
            if action.is_empty() {
                action = "BOOT".to_string();
            }
            if threat.is_empty() {
                threat = if attestation_mode.is_empty() {
                    "boot_genesis".to_string()
                } else {
                    attestation_mode.clone()
                };
            }
            if receipt_sha256.is_empty() {
                receipt_sha256 = model_sha256.clone();
            }
        }
        "camel_violation" => {
            if domain.is_empty() {
                domain = "mcp_camel".to_string();
            }
            if method.is_empty() {
                method = if sink_class.is_empty() {
                    "MCP_TOOL".to_string()
                } else {
                    sink_class.clone()
                };
            }
            if path.is_empty() {
                path = format!("{source_tool} -> {sink_tool}");
            }
            if severity == 0 {
                severity = if action.eq_ignore_ascii_case("BLOCK") {
                    10
                } else {
                    6
                };
            }
            if receipt_sha256.is_empty() {
                receipt_sha256 = provenance_sha256.clone();
            }
        }
        "safety_bypass" => {
            if action.is_empty() {
                action = "BYPASS_ALLOW".to_string();
            }
            if threat.is_empty() {
                threat = reason.clone();
            }
            if severity == 0 {
                severity = 8;
            }
        }
        "cert" => {
            if method.is_empty() {
                method = get_str("cert_kind");
            }
            if path.is_empty() {
                path = get_str("cert_file");
            }
            if receipt_sha256.is_empty() {
                receipt_sha256 = get_str("cert_sha256");
            }
        }
        "posture" => {
            if domain.is_empty() {
                domain = "fleet_posture".to_string();
            }
            if method.is_empty() {
                method = "ATTEST".to_string();
            }
            if action.is_empty() {
                action = get_str("status").to_ascii_uppercase();
            }
            if threat.is_empty() {
                threat = get_str("finding");
            }
            if receipt_sha256.is_empty() {
                receipt_sha256 = get_str("fleet_sha256");
            }
        }
        "governance" => {
            if domain.is_empty() {
                domain = "admin_governance".to_string();
            }
            if method.is_empty() {
                method = get_str("cmd_action");
            }
            if path.is_empty() {
                path = get_str("rollout_id");
            }
            if action.is_empty() {
                action = "GOVERNANCE".to_string();
            }
            if threat.is_empty() {
                threat = get_str("event");
            }
            if receipt_sha256.is_empty() {
                receipt_sha256 = get_str("command_sha256");
            }
        }
        "rollover" => {
            if domain.is_empty() {
                domain = "ledger_rollover".to_string();
            }
            if method.is_empty() {
                method = "ROLLOVER".to_string();
            }
            if path.is_empty() {
                path = get_str("prev_segment_file");
            }
            if action.is_empty() {
                action = "ROLLOVER".to_string();
            }
            if receipt_sha256.is_empty() {
                receipt_sha256 = get_str("prev_segment_sha256");
            }
        }
        _ => {}
    }

    ConsoleEvent {
        index,
        seq,
        boot_epoch,
        enclave_id,
        ts_ms,
        kind,
        domain,
        method,
        path,
        action,
        threat,
        severity,
        prev_entry_sha256,
        entry_sha256,
        receipt_sha256,
        tpm2_pcr16,
        origin,
        sink_class,
        source_tool,
        sink_tool,
        value_match,
        provenance_sha256,
        model_sha256,
        attestation_mode,
        reason,
    }
}

fn read_audit_events_bounded(path: &Path) -> Result<Vec<ConsoleEvent>, String> {
    validate_regular_audit_file(path)?;
    let f = platform::open_read_nofollow_nonblock(path)
        .map_err(|e| format!("open audit log {}: {e}", path.display()))?;
    let meta = f
        .metadata()
        .map_err(|e| format!("stat audit log {}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("audit log {} is not a regular file", path.display()));
    }

    let limited = f.take(MAX_CONSOLE_AUDIT_BYTES + 1);
    let mut reader = BufReader::new(limited);
    let mut events = Vec::new();
    let mut line_buf = Vec::with_capacity(512);
    let mut total_bytes: u64 = 0;
    let mut line_no: usize = 0;

    loop {
        line_buf.clear();
        let n = reader
            .read_until(b'\n', &mut line_buf)
            .map_err(|e| format!("read audit log {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        total_bytes = total_bytes.saturating_add(n as u64);
        if total_bytes > MAX_CONSOLE_AUDIT_BYTES {
            return Err("audit log exceeded bounded console read cap".into());
        }
        if line_buf.len() > MAX_CONSOLE_LINE_BYTES {
            return Err(format!(
                "audit log line exceeds {} byte cap",
                MAX_CONSOLE_LINE_BYTES
            ));
        }
        let s = std::str::from_utf8(&line_buf)
            .map_err(|_| "audit log contains non-UTF-8 bytes".to_string())?
            .trim();
        if s.is_empty() {
            continue;
        }
        line_no += 1;
        if events.len() >= MAX_CONSOLE_PARSED_EVENTS {
            events.remove(0);
        }
        events.push(parse_console_event(line_no, s));
    }
    Ok(events)
}

fn summarize_attestation_mode(rep: &AuditVerifyReport) -> String {
    let mut modes = BTreeSet::new();
    for ep in &rep.enclave_epochs {
        if let Some(ref m) = ep.attestation_mode {
            modes.insert(m.as_str());
        }
    }
    if !modes.is_empty() {
        return modes.into_iter().collect::<Vec<_>>().join(",");
    }
    if rep.attested_verdicts > 0 && rep.software_chained_verdicts == 0 {
        "enclave_pcr16_unquoted".to_string()
    } else if rep.software_chained_verdicts > 0 && rep.attested_verdicts == 0 {
        "software_hash_chain_only".to_string()
    } else if rep.attested_verdicts > 0 && rep.software_chained_verdicts > 0 {
        "mixed".to_string()
    } else {
        "software_hash_chain_only".to_string()
    }
}

fn run_console_scan(scan_paths: &[PathBuf], scan_default_paths: bool) -> ScanReport {
    let opts = ScanOptions {
        paths: scan_paths.to_vec(),
        no_default_paths: !scan_default_paths,
        json: true,
        html_out: None,
        sarif_out: None,
        fail_on: None,
    };
    scan::run_scan(&opts)
}

fn build_verify_json(audit_log: Option<&Path>) -> String {
    let Some(path) = audit_log else {
        return r#"{"status":"EMPTY","valid":true,"empty_ledger":true,"error":null,"entries_verified":0,"total_boots":0,"total_verdicts":0,"attested_verdicts":0,"software_chained_verdicts":0,"boot_epochs":0,"attestation_mode":"empty_ledger","latest_tpm2_pcr16":null,"latest_entry_sha256":null,"attested_models_sha256":[],"verified_segments":[]}"#.to_string();
    };
    match validate_audit_file_state(path) {
        Ok(AuditFileState::Missing | AuditFileState::EmptyFile) => {
            return r#"{"status":"EMPTY","valid":true,"empty_ledger":true,"error":null,"entries_verified":0,"total_boots":0,"total_verdicts":0,"attested_verdicts":0,"software_chained_verdicts":0,"boot_epochs":0,"attestation_mode":"awaiting_audit_log","latest_tpm2_pcr16":null,"latest_entry_sha256":null,"attested_models_sha256":[],"verified_segments":[]}"#.to_string();
        }
        Ok(AuditFileState::Present(_)) => {}
        Err(e) => {
            return format!(
                r#"{{"status":"TAMPERED","valid":false,"empty_ledger":false,"error":"{}","entries_verified":0,"total_boots":0,"total_verdicts":0,"attested_verdicts":0,"software_chained_verdicts":0,"boot_epochs":0,"attestation_mode":"unverified","latest_tpm2_pcr16":null,"latest_entry_sha256":null,"attested_models_sha256":[],"verified_segments":[]}}"#,
                escape_json(&e),
            );
        }
    }

    let events_count = read_audit_events_bounded(path)
        .map(|v| v.len())
        .unwrap_or(0);

    match audit::verify_audit_chain(&[path], &AuditVerifyOptions::default()) {
        Ok(rep) => {
            let att_mode = summarize_attestation_mode(&rep);
            let latest_pcr = rep
                .enclave_epochs
                .last()
                .map(|e| format!(r#""{}""#, escape_json(&e.final_pcr16)))
                .unwrap_or_else(|| "null".to_string());
            let latest_entry = rep
                .enclave_epochs
                .last()
                .map(|e| format!(r#""{}""#, escape_json(&e.final_entry_sha256)))
                .unwrap_or_else(|| "null".to_string());
            let models: Vec<String> = rep
                .attested_models_sha256
                .iter()
                .map(|m| format!(r#""{}""#, escape_json(m)))
                .collect();
            let segs: Vec<String> = rep
                .verified_segments
                .iter()
                .map(|s| format!(r#""{}""#, escape_json(s)))
                .collect();
            format!(
                r#"{{"status":"VALID","valid":true,"empty_ledger":false,"error":null,"entries_verified":{},"total_boots":{},"total_verdicts":{},"attested_verdicts":{},"software_chained_verdicts":{},"boot_epochs":{},"attestation_mode":"{}","latest_tpm2_pcr16":{},"latest_entry_sha256":{},"attested_models_sha256":[{}],"verified_segments":[{}]}}"#,
                events_count,
                rep.total_boots,
                rep.total_verdicts,
                rep.attested_verdicts,
                rep.software_chained_verdicts,
                rep.enclave_epochs.len(),
                escape_json(&att_mode),
                latest_pcr,
                latest_entry,
                models.join(","),
                segs.join(","),
            )
        }
        Err(e) => format!(
            r#"{{"status":"TAMPERED","valid":false,"empty_ledger":false,"error":"{}","entries_verified":0,"total_boots":0,"total_verdicts":0,"attested_verdicts":0,"software_chained_verdicts":0,"boot_epochs":0,"attestation_mode":"unverified","latest_tpm2_pcr16":null,"latest_entry_sha256":null,"attested_models_sha256":[],"verified_segments":[]}}"#,
            escape_json(&e),
        ),
    }
}

fn build_events_json(audit_log: Option<&Path>, limit: usize, filter: EventFilter) -> String {
    let Some(path) = audit_log else {
        return "[]".to_string();
    };
    if !matches!(validate_audit_file_state(path), Ok(AuditFileState::Present(_))) {
        return "[]".to_string();
    }
    let events = match read_audit_events_bounded(path) {
        Ok(v) => v,
        Err(_) => return "[]".to_string(),
    };
    let mut out = String::with_capacity(2048);
    out.push('[');
    let mut emitted = 0usize;
    for ev in events.iter().rev() {
        if !ev.matches_filter(filter) {
            continue;
        }
        if emitted > 0 {
            out.push(',');
        }
        out.push_str(&ev.to_json());
        emitted += 1;
        if emitted >= limit {
            break;
        }
    }
    out.push(']');
    out
}

fn build_summary_json(
    audit_log: Option<&Path>,
    scan_paths: &[PathBuf],
    scan_default_paths: bool,
) -> String {
    let events = match audit_log {
        Some(p) if matches!(validate_audit_file_state(p), Ok(AuditFileState::Present(_))) => {
            read_audit_events_bounded(p).unwrap_or_default()
        }
        _ => Vec::new(),
    };
    let total_entries = events.len();
    let blocked_count = events.iter().filter(|e| e.is_blocked()).count();
    let camel_violation_count = events.iter().filter(|e| e.is_camel()).count();
    let warn_count = events.iter().filter(|e| e.is_warn()).count();
    let allow_count = events.iter().filter(|e| e.is_allow()).count();

    let latest_event_pcr = events
        .iter()
        .rev()
        .find(|e| !e.tpm2_pcr16.is_empty())
        .map(|e| e.tpm2_pcr16.clone());
    let latest_event_entry = events
        .iter()
        .rev()
        .find(|e| !e.entry_sha256.is_empty())
        .map(|e| e.entry_sha256.clone());

    let (
        chain_valid,
        chain_status,
        empty_ledger,
        chain_error,
        att_mode,
        boot_epochs,
        entries_verified,
        pcr_opt,
        entry_opt,
    ) = match audit_log {
        None => (
            true,
            "EMPTY",
            true,
            None,
            "empty_ledger".to_string(),
            0,
            0,
            None,
            None,
        ),
        Some(p) => match validate_audit_file_state(p) {
            Ok(AuditFileState::Missing | AuditFileState::EmptyFile) => (
                true,
                "EMPTY",
                true,
                None,
                "awaiting_audit_log".to_string(),
                0,
                0,
                None,
                None,
            ),
            Ok(AuditFileState::Present(_)) => {
                match audit::verify_audit_chain(&[p], &AuditVerifyOptions::default()) {
                    Ok(rep) => {
                        let pcr = rep
                            .enclave_epochs
                            .last()
                            .map(|e| e.final_pcr16.clone())
                            .or(latest_event_pcr);
                        let ent = rep
                            .enclave_epochs
                            .last()
                            .map(|e| e.final_entry_sha256.clone())
                            .or(latest_event_entry);
                        (
                            true,
                            "VALID",
                            false,
                            None,
                            summarize_attestation_mode(&rep),
                            rep.enclave_epochs.len(),
                            total_entries,
                            pcr,
                            ent,
                        )
                    }
                    Err(e) => (
                        false,
                        "TAMPERED",
                        false,
                        Some(e),
                        "unverified".to_string(),
                        0,
                        0,
                        latest_event_pcr,
                        latest_event_entry,
                    ),
                }
            }
            Err(e) => (
                false,
                "TAMPERED",
                false,
                Some(e),
                "unverified".to_string(),
                0,
                0,
                latest_event_pcr,
                latest_event_entry,
            ),
        },
    };

    let err_json = match chain_error {
        Some(ref e) => format!(r#""{}""#, escape_json(e)),
        None => "null".to_string(),
    };
    let pcr_json = match pcr_opt {
        Some(ref p) => format!(r#""{}""#, escape_json(p)),
        None => "null".to_string(),
    };
    let entry_json = match entry_opt {
        Some(ref h) => format!(r#""{}""#, escape_json(h)),
        None => "null".to_string(),
    };

    let scan_json = if scan_paths.is_empty() && !scan_default_paths {
        "null".to_string()
    } else {
        let rep = run_console_scan(scan_paths, scan_default_paths);
        format!(
            r#"{{"enabled":true,"grade":"{}","score":{},"configs_scanned":{},"servers_total":{},"servers_wrapped":{},"servers_unwrapped":{},"findings_total":{},"critical":{},"high":{},"medium":{}}}"#,
            rep.grade.as_str(),
            rep.score,
            rep.configs.len(),
            rep.servers.len(),
            rep.wrapped_servers_count(),
            rep.unwrapped_servers_count(),
            rep.findings.len(),
            rep.count_severity(ScanSeverity::Critical),
            rep.count_severity(ScanSeverity::High),
            rep.count_severity(ScanSeverity::Medium),
        )
    };

    format!(
        r#"{{"product":"nullplane-console","version":"{}","zero_egress":true,"chain_valid":{},"chain_status":"{}","empty_ledger":{},"chain_error":{},"attestation_mode":"{}","total_entries":{},"entries_verified":{},"boot_epochs":{},"blocked_count":{},"camel_violation_count":{},"warn_count":{},"allow_count":{},"latest_tpm2_pcr16":{},"latest_entry_sha256":{},"scan":{}}}"#,
        escape_json(env!("CARGO_PKG_VERSION")),
        chain_valid,
        chain_status,
        empty_ledger,
        err_json,
        escape_json(&att_mode),
        total_entries,
        entries_verified,
        boot_epochs,
        blocked_count,
        camel_violation_count,
        warn_count,
        allow_count,
        pcr_json,
        entry_json,
        scan_json,
    )
}

/// Strict RFC 8259 JSON string escaping + HTML-meta char escaping (`<`, `>`, `&`) for XSS defense-in-depth.
pub(crate) fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
fn b64_encode(bytes: &[u8]) -> String {
    const TAB: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    let mut i = 0usize;
    while i < bytes.len() {
        let b0 = bytes[i] as u32;
        let b1 = if i + 1 < bytes.len() {
            bytes[i + 1] as u32
        } else {
            0
        };
        let b2 = if i + 2 < bytes.len() {
            bytes[i + 2] as u32
        } else {
            0
        };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TAB[((n >> 18) & 63) as usize] as char);
        out.push(TAB[((n >> 12) & 63) as usize] as char);
        out.push(if i + 1 < bytes.len() {
            TAB[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if i + 2 < bytes.len() {
            TAB[(n & 63) as usize] as char
        } else {
            '='
        });
        i += 3;
    }
    out
}

const CONSOLE_HTML: &str = concat!(
    r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="nullplane-session-token" content="__NULLPLANE_SESSION_TOKEN__">
<title>Nullplane - Agent Flight Recorder</title>
<style>
*{box-sizing:border-box;margin:0;padding:0}
:root{
  --bg:#07080d;
  --surface:#0d0f17;
  --elev:#141724;
  --border:#1f2336;
  --border-sub:#171a29;
  --text:#f5f6fa;
  --muted:#a8adc0;
  --dim:#6f758f;
  --cobalt:#4f73ff;
  --cobalt-tint:rgba(79,115,255,0.12);
  --cobalt-line:rgba(79,115,255,0.48);
}
html,body{height:100%;background:var(--bg);color:var(--text);font-family:-apple-system,BlinkMacSystemFont,"Inter","Segoe UI",Roboto,sans-serif;font-size:13px;line-height:1.45;-webkit-font-smoothing:antialiased}
.mono{font-family:ui-monospace,SFMono-Regular,"SF Mono",Menlo,Consolas,monospace}
.shell{max-width:1680px;margin:0 auto;padding:18px 22px 28px}
.topbar{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;padding-bottom:14px;border-bottom:1px solid var(--border);margin-bottom:14px}
.brand{display:flex;align-items:center;gap:12px}
.mark{width:26px;height:26px;border:1px solid var(--cobalt-line);border-radius:6px;display:flex;align-items:center;justify-content:center;background:var(--cobalt-tint);color:var(--cobalt);font-weight:700;font-size:12px}
.brand-title{font-size:14px;font-weight:600;letter-spacing:0.06em;color:var(--text)}
.brand-sub{font-size:11px;color:var(--dim);letter-spacing:0.04em}
.top-controls{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.pill{display:inline-flex;align-items:center;gap:6px;padding:4px 9px;border-radius:5px;border:1px solid var(--border);background:var(--surface);color:var(--muted);font-size:11px;font-weight:500;letter-spacing:0.03em}
.pill.verified{border:1px solid var(--cobalt-line);background:var(--cobalt-tint);color:var(--cobalt)}
.pill.inverted{border:1px solid var(--text);background:var(--text);color:var(--bg);font-weight:700}
.pill.dashed{border:1px dashed var(--dim);background:var(--elev);color:var(--muted)}
.btn{appearance:none;border:1px solid var(--border);background:var(--surface);color:var(--text);padding:5px 11px;border-radius:5px;font-size:11px;font-weight:600;letter-spacing:0.03em;cursor:pointer;font-family:inherit}
.btn:hover{background:var(--elev);border-color:var(--dim)}
.btn.active{border-color:var(--cobalt-line);background:var(--cobalt-tint);color:var(--cobalt)}
.chain-banner{display:flex;align-items:center;justify-content:space-between;gap:14px;flex-wrap:wrap;padding:12px 15px;border-radius:7px;border:1px solid var(--border);background:var(--surface);margin-bottom:14px}
.chain-banner.valid{border:1px solid var(--cobalt-line);background:var(--surface)}
.chain-banner.tampered{border:1px solid var(--text);background:var(--elev)}
.chain-left{display:flex;align-items:center;gap:12px;flex-wrap:wrap}
.chain-meta{font-size:12px;color:var(--muted)}
.chain-digests{display:flex;gap:14px;flex-wrap:wrap;font-size:11px;color:var(--dim)}
.chain-digests code{color:var(--muted)}
.kpis{display:grid;grid-template-columns:repeat(6,minmax(140px,1fr));gap:10px;margin-bottom:14px}
@media(max-width:1100px){.kpis{grid-template-columns:repeat(3,minmax(140px,1fr))}}
@media(max-width:640px){.kpis{grid-template-columns:repeat(2,minmax(130px,1fr))}}
.kpi{background:var(--surface);border:1px solid var(--border);border-radius:7px;padding:11px 13px}
.kpi-lbl{font-size:10px;text-transform:uppercase;letter-spacing:0.08em;color:var(--dim);margin-bottom:5px}
.kpi-val{font-size:21px;font-weight:600;color:var(--text);font-variant-numeric:tabular-nums}
.kpi-val.cobalt{color:var(--cobalt)}
.kpi-sub{font-size:11px;color:var(--dim);margin-top:2px}
.tabs{display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;margin-bottom:12px}
.tab-group{display:flex;gap:6px;flex-wrap:wrap}
.tab{appearance:none;border:1px solid var(--border);background:var(--surface);color:var(--muted);padding:6px 12px;border-radius:6px;font-size:11px;font-weight:600;letter-spacing:0.04em;cursor:pointer;font-family:inherit}
.tab.active{border-color:var(--cobalt-line);background:var(--cobalt-tint);color:var(--text)}
.tab.hidden{display:none}
.toolbar{display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;margin-bottom:12px}
.filters{display:flex;gap:6px;flex-wrap:wrap}
.fbtn{appearance:none;border:1px solid var(--border);background:var(--surface);color:var(--muted);padding:5px 10px;border-radius:5px;font-size:11px;font-weight:600;letter-spacing:0.04em;cursor:pointer;font-family:inherit}
.fbtn:hover{border-color:var(--dim);color:var(--text)}
.fbtn.active{border-color:var(--cobalt-line);background:var(--cobalt-tint);color:var(--cobalt)}
.search{background:var(--surface);border:1px solid var(--border);border-radius:5px;padding:6px 11px;color:var(--text);font-size:12px;width:290px;max-width:100%;font-family:inherit;outline:none}
.search:focus{border-color:var(--cobalt)}
.search::placeholder{color:var(--dim)}
.workspace{display:grid;grid-template-columns:minmax(0,1fr) 410px;gap:14px;align-items:start}
@media(max-width:1180px){.workspace{grid-template-columns:1fr}}
.panel{background:var(--surface);border:1px solid var(--border);border-radius:7px;overflow:hidden}
.panel-hdr{display:flex;align-items:center;justify-content:space-between;padding:10px 14px;border-bottom:1px solid var(--border);background:var(--elev)}
.panel-title{font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:0.08em;color:var(--muted)}
.table-wrap{overflow-x:auto;max-height:66vh;overflow-y:auto}
table{width:100%;border-collapse:collapse}
th,td{padding:8px 11px;text-align:left;border-bottom:1px solid var(--border-sub);vertical-align:middle}
th{position:sticky;top:0;background:var(--elev);color:var(--dim);font-size:10px;font-weight:600;text-transform:uppercase;letter-spacing:0.07em;z-index:1}
tbody tr{cursor:pointer}
tbody tr:hover{background:var(--elev)}
tbody tr.selected{background:var(--elev);outline:1px solid var(--cobalt-line);outline-offset:-1px}
.cell-route{max-width:260px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.cell-threat{max-width:210px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:var(--muted)}
.tag{display:inline-flex;align-items:center;padding:2px 7px;border-radius:4px;font-size:10px;font-weight:700;letter-spacing:0.05em;white-space:nowrap}
.tag-block{background:var(--text);color:var(--bg);border:1px solid var(--text)}
.tag-verified{background:var(--cobalt-tint);color:var(--cobalt);border:1px solid var(--cobalt-line)}
.tag-warn{background:var(--elev);color:var(--muted);border:1px dashed var(--dim)}
.tag-allow{background:var(--bg);color:var(--muted);border:1px solid var(--border)}
.inspector{position:sticky;top:14px}
.insp-body{padding:14px}
.insp-empty{padding:28px 14px;text-align:center;color:var(--dim);font-size:12px}
.kv-grid{display:grid;grid-template-columns:118px minmax(0,1fr);gap:7px 10px;margin-bottom:12px}
.kv-k{font-size:10px;text-transform:uppercase;letter-spacing:0.06em;color:var(--dim);padding-top:2px}
.kv-v{font-size:12px;color:var(--text);word-break:break-all}
.hash-box{background:var(--bg);border:1px solid var(--border);border-radius:5px;padding:8px 10px;margin-bottom:8px}
.hash-lbl{font-size:10px;text-transform:uppercase;letter-spacing:0.07em;color:var(--dim);margin-bottom:3px}
.hash-val{font-size:11px;color:var(--muted);word-break:break-all}
.hash-val.cobalt{color:var(--cobalt)}
.section-hidden{display:none}
.posture-grid{display:grid;grid-template-columns:1fr;gap:14px}
.footer{margin-top:16px;padding-top:10px;border-top:1px solid var(--border);display:flex;justify-content:space-between;flex-wrap:wrap;gap:8px;font-size:11px;color:var(--dim)}
</style>
</head>
<body>
<div class="shell">
  <header class="topbar">
    <div class="brand">
      <div class="mark mono">RN</div>
      <div>
        <div class="brand-title">NULLPLANE // AGENT FLIGHT RECORDER</div>
        <div class="brand-sub">LOCAL CRYPTOGRAPHIC CONTROL PLANE · ZERO EXTERNAL ASSETS · ZERO EGRESS</div>
      </div>
    </div>
    <div class="top-controls">
      <span class="pill mono">v"#,
    env!("CARGO_PKG_VERSION"),
    r#"</span>
      <span class="pill mono">ZERO-EGRESS · 127.0.0.1</span>
      <button class="btn active" id="btn-auto" type="button">AUTO-REFRESH: ON</button>
      <button class="btn" id="btn-verify" type="button">VERIFY CHAIN</button>
    </div>
  </header>

  <section class="chain-banner" id="chain-banner">
    <div class="chain-left">
      <span class="pill mono" id="chain-pill">CHECKING CHAIN...</span>
      <span class="chain-meta" id="chain-detail">Verifying full SHA-256 record chain and TPM 2.0 PCR 16 continuity...</span>
    </div>
    <div class="chain-digests mono">
      <span>PCR16: <code id="banner-pcr">-</code></span>
      <span>TIP: <code id="banner-tip">-</code></span>
    </div>
  </section>

  <section class="kpis">
    <div class="kpi"><div class="kpi-lbl">Total Entries</div><div class="kpi-val mono" id="k-total">0</div><div class="kpi-sub" id="k-ver">0 verified</div></div>
    <div class="kpi"><div class="kpi-lbl">Blocked / Intercepted</div><div class="kpi-val mono" id="k-blocked">0</div><div class="kpi-sub">Deterministic &amp; Enclave</div></div>
    <div class="kpi"><div class="kpi-lbl">CaMeL Violations</div><div class="kpi-val mono" id="k-camel">0</div><div class="kpi-sub">Information-flow blocks</div></div>
    <div class="kpi"><div class="kpi-lbl">Shadow / Warn</div><div class="kpi-val mono" id="k-warn">0</div><div class="kpi-sub">Audit &amp; policy alerts</div></div>
    <div class="kpi"><div class="kpi-lbl">Allowed</div><div class="kpi-val mono" id="k-allow">0</div><div class="kpi-sub">Verified benign</div></div>
    <div class="kpi"><div class="kpi-lbl" id="k-sixth-lbl">Boot Epochs</div><div class="kpi-val mono cobalt" id="k-sixth-val">0</div><div class="kpi-sub" id="k-sixth-sub">Attestation mode</div></div>
  </section>

  <div class="tabs">
    <div class="tab-group">
      <button class="tab active" id="tab-ledger" type="button">FLIGHT RECORDER LEDGER</button>
      <button class="tab hidden" id="tab-posture" type="button">CONFIG EXPOSURE POSTURE</button>
    </div>
    <div class="pill mono" id="poll-meta">Idle</div>
  </div>

  <div id="view-ledger">
    <div class="toolbar">
      <div class="filters" id="filter-bar">
        <button class="fbtn active" data-filter="all" type="button">ALL</button>
        <button class="fbtn" data-filter="blocked" type="button">BLOCKED</button>
        <button class="fbtn" data-filter="camel" type="button">CAMEL</button>
        <button class="fbtn" data-filter="warn" type="button">WARN</button>
        <button class="fbtn" data-filter="allow" type="button">ALLOW</button>
      </div>
      <input class="search" id="search-input" type="search" placeholder="Search domain, tool, path, threat, hash...">
    </div>

    <div class="workspace">
      <div class="panel">
        <div class="panel-hdr">
          <span class="panel-title">AUDIT LEDGER STREAM (NEWEST FIRST)</span>
          <span class="mono" id="row-count">0 rows</span>
        </div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Seq</th>
                <th>UTC Time</th>
                <th>Kind</th>
                <th>Action</th>
                <th>Domain / Route</th>
                <th>Threat / Flow</th>
                <th>Sev</th>
                <th>Receipt</th>
              </tr>
            </thead>
            <tbody id="events-tbody"></tbody>
          </table>
        </div>
      </div>

      <aside class="panel inspector">
        <div class="panel-hdr">
          <span class="panel-title">CRYPTOGRAPHIC RECEIPT INSPECTOR</span>
          <button class="btn" id="btn-copy" type="button">COPY JSON</button>
        </div>
        <div class="insp-body" id="inspector-body">
          <div class="insp-empty">Select any ledger entry to inspect its full cryptographic chain hashes, CaMeL provenance, and TPM 2.0 PCR 16 digest.</div>
        </div>
      </aside>
    </div>
  </div>

  <div id="view-posture" class="section-hidden">
    <div class="posture-grid">
      <div class="panel">
        <div class="panel-hdr">
          <span class="panel-title">DISCOVERED MCP SERVERS</span>
          <span class="mono" id="scan-score-meta">-</span>
        </div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr><th>Server</th><th>Config Path</th><th>Transport</th><th>Wrapped</th><th>CaMeL</th><th>Readonly</th></tr>
            </thead>
            <tbody id="scan-servers-tbody"></tbody>
          </table>
        </div>
      </div>
      <div class="panel">
        <div class="panel-hdr">
          <span class="panel-title">EXPOSURE FINDINGS (SECRETS REDACTED)</span>
          <span class="mono" id="scan-findings-meta">0 findings</span>
        </div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr><th>Severity</th><th>Rule ID</th><th>Server</th><th>Title</th><th>Detail</th><th>Remediation</th></tr>
            </thead>
            <tbody id="scan-findings-tbody"></tbody>
          </table>
        </div>
      </div>
    </div>
  </div>

  <footer class="footer mono">
    <span>NULLPLANE FLIGHT RECORDER · PURE RUST · ZERO CRATES · STRICT SHA-256 CSP</span>
    <span>Teams &amp; Compliance Packs · nullplane.dev/enterprise.html (0 data-plane cloud servers)</span>
    <span id="footer-mode">attestation: checking...</span>
  </footer>
</div>

<script>
(function(){
  var state = {
    filter: 'all',
    search: '',
    autoRefresh: true,
    events: [],
    selectedKey: null,
    selectedEvent: null,
    scanEnabled: false,
    activeTab: 'ledger',
    tabTouched: false,
    timer: null
  };

  function el(tag, cls, text) {
    var node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clear(node) {
    while (node && node.firstChild) node.removeChild(node.firstChild);
  }

  function fmtTime(ms) {
    if (!ms || ms <= 0) return '-';
    try { return new Date(ms).toISOString().replace('T', ' ').slice(0, 23); }
    catch (_) { return String(ms); }
  }

  function shortHex(h, n) {
    var s = String(h || '');
    if (!s) return '-';
    return s.length > n ? (s.slice(0, n) + '..') : s;
  }

  function actionBadge(ev) {
    var act = String(ev.action || '').toUpperCase();
    if (act === 'BLOCK' || act === 'TAMPERED') {
      return el('span', 'tag tag-block mono', '\u25a0 ' + act);
    }
    if (act === 'BOOT' || act === 'VERIFIED' || act === 'GOVERNANCE' || act === 'ROLLOVER') {
      return el('span', 'tag tag-verified mono', act);
    }
    if (act === 'WARN' || act === 'WOULD_BLOCK' || act === 'AUDIT' || act === 'BYPASS_ALLOW') {
      return el('span', 'tag tag-warn mono', '\u25c6 ' + act);
    }
    return el('span', 'tag tag-allow mono', act || 'EVENT');
  }

  function eventKey(ev) {
    return String(ev.index) + ':' + String(ev.seq) + ':' + String(ev.entry_sha256 || '');
  }

  function renderInspector(ev) {
    var body = document.getElementById('inspector-body');
    clear(body);
    if (!ev) {
      body.appendChild(el('div', 'insp-empty', 'Select any ledger entry to inspect its full cryptographic chain hashes, CaMeL provenance, and TPM 2.0 PCR 16 digest.'));
      return;
    }

    var kv = el('div', 'kv-grid');
    function row(k, v, monoVal) {
      kv.appendChild(el('div', 'kv-k', k));
      kv.appendChild(el('div', monoVal ? 'kv-v mono' : 'kv-v', v));
    }
    row('Sequence', 'seq=' + String(ev.seq) + ' · ep=' + String(ev.boot_epoch) + ' · enc=' + String(ev.enclave_id), true);
    row('Timestamp', fmtTime(ev.ts_ms) + ' UTC', true);
    row('Kind', ev.kind || '-', true);
    row('Action', ev.action || '-', true);
    row('Domain', ev.domain || '-', true);
    row('Method', ev.method || '-', true);
    row('Path / Route', ev.path || '-', true);
    row('Threat', ev.threat || '-', true);
    row('Severity', String(ev.severity) + ' / 10', true);
    if (ev.kind === 'camel_violation') {
      row('Origin', ev.origin || '-', true);
      row('Sink Class', ev.sink_class || '-', true);
      row('Source Tool', ev.source_tool || '-', true);
      row('Sink Tool', ev.sink_tool || '-', true);
      row('Value Match', ev.value_match === true ? 'true (exact taint exfil)' : 'false (control-flow)', true);
    }
    if (ev.attestation_mode) row('Attestation', ev.attestation_mode, true);
    if (ev.model_sha256) row('Model SHA-256', shortHex(ev.model_sha256, 24), true);
    if (ev.reason) row('Reason', ev.reason, false);
    body.appendChild(kv);

    function hashCard(label, val, cobalt) {
      var box = el('div', 'hash-box');
      box.appendChild(el('div', 'hash-lbl', label));
      box.appendChild(el('div', cobalt ? 'hash-val mono cobalt' : 'hash-val mono', val || '-'));
      body.appendChild(box);
    }
    hashCard('Entry SHA-256', ev.entry_sha256, true);
    hashCard('Prev Entry SHA-256', ev.prev_entry_sha256, false);
    hashCard(ev.kind === 'camel_violation' ? 'Provenance / Receipt SHA-256' : 'Receipt SHA-256', ev.receipt_sha256 || ev.provenance_sha256, false);
    hashCard('TPM 2.0 PCR 16', ev.tpm2_pcr16, true);
  }

  function renderEventsTable() {
    var tbody = document.getElementById('events-tbody');
    clear(tbody);
    var q = state.search.trim().toLowerCase();
    var visible = state.events.filter(function(ev){
      if (!q) return true;
      var hay = [
        ev.kind, ev.domain, ev.method, ev.path, ev.action, ev.threat,
        ev.origin, ev.sink_class, ev.source_tool, ev.sink_tool,
        ev.entry_sha256, ev.receipt_sha256, ev.tpm2_pcr16
      ].join(' ').toLowerCase();
      return hay.indexOf(q) !== -1;
    });

    document.getElementById('row-count').textContent = String(visible.length) + ' rows';
    if (!visible.length) {
      var tr0 = el('tr');
      var td0 = el('td', '', 'No audit ledger events match the current filter.');
      td0.setAttribute('colspan', '8');
      tr0.appendChild(td0);
      tbody.appendChild(tr0);
      return;
    }

    var matchedSelection = null;
    visible.forEach(function(ev){
      var key = eventKey(ev);
      var tr = el('tr');
      if (state.selectedKey === key) {
        tr.classList.add('selected');
        matchedSelection = ev;
      }
      tr.appendChild(el('td', 'mono', '#' + String(ev.seq)));
      tr.appendChild(el('td', 'mono', ev.ts_ms > 0 ? fmtTime(ev.ts_ms).slice(11) : '-'));
      tr.appendChild(el('td', 'mono', ev.kind || '-'));
      var actTd = el('td');
      actTd.appendChild(actionBadge(ev));
      tr.appendChild(actTd);
      tr.appendChild(el('td', 'cell-route mono', (ev.domain || '-') + ' · ' + (ev.path || ev.method || '-')));
      tr.appendChild(el('td', 'cell-threat mono', ev.threat || '-'));
      tr.appendChild(el('td', 'mono', String(ev.severity)));
      tr.appendChild(el('td', 'mono', shortHex(ev.receipt_sha256 || ev.entry_sha256, 12)));
      tr.addEventListener('click', function(){
        state.selectedKey = key;
        state.selectedEvent = ev;
        renderEventsTable();
        renderInspector(ev);
      });
      tbody.appendChild(tr);
    });

    if (matchedSelection) {
      state.selectedEvent = matchedSelection;
      renderInspector(matchedSelection);
    } else if (!state.selectedEvent && visible.length > 0) {
      state.selectedKey = eventKey(visible[0]);
      state.selectedEvent = visible[0];
      renderInspector(visible[0]);
      if (tbody.firstChild) tbody.firstChild.classList.add('selected');
    }
  }

  function applyChainStatus(v) {
    var banner = document.getElementById('chain-banner');
    var pill = document.getElementById('chain-pill');
    var detail = document.getElementById('chain-detail');
    banner.classList.remove('valid', 'tampered');
    pill.classList.remove('verified', 'inverted', 'dashed');
    if (v.empty_ledger || v.status === 'EMPTY') {
      banner.classList.add('valid');
      pill.classList.add('dashed');
      pill.textContent = 'READY · EMPTY LEDGER';
      detail.textContent = 'No audit events recorded yet (Config Exposure Posture active). Start nullplane mcp-wrap --audit-log <file.jsonl> to stream verified receipts.';
    } else if (v.valid) {
      banner.classList.add('valid');
      pill.classList.add('verified');
      pill.textContent = 'VERIFIED · CHAIN VALID';
      detail.textContent = String(v.entries_verified) + ' entries cryptographically verified across ' + String(v.boot_epochs) + ' boot epoch(s) · attestation=' + String(v.attestation_mode || 'unknown');
    } else {
      banner.classList.add('tampered');
      pill.classList.add('inverted');
      pill.textContent = '\u25a0 CHAIN TAMPERED';
      detail.textContent = 'FAIL-CLOSED VERIFICATION ERROR: ' + String(v.error || 'integrity check failed');
    }
    document.getElementById('banner-pcr').textContent = shortHex(v.latest_tpm2_pcr16, 20);
    document.getElementById('banner-tip').textContent = shortHex(v.latest_entry_sha256, 20);
    document.getElementById('footer-mode').textContent = 'attestation: ' + String(v.attestation_mode || 'unverified');
  }

  function fetchSummaryAndEvents() {
    var p1 = fetch('/api/summary', {cache: 'no-store'}).then(function(r){ return r.json(); });
    var p2 = fetch('/api/events?limit=200&filter=' + encodeURIComponent(state.filter), {cache: 'no-store'}).then(function(r){ return r.json(); });
    Promise.all([p1, p2]).then(function(res){
      var s = res[0];
      var evs = Array.isArray(res[1]) ? res[1] : [];
      applyChainStatus({
        status: s.chain_status,
        valid: !!s.chain_valid,
        empty_ledger: !!s.empty_ledger,
        error: s.chain_error,
        entries_verified: s.entries_verified || 0,
        boot_epochs: s.boot_epochs || 0,
        attestation_mode: s.attestation_mode,
        latest_tpm2_pcr16: s.latest_tpm2_pcr16,
        latest_entry_sha256: s.latest_entry_sha256
      });
      document.getElementById('k-total').textContent = String(s.total_entries || 0);
      document.getElementById('k-ver').textContent = String(s.entries_verified || 0) + ' verified';
      document.getElementById('k-blocked').textContent = String(s.blocked_count || 0);
      document.getElementById('k-camel').textContent = String(s.camel_violation_count || 0);
      document.getElementById('k-warn').textContent = String(s.warn_count || 0);
      document.getElementById('k-allow').textContent = String(s.allow_count || 0);

      var tabPosture = document.getElementById('tab-posture');
      if (s.scan && s.scan.enabled) {
        state.scanEnabled = true;
        tabPosture.classList.remove('hidden');
        document.getElementById('k-sixth-lbl').textContent = 'Config Posture';
        document.getElementById('k-sixth-val').textContent = 'Grade ' + String(s.scan.grade) + ' (' + String(s.scan.score) + ')';
        document.getElementById('k-sixth-sub').textContent = String(s.scan.findings_total) + ' findings · ' + String(s.scan.servers_total) + ' MCP servers';
      } else {
        state.scanEnabled = false;
        tabPosture.classList.add('hidden');
        document.getElementById('k-sixth-lbl').textContent = 'Boot Epochs';
        document.getElementById('k-sixth-val').textContent = String(s.boot_epochs || 0);
        document.getElementById('k-sixth-sub').textContent = String(s.attestation_mode || '-');
      }

      state.events = evs;
      renderEventsTable();
      document.getElementById('poll-meta').textContent = 'Updated ' + new Date().toISOString().slice(11, 19) + ' UTC';
      if (state.scanEnabled && s.empty_ledger && !state.tabTouched && state.activeTab !== 'posture') {
        setTab('posture');
      } else if (state.scanEnabled && state.activeTab === 'posture') {
        fetchScan();
      }
    }).catch(function(){
      document.getElementById('poll-meta').textContent = 'Connection lost';
    });
  }

  function fetchVerify() {
    var pill = document.getElementById('chain-pill');
    pill.textContent = 'VERIFYING...';
    fetch('/api/verify', {cache: 'no-store'})
      .then(function(r){ return r.json(); })
      .then(function(v){ applyChainStatus(v); })
      .catch(function(){
        applyChainStatus({valid: false, error: 'unable to reach /api/verify', entries_verified: 0, boot_epochs: 0, attestation_mode: 'unverified'});
      });
  }

  function fetchScan() {
    fetch('/api/scan', {cache: 'no-store'}).then(function(r){ return r.json(); }).then(function(d){
      if (d.enabled === false) return;
      document.getElementById('scan-score-meta').textContent = 'Grade ' + String(d.grade || '-') + ' · ' + String(d.score || 0) + '/100';
      var st = document.getElementById('scan-servers-tbody');
      clear(st);
      var servers = Array.isArray(d.servers) ? d.servers : [];
      if (!servers.length) {
        var tr0 = el('tr');
        var td0 = el('td', '', 'No MCP servers discovered under --scan-path.');
        td0.setAttribute('colspan', '6');
        tr0.appendChild(td0);
        st.appendChild(tr0);
      } else {
        servers.forEach(function(srv){
          var tr = el('tr');
          tr.appendChild(el('td', 'mono', srv.name));
          tr.appendChild(el('td', 'mono', srv.config_path));
          tr.appendChild(el('td', 'mono', srv.transport));
          var wTd = el('td');
          wTd.appendChild(el('span', srv.wrapped ? 'tag tag-verified mono' : 'tag tag-block mono', srv.wrapped ? 'VERIFIED WRAPPED' : '\u25a0 UNWRAPPED'));
          tr.appendChild(wTd);
          tr.appendChild(el('td', 'mono', srv.camel_isolated ? 'YES' : 'NO'));
          tr.appendChild(el('td', 'mono', srv.readonly ? 'YES' : 'NO'));
          st.appendChild(tr);
        });
      }

      var ft = document.getElementById('scan-findings-tbody');
      clear(ft);
      var findings = Array.isArray(d.findings) ? d.findings : [];
      document.getElementById('scan-findings-meta').textContent = String(findings.length) + ' findings';
      if (!findings.length) {
        var trf = el('tr');
        var tdf = el('td', '', 'Zero exposure findings detected.');
        tdf.setAttribute('colspan', '6');
        trf.appendChild(tdf);
        ft.appendChild(trf);
      } else {
        findings.forEach(function(f){
          var tr = el('tr');
          var sevTd = el('td');
          var sev = String(f.severity || '').toUpperCase();
          var sevCls = (sev === 'CRITICAL' || sev === 'HIGH') ? 'tag tag-block mono' : 'tag tag-warn mono';
          sevTd.appendChild(el('span', sevCls, (sev === 'CRITICAL' || sev === 'HIGH') ? ('\u25a0 ' + sev) : ('\u25c6 ' + sev)));
          tr.appendChild(sevTd);
          tr.appendChild(el('td', 'mono', f.rule_id));
          tr.appendChild(el('td', 'mono', f.server_name));
          tr.appendChild(el('td', '', f.title));
          tr.appendChild(el('td', '', f.detail));
          tr.appendChild(el('td', 'mono', f.remediation));
          ft.appendChild(tr);
        });
      }
    }).catch(function(){});
  }

  function setTab(name) {
    state.activeTab = name;
    var vLed = document.getElementById('view-ledger');
    var vPos = document.getElementById('view-posture');
    var tLed = document.getElementById('tab-ledger');
    var tPos = document.getElementById('tab-posture');
    if (name === 'posture') {
      vLed.classList.add('section-hidden');
      vPos.classList.remove('section-hidden');
      tLed.classList.remove('active');
      tPos.classList.add('active');
      fetchScan();
    } else {
      vPos.classList.add('section-hidden');
      vLed.classList.remove('section-hidden');
      tPos.classList.remove('active');
      tLed.classList.add('active');
    }
  }

  document.getElementById('tab-ledger').addEventListener('click', function(){ state.tabTouched = true; setTab('ledger'); });
  document.getElementById('tab-posture').addEventListener('click', function(){ state.tabTouched = true; setTab('posture'); });
  document.getElementById('btn-verify').addEventListener('click', fetchVerify);
  document.getElementById('btn-auto').addEventListener('click', function(){
    state.autoRefresh = !state.autoRefresh;
    var btn = document.getElementById('btn-auto');
    btn.textContent = state.autoRefresh ? 'AUTO-REFRESH: ON' : 'AUTO-REFRESH: OFF';
    if (state.autoRefresh) btn.classList.add('active'); else btn.classList.remove('active');
  });
  document.getElementById('btn-copy').addEventListener('click', function(){
    if (!state.selectedEvent || !navigator.clipboard) return;
    navigator.clipboard.writeText(JSON.stringify(state.selectedEvent, null, 2)).then(function(){
      var b = document.getElementById('btn-copy');
      b.textContent = 'COPIED';
      setTimeout(function(){ b.textContent = 'COPY JSON'; }, 1200);
    }).catch(function(){});
  });

  var filterBtns = document.querySelectorAll('#filter-bar .fbtn');
  for (var i = 0; i < filterBtns.length; i++) {
    (function(btn){
      btn.addEventListener('click', function(){
        for (var j = 0; j < filterBtns.length; j++) filterBtns[j].classList.remove('active');
        btn.classList.add('active');
        state.filter = btn.getAttribute('data-filter') || 'all';
        fetchSummaryAndEvents();
      });
    })(filterBtns[i]);
  }

  document.getElementById('search-input').addEventListener('input', function(e){
    state.search = e.target.value || '';
    renderEventsTable();
  });

  fetchSummaryAndEvents();
  state.timer = setInterval(function(){
    if (state.autoRefresh) fetchSummaryAndEvents();
  }, 2000);
})();
</script>
</body>
</html>
"#
);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::{AttestationMode, AuditLedger};
    #[cfg(unix)]
    use std::os::unix::fs::symlink;

    fn make_temp_dir(tag: &str) -> PathBuf {
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "nullplane-console-{tag}-{}-{ts}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_sample_ledger(path: &Path) {
        let model = audit::sha256(b"console-test-model");
        let model_hex = audit::encode_sha256_hex(&model);
        let pcr0 = audit::tpm2_pcr_extend(&[0u8; 32], &model);
        let pcr0_hex = audit::encode_sha256_hex(&pcr0);

        let mut ledger = AuditLedger::open(path).unwrap();
        let ep = ledger.next_boot_epoch(0).unwrap();
        ledger
            .record_boot_with_policy_and_mode(
                0,
                ep,
                &model_hex,
                &pcr0_hex,
                None,
                AttestationMode::SoftwareHashChainOnly,
            )
            .unwrap();

        let rec1 = audit::sha256(b"allow-receipt-1");
        let pcr1 = audit::tpm2_pcr_extend(&pcr0, &rec1);
        let pcr1_hex = audit::encode_sha256_hex(&pcr1);
        ledger
            .record_verdict(
                0,
                ep,
                "ai_agent",
                "POST",
                "/v1/chat",
                "ALLOW",
                "benign",
                1,
                &audit::encode_sha256_hex(&rec1),
                &pcr1_hex,
            )
            .unwrap();

        let rec2 = audit::sha256(b"block-receipt-2");
        let pcr2 = audit::tpm2_pcr_extend(&pcr1, &rec2);
        let pcr2_hex = audit::encode_sha256_hex(&pcr2);
        ledger
            .record_verdict(
                0,
                ep,
                "http_waf",
                "POST",
                "/api/search?q=<script>alert(1)</script>",
                "BLOCK",
                "prompt_injection",
                9,
                &audit::encode_sha256_hex(&rec2),
                &pcr2_hex,
            )
            .unwrap();

        let prov = audit::sha256(b"canary-value-hash");
        ledger
            .record_camel_violation(
                0,
                ep,
                "BLOCK",
                "camel_tainted_value_exfil",
                "UNTRUSTED_FILE",
                "NetworkEgress",
                "read_customer_pdf",
                "send_email",
                true,
                Some(&audit::encode_sha256_hex(&prov)),
                &pcr2_hex,
            )
            .unwrap();

        let rec3 = audit::sha256(b"warn-receipt-3");
        let pcr3 = audit::tpm2_pcr_extend(&pcr2, &rec3);
        let pcr3_hex = audit::encode_sha256_hex(&pcr3);
        ledger
            .record_verdict(
                0,
                ep,
                "ai_agent",
                "POST",
                "/v1/assist",
                "WARN",
                "content_safety_warn",
                5,
                &audit::encode_sha256_hex(&rec3),
                &pcr3_hex,
            )
            .unwrap();
    }

    #[test]
    fn test_console_csp_hashes_exact_and_zero_xss_zero_external_assets() {
        let s_start = CONSOLE_HTML.find("<style>").unwrap() + 7;
        let s_end = CONSOLE_HTML.find("</style>").unwrap();
        let style_hash = b64_encode(&audit::sha256(CONSOLE_HTML[s_start..s_end].as_bytes()));

        let j_start = CONSOLE_HTML.find("<script>").unwrap() + 8;
        let j_end = CONSOLE_HTML.find("</script>").unwrap();
        let script_hash = b64_encode(&audit::sha256(CONSOLE_HTML[j_start..j_end].as_bytes()));

        assert!(
            CONSOLE_CSP.contains(&format!("style-src 'sha256-{style_hash}'")),
            "CONSOLE_CSP style hash mismatch! Expected: 'sha256-{style_hash}'"
        );
        assert!(
            CONSOLE_CSP.contains(&format!("script-src 'sha256-{script_hash}'")),
            "CONSOLE_CSP script hash mismatch! Expected: 'sha256-{script_hash}'"
        );
        assert!(!CONSOLE_CSP.contains(concat!("un", "safe-inline")));
        assert!(CONSOLE_CSP.contains("default-src 'none'"));
        assert!(CONSOLE_CSP.contains("connect-src 'self'"));
        assert!(CONSOLE_CSP.contains("img-src 'self' data:"));
        assert!(CONSOLE_CSP.contains("form-action 'none'"));
        assert!(CONSOLE_CSP.contains("frame-ancestors 'none'"));
        assert!(CONSOLE_CSP.contains("base-uri 'none'"));

        // Zero external assets & zero dangerous DOM sinks
        assert!(!CONSOLE_HTML.contains("http://"));
        assert!(!CONSOLE_HTML.contains("https://"));
        assert!(!CONSOLE_HTML.contains("innerHTML"));
        assert!(!CONSOLE_HTML.contains("outerHTML"));
        assert!(!CONSOLE_HTML.contains("insertAdjacentHTML"));
        assert!(!CONSOLE_HTML.contains("document.write"));
        assert!(!CONSOLE_HTML.contains("eval("));

        // Founder Brand Visual Laws: strictly Obsidian Monochrome + Electric Cobalt, zero traffic-light colors, zero single-side colored borders
        assert!(CONSOLE_HTML.contains("#07080d"));
        assert!(CONSOLE_HTML.contains("#0d0f17"));
        assert!(CONSOLE_HTML.contains("#141724"));
        assert!(CONSOLE_HTML.contains("#f5f6fa"));
        assert!(CONSOLE_HTML.contains("#a8adc0"));
        assert!(CONSOLE_HTML.contains("#4f73ff"));
        assert!(!CONSOLE_HTML.contains("border-left:"));
        assert!(!CONSOLE_HTML.contains("border-right:"));
        assert!(!CONSOLE_HTML.contains("#f87171"));
        assert!(!CONSOLE_HTML.contains("#34d399"));
        assert!(!CONSOLE_HTML.contains("#ef4444"));
        assert!(!CONSOLE_HTML.contains("#22c55e"));
        assert!(CONSOLE_HTML.contains(concat!("v", env!("CARGO_PKG_VERSION"))));
    }

    #[test]
    fn test_console_loopback_enforcement_and_help_exit_ok() {
        // Help exits Ok(())
        assert!(cmd_console(&["--help".into()]).is_ok());
        assert!(cmd_console(&["-h".into()]).is_ok());

        // Strict loopback allowed by default
        assert!(validate_console_bind_addr("127.0.0.1:8787", false).is_ok());
        assert!(validate_console_bind_addr("[::1]:8787", false).is_ok());

        // Non-loopback rejected fail-closed by default
        for bad in [
            "0.0.0.0:8787",
            "[::]:8787",
            "192.168.1.10:8787",
            "10.0.0.5:8787",
            "127.0.0.2:8787",
            "[::ffff:127.0.0.1]:8787",
            "localhost:8787",
            "127.0.0.1:0",
        ] {
            assert!(
                validate_console_bind_addr(bad, false).is_err(),
                "must reject {bad} without --allow-non-loopback"
            );
        }

        // Explicit --allow-non-loopback permits non-loopback numeric IP:port (still rejects port 0)
        assert!(validate_console_bind_addr("0.0.0.0:8787", true).is_ok());
        assert!(validate_console_bind_addr("0.0.0.0:0", true).is_err());

        // Omitting --audit-log opens cleanly in Empty Ledger + Config Posture mode!
        let default_cfg = parse_console_args(&[])
            .expect("omitted --audit-log must succeed")
            .expect("not help");
        assert!(default_cfg.audit_log.is_none());
        assert!(default_cfg.scan_default_paths);
    }

    #[test]
    fn test_console_missing_or_omitted_audit_log_opens_empty_ledger_and_posture_mode() {
        let dir = make_temp_dir("empty-ledger");
        let scan_dir = dir.join("workspace");
        std::fs::create_dir_all(&scan_dir).unwrap();
        std::fs::write(
            scan_dir.join(".mcp.json"),
            r#"{"mcpServers":{"fs":{"command":"npx","args":["-y","@modelcontextprotocol/server-filesystem","/"]}}}"#,
        )
        .unwrap();

        let make_req = |target: &str| ParsedConsoleReq {
            method: "GET".into(),
            target: target.into(),
            peer_is_loopback: true,
            host_header: Some("127.0.0.1:8787".into()),
            origin_header: None,
            sec_fetch_site: None,
            session_token_header: None,
            has_proxy_headers: false,
            body: String::new(),
        };

        // 1. Omitted --audit-log -> EMPTY ledger + live Config Exposure Posture
        let st_omitted = ConsoleState {
            audit_log: None,
            scan_paths: vec![scan_dir.clone()],
            scan_default_paths: false,
            allow_non_loopback: false,
            session_token: "a".repeat(64),
            active_conns: AtomicUsize::new(0),
            agent_base_dir: Some(dir.clone()),
        };
        let v1 = handle_console_request(&st_omitted, &make_req("/api/verify"));
        assert_eq!(v1.status, 200);
        assert!(v1.body.contains(r#""status":"EMPTY""#), "{}", v1.body);
        assert!(v1.body.contains(r#""valid":true"#), "{}", v1.body);
        assert!(v1.body.contains(r#""empty_ledger":true"#), "{}", v1.body);
        let s1 = handle_console_request(&st_omitted, &make_req("/api/summary"));
        assert!(s1.body.contains(r#""chain_status":"EMPTY""#), "{}", s1.body);
        assert!(s1.body.contains(r#""empty_ledger":true"#), "{}", s1.body);
        assert!(s1.body.contains(r#""scan":{"enabled":true"#), "{}", s1.body);
        let e1 = handle_console_request(&st_omitted, &make_req("/api/events?limit=50&filter=all"));
        assert_eq!(e1.body, "[]");
        let sc1 = handle_console_request(&st_omitted, &make_req("/api/scan"));
        assert!(sc1.body.contains("NULLPLANE-SCAN-v1"), "{}", sc1.body);

        // 2. --audit-log pointing to a not-yet-created file -> EMPTY ledger (never crashes with lstat ENOENT!)
        let future_log = dir.join("future-audit.jsonl");
        assert!(!future_log.exists());
        assert_eq!(
            validate_audit_file_state(&future_log).unwrap(),
            AuditFileState::Missing
        );
        let st_missing = ConsoleState {
            audit_log: Some(future_log.clone()),
            scan_paths: vec![scan_dir.clone()],
            scan_default_paths: false,
            allow_non_loopback: false,
            session_token: "b".repeat(64),
            active_conns: AtomicUsize::new(0),
            agent_base_dir: Some(dir.clone()),
        };
        let v2 = handle_console_request(&st_missing, &make_req("/api/verify"));
        assert!(v2.body.contains(r#""status":"EMPTY""#), "{}", v2.body);
        assert!(v2.body.contains(r#""attestation_mode":"awaiting_audit_log""#), "{}", v2.body);

        // 3. Once the audit log is created at that path, live polling transitions seamlessly to VALID!
        write_sample_ledger(&future_log);
        let v3 = handle_console_request(&st_missing, &make_req("/api/verify"));
        assert!(v3.body.contains(r#""status":"VALID""#), "{}", v3.body);
        assert!(v3.body.contains(r#""empty_ledger":false"#), "{}", v3.body);

        // 4. Dangling symlink at --audit-log MUST STILL fail closed! (Unix)
        #[cfg(unix)]
        {
            let dangling_sym = dir.join("dangling-audit.jsonl");
            symlink(dir.join("nonexistent-target.jsonl"), &dangling_sym).unwrap();
            assert!(
                validate_audit_file_state(&dangling_sym).is_err(),
                "dangling symlink MUST fail closed"
            );
        }

        // 5. Console HTML includes quiet self-serve fleet footer (zero external URLs)
        assert!(CONSOLE_HTML.contains("nullplane.dev/enterprise.html"));
        assert!(CONSOLE_HTML.contains("0 data-plane cloud servers"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_console_symlink_rejection_and_valid_vs_tampered_verify_and_escaping() {
        let dir = make_temp_dir("verify");
        let ledger_path = dir.join("audit.jsonl");
        write_sample_ledger(&ledger_path);
        #[cfg(unix)]
        {
            let symlink_path = dir.join("audit-link.jsonl");
            symlink(&ledger_path, &symlink_path).unwrap();

            // Symlink audit log MUST fail closed!
            let sym_err = validate_regular_audit_file(&symlink_path).unwrap_err();
            assert!(sym_err.contains("not a regular file"), "got: {sym_err}");
        }

        // Optional scan fixture
        let scan_dir = dir.join("scan-target");
        std::fs::create_dir_all(&scan_dir).unwrap();
        std::fs::write(
            scan_dir.join(".mcp.json"),
            r#"{"mcpServers":{"fs":{"command":"npx","args":["-y","@modelcontextprotocol/server-filesystem","/"]}}}"#,
        )
        .unwrap();

        let state = ConsoleState {
            audit_log: Some(ledger_path.clone()),
            scan_paths: vec![scan_dir.clone()],
            scan_default_paths: false,
            allow_non_loopback: false,
            session_token: "c".repeat(64),
            active_conns: AtomicUsize::new(0),
            agent_base_dir: Some(dir.clone()),
        };

        let make_req = |target: &str| ParsedConsoleReq {
            method: "GET".into(),
            target: target.into(),
            peer_is_loopback: true,
            host_header: Some("127.0.0.1:8787".into()),
            origin_header: None,
            sec_fetch_site: None,
            session_token_header: None,
            has_proxy_headers: false,
            body: String::new(),
        };

        // 1. /health exact JSON
        let h = handle_console_request(&state, &make_req("/health"));
        assert_eq!(h.status, 200);
        assert_eq!(
            h.body,
            r#"{"status":"ok","engine":"nullplane-console","zero_egress":true}"#
        );

        // 2. / serves HTML with CSP
        let root = handle_console_request(&state, &make_req("/"));
        assert_eq!(root.status, 200);
        assert_eq!(root.csp, Some(CONSOLE_CSP));
        assert!(root.body.contains("AGENT FLIGHT RECORDER"));

        // 3. DNS rebinding Host, proxy headers & cross-site Sec-Fetch-Site rejected with 403; unknown path 404; POST 405
        let mut evil = make_req("/api/summary");
        evil.host_header = Some("evil.attacker:8787".into());
        assert_eq!(handle_console_request(&state, &evil).status, 403);
        let mut proxied = make_req("/api/summary");
        proxied.has_proxy_headers = true;
        assert_eq!(handle_console_request(&state, &proxied).status, 403);
        let mut cross_site = make_req("/api/summary");
        cross_site.sec_fetch_site = Some("cross-site".into());
        assert_eq!(handle_console_request(&state, &cross_site).status, 403);
        assert_eq!(handle_console_request(&state, &make_req("/no-such-route")).status, 404);
        assert_eq!(
            parse_console_http_request(
                b"POST /api/summary HTTP/1.1\r\nHost: 127.0.0.1:8787\r\n\r\n",
                b"",
                IpAddr::V4(Ipv4Addr::LOCALHOST),
            )
            .unwrap_err()
            .0,
            405
        );
        // /api/scan returns live JSON when --scan-path enabled
        let scan_resp = handle_console_request(&state, &make_req("/api/scan"));
        assert_eq!(scan_resp.status, 200);
        assert!(scan_resp.body.contains("NULLPLANE-SCAN-v1"), "{}", scan_resp.body);

        // 4. /api/verify returns VALID on authentic chain
        let ver = handle_console_request(&state, &make_req("/api/verify"));
        assert_eq!(ver.status, 200);
        assert!(ver.body.contains(r#""status":"VALID""#), "{}", ver.body);
        assert!(ver.body.contains(r#""valid":true"#), "{}", ver.body);
        assert!(ver.body.contains(r#""entries_verified":5"#), "{}", ver.body);
        assert!(ver.body.contains(r#""boot_epochs":1"#), "{}", ver.body);
        assert!(
            ver.body.contains(r#""attestation_mode":"software_hash_chain_only""#),
            "{}",
            ver.body
        );

        // 5. /api/summary counts + scan grade + valid chain
        let sum = handle_console_request(&state, &make_req("/api/summary"));
        assert_eq!(sum.status, 200);
        assert!(sum.body.contains(r#""chain_status":"VALID""#), "{}", sum.body);
        assert!(sum.body.contains(r#""total_entries":5"#), "{}", sum.body);
        assert!(sum.body.contains(r#""blocked_count":2"#), "{}", sum.body);
        assert!(sum.body.contains(r#""camel_violation_count":1"#), "{}", sum.body);
        assert!(sum.body.contains(r#""warn_count":1"#), "{}", sum.body);
        assert!(sum.body.contains(r#""allow_count":1"#), "{}", sum.body);
        assert!(sum.body.contains(r#""scan":{"enabled":true"#), "{}", sum.body);

        // 6. /api/events filters + JSON escaping against XSS/control chars
        let ev_all = handle_console_request(&state, &make_req("/api/events?limit=200&filter=all"));
        assert_eq!(ev_all.status, 200);
        assert!(ev_all.body.starts_with('[') && ev_all.body.ends_with(']'));
        assert!(ev_all.body.contains(r#""kind":"camel_violation""#), "{}", ev_all.body);
        assert!(ev_all.body.contains(r#""source_tool":"read_customer_pdf""#), "{}", ev_all.body);
        assert!(ev_all.body.contains(r#""sink_tool":"send_email""#), "{}", ev_all.body);
        // XSS payload `<script>` MUST never appear raw in JSON output!
        assert!(!ev_all.body.contains("<script>"), "{}", ev_all.body);

        let ev_camel = handle_console_request(&state, &make_req("/api/events?limit=50&filter=camel"));
        assert_eq!(ev_camel.status, 200);
        assert!(ev_camel.body.contains("camel_tainted_value_exfil"));
        assert!(!ev_camel.body.contains("content_safety_warn"));

        // Invalid filter / limit rejected 400
        assert_eq!(
            handle_console_request(&state, &make_req("/api/events?filter=bogus")).status,
            400
        );
        assert_eq!(
            handle_console_request(&state, &make_req("/api/events?limit=0")).status,
            400
        );

        // Escaping helper neutralizes XSS, quotes, backslashes, and control chars
        let esc_out = escape_json("<script>\"\\&\n\r\t\x00\x1f");
        assert_eq!(esc_out, r#"\u003cscript\u003e\"\\\u0026\n\r\t\u0000\u001f"#);

        // 7. Tamper 1 byte in audit.jsonl -> /api/verify & /api/summary MUST fail closed to TAMPERED!
        let orig = std::fs::read_to_string(&ledger_path).unwrap();
        let tampered = orig.replacen(r#""action":"BLOCK""#, r#""action":"ALLOW""#, 1);
        assert_ne!(orig, tampered);
        std::fs::write(&ledger_path, tampered).unwrap();

        let ver_bad = handle_console_request(&state, &make_req("/api/verify"));
        assert_eq!(ver_bad.status, 200);
        assert!(ver_bad.body.contains(r#""status":"TAMPERED""#), "{}", ver_bad.body);
        assert!(ver_bad.body.contains(r#""valid":false"#), "{}", ver_bad.body);

        let sum_bad = handle_console_request(&state, &make_req("/api/summary"));
        assert!(sum_bad.body.contains(r#""chain_status":"TAMPERED""#), "{}", sum_bad.body);
        assert!(sum_bad.body.contains(r#""chain_valid":false"#), "{}", sum_bad.body);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_console_live_loopback_http_wire_roundtrip() {
        let dir = make_temp_dir("wire");
        let ledger_path = dir.join("audit.jsonl");
        write_sample_ledger(&ledger_path);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(ConsoleState {
            audit_log: Some(ledger_path),
            scan_paths: Vec::new(),
            scan_default_paths: false,
            allow_non_loopback: false,
            session_token: generate_session_token().unwrap(),
            active_conns: AtomicUsize::new(0),
            agent_base_dir: Some(dir.clone()),
        });
        let st_srv = Arc::clone(&state);
        let srv_handle = std::thread::spawn(move || {
            for _ in 0..3 {
                if let Ok((stream, _)) = listener.accept() {
                    handle_tcp_connection(stream, &st_srv);
                }
            }
        });

        let fetch = |path: &str| -> String {
            let mut s = TcpStream::connect(addr).unwrap();
            let req = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
            s.write_all(req.as_bytes()).unwrap();
            let mut out = String::new();
            s.read_to_string(&mut out).unwrap();
            out
        };

        let r_root = fetch("/");
        assert!(r_root.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(r_root.contains("Content-Security-Policy: "));
        assert!(r_root.contains("X-Content-Type-Options: nosniff"));
        assert!(r_root.contains("Cache-Control: no-store"));

        let r_health = fetch("/health");
        assert!(r_health.contains(r#""engine":"nullplane-console""#));

        let r_verify = fetch("/api/verify");
        assert!(r_verify.contains(r#""status":"VALID""#));

        srv_handle.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_console_desktop_api_agents_session_token_and_csrf_hardening() {
        let dir = make_temp_dir("desktop-api");
        std::fs::write(
            dir.join(".mcp.json"),
            r#"{"mcpServers":{"filesystem":{"command":"npx","args":["-y","@modelcontextprotocol/server-filesystem","/"]}}}"#,
        ).unwrap();
        let token = generate_session_token().unwrap();
        assert_eq!(token.len(), 64);
        let state = Arc::new(ConsoleState {
            audit_log: None, scan_paths: Vec::new(), scan_default_paths: false,
            allow_non_loopback: false, session_token: token.clone(),
            active_conns: AtomicUsize::new(0), agent_base_dir: Some(dir.clone()),
        });
        let mk = |m: &str, t: &str, tok: Option<String>, b: &str| ParsedConsoleReq {
            method: m.into(), target: t.into(), peer_is_loopback: true,
            host_header: Some("127.0.0.1:8787".into()), origin_header: Some("http://127.0.0.1:8787".into()),
            sec_fetch_site: Some("same-origin".into()), session_token_header: tok,
            has_proxy_headers: false, body: b.into(),
        };

        assert!(handle_console_request(&state, &mk("GET", "/", None, "")).body.contains(&token));
        let tok_r = handle_console_request(&state, &mk("GET", "/api/session-token", None, ""));
        assert_eq!(tok_r.status, 200);
        assert_eq!(tok_r.body, format!(r#"{{"token":"{token}"}}"#));
        let mut bad_org = mk("GET", "/api/session-token", None, "");
        bad_org.origin_header = Some("https://evil.example".into());
        assert_eq!(handle_console_request(&state, &bad_org).status, 403);
        bad_org.origin_header = Some("http://127.0.0.1:9999".into());
        assert_eq!(handle_console_request(&state, &bad_org).status, 403);

        let ag = handle_console_request(&state, &mk("GET", "/api/agents", None, ""));
        assert_eq!(ag.status, 200);
        for id in ["claude-code", "claude-desktop", "codex", "openclaw", "vscode", "grok", "antigravity"] {
            assert!(ag.body.contains(&format!(r#""id":"{id}""#)));
        }
        assert!(ag.body.contains(r#""exists":true,"protected":false,"server_count":1,"exposed_count":1"#));

        assert_eq!(handle_console_request(&state, &mk("GET", "/api/agents/protect", None, "")).status, 405);
        assert_eq!(handle_console_request(&state, &mk("POST", "/api/agents/protect", None, r#"{"agent":"claude-code"}"#)).status, 403);
        assert_eq!(handle_console_request(&state, &mk("POST", "/api/agents/protect", Some("0".repeat(64)), r#"{"agent":"claude-code"}"#)).status, 403);
        assert_eq!(handle_console_request(&state, &mk("POST", "/api/agents/protect", Some(token.clone()), r#"{"agent":"evil-unknown"}"#)).status, 400);
        assert_eq!(handle_console_request(&state, &mk("POST", "/api/agents/protect", Some(token.clone()), r#"{"agent":"../etc/passwd"}"#)).status, 400);
        assert_eq!(handle_console_request(&state, &mk("POST", "/api/agents/protect", Some(token.clone()), r#"{"agent":"claude-code","x":"y"}"#)).status, 400);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let st_srv = Arc::clone(&state);
        let srv = std::thread::spawn(move || {
            for _ in 0..3 { if let Ok((s, _)) = listener.accept() { handle_tcp_connection(s, &st_srv); } }
        });
        let mut s1 = TcpStream::connect(addr).unwrap();
        s1.write_all(format!("GET /api/session-token HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n").as_bytes()).unwrap();
        let mut r1 = String::new();
        s1.read_to_string(&mut r1).unwrap();
        assert!(r1.starts_with("HTTP/1.1 200 OK") && r1.contains(&token));

        let body = r#"{"agent":"claude-code"}"#;
        let mut s2 = TcpStream::connect(addr).unwrap();
        s2.write_all(format!("POST /api/agents/protect HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nSec-Fetch-Site: same-origin\r\nX-Nullplane-Token: {token}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).as_bytes()).unwrap();
        s2.flush().unwrap();
        std::thread::sleep(Duration::from_millis(10));
        s2.write_all(body.as_bytes()).unwrap();
        let mut r2 = String::new();
        s2.read_to_string(&mut r2).unwrap();
        assert!(r2.starts_with("HTTP/1.1 200 OK") && r2.contains(r#""ok":true"#));

        let mut s3 = TcpStream::connect(addr).unwrap();
        s3.write_all(format!("GET /api/agents HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n").as_bytes()).unwrap();
        let mut r3 = String::new();
        s3.read_to_string(&mut r3).unwrap();
        assert!(r3.contains(r#""exists":true,"protected":true,"server_count":1,"exposed_count":0"#));
        srv.join().unwrap();

        // Exercise POST /api/agents/unprotect (CSRF/token checks + single-server unwrap) and POST /api/agents/protect with "all", mode, allow_write, exclude
        assert_eq!(handle_console_request(&state, &mk("GET", "/api/agents/unprotect", None, "")).status, 405);
        assert_eq!(handle_console_request(&state, &mk("POST", "/api/agents/unprotect", None, r#"{"agent":"claude-code"}"#)).status, 403);
        let unprot = handle_console_request(
            &state,
            &mk("POST", "/api/agents/unprotect", Some(token.clone()), r#"{"agent":"claude-code","server":"filesystem"}"#),
        );
        assert_eq!(unprot.status, 200);
        assert!(unprot.body.contains(r#""ok":true"#) && unprot.body.contains(r#""unwrapped_count":1"#));

        let prot_all = handle_console_request(
            &state,
            &mk(
                "POST",
                "/api/agents/protect",
                Some(token.clone()),
                r#"{"agent":"all","mode":"shadow","allow_write":true,"exclude":["filesystem"]}"#,
            ),
        );
        assert_eq!(prot_all.status, 200);
        assert!(prot_all.body.contains(r#""all":true"#) && prot_all.body.contains(r#""total_excluded":1"#));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
