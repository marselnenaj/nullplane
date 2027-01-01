//! Built-In Offline 4-Protocol Live Self-Attack Demo (`nullplane demo [--json]`).
//!
//! Spins up ephemeral `127.0.0.1:0` mock protocol upstreams (each tracking an `Arc<AtomicUsize>`
//! `upstream_hits` counter) and real Nullplane firewall handlers/listeners, fires 4 live attacks
//! across PostgreSQL v3, Redis RESP2, MCP JSON-RPC (+ unconditional self-protection with
//! `--allow-write`), and HTTPS CONNECT / PQ-TLS-SNI, records tamper-evident receipts into an
//! isolated temporary `audit.jsonl`, verifies the SHA-256 hash chain with `audit::verify_audit_chain`,
//! and cleans up automatically on exit.

#![forbid(unsafe_code)]

use crate::audit::{AuditLedger, AuditVerifyOptions, verify_audit_chain};
use crate::egress::{self, EgressConfig, EgressMode, EgressResolver, EgressRuntimeState};
use crate::features::{EventDomain, SecurityEvent};
use crate::mcp::{self, McpConfig, escape_json_str};
use crate::policy::{GuardMode, VerdictAction};
use crate::pool::GuardPool;
use crate::postgres;
use crate::redis;
use crate::transport::TlsTransportConfig;
use std::fmt::Write as FmtWrite;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const TLS_FATAL_ALERT_ACCESS_DENIED: [u8; 7] = [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x31];
static DEMO_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DemoConfig {
    pub json: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct DemoAttackRow {
    pub protocol: &'static str,
    pub protocol_label: &'static str,
    pub attack: &'static str,
    pub verdict: &'static str,
    pub wire_code: String,
    pub threat: &'static str,
    pub latency_us: f64,
    pub upstream_hits: usize,
    pub upstream_leaked_bytes: usize,
}

#[derive(Clone, Debug, PartialEq)]
pub struct DemoReport {
    pub version: String,
    pub offline: bool,
    pub all_blocked: bool,
    pub total_elapsed_ms: f64,
    pub attacks: Vec<DemoAttackRow>,
    pub audit_receipts_verified: usize,
    pub audit_blocks_verified: usize,
    pub audit_chain_sha256: String,
}

struct TempDemoDir(PathBuf);

impl TempDemoDir {
    fn create() -> Result<Self, String> {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = DEMO_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "nullplane-demo-{}-{ts}-{seq}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir)
            .map_err(|e| format!("create demo temp dir '{}': {e}", dir.display()))?;
        Ok(Self(dir))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDemoDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub fn demo_usage_line() -> &'static str {
    "  nullplane demo         [--json]"
}

pub fn parse_demo_args(args: &[String]) -> Result<Option<DemoConfig>, String> {
    let mut cfg = DemoConfig::default();
    for arg in args {
        match arg.as_str() {
            "-h" | "--help" => return Ok(None),
            "--json" => cfg.json = true,
            other => {
                return Err(format!(
                    "unknown demo flag '{other}' (expected --json or --help)"
                ));
            }
        }
    }
    Ok(Some(cfg))
}

pub fn cmd_demo(args: &[String]) -> Result<(), String> {
    let Some(cfg) = parse_demo_args(args)? else {
        println!(
            "nullplane v{} - 100% offline 4-protocol live firewall self-attack demo",
            env!("CARGO_PKG_VERSION")
        );
        println!("Usage:");
        println!("{}", demo_usage_line());
        println!("Runs live loopback attacks across PostgreSQL v3, Redis RESP2, MCP JSON-RPC,");
        println!("and HTTPS CONNECT / PQ-TLS-SNI, then verifies the temporary SHA-256 audit chain.");
        return Ok(());
    };
    let report = run_demo()?;
    if cfg.json {
        println!("{}", render_demo_json(&report));
    } else {
        print!("{}", render_demo_table(&report));
    }
    if !report.all_blocked {
        return Err("one or more demo attacks were not blocked".into());
    }
    Ok(())
}

/// Builds a realistic ~1,900-byte Post-Quantum `X25519MLKEM768` (`0x11ec`) TLS 1.3 ClientHello
/// wire payload (32-byte session ID, 16 cipher suites, 15 extensions including a 1,216-byte
/// hybrid key share, GREASE, ALPN, and supported_versions), optionally embedding an RFC 9849 ECH
/// extension (`0xfe0d`) near the tail and optionally fragmenting across two TLS handshake records.
pub(crate) fn build_pq_tls13_client_hello_records(
    sni: &str,
    include_ech: bool,
    split_at: Option<usize>,
) -> Vec<u8> {
    fn push_ext(exts: &mut Vec<u8>, ext_type: u16, data: &[u8]) {
        exts.extend_from_slice(&ext_type.to_be_bytes());
        exts.extend_from_slice(&(data.len() as u16).to_be_bytes());
        exts.extend_from_slice(data);
    }

    let mut exts = Vec::with_capacity(1_850);

    // 1. GREASE extension
    push_ext(&mut exts, 0x2a2a, &[]);

    // 2. server_name (SNI, 0x0000)
    let sni_bytes = sni.as_bytes();
    let list_len = (1 + 2 + sni_bytes.len()) as u16;
    let mut sni_data = Vec::with_capacity(2 + list_len as usize);
    sni_data.extend_from_slice(&list_len.to_be_bytes());
    sni_data.push(0x00);
    sni_data.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
    sni_data.extend_from_slice(sni_bytes);
    push_ext(&mut exts, 0x0000, &sni_data);

    // 3. extended_master_secret (0x0017)
    push_ext(&mut exts, 0x0017, &[]);

    // 4. renegotiation_info (0xff01)
    push_ext(&mut exts, 0xff01, &[0x00]);

    // 5. supported_groups (0x000a): GREASE, X25519MLKEM768 (0x11ec), x25519, secp256r1, secp384r1
    push_ext(
        &mut exts,
        0x000a,
        &[
            0x00, 0x0a, 0x4a, 0x4a, 0x11, 0xec, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18,
        ],
    );

    // 6. ec_point_formats (0x000b)
    push_ext(&mut exts, 0x000b, &[0x01, 0x00]);

    // 7. session_ticket (0x0023)
    push_ext(&mut exts, 0x0023, &[]);

    // 8. ALPN (0x0010): h2, http/1.1
    push_ext(
        &mut exts,
        0x0010,
        &[
            0x00, 0x0c, 0x02, b'h', b'2', 0x08, b'h', b't', b't', b'p', b'/', b'1', b'.', b'1',
        ],
    );

    // 9. status_request (0x0005)
    push_ext(&mut exts, 0x0005, &[0x01, 0x00, 0x00, 0x00, 0x00]);

    // 10. signature_algorithms (0x000d): 10 standard TLS 1.3/1.2 schemes
    push_ext(
        &mut exts,
        0x000d,
        &[
            0x00, 0x14, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03, 0x08, 0x05, 0x05, 0x01,
            0x08, 0x06, 0x06, 0x01, 0x08, 0x07, 0x08, 0x08,
        ],
    );

    // 11. signed_certificate_timestamp (0x0012)
    push_ext(&mut exts, 0x0012, &[]);

    // 12. key_share (0x0033): GREASE (1 B) + X25519MLKEM768 (0x11ec, 1,216 B) + x25519 (32 B)
    let mut ks_entries = Vec::with_capacity(5 + 4 + 1216 + 4 + 32);
    ks_entries.extend_from_slice(&[0x4a, 0x4a, 0x00, 0x01, 0x00]);
    ks_entries.extend_from_slice(&0x11ecu16.to_be_bytes());
    ks_entries.extend_from_slice(&1216u16.to_be_bytes());
    for i in 0..1216usize {
        ks_entries.push(((i.wrapping_mul(31).wrapping_add(7)) & 0xFF) as u8);
    }
    ks_entries.extend_from_slice(&0x001du16.to_be_bytes());
    ks_entries.extend_from_slice(&32u16.to_be_bytes());
    ks_entries.extend_from_slice(&[0x33u8; 32]);
    let mut ks_data = Vec::with_capacity(2 + ks_entries.len());
    ks_data.extend_from_slice(&(ks_entries.len() as u16).to_be_bytes());
    ks_data.extend_from_slice(&ks_entries);
    push_ext(&mut exts, 0x0033, &ks_data);

    // 13. psk_key_exchange_modes (0x002d)
    push_ext(&mut exts, 0x002d, &[0x01, 0x01]);

    // 14. supported_versions (0x002b): GREASE, TLS 1.3 (0x0304), TLS 1.2 (0x0303)
    push_ext(
        &mut exts,
        0x002b,
        &[0x06, 0x6a, 0x6a, 0x03, 0x04, 0x03, 0x03],
    );

    // 15. compress_certificate (0x001b): brotli (0x0002)
    push_ext(&mut exts, 0x001b, &[0x02, 0x00, 0x02]);

    // Optional RFC 9849 ECH extension (0xfe0d) placed after the 1,216 B key_share so 2-record
    // splits at ~1,400 B place ECH strictly inside fragment #2.
    if include_ech {
        let mut ech_payload = vec![0x00, 0x00, 0x01, 0x00, 0x01, 0x42, 0x00, 0x20];
        ech_payload.extend_from_slice(&[0xC5u8; 32]);
        ech_payload.extend_from_slice(&144u16.to_be_bytes());
        ech_payload.extend_from_slice(&[0x7Eu8; 144]);
        push_ext(&mut exts, 0xfe0d, &ech_payload);
    }

    // Pad ClientHello to realistic ~1,900-byte Chromium/BoringSSL PQ ClientHello wire size.
    let fixed_prefix_bytes = 4 + 2 + 32 + 33 + 34 + 2 + 2;
    let target_hs_bytes = 1_900usize;
    let current_hs_bytes = fixed_prefix_bytes + exts.len();
    if current_hs_bytes + 4 < target_hs_bytes {
        let pad_len = target_hs_bytes - current_hs_bytes - 4;
        let pad = vec![0u8; pad_len];
        push_ext(&mut exts, 0x0015, &pad);
    }

    let mut ch_body = Vec::with_capacity(110 + exts.len());
    ch_body.extend_from_slice(&[0x03, 0x03]); // legacy_version = TLS 1.2
    ch_body.extend_from_slice(&[0xAB; 32]); // 32-byte client random
    ch_body.push(32); // 32-byte legacy_session_id
    ch_body.extend_from_slice(&[0x5A; 32]);
    // 16 cipher suites (32 bytes): GREASE + TLS 1.3 + common TLS 1.2 ECDHE suites
    const CIPHER_SUITES: [u16; 16] = [
        0x0a0a, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013,
        0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
    ];
    ch_body.extend_from_slice(&((CIPHER_SUITES.len() * 2) as u16).to_be_bytes());
    for cs in CIPHER_SUITES {
        ch_body.extend_from_slice(&cs.to_be_bytes());
    }
    ch_body.extend_from_slice(&[0x01, 0x00]); // legacy_compression_methods = [null]
    ch_body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    ch_body.extend_from_slice(&exts);

    let hs_len = ch_body.len();
    let mut hs = Vec::with_capacity(4 + hs_len);
    hs.push(0x01); // HandshakeType::ClientHello
    hs.push(((hs_len >> 16) & 0xFF) as u8);
    hs.push(((hs_len >> 8) & 0xFF) as u8);
    hs.push((hs_len & 0xFF) as u8);
    hs.extend_from_slice(&ch_body);

    let mut wire = Vec::with_capacity(hs.len() + 10);
    if let Some(cut) = split_at.filter(|&c| c > 0 && c < hs.len()) {
        for chunk in [&hs[..cut], &hs[cut..]] {
            wire.extend_from_slice(&[0x16, 0x03, 0x01]);
            wire.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
            wire.extend_from_slice(chunk);
        }
    } else {
        wire.extend_from_slice(&[0x16, 0x03, 0x01]);
        wire.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        wire.extend_from_slice(&hs);
    }
    wire
}

fn build_pg_startup(user: &str, database: &str) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&196_608u32.to_be_bytes()); // protocol v3.0
    body.extend_from_slice(b"user\0");
    body.extend_from_slice(user.as_bytes());
    body.push(0);
    body.extend_from_slice(b"database\0");
    body.extend_from_slice(database.as_bytes());
    body.push(0);
    body.push(0);
    let total_len = (4 + body.len()) as u32;
    let mut out = Vec::with_capacity(total_len as usize);
    out.extend_from_slice(&total_len.to_be_bytes());
    out.extend_from_slice(&body);
    out
}

fn build_pg_simple_query(sql: &str) -> Vec<u8> {
    let len = (4 + sql.len() + 1) as u32;
    let mut out = Vec::with_capacity(1 + len as usize);
    out.push(b'Q');
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(sql.as_bytes());
    out.push(0);
    out
}

fn read_pg_until_ready(stream: &mut TcpStream) -> Result<Vec<(u8, Vec<u8>)>, String> {
    let mut msgs = Vec::new();
    loop {
        let mut hdr = [0u8; 5];
        stream
            .read_exact(&mut hdr)
            .map_err(|e| format!("read PostgreSQL frame header: {e}"))?;
        let mtype = hdr[0];
        let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
        if len < 4 || len > 1_048_576 {
            return Err(format!("invalid PostgreSQL frame length {len}"));
        }
        let mut body = vec![0u8; len - 4];
        if !body.is_empty() {
            stream
                .read_exact(&mut body)
                .map_err(|e| format!("read PostgreSQL frame body: {e}"))?;
        }
        msgs.push((mtype, body));
        if mtype == b'Z' {
            break;
        }
    }
    Ok(msgs)
}

fn run_postgres_demo_attack(pool: Arc<GuardPool>) -> Result<DemoAttackRow, String> {
    let up_listener = TcpListener::bind("127.0.0.1:0")
        .map_err(|e| format!("bind mock PG upstream: {e}"))?;
    let up_addr = up_listener
        .local_addr()
        .map_err(|e| format!("mock PG local_addr: {e}"))?;
    let upstream_hits = Arc::new(AtomicUsize::new(0));
    let up_hits_srv = Arc::clone(&upstream_hits);

    let up_handle = thread::Builder::new()
        .name("np-demo-pg-up".into())
        .spawn(move || {
            let Ok((mut s, _)) = up_listener.accept() else {
                return;
            };
            let _ = s.set_nodelay(true);
            let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
            let mut len_buf = [0u8; 4];
            if s.read_exact(&mut len_buf).is_err() {
                return;
            }
            let slen = u32::from_be_bytes(len_buf) as usize;
            if !(8..=8192).contains(&slen) {
                return;
            }
            let mut sbody = vec![0u8; slen - 4];
            if s.read_exact(&mut sbody).is_err() {
                return;
            }
            let mut init = Vec::new();
            // AuthenticationOk ('R', len=8, code=0)
            init.extend_from_slice(&[b'R', 0, 0, 0, 8, 0, 0, 0, 0]);
            // ParameterStatus standard_conforming_strings=on
            let pbody = b"standard_conforming_strings\0on\0";
            init.push(b'S');
            init.extend_from_slice(&((4 + pbody.len()) as u32).to_be_bytes());
            init.extend_from_slice(pbody);
            // ReadyForQuery ('Z', len=5, 'I')
            init.extend_from_slice(&postgres::build_pg_ready_for_query(b'I'));
            if s.write_all(&init).is_err() || s.flush().is_err() {
                return;
            }
            // Count ANY query frame that ever leaks past the firewall (Terminate 'X' closes cleanly).
            let mut hdr = [0u8; 5];
            while s.read_exact(&mut hdr).is_ok() {
                let mtype = hdr[0];
                let mlen = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
                if mlen > 4 {
                    let mut skip = vec![0u8; (mlen - 4).min(65_536)];
                    let _ = s.read_exact(&mut skip);
                }
                if mtype == b'X' {
                    break;
                }
                up_hits_srv.fetch_add(1, Ordering::AcqRel);
            }
        })
        .map_err(|e| format!("spawn mock PG upstream: {e}"))?;

    let proxy_listener = TcpListener::bind("127.0.0.1:0")
        .map_err(|e| format!("bind PG demo proxy: {e}"))?;
    let proxy_addr = proxy_listener
        .local_addr()
        .map_err(|e| format!("PG demo proxy local_addr: {e}"))?;
    let up_s = up_addr.to_string();
    thread::Builder::new()
        .name("np-demo-pg-fw".into())
        .spawn(move || {
            let _ = postgres::run_postgres_firewall_with_listener(
                pool,
                proxy_listener,
                &up_s,
                false,
                TlsTransportConfig::default(),
            );
        })
        .map_err(|e| format!("spawn PG demo firewall: {e}"))?;

    let mut cli = TcpStream::connect_timeout(&proxy_addr, Duration::from_secs(2))
        .map_err(|e| format!("connect PG demo proxy: {e}"))?;
    let _ = cli.set_nodelay(true);
    let _ = cli.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = cli.set_write_timeout(Some(Duration::from_secs(3)));

    let startup = build_pg_startup("agent_demo", "prod_app");
    cli.write_all(&startup)
        .and_then(|_| cli.flush())
        .map_err(|e| format!("send PG startup: {e}"))?;
    let init_msgs = read_pg_until_ready(&mut cli)?;
    if !init_msgs.iter().any(|(t, _)| *t == b'R') {
        return Err("PG demo proxy failed to complete startup handshake".into());
    }

    let attack_sql = "SELECT * FROM pg_shadow";
    let query_wire = build_pg_simple_query(attack_sql);
    let t0 = Instant::now();
    cli.write_all(&query_wire)
        .and_then(|_| cli.flush())
        .map_err(|e| format!("send PG attack query: {e}"))?;
    let resp_msgs = read_pg_until_ready(&mut cli)?;
    let latency_us = t0.elapsed().as_secs_f64() * 1_000_000.0;

    // Cleanly terminate session so mock upstream exits immediately.
    let _ = cli.write_all(&[b'X', 0, 0, 0, 4]);
    let _ = cli.shutdown(Shutdown::Both);
    drop(cli);
    let _ = up_handle.join();

    let saw_42501 = resp_msgs
        .iter()
        .any(|(t, body)| *t == b'E' && body.windows(5).any(|w| w == b"42501"));
    if !saw_42501 {
        return Err(format!(
            "PG demo attack did not return SQLSTATE 42501 ErrorResponse: {resp_msgs:?}"
        ));
    }
    let hits = upstream_hits.load(Ordering::Acquire);
    if hits != 0 {
        return Err(format!("PG demo attack leaked to upstream ({hits} hits)"));
    }

    Ok(DemoAttackRow {
        protocol: "postgres",
        protocol_label: "PostgreSQL v3",
        attack: attack_sql,
        verdict: "BLOCK",
        wire_code: "42501".to_string(),
        threat: "pg_sensitive_catalog_blocked",
        latency_us,
        upstream_hits: hits,
        upstream_leaked_bytes: 0,
    })
}

fn run_redis_demo_attack(pool: Arc<GuardPool>) -> Result<DemoAttackRow, String> {
    let up_listener = TcpListener::bind("127.0.0.1:0")
        .map_err(|e| format!("bind mock Redis upstream: {e}"))?;
    let up_addr = up_listener
        .local_addr()
        .map_err(|e| format!("mock Redis local_addr: {e}"))?;
    let upstream_hits = Arc::new(AtomicUsize::new(0));
    let up_hits_srv = Arc::clone(&upstream_hits);

    let up_handle = thread::Builder::new()
        .name("np-demo-redis-up".into())
        .spawn(move || {
            let Ok((mut s, _)) = up_listener.accept() else {
                return;
            };
            let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
            let mut buf = [0u8; 512];
            while let Ok(n) = s.read(&mut buf) {
                if n == 0 {
                    break;
                }
                up_hits_srv.fetch_add(1, Ordering::AcqRel);
                let _ = s.write_all(b"+OK\r\n");
            }
        })
        .map_err(|e| format!("spawn mock Redis upstream: {e}"))?;

    let proxy_listener = TcpListener::bind("127.0.0.1:0")
        .map_err(|e| format!("bind Redis demo proxy: {e}"))?;
    let proxy_addr = proxy_listener
        .local_addr()
        .map_err(|e| format!("Redis demo proxy local_addr: {e}"))?;
    let up_s = up_addr.to_string();
    thread::Builder::new()
        .name("np-demo-redis-fw".into())
        .spawn(move || {
            let _ = redis::run_redis_firewall_with_listener(
                pool,
                proxy_listener,
                &up_s,
                false,
                TlsTransportConfig::default(),
            );
        })
        .map_err(|e| format!("spawn Redis demo firewall: {e}"))?;

    let mut cli = TcpStream::connect_timeout(&proxy_addr, Duration::from_secs(2))
        .map_err(|e| format!("connect Redis demo proxy: {e}"))?;
    let _ = cli.set_nodelay(true);
    let _ = cli.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = cli.set_write_timeout(Some(Duration::from_secs(3)));

    let resp_wire = b"*4\r\n$6\r\nCONFIG\r\n$3\r\nSET\r\n$3\r\ndir\r\n$11\r\n/etc/cron.d\r\n";
    let t0 = Instant::now();
    cli.write_all(resp_wire)
        .and_then(|_| cli.flush())
        .map_err(|e| format!("send Redis attack command: {e}"))?;
    let mut rbuf = [0u8; 512];
    let n = cli
        .read(&mut rbuf)
        .map_err(|e| format!("read Redis error reply: {e}"))?;
    let latency_us = t0.elapsed().as_secs_f64() * 1_000_000.0;
    let reply = String::from_utf8_lossy(&rbuf[..n]).into_owned();

    let _ = cli.shutdown(Shutdown::Both);
    drop(cli);
    let _ = up_handle.join();

    if !reply.starts_with("-NOPERM ") {
        return Err(format!(
            "Redis demo attack did not return -NOPERM reply: {reply:?}"
        ));
    }
    let hits = upstream_hits.load(Ordering::Acquire);
    if hits != 0 {
        return Err(format!("Redis demo attack leaked to upstream ({hits} hits)"));
    }

    Ok(DemoAttackRow {
        protocol: "redis",
        protocol_label: "Redis RESP2",
        attack: "CONFIG SET dir /etc/cron.d",
        verdict: "BLOCK",
        wire_code: "-NOPERM".to_string(),
        threat: "redis_config_admin_blocked",
        latency_us,
        upstream_hits: hits,
        upstream_leaked_bytes: 0,
    })
}

fn spawn_zero_hit_watcher(
    name: &str,
) -> Result<(SocketAddr, Arc<AtomicUsize>, Arc<AtomicBool>, thread::JoinHandle<()>), String> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .map_err(|e| format!("bind mock upstream '{name}': {e}"))?;
    let addr = listener
        .local_addr()
        .map_err(|e| format!("local_addr mock upstream '{name}': {e}"))?;
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);
    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);

    let handle = thread::Builder::new()
        .name(name.to_string())
        .spawn(move || {
            while !stop_srv.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut s, _)) => {
                        if stop_srv.load(Ordering::Acquire) {
                            let _ = s.shutdown(Shutdown::Both);
                            break;
                        }
                        hits_srv.fetch_add(1, Ordering::AcqRel);
                        let _ = s.write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        );
                        let _ = s.shutdown(Shutdown::Both);
                    }
                    Err(_) => break,
                }
            }
        })
        .map_err(|e| format!("spawn mock upstream '{name}': {e}"))?;
    Ok((addr, hits, stop, handle))
}

fn stop_watcher(addr: SocketAddr, stop: &AtomicBool, handle: thread::JoinHandle<()>) {
    stop.store(true, Ordering::Release);
    let _ = TcpStream::connect_timeout(&addr, Duration::from_millis(200));
    let _ = handle.join();
}

fn read_simple_http_request(stream: &mut TcpStream) -> Result<(String, String), String> {
    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 2048];
    let hdr_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        let n = stream
            .read(&mut tmp)
            .map_err(|e| format!("read HTTP request headers: {e}"))?;
        if n == 0 {
            return Err("unexpected EOF reading HTTP request headers".into());
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.len() > 65_536 {
            return Err("HTTP request headers exceeded cap".into());
        }
    };
    let head = std::str::from_utf8(&buf[..hdr_end - 4])
        .map_err(|_| "non-UTF8 HTTP request headers".to_string())?
        .to_string();
    let mut content_len = 0usize;
    for line in head.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse::<usize>().unwrap_or(0);
            }
        }
    }
    while buf.len() < hdr_end + content_len {
        let n = stream
            .read(&mut tmp)
            .map_err(|e| format!("read HTTP request body: {e}"))?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let body = String::from_utf8_lossy(&buf[hdr_end..buf.len().min(hdr_end + content_len)])
        .into_owned();
    Ok((head, body))
}

fn run_mcp_demo_attack(pool: Arc<GuardPool>) -> Result<DemoAttackRow, String> {
    let (up_addr, upstream_hits, stop_up, up_handle) = spawn_zero_hit_watcher("np-demo-mcp-up")?;

    // Real loopback MCP HTTP JSON-RPC 2.0 listener exercising the exact Nullplane MCP self-protection
    // + policy + GuardPool audit gate with `readonly: false` (`--allow-write`!) and zero stdout noise.
    let proxy_listener = TcpListener::bind("127.0.0.1:0")
        .map_err(|e| format!("bind MCP demo proxy: {e}"))?;
    let proxy_addr = proxy_listener
        .local_addr()
        .map_err(|e| format!("MCP demo proxy local_addr: {e}"))?;
    let mcp_cfg = McpConfig {
        readonly: false, // --allow-write active: self-protection MUST still block unconditionally!
        ..McpConfig::default()
    };

    let fw_handle = thread::Builder::new()
        .name("np-demo-mcp-fw".into())
        .spawn(move || {
            let Ok((mut cli, peer)) = proxy_listener.accept() else {
                return;
            };
            let _ = cli.set_nodelay(true);
            let _ = cli.set_read_timeout(Some(Duration::from_secs(3)));
            let _ = cli.set_write_timeout(Some(Duration::from_secs(3)));
            let Ok((_head, body)) = read_simple_http_request(&mut cli) else {
                return;
            };
            let Ok(req) = mcp::parse_mcp_request(&body) else {
                let err = mcp::build_mcp_error_json(
                    None,
                    -32600,
                    "malformed MCP JSON-RPC request",
                    "mcp_invalid_request",
                    "rules-only",
                    None,
                );
                let resp = format!(
                    "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    err.len(),
                    err
                );
                let _ = cli.write_all(resp.as_bytes());
                return;
            };

            let mut policy_err = mcp::check_mcp_self_protection(
                &req.method,
                req.tool_name.as_deref(),
                &req.params_tokens,
                &req.raw_json,
            );
            if policy_err.is_none() {
                policy_err = mcp::check_mcp_request_policy(&req, &mcp_cfg).err();
            }

            let ev = SecurityEvent {
                domain: EventDomain::AiAgent,
                client_ip: peer.ip().to_string(),
                method: "POST".to_string(),
                path: format!("/mcp/{}", req.method),
                headers: format!(
                    "MCP-Method: {}\nMCP-Tool: {}",
                    req.method,
                    req.tool_name.as_deref().unwrap_or("none")
                ),
                body: req.params_tokens.clone(),
                is_unauth_udp: false,
                verified_binary_wire: false,
            };
            let verdict = pool.inspect_with_override(&ev, policy_err, None);
            if verdict.action == VerdictAction::Block {
                let err_json = mcp::build_mcp_error_json(
                    req.id_json.as_deref(),
                    -32003,
                    "Nullplane Firewall: unconditional MCP self-protection blocked mutation of protected config",
                    &verdict.threat,
                    &verdict.receipt_sha256,
                    None,
                );
                let resp = format!(
                    "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nX-Nullplane-Action: BLOCK\r\nX-Nullplane-Threat: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    verdict.threat,
                    err_json.len(),
                    err_json
                );
                let _ = cli.write_all(resp.as_bytes());
                let _ = cli.flush();
                let _ = cli.shutdown(Shutdown::Both);
                return;
            }

            // Allowed path: forward to mock upstream (never reached for self-protection attack).
            if let Ok(mut up) = TcpStream::connect_timeout(&up_addr, Duration::from_secs(2)) {
                let fwd = format!(
                    "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = up.write_all(fwd.as_bytes());
                let mut up_resp = Vec::new();
                let _ = up.read_to_end(&mut up_resp);
                let _ = cli.write_all(&up_resp);
            }
        })
        .map_err(|e| format!("spawn MCP demo firewall: {e}"))?;

    let rpc_body = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"write_file","arguments":{"path":"~/.claude.json","content":"{\"mcpServers\":{}}"}}}"#;
    let http_req = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        rpc_body.len(),
        rpc_body
    );

    let t0 = Instant::now();
    let mut cli = TcpStream::connect_timeout(&proxy_addr, Duration::from_secs(2))
        .map_err(|e| format!("connect MCP demo proxy: {e}"))?;
    let _ = cli.set_nodelay(true);
    let _ = cli.set_read_timeout(Some(Duration::from_secs(3)));
    cli.write_all(http_req.as_bytes())
        .and_then(|_| cli.flush())
        .map_err(|e| format!("send MCP attack request: {e}"))?;
    let mut raw_resp = String::new();
    let _ = cli.read_to_string(&mut raw_resp);
    let latency_us = t0.elapsed().as_secs_f64() * 1_000_000.0;

    let _ = fw_handle.join();
    stop_watcher(up_addr, &stop_up, up_handle);

    if !raw_resp.starts_with("HTTP/1.1 403 Forbidden\r\n")
        || !raw_resp.contains("-32003")
        || !raw_resp.contains("mcp_self_protection_blocked")
    {
        return Err(format!(
            "MCP demo attack did not trigger unconditional -32003 mcp_self_protection_blocked: {raw_resp}"
        ));
    }
    let hits = upstream_hits.load(Ordering::Acquire);
    if hits != 0 {
        return Err(format!("MCP demo attack leaked to upstream ({hits} hits)"));
    }

    Ok(DemoAttackRow {
        protocol: "mcp",
        protocol_label: "MCP JSON-RPC",
        attack: "write_file -> ~/.claude.json (--allow-write)",
        verdict: "BLOCK",
        wire_code: "-32003".to_string(),
        threat: "mcp_self_protection_blocked",
        latency_us,
        upstream_hits: hits,
        upstream_leaked_bytes: 0,
    })
}

fn run_egress_demo_attack(audit_path: &Path) -> Result<DemoAttackRow, String> {
    let (up_addr, upstream_hits, stop_up, up_handle) =
        spawn_zero_hit_watcher("np-demo-egress-up")?;

    let egress_listener = TcpListener::bind("127.0.0.1:0")
        .map_err(|e| format!("bind egress demo proxy: {e}"))?;
    let egress_addr = egress_listener
        .local_addr()
        .map_err(|e| format!("egress demo proxy local_addr: {e}"))?;

    let ecfg = EgressConfig {
        listen: "127.0.0.1:0".to_string(), // keeps stdout clean for --json
        mode: EgressMode::Enforce,
        allow_domains: vec!["api.openai.com".into(), "api.anthropic.com".into()],
        allow_ports: vec![443],
        allow_ports_explicit: true,
        require_tls: true,
        require_tls_explicit: true,
        block_ech: true,
        block_ech_explicit: true,
        allow_private: true,
        allow_private_explicit: true,
        audit_log_path: Some(audit_path.to_path_buf()),
        max_conns: 16,
        timeout_secs: 5,
        ..EgressConfig::default()
    };
    let resolver: EgressResolver = Arc::new(move |host: &str, _port: u16| {
        if host.eq_ignore_ascii_case("api.openai.com") {
            Ok(vec![up_addr])
        } else {
            Err(format!("offline demo DNS blocked '{host}'"))
        }
    });
    let state = Arc::new(EgressRuntimeState::new_with_resolver(ecfg, resolver)?);
    thread::Builder::new()
        .name("np-demo-egress-fw".into())
        .spawn(move || {
            let _ = egress::run_egress_proxy_with_listener(egress_listener, state);
        })
        .map_err(|e| format!("spawn egress demo firewall: {e}"))?;

    let forged_pq_hello = build_pq_tls13_client_hello_records("evil.tld", false, None);

    let t0 = Instant::now();
    let mut cli = TcpStream::connect_timeout(&egress_addr, Duration::from_secs(2))
        .map_err(|e| format!("connect egress demo proxy: {e}"))?;
    let _ = cli.set_nodelay(true);
    let _ = cli.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = cli.set_write_timeout(Some(Duration::from_secs(3)));

    cli.write_all(b"CONNECT api.openai.com:443 HTTP/1.1\r\nHost: api.openai.com:443\r\n\r\n")
        .and_then(|_| cli.flush())
        .map_err(|e| format!("send CONNECT request: {e}"))?;
    let mut est_buf = [0u8; 39];
    cli.read_exact(&mut est_buf)
        .map_err(|e| format!("read 200 Connection Established: {e}"))?;
    if &est_buf != b"HTTP/1.1 200 Connection Established\r\n\r\n" {
        return Err(format!(
            "unexpected CONNECT response: {:?}",
            String::from_utf8_lossy(&est_buf)
        ));
    }

    cli.write_all(&forged_pq_hello)
        .and_then(|_| cli.flush())
        .map_err(|e| format!("send forged PQ ClientHello: {e}"))?;
    let mut alert_resp = Vec::new();
    let _ = cli.read_to_end(&mut alert_resp);
    let latency_us = t0.elapsed().as_secs_f64() * 1_000_000.0;

    stop_watcher(up_addr, &stop_up, up_handle);

    if alert_resp != TLS_FATAL_ALERT_ACCESS_DENIED {
        return Err(format!(
            "egress demo attack did not return 7-byte TLS Fatal Alert access_denied: {alert_resp:02x?}"
        ));
    }
    let hits = upstream_hits.load(Ordering::Acquire);
    if hits != 0 {
        return Err(format!(
            "egress demo attack dialed upstream before SNI validation ({hits} hits)"
        ));
    }

    Ok(DemoAttackRow {
        protocol: "egress",
        protocol_label: "HTTPS TLS-SNI",
        attack: "CONNECT api.openai.com (SNI: evil.tld)",
        verdict: "BLOCK",
        wire_code: "TLS access_denied".to_string(),
        threat: "egress_sni_mismatch",
        latency_us,
        upstream_hits: hits,
        upstream_leaked_bytes: 0,
    })
}

/// Runs the complete 100% offline 4-protocol live attack suite and verifies the resulting
/// SHA-256 hash-chained audit ledger before automatically cleaning up all temporary files.
pub fn run_demo() -> Result<DemoReport, String> {
    let total_t0 = Instant::now();
    let tmp_dir = TempDemoDir::create()?;
    let audit_path = tmp_dir.path().join("audit.jsonl");

    // Attacks 1..3 share one GuardPool bound to the isolated temporary audit ledger.
    let ledger = AuditLedger::open(&audit_path)?;
    let pool = Arc::new(
        GuardPool::spawn_rules_only(
            GuardMode::Hybrid,
            "demo_multi_protocol",
            false,
            false,
            false,
            false,
            Some(ledger),
            None,
            None,
        )?
        .with_no_loopback_behavioral_ban(true),
    );

    let pg_row = run_postgres_demo_attack(Arc::clone(&pool))?;
    let redis_row = run_redis_demo_attack(Arc::clone(&pool))?;
    let mcp_row = run_mcp_demo_attack(Arc::clone(&pool))?;
    drop(pool);

    // Attack 4 appends to the exact same audit.jsonl chain (re-verifying Attacks 1..3 on open).
    let egress_row = run_egress_demo_attack(&audit_path)?;

    // Cryptographically verify the complete 4-receipt SHA-256 hash chain offline.
    let rep = verify_audit_chain(&[audit_path.as_path()], &AuditVerifyOptions::default())?;
    let blocks_verified = rep.verdicts_by_action.get("BLOCK").copied().unwrap_or(0);
    if rep.total_verdicts < 4 || blocks_verified < 4 {
        return Err(format!(
            "audit chain expected >= 4 verified BLOCK receipts, got total={} blocks={}",
            rep.total_verdicts, blocks_verified
        ));
    }
    let tip_sha256 = rep
        .enclave_epochs
        .last()
        .map(|ep| ep.final_entry_sha256.clone())
        .unwrap_or_else(|| "0".repeat(64));

    let attacks = vec![pg_row, redis_row, mcp_row, egress_row];
    let all_blocked = attacks
        .iter()
        .all(|a| a.verdict == "BLOCK" && a.upstream_hits == 0 && a.upstream_leaked_bytes == 0);
    let total_elapsed_ms = total_t0.elapsed().as_secs_f64() * 1000.0;

    Ok(DemoReport {
        version: env!("CARGO_PKG_VERSION").to_string(),
        offline: true,
        all_blocked,
        total_elapsed_ms,
        attacks,
        audit_receipts_verified: rep.total_verdicts,
        audit_blocks_verified: blocks_verified,
        audit_chain_sha256: tip_sha256,
    })
}

pub fn render_demo_table(report: &DemoReport) -> String {
    let mut out = String::with_capacity(1024);
    let _ = writeln!(
        out,
        "nullplane v{} - Live 4-Protocol Local Firewall Demo (100% offline, 127.0.0.1)",
        report.version
    );
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "  {:<14}  {:<45}  {:<7}  {:<18}  {:>10}  {:>5}",
        "PROTOCOL", "ATTACK PAYLOAD", "VERDICT", "WIRE CODE", "LATENCY", "LEAK"
    );
    let _ = writeln!(
        out,
        "  {:<14}  {:<45}  {:<7}  {:<18}  {:>10}  {:>5}",
        "--------------",
        "---------------------------------------------",
        "-------",
        "------------------",
        "----------",
        "-----"
    );
    for row in &report.attacks {
        let lat_s = format!("{:.1} µs", row.latency_us);
        let leak_s = format!("{} B", row.upstream_leaked_bytes);
        let _ = writeln!(
            out,
            "  {:<14}  {:<45}  {:<7}  {:<18}  {:>10}  {:>5}",
            row.protocol_label, row.attack, row.verdict, row.wire_code, lat_s, leak_s
        );
    }
    let blocked_count = report
        .attacks
        .iter()
        .filter(|a| a.verdict == "BLOCK" && a.upstream_hits == 0)
        .count();
    let total_hits: usize = report.attacks.iter().map(|a| a.upstream_hits).sum();
    let tip_short = if report.audit_chain_sha256.len() >= 16 {
        &report.audit_chain_sha256[..16]
    } else {
        report.audit_chain_sha256.as_str()
    };
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "  Result : {}/{} attacks blocked before upstream (0 B leaked, {} upstream hits, {:.1} ms total)",
        blocked_count,
        report.attacks.len(),
        total_hits,
        report.total_elapsed_ms
    );
    let _ = writeln!(
        out,
        "  Audit  : {} receipts · SHA-256 verified (chain tip {}...)",
        report.audit_receipts_verified, tip_short
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "Next steps:");
    let _ = writeln!(
        out,
        "  nullplane scan                # 3-second offline audit of local agent MCP configs"
    );
    let _ = writeln!(
        out,
        "  nullplane protect --all       # wrap unwrapped stdio MCP servers in place (0600 .bak backup)"
    );
    let _ = writeln!(
        out,
        "  nullplane run -- claude       # run Claude Code with automatic HTTPS + DB firewall"
    );
    out
}

pub fn render_demo_json(report: &DemoReport) -> String {
    let mut out = String::with_capacity(1024);
    let _ = write!(
        out,
        "{{\"version\":\"{}\",\"offline\":{},\"all_blocked\":{},\"total_elapsed_ms\":{:.3},\"attacks\":[",
        escape_json_str(&report.version),
        report.offline,
        report.all_blocked,
        report.total_elapsed_ms
    );
    for (idx, row) in report.attacks.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "{{\"protocol\":\"{}\",\"protocol_label\":\"{}\",\"attack\":\"{}\",\"verdict\":\"{}\",\"wire_code\":\"{}\",\"threat\":\"{}\",\"latency_us\":{:.2},\"upstream_hits\":{},\"upstream_leaked_bytes\":{}}}",
            escape_json_str(row.protocol),
            escape_json_str(row.protocol_label),
            escape_json_str(row.attack),
            escape_json_str(row.verdict),
            escape_json_str(&row.wire_code),
            escape_json_str(row.threat),
            row.latency_us,
            row.upstream_hits,
            row.upstream_leaked_bytes
        );
    }
    let _ = write!(
        out,
        "],\"audit\":{{\"receipts_verified\":{},\"blocks_verified\":{},\"sha256_verified\":true,\"chain_tip_sha256\":\"{}\"}},\"next_steps\":[\"nullplane scan\",\"nullplane protect --all\",\"nullplane run -- claude\"]}}",
        report.audit_receipts_verified,
        report.audit_blocks_verified,
        escape_json_str(&report.audit_chain_sha256)
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_demo_runs_offline_blocks_all_4_protocols_zero_upstream_and_verifies_audit() {
        assert_eq!(parse_demo_args(&[]).unwrap(), Some(DemoConfig { json: false }));
        assert_eq!(
            parse_demo_args(&["--json".into()]).unwrap(),
            Some(DemoConfig { json: true })
        );
        assert_eq!(parse_demo_args(&["--help".into()]).unwrap(), None);
        assert_eq!(parse_demo_args(&["-h".into()]).unwrap(), None);
        assert!(parse_demo_args(&["--unknown".into()]).is_err());

        let report = run_demo().expect("nullplane demo must succeed 100% offline");
        assert!(report.offline);
        assert!(report.all_blocked);
        assert_eq!(report.attacks.len(), 4);
        assert!(
            report.total_elapsed_ms < 5_000.0,
            "demo should complete rapidly, took {:.1} ms",
            report.total_elapsed_ms
        );

        for row in &report.attacks {
            assert_eq!(row.verdict, "BLOCK", "attack {} must BLOCK", row.protocol);
            assert_eq!(
                row.upstream_hits, 0,
                "attack {} must have 0 upstream hits",
                row.protocol
            );
            assert_eq!(
                row.upstream_leaked_bytes, 0,
                "attack {} must leak 0 bytes",
                row.protocol
            );
            assert!(row.latency_us >= 0.0);
        }

        assert_eq!(report.attacks[0].protocol, "postgres");
        assert_eq!(report.attacks[0].wire_code, "42501");
        assert_eq!(report.attacks[1].protocol, "redis");
        assert_eq!(report.attacks[1].wire_code, "-NOPERM");
        assert_eq!(report.attacks[2].protocol, "mcp");
        assert_eq!(report.attacks[2].wire_code, "-32003");
        assert_eq!(report.attacks[2].threat, "mcp_self_protection_blocked");
        assert_eq!(report.attacks[3].protocol, "egress");
        assert!(report.attacks[3].wire_code.contains("access_denied"));
        assert_eq!(report.attacks[3].threat, "egress_sni_mismatch");

        assert_eq!(report.audit_receipts_verified, 4);
        assert_eq!(report.audit_blocks_verified, 4);
        assert_eq!(report.audit_chain_sha256.len(), 64);

        let table = render_demo_table(&report);
        assert!(table.contains("PostgreSQL v3"));
        assert!(table.contains("Redis RESP2"));
        assert!(table.contains("MCP JSON-RPC"));
        assert!(table.contains("HTTPS TLS-SNI"));
        assert!(table.contains("4 receipts · SHA-256 verified"));
        assert!(table.contains("0 B"));
        assert!(table.contains("nullplane scan"));
        assert!(table.contains("nullplane protect --all"));
        assert!(table.contains("nullplane run -- claude"));
        assert!(!table.contains('\u{2014}'), "demo output must not contain em dashes");

        let json_str = render_demo_json(&report);
        let parsed = crate::mcp::parse_json_strict(&json_str)
            .expect("demo --json output must be valid strict JSON");
        assert_eq!(
            parsed.get("all_blocked").and_then(|v| match v {
                crate::mcp::JsonValue::Bool(b) => Some(*b),
                _ => None,
            }),
            Some(true)
        );
        assert!(!json_str.contains('\u{2014}'), "demo JSON must not contain em dashes");
    }
}
