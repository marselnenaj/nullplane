//! Tier-2 End-to-End Local TCP Loopback Proxy Benchmark across all 7 Nullplane protocols.
//!
//! Compares Direct TCP Baseline (`client <-> mock upstream`) against Live Nullplane Firewall
//! (`client <-> Nullplane listener <-> mock upstream`) over real `127.0.0.1:0` sockets with
//! `TCP_NODELAY = true` and zero third-party crates.
//!
//! Run with:
//!   `cargo test --release --offline --test benchmark_e2e_suite -- --ignored --nocapture`

#![forbid(unsafe_code)]

use nullplane::a2a::{self, A2aMode, A2aProxyConfig, A2aRuntimeState};
use nullplane::egress::{self, EgressConfig, EgressMode, EgressResolver, EgressRuntimeState};
use nullplane::mcp::{self, McpConfig};
use nullplane::mysql;
use nullplane::policy::GuardMode;
use nullplane::policy_file::SovereignPolicy;
use nullplane::pool::GuardPool;
use nullplane::postgres;
use nullplane::redis;
use nullplane::server::{self, HttpProxyConfig, TlsOffloadConfig};
use nullplane::transport::TlsTransportConfig;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const WARMUP: usize = 100;
const N: usize = 500;

struct TempBenchDir(PathBuf);

impl TempBenchDir {
    fn create() -> Self {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "nullplane-e2e-bench-{}-{ts}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp bench dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempBenchDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct LatencyStats {
    p50_us: f64,
    p90_us: f64,
    p99_us: f64,
    total_secs: f64,
}

fn run_timed<F: FnMut()>(mut f: F) -> LatencyStats {
    for _ in 0..WARMUP {
        f();
    }
    let mut samples_ns = Vec::with_capacity(N);
    let batch_t0 = Instant::now();
    for _ in 0..N {
        let t0 = Instant::now();
        f();
        samples_ns.push(t0.elapsed().as_nanos() as u64);
    }
    let total_secs = batch_t0.elapsed().as_secs_f64().max(1e-9);
    samples_ns.sort_unstable();
    LatencyStats {
        p50_us: samples_ns[N * 50 / 100] as f64 / 1000.0,
        p90_us: samples_ns[N * 90 / 100] as f64 / 1000.0,
        p99_us: samples_ns[N * 99 / 100] as f64 / 1000.0,
        total_secs,
    }
}

fn print_e2e_row(protocol: &str, direct: &LatencyStats, proxy: &LatencyStats) {
    let added_p50 = (proxy.p50_us - direct.p50_us).max(0.0);
    let added_p90 = (proxy.p90_us - direct.p90_us).max(0.0);
    let added_p99 = (proxy.p99_us - direct.p99_us).max(0.0);
    let rps = (N as f64) / proxy.total_secs;
    println!(
        "E2E_ROW | {:<15} | direct_P50={:>7.1} us | proxy_P50={:>7.1} us | added_P50={:>7.1} us | added_P90={:>7.1} us | added_P99={:>7.1} us | rps={:>8.0}",
        protocol, direct.p50_us, proxy.p50_us, added_p50, added_p90, added_p99, rps
    );
}

fn bind_loopback_listener() -> (TcpListener, SocketAddr) {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral loopback listener");
    let addr = l.local_addr().expect("ephemeral local_addr");
    (l, addr)
}

fn stop_mock_server(addr: SocketAddr, stop: &AtomicBool, handle: thread::JoinHandle<()>) {
    stop.store(true, Ordering::Release);
    let _ = TcpStream::connect_timeout(&addr, Duration::from_millis(200));
    let _ = handle.join();
}

fn connect_nodelay(addr: SocketAddr) -> TcpStream {
    let s = TcpStream::connect_timeout(&addr, Duration::from_secs(3))
        .unwrap_or_else(|e| panic!("connect {addr}: {e}"));
    s.set_nodelay(true).expect("set TCP_NODELAY");
    s.set_read_timeout(Some(Duration::from_secs(5)))
        .expect("set read timeout");
    s.set_write_timeout(Some(Duration::from_secs(5)))
        .expect("set write timeout");
    s
}

fn make_pool(domain: &'static str, policy_path: &Path) -> Arc<GuardPool> {
    let pol = SovereignPolicy::load_file(policy_path).expect("load bench policy");
    Arc::new(
        GuardPool::spawn_rules_only(
            GuardMode::Hybrid,
            domain,
            false,
            false,
            false,
            false,
            None,
            None,
            Some(pol),
        )
        .expect("spawn GuardPool")
        .with_no_loopback_behavioral_ban(true)
        .with_conn_limits(Some(256), Some(256))
        .expect("set bench conn limits"),
    )
}

// ============================================================================
// 1. PostgreSQL v3 (Persistent Authenticated Proxied TCP Session)
// ============================================================================

fn build_pg_startup(user: &str, database: &str) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&196_608u32.to_be_bytes());
    body.extend_from_slice(b"user\0");
    body.extend_from_slice(user.as_bytes());
    body.push(0);
    body.extend_from_slice(b"database\0");
    body.extend_from_slice(database.as_bytes());
    body.push(0);
    body.push(0);
    let len = (4 + body.len()) as u32;
    let mut out = Vec::with_capacity(len as usize);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&body);
    out
}

fn build_pg_query(sql: &str) -> Vec<u8> {
    let len = (4 + sql.len() + 1) as u32;
    let mut out = Vec::with_capacity(1 + len as usize);
    out.push(b'Q');
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(sql.as_bytes());
    out.push(0);
    out
}

fn read_pg_until_ready(stream: &mut TcpStream) -> Vec<(u8, Vec<u8>)> {
    let mut msgs = Vec::new();
    loop {
        let mut hdr = [0u8; 5];
        stream.read_exact(&mut hdr).expect("read PG header");
        let mtype = hdr[0];
        let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
        let mut body = vec![0u8; len - 4];
        if !body.is_empty() {
            stream.read_exact(&mut body).expect("read PG body");
        }
        msgs.push((mtype, body));
        if mtype == b'Z' {
            break;
        }
    }
    msgs
}

fn bench_postgres(policy_path: &Path) {
    let up_listener = TcpListener::bind("127.0.0.1:0").expect("bind mock PG");
    let up_addr = up_listener.local_addr().expect("mock PG addr");
    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);

    let up_handle = thread::spawn(move || {
        let mut init_wire = Vec::new();
        init_wire.extend_from_slice(&[b'R', 0, 0, 0, 8, 0, 0, 0, 0]);
        let pbody = b"standard_conforming_strings\0on\0";
        init_wire.push(b'S');
        init_wire.extend_from_slice(&((4 + pbody.len()) as u32).to_be_bytes());
        init_wire.extend_from_slice(pbody);
        init_wire.extend_from_slice(&postgres::build_pg_ready_for_query(b'I'));

        let mut ok_wire = Vec::new();
        let tag = b"SELECT 1\0";
        ok_wire.push(b'C');
        ok_wire.extend_from_slice(&((4 + tag.len()) as u32).to_be_bytes());
        ok_wire.extend_from_slice(tag);
        ok_wire.extend_from_slice(&postgres::build_pg_ready_for_query(b'I'));

        while !stop_srv.load(Ordering::Acquire) {
            match up_listener.accept() {
                Ok((mut s, _)) => {
                    if stop_srv.load(Ordering::Acquire) {
                        let _ = s.shutdown(Shutdown::Both);
                        break;
                    }
                    let init_c = init_wire.clone();
                    let ok_c = ok_wire.clone();
                    thread::spawn(move || {
                        let _ = s.set_nodelay(true);
                        let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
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
                        if s.write_all(&init_c).is_err() || s.flush().is_err() {
                            return;
                        }
                        let mut hdr = [0u8; 5];
                        while s.read_exact(&mut hdr).is_ok() {
                            let mtype = hdr[0];
                            let mlen = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
                            if mlen > 4 {
                                let mut body = vec![0u8; mlen - 4];
                                if s.read_exact(&mut body).is_err() {
                                    break;
                                }
                            }
                            if mtype == b'X' {
                                break;
                            }
                            if mtype == b'Q' {
                                if s.write_all(&ok_c).is_err() || s.flush().is_err() {
                                    break;
                                }
                            }
                        }
                    });
                }
                Err(_) => break,
            }
        }
    });

    let (proxy_listener, proxy_addr) = bind_loopback_listener();
    let pool = make_pool("database_sql", policy_path);
    let up_s = up_addr.to_string();
    thread::spawn(move || {
        let _ = postgres::run_postgres_firewall_with_listener(
            pool,
            proxy_listener,
            &up_s,
            false,
            TlsTransportConfig::default(),
        );
    });

    let run_pg_session = |target: SocketAddr| -> LatencyStats {
        let mut cli = connect_nodelay(target);
        let startup = build_pg_startup("bench_user", "bench_db");
        cli.write_all(&startup).expect("send PG startup");
        cli.flush().expect("flush PG startup");
        let init_msgs = read_pg_until_ready(&mut cli);
        assert!(init_msgs.iter().any(|(t, _)| *t == b'R'));

        let query = build_pg_query(
            "SELECT id, email, role FROM public.users WHERE org_id = 42 ORDER BY id DESC LIMIT 25",
        );
        let stats = run_timed(|| {
            cli.write_all(&query).expect("write PG query");
            cli.flush().expect("flush PG query");
            let msgs = read_pg_until_ready(&mut cli);
            assert!(
                msgs.iter().any(|(t, _)| *t == b'C') && !msgs.iter().any(|(t, _)| *t == b'E'),
                "unexpected PG bench response: {msgs:?}"
            );
        });
        let _ = cli.write_all(&[b'X', 0, 0, 0, 4]);
        let _ = cli.shutdown(Shutdown::Both);
        stats
    };

    let direct = run_pg_session(up_addr);
    let proxy = run_pg_session(proxy_addr);
    print_e2e_row("postgres", &direct, &proxy);

    stop_mock_server(up_addr, &stop, up_handle);
}

// ============================================================================
// 2. MySQL v10 (Persistent Authenticated Proxied TCP Session)
// ============================================================================

fn build_mysql_greeting() -> Vec<u8> {
    let mut payload = Vec::with_capacity(64);
    payload.push(0x0A); // protocol v10
    payload.extend_from_slice(b"8.0.36-bench\0");
    payload.extend_from_slice(&1u32.to_le_bytes()); // conn_id
    payload.extend_from_slice(&[0x41u8; 8]); // auth_plugin_data_part_1
    payload.push(0x00); // filler
    let cap_lo: u16 = 0x0200 | 0x8000 | 0x0008; // PROTOCOL_41 | SECURE_CONNECTION | CONNECT_WITH_DB
    payload.extend_from_slice(&cap_lo.to_le_bytes());
    payload.push(45); // utf8mb4_general_ci
    payload.extend_from_slice(&0x0002u16.to_le_bytes()); // SERVER_STATUS_AUTOCOMMIT
    payload.extend_from_slice(&0x0000u16.to_le_bytes()); // cap_hi
    payload.push(0); // auth_plugin_data_len
    payload.extend_from_slice(&[0u8; 10]); // reserved
    mysql::build_mysql_packet(0, &payload)
}

fn build_mysql_handshake_response41(user: &str, db: &str) -> Vec<u8> {
    let caps: u32 = 0x0000_0200 | 0x0000_8000 | 0x0000_0008;
    let mut payload = Vec::with_capacity(64);
    payload.extend_from_slice(&caps.to_le_bytes());
    payload.extend_from_slice(&(16_777_216u32).to_le_bytes()); // max_packet_size
    payload.push(45); // utf8mb4_general_ci
    payload.extend_from_slice(&[0u8; 23]); // reserved zeros
    payload.extend_from_slice(user.as_bytes());
    payload.push(0);
    payload.push(0); // 0-byte auth_response (CLIENT_SECURE_CONNECTION)
    payload.extend_from_slice(db.as_bytes());
    payload.push(0);
    mysql::build_mysql_packet(1, &payload)
}

fn read_one_mysql_packet(stream: &mut TcpStream, buf: &mut Vec<u8>) -> Option<mysql::MysqlPacket> {
    let mut tmp = [0u8; 4096];
    loop {
        if let Some((pkt, consumed)) = mysql::parse_mysql_packet(buf, 65_536).ok()? {
            buf.drain(..consumed);
            return Some(pkt);
        }
        match stream.read(&mut tmp) {
            Ok(0) | Err(_) => return None,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
        }
    }
}

fn bench_mysql(policy_path: &Path) {
    let up_listener = TcpListener::bind("127.0.0.1:0").expect("bind mock MySQL");
    let up_addr = up_listener.local_addr().expect("mock MySQL addr");
    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);

    let up_handle = thread::spawn(move || {
        let greeting = build_mysql_greeting();
        let ok_payload: [u8; 7] = [0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00];
        let auth_ok = mysql::build_mysql_packet(2, &ok_payload);
        let query_ok = mysql::build_mysql_packet(1, &ok_payload);

        while !stop_srv.load(Ordering::Acquire) {
            match up_listener.accept() {
                Ok((mut s, _)) => {
                    if stop_srv.load(Ordering::Acquire) {
                        let _ = s.shutdown(Shutdown::Both);
                        break;
                    }
                    let g = greeting.clone();
                    let aok = auth_ok.clone();
                    let qok = query_ok.clone();
                    thread::spawn(move || {
                        let _ = s.set_nodelay(true);
                        let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                        if s.write_all(&g).is_err() || s.flush().is_err() {
                            return;
                        }
                        let mut buf = Vec::with_capacity(4096);
                        let Some(hs) = read_one_mysql_packet(&mut s, &mut buf) else {
                            return;
                        };
                        if hs.seq_id != 1 {
                            return;
                        }
                        if s.write_all(&aok).is_err() || s.flush().is_err() {
                            return;
                        }
                        while let Some(pkt) = read_one_mysql_packet(&mut s, &mut buf) {
                            match pkt.payload.first().copied() {
                                Some(0x01) => break, // COM_QUIT
                                Some(0x03) => {
                                    if s.write_all(&qok).is_err() || s.flush().is_err() {
                                        break;
                                    }
                                }
                                _ => break,
                            }
                        }
                    });
                }
                Err(_) => break,
            }
        }
    });

    let (proxy_listener, proxy_addr) = bind_loopback_listener();
    let pool = make_pool("database_sql", policy_path);
    let up_s = up_addr.to_string();
    thread::spawn(move || {
        let _ = mysql::run_mysql_firewall_with_listener(
            pool,
            proxy_listener,
            &up_s,
            false,
            TlsTransportConfig::default(),
        );
    });

    let run_mysql_session = |target: SocketAddr| -> LatencyStats {
        let mut cli = connect_nodelay(target);
        let mut buf = Vec::with_capacity(4096);
        let greeting = read_one_mysql_packet(&mut cli, &mut buf).expect("read MySQL greeting");
        assert_eq!(greeting.seq_id, 0);
        let hs = build_mysql_handshake_response41("bench_user", "app");
        cli.write_all(&hs).expect("write MySQL handshake");
        cli.flush().expect("flush MySQL handshake");
        let auth_rep = read_one_mysql_packet(&mut cli, &mut buf).expect("read MySQL auth OK");
        assert_eq!(auth_rep.payload.first(), Some(&0x00));

        let mut q_payload = vec![0x03];
        q_payload.extend_from_slice(
            b"SELECT id, email, plan FROM app.users WHERE org_id = 42 ORDER BY id DESC LIMIT 25",
        );
        let query_pkt = mysql::build_mysql_packet(0, &q_payload);

        let stats = run_timed(|| {
            cli.write_all(&query_pkt).expect("write MySQL COM_QUERY");
            cli.flush().expect("flush MySQL COM_QUERY");
            let rep = read_one_mysql_packet(&mut cli, &mut buf).expect("read MySQL reply");
            assert_eq!(
                rep.payload.first(),
                Some(&0x00),
                "unexpected MySQL bench reply: {:?}",
                rep.payload
            );
        });
        let _ = cli.write_all(&mysql::build_mysql_packet(0, &[0x01]));
        let _ = cli.shutdown(Shutdown::Both);
        stats
    };

    let direct = run_mysql_session(up_addr);
    let proxy = run_mysql_session(proxy_addr);
    print_e2e_row("mysql", &direct, &proxy);

    stop_mock_server(up_addr, &stop, up_handle);
}

// ============================================================================
// 3. Redis RESP2 (Persistent Proxied TCP Session)
// ============================================================================

fn bench_redis(policy_path: &Path) {
    let up_listener = TcpListener::bind("127.0.0.1:0").expect("bind mock Redis");
    let up_addr = up_listener.local_addr().expect("mock Redis addr");
    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);

    let up_handle = thread::spawn(move || {
        while !stop_srv.load(Ordering::Acquire) {
            match up_listener.accept() {
                Ok((mut s, _)) => {
                    if stop_srv.load(Ordering::Acquire) {
                        let _ = s.shutdown(Shutdown::Both);
                        break;
                    }
                    thread::spawn(move || {
                        let _ = s.set_nodelay(true);
                        let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                        let mut buf = Vec::with_capacity(4096);
                        let mut tmp = [0u8; 4096];
                        loop {
                            match s.read(&mut tmp) {
                                Ok(0) | Err(_) => break,
                                Ok(n) => {
                                    buf.extend_from_slice(&tmp[..n]);
                                    while let Ok((_, used)) =
                                        redis::parse_redis_client_command(&buf)
                                    {
                                        buf.drain(..used);
                                        if s.write_all(b"$12\r\nsession-live\r\n").is_err()
                                            || s.flush().is_err()
                                        {
                                            return;
                                        }
                                    }
                                }
                            }
                        }
                    });
                }
                Err(_) => break,
            }
        }
    });

    let (proxy_listener, proxy_addr) = bind_loopback_listener();
    let pool = make_pool("database_sql", policy_path);
    let up_s = up_addr.to_string();
    thread::spawn(move || {
        let _ = redis::run_redis_firewall_with_listener(
            pool,
            proxy_listener,
            &up_s,
            false,
            TlsTransportConfig::default(),
        );
    });

    let run_redis_session = |target: SocketAddr| -> LatencyStats {
        let mut cli = connect_nodelay(target);
        let cmd = b"*2\r\n$3\r\nGET\r\n$20\r\nsession:user:1049281\r\n";
        let expected = b"$12\r\nsession-live\r\n";
        let mut reply = [0u8; 19];
        let stats = run_timed(|| {
            cli.write_all(cmd).expect("write Redis GET");
            cli.flush().expect("flush Redis GET");
            cli.read_exact(&mut reply).expect("read Redis reply");
            assert_eq!(&reply, expected, "unexpected Redis bench reply");
        });
        let _ = cli.shutdown(Shutdown::Both);
        stats
    };

    let direct = run_redis_session(up_addr);
    let proxy = run_redis_session(proxy_addr);
    print_e2e_row("redis", &direct, &proxy);

    stop_mock_server(up_addr, &stop, up_handle);
}

// ============================================================================
// Shared Inline HTTP/1.1 Mock Upstream & Client Helper
// ============================================================================

fn consume_http_request(stream: &mut TcpStream) -> bool {
    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 2048];
    let hdr_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        match stream.read(&mut tmp) {
            Ok(0) | Err(_) => return false,
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                if buf.len() > 65_536 {
                    return false;
                }
            }
        }
    };
    let head = String::from_utf8_lossy(&buf[..hdr_end - 4]);
    let mut content_len = 0usize;
    for line in head.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse::<usize>().unwrap_or(0);
            }
        }
    }
    while buf.len() < hdr_end + content_len {
        match stream.read(&mut tmp) {
            Ok(0) | Err(_) => return false,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
        }
    }
    true
}

fn spawn_inline_http_mock(
    json_body: &'static str,
) -> (SocketAddr, Arc<AtomicBool>, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock HTTP");
    let addr = listener.local_addr().expect("mock HTTP addr");
    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);
    let resp_wire = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        json_body.len(),
        json_body
    )
    .into_bytes();

    let handle = thread::spawn(move || {
        while !stop_srv.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut s, _)) => {
                    if stop_srv.load(Ordering::Acquire) {
                        let _ = s.shutdown(Shutdown::Both);
                        break;
                    }
                    let _ = s.set_nodelay(true);
                    let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
                    let _ = s.set_write_timeout(Some(Duration::from_secs(3)));
                    if consume_http_request(&mut s) {
                        let _ = s.write_all(&resp_wire);
                        let _ = s.flush();
                    }
                    let _ = s.shutdown(Shutdown::Both);
                }
                Err(_) => break,
            }
        }
    });
    (addr, stop, handle)
}

fn bench_http_roundtrip(target: SocketAddr, req_wire: &[u8]) -> LatencyStats {
    let mut resp_buf = Vec::with_capacity(512);
    run_timed(|| {
        resp_buf.clear();
        let mut cli = connect_nodelay(target);
        cli.write_all(req_wire).expect("write HTTP req");
        cli.flush().expect("flush HTTP req");
        cli.read_to_end(&mut resp_buf).expect("read HTTP resp");
        assert!(
            resp_buf.starts_with(b"HTTP/1.1 200 OK\r\n"),
            "unexpected HTTP bench response: {}",
            String::from_utf8_lossy(&resp_buf)
        );
    })
}

// ============================================================================
// 4. HTTP Reverse Proxy (`server::run_reverse_proxy`)
// ============================================================================

fn bench_http_proxy(policy_path: &Path) {
    let (up_addr, stop, up_handle) = spawn_inline_http_mock(
        r#"{"id":"cmpl-1","object":"chat.completion","choices":[{"message":{"role":"assistant","content":"ok"}}]}"#,
    );

    let (proxy_listener, proxy_addr) = bind_loopback_listener();
    let pool = make_pool("http_waf", policy_path);
    let up_s = up_addr.to_string();
    thread::spawn(move || {
        let _ = server::run_reverse_proxy_with_listener(
            pool,
            proxy_listener,
            &up_s,
            TlsTransportConfig::default(),
            TlsOffloadConfig::default(),
            HttpProxyConfig::default(),
        );
    });

    let body = r#"{"model":"claude-sonnet-4-6","messages":[{"role":"user","content":"Summarize deployment status for workspace service."}]}"#;
    let req_wire = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    )
    .into_bytes();

    let direct = bench_http_roundtrip(up_addr, &req_wire);
    let proxy = bench_http_roundtrip(proxy_addr, &req_wire);
    print_e2e_row("http-proxy", &direct, &proxy);

    stop_mock_server(up_addr, &stop, up_handle);
}

// ============================================================================
// 5. MCP HTTP JSON-RPC 2.0 Proxy (`mcp::run_mcp_http_firewall`)
// ============================================================================

fn bench_mcp_http(policy_path: &Path) {
    let (up_addr, stop, up_handle) = spawn_inline_http_mock(
        r#"{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"fn main() {}"}]}}"#,
    );

    let (proxy_listener, proxy_addr) = bind_loopback_listener();
    let pool = make_pool("ai_agent", policy_path);
    let up_s = up_addr.to_string();
    let cfg = McpConfig {
        readonly: true,
        allow_tools: vec!["read_file".into(), "list_directory".into()],
        ..McpConfig::default()
    };
    thread::spawn(move || {
        let _ = mcp::run_mcp_http_firewall_with_listener(
            pool,
            proxy_listener,
            &up_s,
            cfg,
            TlsTransportConfig::default(),
        );
    });

    let body = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/srv/workspace/src/main.rs"}}}"#;
    let req_wire = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    )
    .into_bytes();

    let direct = bench_http_roundtrip(up_addr, &req_wire);
    let proxy = bench_http_roundtrip(proxy_addr, &req_wire);
    print_e2e_row("mcp-http", &direct, &proxy);

    stop_mock_server(up_addr, &stop, up_handle);
}

// ============================================================================
// 6. Google A2A JSON-RPC 2.0 Proxy (`a2a::run_a2a_proxy_with_listener`)
// ============================================================================

fn bench_a2a_proxy(policy_path: &Path) {
    let (up_addr, stop, up_handle) = spawn_inline_http_mock(
        r#"{"jsonrpc":"2.0","id":"task-1","result":{"id":"t1","status":{"state":"completed"}}}"#,
    );

    let proxy_listener = TcpListener::bind("127.0.0.1:0").expect("bind A2A proxy");
    let proxy_addr = proxy_listener.local_addr().expect("A2A proxy addr");
    let state = Arc::new(
        A2aRuntimeState::new(A2aProxyConfig {
            listen: proxy_addr.to_string(),
            upstream: up_addr.to_string(),
            mode: A2aMode::Enforce,
            policy_path: Some(policy_path.to_path_buf()),
            ..A2aProxyConfig::default()
        })
        .expect("init A2A state"),
    );
    thread::spawn(move || {
        let _ = a2a::run_a2a_proxy_with_listener(proxy_listener, state);
    });

    let body = r#"{"jsonrpc":"2.0","id":"task-1","method":"tasks/send","params":{"id":"t1","message":{"role":"user","parts":[{"type":"text","text":"Summarize quarterly telemetry metrics for workspace."}]}}}"#;
    let req_wire = format!(
        "POST /a2a HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    )
    .into_bytes();

    let direct = bench_http_roundtrip(up_addr, &req_wire);
    let proxy = bench_http_roundtrip(proxy_addr, &req_wire);
    print_e2e_row("a2a-proxy", &direct, &proxy);

    stop_mock_server(up_addr, &stop, up_handle);
}

// ============================================================================
// 7. HTTPS CONNECT / PQ-TLS-SNI (`egress::run_egress_proxy_with_listener`)
// ============================================================================

fn build_pq_tls13_client_hello_1900b(sni: &str) -> Vec<u8> {
    fn push_ext(exts: &mut Vec<u8>, ext_type: u16, data: &[u8]) {
        exts.extend_from_slice(&ext_type.to_be_bytes());
        exts.extend_from_slice(&(data.len() as u16).to_be_bytes());
        exts.extend_from_slice(data);
    }

    let mut exts = Vec::with_capacity(1_850);
    push_ext(&mut exts, 0x2a2a, &[]);
    let sni_bytes = sni.as_bytes();
    let list_len = (1 + 2 + sni_bytes.len()) as u16;
    let mut sni_data = Vec::with_capacity(2 + list_len as usize);
    sni_data.extend_from_slice(&list_len.to_be_bytes());
    sni_data.push(0x00);
    sni_data.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
    sni_data.extend_from_slice(sni_bytes);
    push_ext(&mut exts, 0x0000, &sni_data);
    push_ext(&mut exts, 0x0017, &[]);
    push_ext(&mut exts, 0xff01, &[0x00]);
    push_ext(
        &mut exts,
        0x000a,
        &[
            0x00, 0x0a, 0x4a, 0x4a, 0x11, 0xec, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18,
        ],
    );
    push_ext(&mut exts, 0x000b, &[0x01, 0x00]);
    push_ext(&mut exts, 0x0023, &[]);
    push_ext(
        &mut exts,
        0x0010,
        &[
            0x00, 0x0c, 0x02, b'h', b'2', 0x08, b'h', b't', b't', b'p', b'/', b'1', b'.', b'1',
        ],
    );
    push_ext(&mut exts, 0x0005, &[0x01, 0x00, 0x00, 0x00, 0x00]);
    push_ext(
        &mut exts,
        0x000d,
        &[
            0x00, 0x14, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03, 0x08, 0x05, 0x05, 0x01,
            0x08, 0x06, 0x06, 0x01, 0x08, 0x07, 0x08, 0x08,
        ],
    );
    push_ext(&mut exts, 0x0012, &[]);

    // X25519MLKEM768 (0x11ec, 1,216 B) + GREASE + x25519 fallback key_share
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

    push_ext(&mut exts, 0x002d, &[0x01, 0x01]);
    push_ext(
        &mut exts,
        0x002b,
        &[0x06, 0x6a, 0x6a, 0x03, 0x04, 0x03, 0x03],
    );
    push_ext(&mut exts, 0x001b, &[0x02, 0x00, 0x02]);

    let fixed_prefix = 4 + 2 + 32 + 33 + 34 + 2 + 2;
    let target_hs = 1_900usize;
    let cur = fixed_prefix + exts.len();
    if cur + 4 < target_hs {
        let pad = vec![0u8; target_hs - cur - 4];
        push_ext(&mut exts, 0x0015, &pad);
    }

    let mut ch_body = Vec::with_capacity(110 + exts.len());
    ch_body.extend_from_slice(&[0x03, 0x03]);
    ch_body.extend_from_slice(&[0xAB; 32]);
    ch_body.push(32);
    ch_body.extend_from_slice(&[0x5A; 32]);
    const CIPHER_SUITES: [u16; 16] = [
        0x0a0a, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013,
        0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
    ];
    ch_body.extend_from_slice(&((CIPHER_SUITES.len() * 2) as u16).to_be_bytes());
    for cs in CIPHER_SUITES {
        ch_body.extend_from_slice(&cs.to_be_bytes());
    }
    ch_body.extend_from_slice(&[0x01, 0x00]);
    ch_body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    ch_body.extend_from_slice(&exts);

    let hs_len = ch_body.len();
    let mut hs = Vec::with_capacity(4 + hs_len);
    hs.push(0x01);
    hs.push(((hs_len >> 16) & 0xFF) as u8);
    hs.push(((hs_len >> 8) & 0xFF) as u8);
    hs.push((hs_len & 0xFF) as u8);
    hs.extend_from_slice(&ch_body);

    let mut record = Vec::with_capacity(5 + hs.len());
    record.extend_from_slice(&[0x16, 0x03, 0x01]);
    record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    record.extend_from_slice(&hs);
    record
}

fn bench_egress_tls_sni() {
    let up_listener = TcpListener::bind("127.0.0.1:0").expect("bind mock TLS upstream");
    let up_addr = up_listener.local_addr().expect("mock TLS addr");
    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);

    let up_handle = thread::spawn(move || {
        let mut body_buf = vec![0u8; 4096];
        while !stop_srv.load(Ordering::Acquire) {
            match up_listener.accept() {
                Ok((mut s, _)) => {
                    if stop_srv.load(Ordering::Acquire) {
                        let _ = s.shutdown(Shutdown::Both);
                        break;
                    }
                    let _ = s.set_nodelay(true);
                    let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
                    let _ = s.set_write_timeout(Some(Duration::from_secs(3)));
                    let mut hdr = [0u8; 5];
                    if s.read_exact(&mut hdr).is_ok() && hdr[0] == 0x16 {
                        let rlen = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
                        if rlen <= body_buf.len() && s.read_exact(&mut body_buf[..rlen]).is_ok() {
                            let _ = s.write_all(b"OK-TLS-ACK");
                            let _ = s.flush();
                        }
                    }
                    let _ = s.shutdown(Shutdown::Both);
                }
                Err(_) => break,
            }
        }
    });

    let proxy_listener = TcpListener::bind("127.0.0.1:0").expect("bind egress proxy");
    let proxy_addr = proxy_listener.local_addr().expect("egress proxy addr");
    let allow_domains: Vec<String> = vec![
        "api.anthropic.com".into(),
        "api.openai.com".into(),
        "generativelanguage.googleapis.com".into(),
        "api.x.ai".into(),
        "claude.ai".into(),
        "console.anthropic.com".into(),
        "platform.claude.com".into(),
        "downloads.claude.ai".into(),
        "chatgpt.com".into(),
        "auth.openai.com".into(),
        "api.github.com".into(),
        "github.com".into(),
        "raw.githubusercontent.com".into(),
        "objects.githubusercontent.com".into(),
        "registry.npmjs.org".into(),
        "pypi.org".into(),
        "files.pythonhosted.org".into(),
        "crates.io".into(), // index 17
    ];
    let ecfg = EgressConfig {
        listen: "127.0.0.1:0".into(),
        mode: EgressMode::Enforce,
        allow_domains,
        allow_ports: vec![443],
        allow_ports_explicit: true,
        require_tls: true,
        require_tls_explicit: true,
        block_ech: true,
        block_ech_explicit: true,
        allow_private: true,
        allow_private_explicit: true,
        max_conns: 256,
        timeout_secs: 5,
        ..EgressConfig::default()
    };
    let resolver: EgressResolver = Arc::new(move |host: &str, _port: u16| {
        if host.eq_ignore_ascii_case("crates.io") {
            Ok(vec![up_addr])
        } else {
            Err(format!("offline bench DNS miss for '{host}'"))
        }
    });
    let state = Arc::new(EgressRuntimeState::new_with_resolver(ecfg, resolver).expect("egress state"));
    thread::spawn(move || {
        let _ = egress::run_egress_proxy_with_listener(proxy_listener, state);
    });

    let pq_hello = build_pq_tls13_client_hello_1900b("crates.io");
    assert!(pq_hello.len() >= 1_850, "expected ~1,900 B PQ ClientHello");
    let connect_req = b"CONNECT crates.io:443 HTTP/1.1\r\nHost: crates.io:443\r\n\r\n";
    let expected_est = b"HTTP/1.1 200 Connection Established\r\n\r\n";

    let mut ack_buf = Vec::with_capacity(32);
    let direct = run_timed(|| {
        ack_buf.clear();
        let mut cli = connect_nodelay(up_addr);
        cli.write_all(&pq_hello).expect("direct write PQ hello");
        cli.flush().expect("direct flush PQ hello");
        cli.read_to_end(&mut ack_buf).expect("direct read TLS ack");
        assert_eq!(ack_buf.as_slice(), b"OK-TLS-ACK");
    });

    let mut est_buf = [0u8; 39];
    let proxy = run_timed(|| {
        ack_buf.clear();
        let mut cli = connect_nodelay(proxy_addr);
        cli.write_all(connect_req).expect("proxy write CONNECT");
        cli.flush().expect("proxy flush CONNECT");
        cli.read_exact(&mut est_buf).expect("proxy read 200 Established");
        assert_eq!(&est_buf, expected_est);
        cli.write_all(&pq_hello).expect("proxy write PQ hello");
        cli.flush().expect("proxy flush PQ hello");
        cli.read_to_end(&mut ack_buf).expect("proxy read TLS ack");
        assert_eq!(ack_buf.as_slice(), b"OK-TLS-ACK");
    });
    print_e2e_row("egress-tls-sni", &direct, &proxy);

    stop_mock_server(up_addr, &stop, up_handle);
}

#[test]
#[ignore]
fn bench_tier2_e2e_tcp_proxy_overhead() {
    let tmp = TempBenchDir::create();
    let policy_path = tmp.path().join("bench_policy.conf");
    std::fs::write(
        &policy_path,
        "pg_allow_tables = public.users, public.orders\n\
         mysql_allow_tables = app.users, app.orders\n\
         redis_allow_prefixes = session:, cache:\n\
         mcp_allow_tools = read_file, list_directory\n\
         tool_arg_allow_paths = /srv/workspace\n\
         block_keyword = pg_shadow\n\
         camel_mode = balanced\n",
    )
    .expect("write bench policy file");

    println!("========================================================================================================================");
    println!(
        " Nullplane v{} - Tier-2 Live Loopback TCP Direct vs Through-Nullplane E2E Benchmark ({}/{})",
        env!("CARGO_PKG_VERSION"),
        std::env::consts::OS,
        std::env::consts::ARCH
    );
    println!(
        " Sockets: 127.0.0.1 TCP_NODELAY=true | WARMUP={WARMUP} | N={N} | Zero External Crates"
    );
    println!("========================================================================================================================");

    bench_postgres(&policy_path);
    bench_mysql(&policy_path);
    bench_redis(&policy_path);
    bench_http_proxy(&policy_path);
    bench_mcp_http(&policy_path);
    bench_a2a_proxy(&policy_path);
    bench_egress_tls_sni();

    println!("========================================================================================================================");
}
