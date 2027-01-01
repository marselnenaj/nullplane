//! Real-Time RFC 5424 Structured Syslog SIEM Alerter (UDP and RFC 6587 TCP, Zero External Crates).
//!
//! Designed for SOC integration (Splunk, QRadar, Wazuh, Graylog, Sentinel, Elastic) under strict
//! air-gapped & high-load guarantees:
//! - **Zero Custom TLS / Encryption:** Nullplane intentionally contains zero hand-rolled TLS or
//!   asymmetric crypto. Use `udp://` or `tcp://` (RFC 6587 octet-counting `<len> <syslog-msg>`)
//!   over loopback/WireGuard, or forward `tcp://127.0.0.1:<port>` through an audited local TLS
//!   relay (`stunnel`, `rsyslog-gnutls`, or Vector) for RFC 5425 Syslog-over-TLS.
//! - **Zero Hot-Path Blocking:** Bounded `mpsc::sync_channel(256)` with `try_send()` only — a slow
//!   or unreachable SIEM server can NEVER stall the firewall pool.
//! - **Bounded Shutdown Drain (`<= 1.5s`):** Even against a tarpitted/blackholed TCP receiver,
//!   `Drop` enforces a hard total drain deadline so `SIGTERM` never exceeds systemd `TimeoutStopSec`.
//! - **RFC 5424 §6.3.3.2 Injection-Proof Escaping:** Escapes `\`, `"`, and `]` inside all SD-PARAM
//!   values, strips ALL Unicode control chars & line breaks (`U+2028`/`U+2029`), and enforces strict
//!   UTF-8 **byte** caps so every frame is provably valid RFC 5424 and `<= 1400` bytes (MTU-safe).
//! - **Configurable Enterprise PEN (`sd_id`):** Defaults to `nullplane@0`; operators with an
//!   IANA Private Enterprise Number configure their own PEN (never uses RFC 5612 documentation PENs).
//! - **Pinned Startup Resolution:** Resolves `--syslog` once at startup, rejects unspecified/multicast/
//!   broadcast/port-0 targets, and uses unconnected UDP `send_to` to avoid sticky `ECONNREFUSED` drops.

use crate::audit::scrub_path_params;
use std::io::Write;
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_QUEUE_LEN: usize = 256;
const MAX_FRAME_BYTES: usize = 1400;
const SHUTDOWN_DRAIN_BUDGET: Duration = Duration::from_millis(1500);
/// Default RFC 5424 §6.3.2 Structured Data ID (`<name>@<PEN>`).
///
/// Uses placeholder PEN `0` (`nullplane@0`). Operators registered with an IANA Private
/// Enterprise Number (PEN) SHOULD configure their organization's enterprise PEN via
/// [`SiemConfig::with_sd_id`], `?sd_id=nullplane@<PEN>` in `--syslog`, or `NULLPLANE_SIEM_SD_ID`.
pub const DEFAULT_SD_ID: &str = "nullplane@0";
/// Maximum RFC 5424 4-digit UTC year timestamp (`9999-12-31T23:59:59.999Z`).
const MAX_RFC5424_UNIX_MS: u128 = 253_402_300_799_999;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SiemTransport {
    Udp,
    Tcp,
}

#[derive(Clone, Debug)]
pub struct SiemConfig {
    pub transport: SiemTransport,
    pub target: SocketAddr,
    pub alert_all: bool,
    /// Configurable RFC 5424 SD-ID (`<name>@<PEN>`), defaulting to [`DEFAULT_SD_ID`] (`nullplane@0`).
    pub sd_id: String,
}

/// Validates an RFC 5424 §6.3.2 private SD-ID (`<name>@<PEN>`, <= 32 PRINTUSASCII chars,
/// forbidding `'='`, `' '`, `']'`, `'"'`, with numeric enterprise PEN after `'@'`).
pub fn validate_sd_id(sd_id: &str) -> Result<(), String> {
    if sd_id.is_empty() || sd_id.len() > 32 {
        return Err(format!(
            "invalid RFC 5424 SD-ID '{sd_id}': length must be 1..=32 bytes"
        ));
    }
    if !sd_id.bytes().all(|b| {
        (0x21..=0x7E).contains(&b) && !matches!(b, b'=' | b' ' | b']' | b'"')
    }) {
        return Err(format!(
            "invalid RFC 5424 SD-ID '{sd_id}': contains forbidden or non-ASCII characters"
        ));
    }
    let Some((name, pen)) = sd_id.split_once('@') else {
        return Err(format!(
            "invalid RFC 5424 SD-ID '{sd_id}': private SD-ID must follow '<name>@<PEN>' (e.g. 'nullplane@0')"
        ));
    };
    if name.is_empty() || name.contains('@') || pen.is_empty() || pen.contains('@') {
        return Err(format!(
            "invalid RFC 5424 SD-ID '{sd_id}': malformed '<name>@<PEN>' structure"
        ));
    }
    // RFC 5424 §7.2.2 enterpriseId: digits with optional dotted sub-identifiers (no leading/trailing/empty dot).
    for part in pen.split('.') {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!(
                "invalid RFC 5424 SD-ID '{sd_id}': PEN '{pen}' must be numeric (e.g. '0' or '59999')"
            ));
        }
    }
    Ok(())
}

impl SiemConfig {
    /// Parses `[udp://|tcp://]<host>:<port>[?sd_id=<name>@<PEN>]`, validates target safety, and
    /// resolves a pinned `SocketAddr`.
    pub fn parse(spec: &str, alert_all: bool) -> Result<Self, String> {
        let s = spec.trim();
        if s.is_empty() {
            return Err("--syslog target must not be empty".into());
        }
        let (transport, rest) = if let Some(r) = s.strip_prefix("udp://") {
            (SiemTransport::Udp, r)
        } else if let Some(r) = s.strip_prefix("tcp://") {
            (SiemTransport::Tcp, r)
        } else if s.starts_with("tls://") {
            return Err(
                "Nullplane intentionally contains zero hand-rolled TLS; for encrypted RFC 5425 syslog, point --syslog tcp://127.0.0.1:<port> at a local audited TLS relay (stunnel, rsyslog-gnutls, Vector, or WireGuard)."
                    .into(),
            );
        } else if s.contains("://") {
            return Err(format!(
                "unsupported --syslog scheme in '{s}' (use udp://host:port, tcp://host:port, or host:port)"
            ));
        } else {
            (SiemTransport::Udp, s)
        };

        let (addr_part, query_opt) = match rest.split_once('?') {
            Some((a, q)) => (a, Some(q)),
            None => (rest, None),
        };
        if addr_part.contains('@') || addr_part.contains('/') {
            return Err(format!(
                "invalid --syslog authority '{addr_part}' (credentials and URL paths are rejected)"
            ));
        }

        let target = addr_part
            .to_socket_addrs()
            .map_err(|e| format!("resolve --syslog '{addr_part}': {e}"))?
            .next()
            .ok_or_else(|| format!("--syslog '{addr_part}' resolved to no addresses"))?;
        if target.port() == 0 {
            return Err("--syslog port must be non-zero (1..=65535)".into());
        }
        let ip = target.ip();
        if ip.is_unspecified()
            || ip.is_multicast()
            || matches!(ip, IpAddr::V4(v4) if v4.is_broadcast())
        {
            return Err(format!(
                "--syslog target '{target}' rejected (unspecified, multicast, or broadcast address)"
            ));
        }

        let mut sd_id = match std::env::var("NULLPLANE_SIEM_SD_ID") {
            Ok(v) if !v.trim().is_empty() => {
                let trimmed = v.trim().to_string();
                validate_sd_id(&trimmed)?;
                trimmed
            }
            _ => DEFAULT_SD_ID.to_string(),
        };

        if let Some(query) = query_opt {
            if query.is_empty() {
                return Err("--syslog query string cannot be empty".into());
            }
            for pair in query.split('&') {
                let Some((k, v)) = pair.split_once('=') else {
                    return Err(format!("malformed --syslog query parameter '{pair}'"));
                };
                if v.is_empty() {
                    return Err(format!("empty value for --syslog query parameter '{k}'"));
                }
                match k {
                    "sd_id" => {
                        validate_sd_id(v)?;
                        sd_id = v.to_string();
                    }
                    other => {
                        return Err(format!("unsupported --syslog query parameter '{other}'"));
                    }
                }
            }
        }

        Ok(Self {
            transport,
            target,
            alert_all,
            sd_id,
        })
    }

    /// Overrides the RFC 5424 Structured Data ID (`<name>@<PEN>`).
    /// Operators should configure their own IANA Private Enterprise Number (`nullplane@<PEN>`).
    #[allow(dead_code)]
    pub fn with_sd_id(mut self, sd_id: impl Into<String>) -> Result<Self, String> {
        let s = sd_id.into();
        validate_sd_id(&s)?;
        self.sd_id = s;
        Ok(self)
    }
}

pub struct SiemAlert<'a> {
    pub msgid: &'a str,
    pub action: &'a str,
    pub domain: &'a str,
    pub threat: &'a str,
    pub severity: u8,
    pub method: &'a str,
    pub path: &'a str,
    pub client: &'a str,
    pub enclave_id: usize,
    pub boot_epoch: u64,
    pub receipt_sha256: &'a str,
    pub tpm2_pcr16: Option<&'a str>,
}

/// Structured RFC 5424 SIEM alert for v6.4.0 Lever #5 CaMeL provenance/capability violations.
pub struct SiemCamelAlert<'a> {
    pub action: &'a str,
    pub threat: &'a str,
    pub origin: &'a str,
    pub sink_class: &'a str,
    pub source_tool: &'a str,
    pub sink_tool: &'a str,
    pub value_match: bool,
    pub provenance_sha256: Option<&'a str>,
    pub client: &'a str,
    pub enclave_id: usize,
    pub boot_epoch: u64,
    pub receipt_sha256: &'a str,
    pub tpm2_pcr16: Option<&'a str>,
}

pub struct SiemCounters {
    pub alerts_sent: AtomicU64,
    pub alerts_dropped: AtomicU64,
    pub send_errors: AtomicU64,
}

impl SiemCounters {
    const fn new() -> Self {
        Self {
            alerts_sent: AtomicU64::new(0),
            alerts_dropped: AtomicU64::new(0),
            send_errors: AtomicU64::new(0),
        }
    }
}

pub struct SiemAlerter {
    pub alert_all: bool,
    sd_id: String,
    hostname: String,
    pid: u32,
    tx: Option<SyncSender<String>>,
    shutting_down: Arc<AtomicBool>,
    pub counters: Arc<SiemCounters>,
    worker: Option<JoinHandle<()>>,
}

impl SiemAlerter {
    pub fn start(cfg: SiemConfig) -> Result<Self, String> {
        validate_sd_id(&cfg.sd_id)?;
        let (tx, rx) = mpsc::sync_channel::<String>(MAX_QUEUE_LEN);
        let shutting_down = Arc::new(AtomicBool::new(false));
        let counters = Arc::new(SiemCounters::new());

        let sd_flag = Arc::clone(&shutting_down);
        let cnt_clone = Arc::clone(&counters);
        let transport = cfg.transport;
        let target = cfg.target;
        let sd_id = cfg.sd_id.clone();

        // Pre-bind unconnected UDP socket eagerly (unconnected `send_to` avoids sticky Linux ICMP ECONNREFUSED drops!).
        let udp_sock = if transport == SiemTransport::Udp {
            let bind_addr = if target.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
            let sock = UdpSocket::bind(bind_addr)
                .map_err(|e| format!("bind SIEM UDP socket {bind_addr}: {e}"))?;
            sock.set_write_timeout(Some(Duration::from_millis(500)))
                .map_err(|e| format!("set SIEM UDP write timeout: {e}"))?;
            Some(sock)
        } else {
            None
        };

        eprintln!(
            "[NULLPLANE SIEM] RFC 5424 structured syslog active -> {:?} {} (sd_id={}, alert_all={})",
            transport, target, sd_id, cfg.alert_all
        );

        let worker = std::thread::Builder::new()
            .name("nullplane-siem".into())
            .spawn(move || match transport {
                SiemTransport::Udp => {
                    let Some(sock) = udp_sock else { return; };
                    while let Ok(frame) = rx.recv() {
                        if sock.send_to(frame.as_bytes(), target).is_ok() {
                            cnt_clone.alerts_sent.fetch_add(1, Ordering::Relaxed);
                        } else {
                            cnt_clone.send_errors.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                SiemTransport::Tcp => {
                    let mut stream: Option<TcpStream> = None;
                    let mut next_retry = Instant::now();
                    let mut shutdown_deadline: Option<Instant> = None;
                    while let Ok(frame) = rx.recv() {
                        let is_sd = sd_flag.load(Ordering::Acquire);
                        if is_sd && shutdown_deadline.is_none() {
                            shutdown_deadline = Some(Instant::now() + SHUTDOWN_DRAIN_BUDGET);
                        }
                        if let Some(dl) = shutdown_deadline {
                            if Instant::now() >= dl {
                                cnt_clone.send_errors.fetch_add(1, Ordering::Relaxed);
                                continue;
                            }
                        }

                        let wire = format_rfc5425_frame(&frame);
                        let mut delivered = false;
                        for attempt in 0..2 {
                            let is_sd_now = sd_flag.load(Ordering::Acquire);
                            if is_sd_now && shutdown_deadline.is_none() {
                                shutdown_deadline = Some(Instant::now() + SHUTDOWN_DRAIN_BUDGET);
                            }
                            let io_timeout = match shutdown_deadline {
                                Some(dl) => {
                                    let rem = dl.saturating_duration_since(Instant::now());
                                    if rem.is_zero() {
                                        break;
                                    }
                                    rem.min(Duration::from_secs(2))
                                }
                                None => Duration::from_secs(2),
                            };

                            if stream.is_none() {
                                if is_sd_now && attempt > 0 {
                                    break;
                                }
                                if attempt == 0 && Instant::now() < next_retry {
                                    break;
                                }
                                match TcpStream::connect_timeout(&target, io_timeout) {
                                    Ok(s) => {
                                        let _ = s.set_write_timeout(Some(io_timeout));
                                        let _ = s.set_nodelay(true);
                                        stream = Some(s);
                                    }
                                    Err(_) => {
                                        next_retry = Instant::now() + Duration::from_secs(1);
                                        if is_sd_now {
                                            // Do not stall shutdown across remaining queued frames!
                                            shutdown_deadline = Some(Instant::now());
                                        }
                                        break;
                                    }
                                }
                            }
                            if let Some(ref mut s) = stream {
                                let _ = s.set_write_timeout(Some(io_timeout));
                                if s.write_all(wire.as_bytes()).is_ok() && s.flush().is_ok() {
                                    delivered = true;
                                    break;
                                } else {
                                    stream = None;
                                    next_retry = Instant::now() + Duration::from_secs(1);
                                    if is_sd_now {
                                        shutdown_deadline = Some(Instant::now());
                                        break;
                                    }
                                }
                            }
                        }
                        if delivered {
                            cnt_clone.alerts_sent.fetch_add(1, Ordering::Relaxed);
                        } else {
                            cnt_clone.send_errors.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            })
            .map_err(|e| format!("spawn SIEM worker thread: {e}"))?;

        Ok(Self {
            alert_all: cfg.alert_all,
            sd_id,
            hostname: detect_hostname(),
            pid: std::process::id(),
            tx: Some(tx),
            shutting_down,
            counters,
            worker: Some(worker),
        })
    }

    /// Formats and enqueues an RFC 5424 alert WITHOUT EVER blocking the caller.
    pub fn emit(&self, alert: &SiemAlert<'_>) -> bool {
        let frame = format_rfc5424_with_sd_id(
            &self.hostname,
            self.pid,
            now_unix_ms(),
            &self.sd_id,
            alert,
        );
        self.enqueue_frame(frame)
    }

    /// Formats and enqueues a structured RFC 5424 CaMeL violation alert WITHOUT blocking the caller.
    pub fn emit_camel_violation(&self, alert: &SiemCamelAlert<'_>) -> bool {
        let frame = format_rfc5424_camel_violation(
            &self.hostname,
            self.pid,
            now_unix_ms(),
            &self.sd_id,
            alert,
        );
        self.enqueue_frame(frame)
    }

    fn enqueue_frame(&self, frame: String) -> bool {
        if let Some(ref tx) = self.tx {
            match tx.try_send(frame) {
                Ok(()) => true,
                Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {
                    self.counters.alerts_dropped.fetch_add(1, Ordering::Relaxed);
                    false
                }
            }
        } else {
            false
        }
    }
}

impl Drop for SiemAlerter {
    fn drop(&mut self) {
        self.shutting_down.store(true, Ordering::Release);
        // Close channel first so background sender finishes bounded drain and exits cleanly.
        self.tx = None;
        if let Some(h) = self.worker.take() {
            let _ = h.join();
        }
    }
}

/// Encodes an RFC 5424 syslog message with RFC 5425 §4.3 / RFC 6587 §3.4.1 octet-counting framing
/// (`"<byte-len> <syslog-msg>"`), where `<byte-len>` is the exact UTF-8 octet count of `syslog_msg`.
pub fn format_rfc5425_frame(syslog_msg: &str) -> String {
    format!("{} {}", syslog_msg.len(), syslog_msg)
}

/// Formats an RFC 5424 Structured Syslog message (provably `<= 1400` UTF-8 bytes) with strict SD-PARAM escaping,
/// using the default SD-ID ([`DEFAULT_SD_ID`], `nullplane@0`).
#[allow(dead_code)]
pub fn format_rfc5424(hostname: &str, pid: u32, unix_ms: u128, a: &SiemAlert<'_>) -> String {
    format_rfc5424_with_sd_id(hostname, pid, unix_ms, DEFAULT_SD_ID, a)
}

/// Formats an RFC 5424 Structured Syslog message (provably `<= 1400` UTF-8 bytes) with strict SD-PARAM escaping
/// and an explicit configurable SD-ID (`<name>@<PEN>`). Falls back to [`DEFAULT_SD_ID`] if `sd_id` is invalid.
pub fn format_rfc5424_with_sd_id(
    hostname: &str,
    pid: u32,
    unix_ms: u128,
    sd_id: &str,
    a: &SiemAlert<'_>,
) -> String {
    let safe_sd_id = if validate_sd_id(sd_id).is_ok() {
        sd_id
    } else {
        DEFAULT_SD_ID
    };
    // Facility 10 (security/authorization = authpriv): PRI = 10*8 + sev
    let syslog_sev: u8 = if a.severity >= 9 {
        2 // Critical
    } else if a.severity >= 7 {
        3 // Error
    } else if a.severity >= 4 {
        4 // Warning
    } else {
        5 // Notice
    };
    let pri: u8 = 80 + syslog_sev;
    let ts = format_rfc5424_timestamp(unix_ms);
    let host = sanitize_header_token(hostname, 64);
    let msgid = sanitize_header_token(a.msgid, 32);

    // GDPR Art. 9 / Credential Minimization: strip `?query`, `#fragment`, and `;matrix` params
    // BEFORE formatting either RFC 5424 SD-PARAM `path="..."` OR the human-readable MSG body!
    let raw_path_base = scrub_path_params(a.path);
    let clean_path = if raw_path_base.is_empty() && !a.path.is_empty() {
        "/"
    } else {
        raw_path_base
    };

    // Strict UTF-8 byte caps guarantee `header_and_sd` is ALWAYS < 850 bytes (never exceeds MAX_FRAME_BYTES!).
    let act = escape_sd_value(a.action, 16);
    let dom = escape_sd_value(a.domain, 24);
    let thr = escape_sd_value(a.threat, 64);
    let meth = escape_sd_value(a.method, 16);
    let path = escape_sd_value(clean_path, 160);
    let cli = escape_sd_value(a.client, 64);
    let rec = escape_sd_value(a.receipt_sha256, 64);
    let pcr = escape_sd_value(a.tpm2_pcr16.unwrap_or("none"), 64);

    let header_and_sd = format!(
        "<{pri}>1 {ts} {host} nullplane {pid} {msgid} \
         [{safe_sd_id} action=\"{act}\" domain=\"{dom}\" threat=\"{thr}\" severity=\"{}\" \
         method=\"{meth}\" path=\"{path}\" client=\"{cli}\" enclave=\"{}\" epoch=\"{}\" \
         receipt=\"{rec}\" pcr16=\"{pcr}\"]",
        a.severity.min(10),
        a.enclave_id,
        a.boot_epoch,
    );

    let msg = sanitize_msg(
        &format!(
            "nullplane {} threat={} severity={} domain={} method={} path={}",
            a.action,
            a.threat,
            a.severity.min(10),
            a.domain,
            a.method,
            clean_path,
        ),
        256,
    );

    let mut full = String::with_capacity((header_and_sd.len() + 1 + msg.len()).min(MAX_FRAME_BYTES));
    full.push_str(&header_and_sd);
    if full.len() + 1 < MAX_FRAME_BYTES {
        full.push(' ');
        let rem = MAX_FRAME_BYTES - full.len();
        full.push_str(truncate_utf8(&msg, rem));
    }
    full
}

/// Formats an RFC 5424 Structured Syslog message for a v6.4.0 CaMeL information-flow violation
/// (provably `<= 1400` UTF-8 bytes) with strict SD-PARAM escaping.
pub fn format_rfc5424_camel_violation(
    hostname: &str,
    pid: u32,
    unix_ms: u128,
    sd_id: &str,
    a: &SiemCamelAlert<'_>,
) -> String {
    let safe_sd_id = if validate_sd_id(sd_id).is_ok() {
        sd_id
    } else {
        DEFAULT_SD_ID
    };
    let syslog_sev: u8 = if a.action == "BLOCK" { 2 } else { 4 };
    let pri: u8 = 80 + syslog_sev;
    let ts = format_rfc5424_timestamp(unix_ms);
    let host = sanitize_header_token(hostname, 64);

    let act = escape_sd_value(a.action, 16);
    let thr = escape_sd_value(a.threat, 48);
    let orig = escape_sd_value(a.origin, 64);
    let sink_cls = escape_sd_value(a.sink_class, 32);
    let src_tool = escape_sd_value(a.source_tool, 64);
    let snk_tool = escape_sd_value(a.sink_tool, 64);
    let vm = if a.value_match { "true" } else { "false" };
    let prov = escape_sd_value(a.provenance_sha256.unwrap_or("none"), 64);
    let cli = escape_sd_value(a.client, 64);
    let rec = escape_sd_value(a.receipt_sha256, 64);
    let pcr = escape_sd_value(a.tpm2_pcr16.unwrap_or("none"), 64);

    let header_and_sd = format!(
        "<{pri}>1 {ts} {host} nullplane {pid} CAMEL_FLOW_VIOLATION \
         [{safe_sd_id} action=\"{act}\" domain=\"ai_agent\" threat=\"{thr}\" \
         origin=\"{orig}\" sink_class=\"{sink_cls}\" source_tool=\"{src_tool}\" \
         sink_tool=\"{snk_tool}\" value_match=\"{vm}\" provenance_sha256=\"{prov}\" \
         client=\"{cli}\" enclave=\"{}\" epoch=\"{}\" receipt=\"{rec}\" pcr16=\"{pcr}\"]",
        a.enclave_id,
        a.boot_epoch,
    );

    let msg = sanitize_msg(
        &format!(
            "nullplane {} camel_flow_violation origin={} sink_class={} source_tool={} sink_tool={} value_match={}",
            a.action, a.origin, a.sink_class, a.source_tool, a.sink_tool, vm
        ),
        220,
    );
    let mut full = String::with_capacity((header_and_sd.len() + 1 + msg.len()).min(MAX_FRAME_BYTES));
    full.push_str(truncate_utf8(&header_and_sd, MAX_FRAME_BYTES));
    if full.len() + 1 < MAX_FRAME_BYTES {
        full.push(' ');
        let rem = MAX_FRAME_BYTES - full.len();
        full.push_str(truncate_utf8(&msg, rem));
    }
    full
}

/// Converts Unix epoch milliseconds to RFC 5424 UTC timestamp (`YYYY-MM-DDTHH:MM:SS.mmmZ`).
/// Returns RFC 5424 NILVALUE (`"-"`) if `unix_ms` exceeds year 9999 (`MAX_RFC5424_UNIX_MS`).
pub fn format_rfc5424_timestamp(unix_ms: u128) -> String {
    if unix_ms > MAX_RFC5424_UNIX_MS {
        return "-".to_string();
    }
    let total_secs = (unix_ms / 1000) as i64;
    let ms = (unix_ms % 1000) as u32;
    let days = total_secs.div_euclid(86_400);
    let sod = total_secs.rem_euclid(86_400);
    let hour = sod / 3600;
    let min = (sod % 3600) / 60;
    let sec = sod % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let mut y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    if m <= 2 {
        y += 1;
    }
    format!("{y:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}.{ms:03}Z")
}

/// Escapes RFC 5424 §6.3.3.2 SD-PARAM-VALUE (`\`, `"`, `]`), strips ALL Unicode controls & line breaks,
/// and enforces a strict UTF-8 output **byte** budget (never splits a multi-byte char or 2-byte escape!).
fn escape_sd_value(s: &str, max_bytes: usize) -> String {
    let mut out = String::with_capacity(s.len().min(max_bytes));
    for ch in s
        .chars()
        .filter(|&c| !c.is_control() && c != '\u{2028}' && c != '\u{2029}')
    {
        let escaped = matches!(ch, '\\' | '"' | ']');
        let need = if escaped { 2 } else { ch.len_utf8() };
        if out.len() + need > max_bytes {
            break;
        }
        if escaped {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

/// Sanitizes RFC 5424 header tokens (`HOSTNAME`, `MSGID`) to strict `PRINTUSASCII` (`0x21..=0x7E`).
fn sanitize_header_token(s: &str, max_chars: usize) -> String {
    let tok: String = s
        .chars()
        .filter(|&c| (0x21..=0x7E).contains(&(c as u32)))
        .take(max_chars)
        .collect();
    if tok.is_empty() {
        "-".to_string()
    } else {
        tok
    }
}

fn sanitize_msg(s: &str, max_bytes: usize) -> String {
    let mut out = String::with_capacity(s.len().min(max_bytes));
    for ch in s
        .chars()
        .filter(|&c| !c.is_control() && c != '\u{2028}' && c != '\u{2029}')
    {
        if out.len() + ch.len_utf8() > max_bytes {
            break;
        }
        out.push(ch);
    }
    out
}

fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn detect_hostname() -> String {
    if let Ok(raw) = std::fs::read_to_string("/etc/hostname") {
        let h = sanitize_header_token(raw.trim(), 64);
        if h != "-" {
            return h;
        }
    }
    "nullplane-host".to_string()
}

fn now_unix_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::net::TcpListener;

    #[test]
    fn test_rfc5424_timestamp_known_epochs_and_overflow_nilvalue() {
        assert_eq!(format_rfc5424_timestamp(0), "1970-01-01T00:00:00.000Z");
        // 2000-02-29T12:34:56.789Z (leap day!)
        assert_eq!(
            format_rfc5424_timestamp(951_827_696_789),
            "2000-02-29T12:34:56.789Z"
        );
        // 2026-01-01T00:00:00.001Z
        assert_eq!(
            format_rfc5424_timestamp(1_767_225_600_001),
            "2026-01-01T00:00:00.001Z"
        );
        assert_eq!(
            format_rfc5424_timestamp(MAX_RFC5424_UNIX_MS),
            "9999-12-31T23:59:59.999Z"
        );
        // R6 HIGH-7: Years > 9999 or u128::MAX MUST yield RFC 5424 NILVALUE "-" (never wrap negative!)
        assert_eq!(format_rfc5424_timestamp(MAX_RFC5424_UNIX_MS + 1), "-");
        assert_eq!(format_rfc5424_timestamp(u128::MAX), "-");
    }

    #[test]
    fn test_rfc5424_sd_escaping_and_multibyte_mtu_cap() {
        let alert = SiemAlert {
            msgid: "THREAT_BLOCK",
            action: "BLOCK",
            domain: "http_waf",
            threat: "prompt_injection",
            severity: 9,
            method: "POST",
            path: "/api/x=\"]\r\n<13>1 spoofed \\evil\u{0085}\u{2028}",
            client: "198.51.100.7\nFAKE",
            enclave_id: 0,
            boot_epoch: 2,
            receipt_sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            tpm2_pcr16: Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
        };
        let frame = format_rfc5424("substation-gw-01", 4242, 1_767_225_600_123, &alert);
        assert!(frame.starts_with("<82>1 2026-01-01T00:00:00.123Z substation-gw-01 nullplane 4242 THREAT_BLOCK [nullplane@0 "));
        assert!(!frame.contains("32473"), "must not hardcode RFC 5612 documentation PEN 32473");
        assert!(!frame.contains('\n') && !frame.contains('\r') && !frame.contains('\u{0085}') && !frame.contains('\u{2028}'));
        assert!(frame.contains(r#"path="/api/x=\"\]<13>1 spoofed \\evil""#), "SD-PARAM escaping failed: {frame}");
        assert!(frame.len() <= MAX_FRAME_BYTES);

        // R6 HIGH-7: 4-byte UTF-8 flood across ALL fields MUST NEVER exceed MAX_FRAME_BYTES!
        let emoji_flood = "🚨".repeat(200);
        let big = SiemAlert {
            msgid: "THREAT_BLOCK",
            action: &emoji_flood,
            domain: &emoji_flood,
            threat: &emoji_flood,
            severity: 10,
            method: &emoji_flood,
            path: &emoji_flood,
            client: &emoji_flood,
            enclave_id: 7,
            boot_epoch: 99,
            receipt_sha256: &emoji_flood,
            tpm2_pcr16: Some(&emoji_flood),
        };
        let big_frame = format_rfc5424("host", 1, 0, &big);
        assert!(
            big_frame.len() <= MAX_FRAME_BYTES,
            "4-byte UTF-8 frame exceeded MAX_FRAME_BYTES: {}",
            big_frame.len()
        );
        assert!(big_frame.contains(']'), "SD closing bracket must remain intact");
    }

    #[test]
    fn test_siem_config_rejects_unsafe_targets() {
        assert!(SiemConfig::parse("0.0.0.0:514", false).is_err());
        assert!(SiemConfig::parse("[::]:514", false).is_err());
        assert!(SiemConfig::parse("224.0.0.1:514", false).is_err());
        assert!(SiemConfig::parse("255.255.255.255:514", false).is_err());
        assert!(SiemConfig::parse("127.0.0.1:0", false).is_err());
        assert!(SiemConfig::parse("http://127.0.0.1:514", false).is_err());
    }

    #[test]
    fn test_siem_udp_and_tcp_live_loopback_delivery_and_bounded_drop() {
        // 1. Live UDP loopback receiver
        let udp_srv = UdpSocket::bind("127.0.0.1:0").unwrap();
        udp_srv.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let udp_addr = udp_srv.local_addr().unwrap();

        let cfg = SiemConfig::parse(&format!("udp://{udp_addr}"), false).unwrap();
        let alerter = SiemAlerter::start(cfg).unwrap();
        assert!(alerter.emit(&SiemAlert {
            msgid: "THREAT_BLOCK",
            action: "BLOCK",
            domain: "ot_iec104",
            threat: "scada_breaker_trip",
            severity: 10,
            method: "IEC104",
            path: "/iec104/t46/ioa4096",
            client: "10.0.0.5",
            enclave_id: 0,
            boot_epoch: 1,
            receipt_sha256: "1111111111111111111111111111111111111111111111111111111111111111",
            tpm2_pcr16: Some("2222222222222222222222222222222222222222222222222222222222222222"),
        }));
        drop(alerter);

        let mut buf = [0u8; 2048];
        let n = udp_srv.recv(&mut buf).unwrap();
        let recv = std::str::from_utf8(&buf[..n]).unwrap();
        assert!(recv.starts_with("<82>1 "), "bad PRI: {recv}");
        assert!(recv.contains("[nullplane@0 "));
        assert!(recv.contains(r#"threat="scada_breaker_trip""#));

        // 2. Live TCP RFC 6587 octet-counting loopback receiver
        let tcp_srv = TcpListener::bind("127.0.0.1:0").unwrap();
        let tcp_addr = tcp_srv.local_addr().unwrap();
        let h = std::thread::spawn(move || {
            let (mut c, _) = tcp_srv.accept().unwrap();
            c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let mut s = String::new();
            let _ = c.read_to_string(&mut s);
            s
        });
        let tcp_cfg = SiemConfig::parse(&format!("tcp://{tcp_addr}"), false).unwrap();
        let tcp_alerter = SiemAlerter::start(tcp_cfg).unwrap();
        assert!(tcp_alerter.emit(&SiemAlert {
            msgid: "THREAT_BLOCK",
            action: "BLOCK",
            domain: "ai_agent",
            threat: "mcp_exfil",
            severity: 9,
            method: "POST",
            path: "/v1/mcp",
            client: "10.0.0.9",
            enclave_id: 1,
            boot_epoch: 1,
            receipt_sha256: "3333333333333333333333333333333333333333333333333333333333333333",
            tpm2_pcr16: None,
        }));
        drop(tcp_alerter);
        let wire = h.join().unwrap();
        let (len_str, payload) = wire.split_once(' ').expect("RFC 6587 '<len> <msg>' framing");
        assert_eq!(len_str.parse::<usize>().unwrap(), payload.len());
        assert!(payload.contains(r#"threat="mcp_exfil""#));

        // 3. R6 HIGH-2: Dead TCP receiver with 32 queued alerts MUST drain & drop in < 2.5s (NEVER 64s!)
        let closed_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let dead_addr = closed_listener.local_addr().unwrap();
        drop(closed_listener);
        let dead_alerter = SiemAlerter::start(SiemConfig::parse(&format!("tcp://{dead_addr}"), false).unwrap()).unwrap();
        for _ in 0..32 {
            let _ = dead_alerter.emit(&SiemAlert {
                msgid: "THREAT_BLOCK",
                action: "BLOCK",
                domain: "http_waf",
                threat: "sqli",
                severity: 9,
                method: "GET",
                path: "/x",
                client: "10.0.0.1",
                enclave_id: 0,
                boot_epoch: 1,
                receipt_sha256: "0000000000000000000000000000000000000000000000000000000000000000",
                tpm2_pcr16: None,
            });
        }
        let t0 = Instant::now();
        drop(dead_alerter);
        let max_drop = if cfg!(windows) {
            // Winsock loopback connect to a closed port takes ~2.00s for TCP SYN retry before ECONNREFUSED.
            Duration::from_secs(4)
        } else {
            Duration::from_millis(2500)
        };
        assert!(
            t0.elapsed() < max_drop,
            "dead TCP SiemAlerter::drop took {:?} (expected bounded < {max_drop:?})",
            t0.elapsed()
        );
    }

    #[test]
    fn test_siem_tls_fails_closed_and_sd_id_and_framing_work() {
        // 1. tls:// fails closed with explicit external TLS relay guidance (zero hand-rolled TLS)
        let tls_err = SiemConfig::parse("tls://127.0.0.1:6514", false)
            .expect_err("tls:// must fail closed in zero-custom-crypto builds");
        assert!(tls_err.contains("zero hand-rolled TLS"), "{tls_err}");
        assert!(tls_err.contains("stunnel"), "{tls_err}");

        // 2. Configurable enterprise PEN (`?sd_id=`) on TCP/UDP and invalid query rejections
        let c1 = SiemConfig::parse("tcp://[::1]:514?sd_id=nullplane@59999", true).unwrap();
        assert_eq!(c1.transport, SiemTransport::Tcp);
        assert_eq!(c1.target, "[::1]:514".parse::<SocketAddr>().unwrap());
        assert_eq!(c1.sd_id, "nullplane@59999");

        assert!(SiemConfig::parse("tcp://0.0.0.0:514", false).is_err());
        assert!(SiemConfig::parse("tcp://127.0.0.1:0", false).is_err());
        assert!(SiemConfig::parse("tcp://user:pass@127.0.0.1:514", false).is_err());
        assert!(SiemConfig::parse("tcp://127.0.0.1:514?bogus=1", false).is_err());
        assert!(SiemConfig::parse("tcp://127.0.0.1:514?sd_id=bad_no_pen", false).is_err());
        assert!(SiemConfig::parse("tcp://127.0.0.1:514?sd_id=bad@abc", false).is_err());
        assert!(SiemConfig::parse("tcp://127.0.0.1:514?sd_id=evil]inj@1", false).is_err());

        // 3. RFC 6587 octet-counting framing counts exact UTF-8 bytes
        let sample_alert = SiemAlert {
            msgid: "THREAT_BLOCK",
            action: "BLOCK",
            domain: "ai_agent",
            threat: "mcp_exfil",
            severity: 9,
            method: "POST",
            path: "/mcp/tools/übung",
            client: "10.70.0.4",
            enclave_id: 2,
            boot_epoch: 3,
            receipt_sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            tpm2_pcr16: None,
        };
        let rfc5424_custom = format_rfc5424_with_sd_id(
            "gateway-01",
            1337,
            1_767_225_600_500,
            "nullplane@59999",
            &sample_alert,
        );
        assert!(rfc5424_custom.contains("[nullplane@59999 "));
        let framed = format_rfc5425_frame(&rfc5424_custom);
        let (octets_str, body) = framed
            .split_once(' ')
            .expect("RFC 6587 frame must be '<octet-count> <syslog-msg>'");
        assert_eq!(octets_str.parse::<usize>().unwrap(), body.len());
        assert_eq!(body, rfc5424_custom);
        assert!(body.len() > body.chars().count());
    }

    #[test]
    fn test_r2_gdpr_path_scrub_in_siem_rfc5424_sd_and_msg() {
        let base_alert = |p: &'static str| SiemAlert {
            msgid: "THREAT_BLOCK",
            action: "BLOCK",
            domain: "clinical_health",
            threat: "phi_probe",
            severity: 9,
            method: "GET",
            path: p,
            client: "10.20.0.8",
            enclave_id: 0,
            boot_epoch: 1,
            receipt_sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            tpm2_pcr16: Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
        };

        let f1 = format_rfc5424(
            "hospital-gw-01",
            42,
            1_767_225_600_000,
            &base_alert("/fhir/Patient?patient_ssn=1234&dob=1980"),
        );
        assert!(f1.contains(r#"path="/fhir/Patient""#), "got: {f1}");
        assert!(f1.contains("path=/fhir/Patient"), "MSG body missing clean path: {f1}");
        for leak in ["patient_ssn", "1234", "dob", "1980"] {
            assert!(!f1.contains(leak), "GDPR query param '{leak}' leaked into SIEM frame: {f1}");
        }

        let f2 = format_rfc5424(
            "hospital-gw-01",
            42,
            1_767_225_600_000,
            &base_alert("/api/v1/session;jsessionid=SECRET#frag"),
        );
        assert!(f2.contains(r#"path="/api/v1/session""#), "got: {f2}");
        assert!(f2.contains("path=/api/v1/session"), "MSG body missing clean path: {f2}");
        for leak in ["jsessionid", "SECRET", "frag"] {
            assert!(!f2.contains(leak), "matrix/fragment '{leak}' leaked into SIEM frame: {f2}");
        }

        let f3 = format_rfc5424(
            "hospital-gw-01",
            42,
            1_767_225_600_000,
            &base_alert("?patient_ssn=9999"),
        );
        assert!(f3.contains(r#"path="/""#), "query-only path must normalize to '/': {f3}");
        assert!(!f3.contains("patient_ssn") && !f3.contains("9999"));
    }

    #[test]
    fn test_v640_rfc5424_camel_violation_escaping_and_mtu_bound() {
        let prov = "cd".repeat(32);
        let frame = format_rfc5424_camel_violation(
            "guard-host.local",
            4242,
            1_750_000_000_000,
            DEFAULT_SD_ID,
            &SiemCamelAlert {
                action: "BLOCK",
                threat: "camel_flow_violation",
                origin: "UNTRUSTED_WEB",
                sink_class: "Exec",
                source_tool: "github_read_issue\"][evil",
                sink_tool: "bash",
                value_match: true,
                provenance_sha256: Some(&prov),
                client: "10.0.0.9",
                enclave_id: 0,
                boot_epoch: 1,
                receipt_sha256: &"aa".repeat(32),
                tpm2_pcr16: Some(&"bb".repeat(32)),
            },
        );
        assert!(frame.len() <= MAX_FRAME_BYTES);
        assert!(frame.contains("CAMEL_FLOW_VIOLATION"));
        assert!(frame.contains(r#"threat="camel_flow_violation""#));
        assert!(frame.contains(r#"origin="UNTRUSTED_WEB""#));
        assert!(frame.contains(r#"sink_class="Exec""#));
        assert!(frame.contains(r#"sink_tool="bash""#));
        assert!(frame.contains(r#"value_match="true""#));
        assert!(frame.contains(&format!(r#"provenance_sha256="{prov}""#)));
        assert!(frame.contains(r#"source_tool="github_read_issue\"\]\[evil""#) || frame.contains(r#"\"\]"#));
    }
}
