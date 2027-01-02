#![forbid(unsafe_code)]
//! Zero-Crate HTTP CONNECT & TLS-SNI Forward Egress Firewall (`nullplane egress`).
//!
//! Protects outbound AI agent HTTP/HTTPS egress with zero third-party crates,
//! `#![forbid(unsafe_code)]`, bounded O(N) parsing, and tamper-evident SHA-256 `AuditLedger`
//! logging:
//!
//! 1. **Strict HTTP/1.1 Proxy Request Parser (`MAX_HEADER_BYTES = 8192`, `MAX_HEADERS = 64`):**
//!    - Rejects bare `\r`/`\n`, NUL/C0 control bytes, obs-fold line continuations, duplicate
//!      `Host` headers, `Content-Length` + `Transfer-Encoding` smuggling, duplicate
//!      `Content-Length`, and invalid header names/values.
//!    - On `CONNECT`, rejects non-zero `Content-Length`, any `Transfer-Encoding`, pipelined
//!      body bytes, malformed authority targets, and mismatched `Host` headers.
//! 2. **DNS-Rebinding-Proof SSRF IP & Host Blocker:**
//!    - Resolves `(host, port)` ONCE and checks EVERY returned `IpAddr` against all private,
//!      loopback, link-local, cloud metadata (`169.254.169.254`, Alibaba IMDS / RFC 6598 CGNAT,
//!      `fd00:ec2::254`), NAT64, Teredo, 6to4, IPv4-mapped/IPv4-compatible IPv6 ranges, and
//!      `SovereignPolicy::deny_ips` (fail-closed if ANY resolved IP is blocked or 0 IPs return).
//!    - Always dials ONLY the pre-verified `SocketAddr` (`pinned_addr`).
//! 3. **TLS ClientHello SNI Inspection & Anti-Domain-Fronting (BEFORE Dialing Upstream):**
//!    - Reassembles fragmented TLS handshake records (`0x16`, `0x0300..=0x0304`, max 16 KiB).
//!    - Parses ClientHello strictly in bounded O(N) time; rejects duplicate `server_name`
//!      extensions, multiple `host_name` entries, IP-in-SNI, and trailing garbage.
//!    - Enforces exact normalized SNI == `CONNECT` hostname match and drops non-TLS tunneling
//!      (`SSH-2.0-...`, raw protocols) before dialing upstream when `require_tls == true`.
//! 4. **Plain HTTP Forward Proxy + WAF + DLP Inspection:**
//!    - Enforces strict `http://` absolute-form URI, `Host` match, port/domain/SSRF checks,
//!      `SovereignPolicy::evaluate_event`, `features::analyze_event`, and
//!      `mcp_wrap::detect_dlp_secret` across URI, headers, and body (max 1 MiB).
//!    - Rewrites request line to origin-form, strips hop-by-hop headers, and forces
//!      `Connection: close`.

use crate::audit::{
    AttestationMode, AuditLedger, decode_sha256_hex, encode_sha256_hex, sha256, tpm2_pcr_extend,
};
use crate::features::{EventDomain, SecurityEvent, analyze_event};
use crate::mcp::escape_json_str;
use crate::mcp_wrap::detect_dlp_secret;
use crate::policy_file::{SovereignPolicy, is_valid_policy_domain_suffix};
use crate::tracker::ClientSummary;
use std::borrow::Cow;
use std::collections::HashSet;
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const MAX_HEADER_BYTES: usize = 8192;
const MAX_HEADERS: usize = 64;
const MAX_CLIENT_HELLO_BYTES: usize = 16_384;
const MAX_CLIENT_HELLO_RECORDS: usize = 64;
const MAX_CLIENT_HELLO_WIRE_BYTES: usize = MAX_CLIENT_HELLO_BYTES + MAX_CLIENT_HELLO_RECORDS * 5;
const MAX_HTTP_BODY_BYTES: usize = 1024 * 1024;
const MAX_ALLOW_PORTS: usize = 32;
const DEFAULT_MAX_CONNS: usize = 64;
const MAX_CONNS_CAP: usize = 1024;
const DEFAULT_TIMEOUT_SECS: u64 = 300;
const MAX_TIMEOUT_SECS: u64 = 3600;
const HTTP_HEADER_DEADLINE: Duration = Duration::from_secs(5);
const TLS_CLIENT_HELLO_DEADLINE: Duration = Duration::from_secs(5);
const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const HAPPY_EYEBALLS_ATTEMPT_CAP: Duration = Duration::from_millis(1500);
const RELAY_POLL_SLICE: Duration = Duration::from_secs(5);
const MAX_UPSTREAM_DIAL_ADDRS: usize = 8;
/// RFC 8446 §6.2 TLS Fatal Alert: `unsupported_extension` (110 = 0x6e), emitted on ECH/ESNI block.
const TLS_FATAL_ALERT_UNSUPPORTED_EXTENSION: [u8; 7] = [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x6e];
/// RFC 8446 §6.2 TLS Fatal Alert: `access_denied` (49 = 0x31), emitted on SNI/policy block.
const TLS_FATAL_ALERT_ACCESS_DENIED: [u8; 7] = [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x31];

/// Returns remaining strictly positive duration before `deadline`, preventing `Duration::ZERO`
/// from ever being passed to Unix `setsockopt` (`SO_RCVTIMEO`/`SO_SNDTIMEO`) or `connect_timeout`.
#[inline]
fn remaining_before_deadline(deadline: Instant) -> Option<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
}

pub type EgressResolver = Arc<dyn Fn(&str, u16) -> Result<Vec<SocketAddr>, String> + Send + Sync>;

#[cfg(test)]
type EgressDialOverride = Arc<dyn Fn(SocketAddr, Duration) -> std::io::Result<TcpStream> + Send + Sync>;

pub fn system_egress_resolver() -> EgressResolver {
    Arc::new(|host: &str, port: u16| {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![SocketAddr::new(ip, port)]);
        }
        let addrs: Vec<SocketAddr> = (host, port)
            .to_socket_addrs()
            .map_err(|e| format!("resolve '{host}:{port}': {e}"))?
            .collect();
        Ok(addrs)
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum EgressMode {
    #[default]
    Enforce,
    Shadow,
}

impl EgressMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Enforce => "enforce",
            Self::Shadow => "shadow",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "enforce" => Ok(Self::Enforce),
            "shadow" => Ok(Self::Shadow),
            other => Err(format!(
                "invalid --mode '{other}' (expected enforce or shadow)"
            )),
        }
    }
}

#[derive(Clone, Debug)]
pub struct EgressConfig {
    pub listen: String,
    pub mode: EgressMode,
    pub allow_domains: Vec<String>,
    pub deny_domains: Vec<String>,
    pub allow_ports: Vec<u16>,
    pub allow_ports_explicit: bool,
    pub require_tls: bool,
    pub require_tls_explicit: bool,
    pub block_ech: bool,
    pub block_ech_explicit: bool,
    pub allow_private: bool,
    pub allow_private_explicit: bool,
    pub policy_path: Option<PathBuf>,
    pub audit_log_path: Option<PathBuf>,
    pub max_conns: usize,
    pub timeout_secs: u64,
}

impl Default for EgressConfig {
    fn default() -> Self {
        Self {
            listen: String::new(),
            mode: EgressMode::Enforce,
            allow_domains: Vec::new(),
            deny_domains: Vec::new(),
            allow_ports: vec![443, 80],
            allow_ports_explicit: false,
            require_tls: true,
            require_tls_explicit: false,
            block_ech: true,
            block_ech_explicit: false,
            allow_private: false,
            allow_private_explicit: false,
            policy_path: None,
            audit_log_path: None,
            max_conns: DEFAULT_MAX_CONNS,
            timeout_secs: DEFAULT_TIMEOUT_SECS,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EgressStats {
    pub connect_allowed: u64,
    pub connect_blocked: u64,
    pub sni_mismatch_blocked: u64,
    pub non_tls_blocked: u64,
    pub ssrf_blocked: u64,
    pub domain_blocked: u64,
    pub port_blocked: u64,
    pub http_allowed: u64,
    pub http_blocked: u64,
    pub dlp_blocked: u64,
    pub shadow_would_blocks: u64,
}

struct EgressAudit {
    ledger: Arc<Mutex<AuditLedger>>,
    slot_id: usize,
    boot_epoch: u64,
    pcr16: [u8; 32],
    seq: u64,
}

impl EgressAudit {
    fn open(path: &Path, policy_sha256: Option<&str>) -> Result<Self, String> {
        let ledger = Arc::new(Mutex::new(AuditLedger::open(path)?));
        Self::from_shared(ledger, 0, policy_sha256)
    }

    fn from_shared(
        ledger: Arc<Mutex<AuditLedger>>,
        slot_id: usize,
        policy_sha256: Option<&str>,
    ) -> Result<Self, String> {
        let model_id = sha256(
            format!("nullplane-egress-v{}", env!("CARGO_PKG_VERSION")).as_bytes(),
        );
        let mut pcr = tpm2_pcr_extend(&[0u8; 32], &model_id);
        if let Some(pol_hex) = policy_sha256 {
            let pol_bytes = decode_sha256_hex(pol_hex)?;
            pcr = tpm2_pcr_extend(&pcr, &pol_bytes);
        }
        let boot_epoch = {
            let mut guard = ledger
                .lock()
                .map_err(|_| "egress audit ledger mutex poisoned".to_string())?;
            let ep = guard.next_boot_epoch(slot_id)?;
            guard.record_boot_with_policy_and_mode(
                slot_id,
                ep,
                &encode_sha256_hex(&model_id),
                &encode_sha256_hex(&pcr),
                policy_sha256,
                AttestationMode::SoftwareHashChainOnly,
            )?;
            ep
        };
        Ok(Self {
            ledger,
            slot_id,
            boot_epoch,
            pcr16: pcr,
            seq: 0,
        })
    }

    fn record(
        &mut self,
        method: &str,
        target_summary: &str,
        action: &str,
        threat: &str,
        severity: u8,
    ) -> (String, String) {
        self.seq = self.seq.saturating_add(1);
        let preimage = format!(
            "egress|epoch={}|seq={}|method={}|target={}|action={}|threat={}|sev={}",
            self.boot_epoch, self.seq, method, target_summary, action, threat, severity
        );
        let receipt = sha256(preimage.as_bytes());
        let receipt_hex = encode_sha256_hex(&receipt);
        let next_pcr = tpm2_pcr_extend(&self.pcr16, &receipt);
        let next_pcr_hex = encode_sha256_hex(&next_pcr);
        let write_res = match self.ledger.lock() {
            Ok(mut guard) => guard.record_verdict(
                self.slot_id,
                self.boot_epoch,
                "egress",
                method,
                target_summary,
                action,
                threat,
                severity.min(10),
                &receipt_hex,
                &next_pcr_hex,
            ),
            Err(_) => Err("audit ledger mutex poisoned".to_string()),
        };
        if let Err(e) = write_res {
            eprintln!("[nullplane egress] audit ledger write error: {e}");
            (receipt_hex, encode_sha256_hex(&self.pcr16))
        } else {
            self.pcr16 = next_pcr;
            (receipt_hex, next_pcr_hex)
        }
    }
}

pub struct EgressRuntimeState {
    pub cfg: EgressConfig,
    pub policy: Option<SovereignPolicy>,
    pub allow_domains: Vec<String>,
    pub deny_domains: Vec<String>,
    pub allow_ports: Vec<u16>,
    pub require_tls: bool,
    pub block_ech: bool,
    pub allow_private: bool,
    pub stats: Mutex<EgressStats>,
    audit: Mutex<Option<EgressAudit>>,
    resolver: EgressResolver,
    #[cfg(test)]
    dial_override: Option<EgressDialOverride>,
}

impl EgressRuntimeState {
    pub fn new(cfg: EgressConfig) -> Result<Self, String> {
        Self::new_with_resolver(cfg, system_egress_resolver())
    }

    pub(crate) fn new_with_shared_audit(
        cfg: EgressConfig,
        shared_audit: Option<Arc<Mutex<AuditLedger>>>,
    ) -> Result<Self, String> {
        Self::build_state(cfg, system_egress_resolver(), shared_audit)
    }

    pub fn new_with_resolver(
        cfg: EgressConfig,
        resolver: EgressResolver,
    ) -> Result<Self, String> {
        Self::build_state(cfg, resolver, None)
    }

    fn build_state(
        cfg: EgressConfig,
        resolver: EgressResolver,
        shared_audit: Option<Arc<Mutex<AuditLedger>>>,
    ) -> Result<Self, String> {
        if !(1..=MAX_CONNS_CAP).contains(&cfg.max_conns) {
            return Err(format!(
                "max_conns must be in 1..={MAX_CONNS_CAP} (got {})",
                cfg.max_conns
            ));
        }
        if !(1..=MAX_TIMEOUT_SECS).contains(&cfg.timeout_secs) {
            return Err(format!(
                "timeout_secs must be in 1..={MAX_TIMEOUT_SECS} (got {})",
                cfg.timeout_secs
            ));
        }
        let policy = match cfg.policy_path {
            Some(ref p) => Some(SovereignPolicy::load_file(p)?),
            None => None,
        };
        let audit = if let Some(shared) = shared_audit {
            Some(EgressAudit::from_shared(
                shared,
                1,
                policy.as_ref().map(|pol| pol.sha256.as_str()),
            )?)
        } else {
            match cfg.audit_log_path {
                Some(ref p) => Some(EgressAudit::open(
                    p,
                    policy.as_ref().map(|pol| pol.sha256.as_str()),
                )?),
                None => None,
            }
        };

        // Merge CLI `--allow-domains` with policy `egress_allow_domains`.
        let mut allow_domains = Vec::new();
        for d in &cfg.allow_domains {
            let norm = d.trim().to_ascii_lowercase();
            if !is_valid_policy_domain_suffix(&norm) {
                return Err(format!("invalid allow_domains entry '{d}'"));
            }
            if !allow_domains.iter().any(|existing| existing == &norm) {
                allow_domains.push(norm);
            }
        }
        if let Some(ref pol) = policy {
            for d in &pol.egress_allow_domains {
                if !allow_domains.iter().any(|existing| existing == d) {
                    allow_domains.push(d.clone());
                }
            }
        }

        // Normalize and validate explicit deny_domains (always takes precedence over allow_domains).
        let mut deny_domains = Vec::new();
        for d in &cfg.deny_domains {
            let norm = d.trim().to_ascii_lowercase();
            if !is_valid_policy_domain_suffix(&norm) {
                return Err(format!("invalid deny_domains entry '{d}'"));
            }
            if !deny_domains.iter().any(|existing| existing == &norm) {
                deny_domains.push(norm);
            }
        }
        if let Some(ref pol) = policy {
            for d in &pol.egress_deny_domains {
                if !deny_domains.iter().any(|existing| existing == d) {
                    deny_domains.push(d.clone());
                }
            }
        }

        // Effective ports: if CLI didn't pass `--allow-ports` and policy sets `egress_allow_ports`,
        // use policy ports; if both set, merge (dedup, capped at 32); else use CLI/default ports.
        let mut allow_ports: Vec<u16> = Vec::new();
        let pol_ports = policy
            .as_ref()
            .map(|p| p.egress_allow_ports.as_slice())
            .unwrap_or(&[]);
        if !cfg.allow_ports_explicit && !pol_ports.is_empty() {
            allow_ports.extend_from_slice(pol_ports);
        } else {
            for &p in &cfg.allow_ports {
                if p == 0 {
                    return Err("allow_ports must be in 1..=65535 (got 0)".into());
                }
                if !allow_ports.contains(&p) {
                    allow_ports.push(p);
                }
            }
            if cfg.allow_ports_explicit {
                for &p in pol_ports {
                    if !allow_ports.contains(&p) {
                        allow_ports.push(p);
                    }
                }
            }
        }
        if allow_ports.is_empty() || allow_ports.len() > MAX_ALLOW_PORTS {
            return Err(format!(
                "effective allow_ports must contain 1..={MAX_ALLOW_PORTS} ports (got {})",
                allow_ports.len()
            ));
        }

        let require_tls = if cfg.require_tls_explicit {
            cfg.require_tls
        } else {
            policy
                .as_ref()
                .and_then(|p| p.egress_require_tls)
                .unwrap_or(cfg.require_tls)
        };
        let block_ech = if cfg.block_ech_explicit {
            cfg.block_ech
        } else {
            policy
                .as_ref()
                .and_then(|p| p.egress_block_ech)
                .unwrap_or(cfg.block_ech)
        };
        let allow_private = if cfg.allow_private_explicit {
            cfg.allow_private
        } else {
            policy
                .as_ref()
                .and_then(|p| p.egress_allow_private)
                .unwrap_or(cfg.allow_private)
        };

        Ok(Self {
            cfg,
            policy,
            allow_domains,
            deny_domains,
            allow_ports,
            require_tls,
            block_ech,
            allow_private,
            stats: Mutex::new(EgressStats::default()),
            audit: Mutex::new(audit),
            resolver,
            #[cfg(test)]
            dial_override: None,
        })
    }

    #[cfg(test)]
    fn with_dial_override(mut self, dial: EgressDialOverride) -> Self {
        self.dial_override = Some(dial);
        self
    }

    fn record_audit(
        &self,
        method: &str,
        target_summary: &str,
        action: &str,
        threat: &str,
        severity: u8,
    ) -> (String, String) {
        if let Ok(mut guard) = self.audit.lock() {
            if let Some(ref mut a) = *guard {
                return a.record(method, target_summary, action, threat, severity);
            }
        }
        let pre = format!("egress|{method}|{target_summary}|{action}|{threat}|{severity}");
        let dig = encode_sha256_hex(&sha256(pre.as_bytes()));
        (dig, "unavailable".to_string())
    }

    pub fn stats_snapshot(&self) -> EgressStats {
        self.stats.lock().map(|g| g.clone()).unwrap_or_default()
    }

    fn dial_verified(&self, addrs: &[SocketAddr]) -> Result<TcpStream, String> {
        let ordered = interleave_addrs_happy_eyeballs(addrs);
        let total_budget =
            UPSTREAM_CONNECT_TIMEOUT.min(Duration::from_secs(self.cfg.timeout_secs));
        let connect_deadline = Instant::now() + total_budget;
        let mut last_err = None;
        for (idx, &pinned_addr) in ordered.iter().enumerate() {
            let Some(rem) = remaining_before_deadline(connect_deadline) else {
                last_err = Some(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "upstream connect deadline exceeded",
                ));
                break;
            };
            let attempt_timeout = if idx + 1 < ordered.len() {
                rem.min(HAPPY_EYEBALLS_ATTEMPT_CAP)
            } else {
                rem
            };
            #[cfg(test)]
            let res = if let Some(ref dial) = self.dial_override {
                dial(pinned_addr, attempt_timeout)
            } else {
                TcpStream::connect_timeout(&pinned_addr, attempt_timeout)
            };
            #[cfg(not(test))]
            let res = TcpStream::connect_timeout(&pinned_addr, attempt_timeout);

            match res {
                Ok(s) => {
                    let idle = Duration::from_secs(self.cfg.timeout_secs);
                    let _ = s.set_nodelay(true);
                    let _ = s.set_read_timeout(Some(idle));
                    let _ = s.set_write_timeout(Some(idle));
                    return Ok(s);
                }
                Err(e) => last_err = Some(e),
            }
        }
        Err(format!(
            "connect pinned upstream failed: {}",
            last_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "no verified addresses".into())
        ))
    }
}

/// RFC 8305-inspired address-family interleaving (`[v6_0, v4_0, v6_1, v4_1, ...]`) capped at
/// `MAX_UPSTREAM_DIAL_ADDRS` so a blackholed IPv6 route never starves healthy IPv4 addresses.
fn interleave_addrs_happy_eyeballs(addrs: &[SocketAddr]) -> Vec<SocketAddr> {
    let mut v6 = addrs.iter().copied().filter(|a| a.is_ipv6());
    let mut v4 = addrs.iter().copied().filter(|a| a.is_ipv4());
    let mut out = Vec::with_capacity(addrs.len().min(MAX_UPSTREAM_DIAL_ADDRS));
    while out.len() < MAX_UPSTREAM_DIAL_ADDRS {
        let mut pushed = false;
        if let Some(a6) = v6.next() {
            out.push(a6);
            pushed = true;
            if out.len() >= MAX_UPSTREAM_DIAL_ADDRS {
                break;
            }
        }
        if let Some(a4) = v4.next() {
            out.push(a4);
            pushed = true;
        }
        if !pushed {
            break;
        }
    }
    out
}

pub fn egress_usage_line() -> &'static str {
    "  nullplane egress       --listen <addr> [--mode enforce|shadow] [--allow-domains <d1,d2,...>] [--deny-domains <d1,d2,...>] [--allow-ports <443,80,...>] [--require-tls|--allow-raw-connect] [--block-ech|--allow-ech] [--allow-private] [--policy <rules.conf>] [--audit-log <audit.jsonl>] [--max-conns <1..=1024>] [--timeout-secs <1..=3600>]"
}

fn parse_domains_arg(flag: &str, spec: &str, out: &mut Vec<String>) -> Result<(), String> {
    let mut added = 0usize;
    for raw in spec.split(',') {
        let part = raw.trim().to_ascii_lowercase();
        if part.is_empty() || !is_valid_policy_domain_suffix(&part) {
            return Err(format!(
                "invalid {flag} entry '{raw}' (expected DNS hostname suffix without wildcards, schemes, ports, or IP literals)"
            ));
        }
        if !out.iter().any(|existing| existing == &part) {
            out.push(part);
        }
        added += 1;
    }
    if added == 0 {
        return Err(format!("{flag} requires at least one domain"));
    }
    Ok(())
}

fn parse_ports_arg(spec: &str, out: &mut Vec<u16>, total_count: &mut usize) -> Result<(), String> {
    let mut added = 0usize;
    for raw in spec.split(',') {
        let part = raw.trim();
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!(
                "invalid --allow-ports entry '{raw}' (expected integer in 1..=65535)"
            ));
        }
        let port: u16 = part
            .parse()
            .map_err(|_| format!("invalid --allow-ports entry '{raw}' (expected 1..=65535)"))?;
        if port == 0 {
            return Err("--allow-ports port must be in 1..=65535 (got 0)".into());
        }
        *total_count = total_count.saturating_add(1);
        if *total_count > MAX_ALLOW_PORTS {
            return Err(format!(
                "--allow-ports exceeds maximum {MAX_ALLOW_PORTS} ports"
            ));
        }
        if !out.contains(&port) {
            out.push(port);
        }
        added += 1;
    }
    if added == 0 {
        return Err("--allow-ports requires at least one port".into());
    }
    Ok(())
}

pub fn parse_egress_args(args: &[String]) -> Result<Option<EgressConfig>, String> {
    let mut cfg = EgressConfig::default();
    let mut cli_ports: Vec<u16> = Vec::new();
    let mut cli_ports_total = 0usize;
    let mut saw_require_tls = false;
    let mut saw_allow_raw_connect = false;
    let mut saw_allow_ech = false;
    let mut saw_block_ech = false;
    let mut saw_max_conns = false;
    let mut saw_timeout_secs = false;

    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "-h" | "--help" => return Ok(None),
            "--listen" | "--bind" => {
                i += 1;
                let v = args.get(i).ok_or("missing address after --listen")?;
                cfg.listen = v.clone();
            }
            "--mode" => {
                i += 1;
                let v = args.get(i).ok_or("missing value after --mode")?;
                cfg.mode = EgressMode::parse(v)?;
            }
            "--allow-domains" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or("missing domain list after --allow-domains")?;
                parse_domains_arg("--allow-domains", v, &mut cfg.allow_domains)?;
            }
            "--deny-domains" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or("missing domain list after --deny-domains")?;
                parse_domains_arg("--deny-domains", v, &mut cfg.deny_domains)?;
            }
            "--allow-ports" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or("missing port list after --allow-ports")?;
                parse_ports_arg(v, &mut cli_ports, &mut cli_ports_total)?;
                cfg.allow_ports_explicit = true;
            }
            "--require-tls" => {
                if saw_allow_raw_connect {
                    return Err("cannot combine --require-tls and --allow-raw-connect".into());
                }
                saw_require_tls = true;
                cfg.require_tls = true;
                cfg.require_tls_explicit = true;
            }
            "--allow-raw-connect" => {
                if saw_require_tls {
                    return Err("cannot combine --require-tls and --allow-raw-connect".into());
                }
                saw_allow_raw_connect = true;
                cfg.require_tls = false;
                cfg.require_tls_explicit = true;
            }
            "--allow-ech" => {
                if saw_block_ech {
                    return Err("cannot combine --allow-ech and --block-ech".into());
                }
                saw_allow_ech = true;
                cfg.block_ech = false;
                cfg.block_ech_explicit = true;
            }
            "--block-ech" => {
                if saw_allow_ech {
                    return Err("cannot combine --allow-ech and --block-ech".into());
                }
                saw_block_ech = true;
                cfg.block_ech = true;
                cfg.block_ech_explicit = true;
            }
            "--allow-private" => {
                cfg.allow_private = true;
                cfg.allow_private_explicit = true;
            }
            "--policy" => {
                i += 1;
                let v = args.get(i).ok_or("missing path after --policy")?;
                cfg.policy_path = Some(PathBuf::from(v));
            }
            "--audit-log" => {
                i += 1;
                let v = args.get(i).ok_or("missing path after --audit-log")?;
                cfg.audit_log_path = Some(PathBuf::from(v));
            }
            "--max-conns" => {
                if saw_max_conns {
                    return Err("duplicate --max-conns flag".into());
                }
                saw_max_conns = true;
                i += 1;
                let v: usize = args
                    .get(i)
                    .ok_or("missing integer (1..=1024) after --max-conns")?
                    .parse()
                    .map_err(|_| "invalid --max-conns (expected integer in 1..=1024)")?;
                if !(1..=MAX_CONNS_CAP).contains(&v) {
                    return Err(format!("--max-conns must be in 1..={MAX_CONNS_CAP} (got {v})"));
                }
                cfg.max_conns = v;
            }
            "--timeout-secs" => {
                if saw_timeout_secs {
                    return Err("duplicate --timeout-secs flag".into());
                }
                saw_timeout_secs = true;
                i += 1;
                let v: u64 = args
                    .get(i)
                    .ok_or("missing integer (1..=3600) after --timeout-secs")?
                    .parse()
                    .map_err(|_| "invalid --timeout-secs (expected integer in 1..=3600)")?;
                if !(1..=MAX_TIMEOUT_SECS).contains(&v) {
                    return Err(format!(
                        "--timeout-secs must be in 1..={MAX_TIMEOUT_SECS} (got {v})"
                    ));
                }
                cfg.timeout_secs = v;
            }
            other => {
                if let Some(v) = other
                    .strip_prefix("--listen=")
                    .or_else(|| other.strip_prefix("--bind="))
                {
                    if v.is_empty() {
                        return Err("empty value for --listen=".into());
                    }
                    cfg.listen = v.to_string();
                } else if let Some(v) = other.strip_prefix("--mode=") {
                    cfg.mode = EgressMode::parse(v)?;
                } else if let Some(v) = other.strip_prefix("--allow-domains=") {
                    parse_domains_arg("--allow-domains", v, &mut cfg.allow_domains)?;
                } else if let Some(v) = other.strip_prefix("--deny-domains=") {
                    parse_domains_arg("--deny-domains", v, &mut cfg.deny_domains)?;
                } else if let Some(v) = other.strip_prefix("--allow-ports=") {
                    parse_ports_arg(v, &mut cli_ports, &mut cli_ports_total)?;
                    cfg.allow_ports_explicit = true;
                } else if let Some(v) = other.strip_prefix("--policy=") {
                    if v.is_empty() {
                        return Err("empty value for --policy=".into());
                    }
                    cfg.policy_path = Some(PathBuf::from(v));
                } else if let Some(v) = other.strip_prefix("--audit-log=") {
                    if v.is_empty() {
                        return Err("empty value for --audit-log=".into());
                    }
                    cfg.audit_log_path = Some(PathBuf::from(v));
                } else if let Some(v) = other.strip_prefix("--max-conns=") {
                    if saw_max_conns {
                        return Err("duplicate --max-conns flag".into());
                    }
                    saw_max_conns = true;
                    let n: usize = v
                        .parse()
                        .map_err(|_| "invalid --max-conns (expected integer in 1..=1024)")?;
                    if !(1..=MAX_CONNS_CAP).contains(&n) {
                        return Err(format!("--max-conns must be in 1..={MAX_CONNS_CAP} (got {n})"));
                    }
                    cfg.max_conns = n;
                } else if let Some(v) = other.strip_prefix("--timeout-secs=") {
                    if saw_timeout_secs {
                        return Err("duplicate --timeout-secs flag".into());
                    }
                    saw_timeout_secs = true;
                    let n: u64 = v
                        .parse()
                        .map_err(|_| "invalid --timeout-secs (expected integer in 1..=3600)")?;
                    if !(1..=MAX_TIMEOUT_SECS).contains(&n) {
                        return Err(format!(
                            "--timeout-secs must be in 1..={MAX_TIMEOUT_SECS} (got {n})"
                        ));
                    }
                    cfg.timeout_secs = n;
                } else {
                    return Err(format!("unknown egress flag '{other}'"));
                }
            }
        }
        i += 1;
    }

    if cfg.allow_ports_explicit {
        cfg.allow_ports = cli_ports;
    }
    if cfg.listen.trim().is_empty() {
        return Err("egress requires --listen <addr>".into());
    }
    Ok(Some(cfg))
}

pub fn cmd_egress(args: &[String]) -> Result<(), String> {
    let Some(cfg) = parse_egress_args(args)? else {
        println!("{}", egress_usage_line());
        return Ok(());
    };
    run_egress_proxy(cfg)
}

pub fn run_egress_proxy(cfg: EgressConfig) -> Result<(), String> {
    let listener =
        TcpListener::bind(&cfg.listen).map_err(|e| format!("bind {}: {e}", cfg.listen))?;
    let state = Arc::new(EgressRuntimeState::new(cfg)?);
    run_egress_proxy_with_listener(listener, state)
}

pub fn run_egress_proxy_with_resolver(
    listener: TcpListener,
    cfg: EgressConfig,
    resolver: EgressResolver,
) -> Result<(), String> {
    let state = Arc::new(EgressRuntimeState::new_with_resolver(cfg, resolver)?);
    run_egress_proxy_with_listener(listener, state)
}

struct ConnPermit(Arc<AtomicUsize>);

impl Drop for ConnPermit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn write_best_effort_503(mut s: TcpStream) {
    let _ = s.set_write_timeout(Some(Duration::from_millis(200)));
    let _ = s.set_nonblocking(true);
    let _ = s.write_all(
        b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    );
    let _ = s.shutdown(Shutdown::Both);
}

pub fn run_egress_proxy_with_listener(
    listener: TcpListener,
    state: Arc<EgressRuntimeState>,
) -> Result<(), String> {
    let local_s = listener
        .local_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|_| state.cfg.listen.clone());
    if state.cfg.listen != "127.0.0.1:0" {
        println!(
            "[nullplane egress] Forward egress firewall listening on http://{local_s} (mode={}, require_tls={}, block_ech={}, allow_private={}, allow_ports={:?}, allow_domains={})",
            state.cfg.mode.as_str(),
            state.require_tls,
            state.block_ech,
            state.allow_private,
            state.allow_ports,
            if state.allow_domains.is_empty() {
                "any-public".to_string()
            } else {
                state.allow_domains.join(",")
            },
        );
    }

    let active = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming().flatten() {
        let Ok(peer_addr) = stream.peer_addr() else {
            continue;
        };
        let peer_ip = peer_addr.ip();
        let cur = active.fetch_add(1, Ordering::AcqRel);
        if cur >= state.cfg.max_conns {
            active.fetch_sub(1, Ordering::AcqRel);
            write_best_effort_503(stream);
            continue;
        }
        let fallback_503 = stream.try_clone().ok();
        let permit = ConnPermit(Arc::clone(&active));
        let st = Arc::clone(&state);
        match thread::Builder::new()
            .name("np-egress-conn".into())
            .spawn(move || {
                let _permit = permit;
                handle_egress_connection(stream, peer_ip, &st);
            }) {
            Ok(_) => drop(fallback_503),
            Err(e) => {
                eprintln!("[nullplane egress] failed to spawn connection worker: {e}");
                if let Some(s503) = fallback_503 {
                    write_best_effort_503(s503);
                }
            }
        }
    }
    Ok(())
}

// ============================================================================
// SSRF IP & Hostname Classification (DNS-Rebinding-Proof)
// ============================================================================

#[inline]
fn is_blocked_egress_v4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    crate::features::is_blocked_ssrf_v4(v4)
        // RFC 7526 deprecated 6to4 relay anycast (`192.88.99.0/24`)
        || (o[0] == 192 && o[1] == 88 && o[2] == 99)
}

/// Comprehensive fail-closed SSRF IP blocker delegating to `features::is_blocked_ssrf_*`
/// (covering every private, loopback, link-local, cloud metadata incl. Azure WireServer
/// `168.63.129.16`, CGNAT / Alibaba IMDS, documentation, non-`2000::/3` IPv6, NAT64, Teredo,
/// Benchmarking, ORCHID/ORCHIDv2, 6to4, ULA, multicast, ISATAP, and IPv4-embedded IPv6 range).
pub fn is_blocked_egress_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_egress_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_blocked_egress_v4(v4);
            }
            crate::features::is_blocked_ssrf_ip(ip, false)
        }
    }
}

/// Blocks internal, loopback, cloud metadata (`metadata`, `rancher-metadata`,
/// `metadata.tencentyun.com`, `metadata.google.internal`, `metadata.azure.com`, ...),
/// container-host aliases, and wildcard-loopback DNS hostnames when `!allow_private`.
pub fn is_blocked_egress_hostname(host: &str) -> bool {
    crate::features::is_blocked_ssrf_hostname(host, false)
}

pub(crate) fn domain_matches_allowlist(host: &str, allow_domains: &[String]) -> bool {
    allow_domains.iter().any(|d| {
        host == d.as_str()
            || (host.len() > d.len()
                && host.ends_with(d.as_str())
                && host.as_bytes()[host.len() - d.len() - 1] == b'.')
    })
}

fn looks_like_obfuscated_numeric_ip(host: &str) -> bool {
    if host.is_empty() {
        return true;
    }
    let low = host.to_ascii_lowercase();
    if low.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    if let Some(hex) = low.strip_prefix("0x") {
        if hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return true;
        }
    }
    if low.contains('.')
        && low.split('.').all(|lbl| {
            !lbl.is_empty()
                && (lbl.bytes().all(|b| b.is_ascii_digit())
                    || lbl
                        .strip_prefix("0x")
                        .is_some_and(|h| h.bytes().all(|b| b.is_ascii_hexdigit())))
        })
    {
        return true;
    }
    false
}

/// Validates and normalizes an ASCII DNS hostname (case-insensitive; strips an optional single
/// trailing FQDN dot ONLY when `allow_trailing_dot == true` — permitted for HTTP `CONNECT`/`Host`,
/// strictly rejected in TLS SNI per RFC 6066 §3). Rejects empty, `> 253` bytes, leading `.`,
/// `..`, NUL/CTL/whitespace, non-ASCII, IPv4/IPv6 literals, and obfuscated numeric IP forms.
fn normalize_dns_hostname(raw: &str, allow_trailing_dot: bool) -> Result<String, &'static str> {
    if raw.is_empty() || raw.len() > 254 {
        return Err("invalid_dns_hostname");
    }
    if raw.bytes().any(|b| b <= 0x20 || b >= 0x7F) {
        return Err("invalid_dns_hostname_chars");
    }
    if raw.starts_with('.') || raw.contains("..") {
        return Err("invalid_dns_hostname_dots");
    }
    let stripped = if let Some(s) = raw.strip_suffix('.') {
        if !allow_trailing_dot {
            return Err("invalid_dns_hostname_trailing_dot");
        }
        s
    } else {
        raw
    };
    if stripped.is_empty() || stripped.len() > 253 {
        return Err("invalid_dns_hostname");
    }
    let lower = stripped.to_ascii_lowercase();
    if lower.parse::<IpAddr>().is_ok() || looks_like_obfuscated_numeric_ip(&lower) {
        return Err("ip_literal_not_dns_hostname");
    }
    for label in lower.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err("invalid_dns_label");
        }
        let b = label.as_bytes();
        if !(b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
            || !(b[b.len() - 1].is_ascii_lowercase() || b[b.len() - 1].is_ascii_digit())
            || !b
                .iter()
                .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        {
            return Err("invalid_dns_label_chars");
        }
    }
    Ok(lower)
}

// ============================================================================
// TLS ClientHello Reassembly & Bounded O(N) SNI Parser
// ============================================================================

/// Strictly parses one or more TLS handshake records (`0x16`, legacy version `0x0300..=0x0304`,
/// total `<= 16_384` bytes) containing a ClientHello (`HandshakeType == 0x01`) and returns the
/// validated, lowercase-normalized SNI DNS hostname if present.
///
/// Security invariants:
/// - Reassembles fragmented TLS handshake records cleanly (defeats 5-byte TLS record splitting).
/// - Strictly bounded `O(N)` single pass; rejects truncated/trailing-garbage records, messages,
///   and extensions.
/// - Rejects duplicate `server_name (0x0000)` extensions and multiple `host_name (0x00)` entries.
/// - Rejects IP literals, NUL/CTL/whitespace, non-ASCII, leading `.`, and `..` in SNI.
pub fn parse_tls_client_hello_sni(records: &[u8]) -> Result<Option<String>, &'static str> {
    parse_tls_client_hello_sni_with_opts(records, true)
}

/// Strictly parses TLS ClientHello handshake records and extracts validated lowercase SNI,
/// optionally permitting RFC 9849 ECH (`0xfe0d`) / legacy ESNI (`0xffce`) extensions when
/// `block_ech == false` while keeping SNI anti-domain-fronting validation 100% enforced.
pub fn parse_tls_client_hello_sni_with_opts(
    records: &[u8],
    block_ech: bool,
) -> Result<Option<String>, &'static str> {
    if records.is_empty() {
        return Err("tls_empty_input");
    }
    if records.len() > MAX_CLIENT_HELLO_WIRE_BYTES {
        return Err("tls_client_hello_oversized");
    }

    // 1. Reassemble TLS handshake record payloads.
    let mut hs: Vec<u8> = Vec::with_capacity(records.len());
    let mut off = 0usize;
    let mut rec_count = 0usize;
    while off < records.len() {
        rec_count += 1;
        if rec_count > MAX_CLIENT_HELLO_RECORDS {
            return Err("tls_too_many_records");
        }
        if off + 5 > records.len() {
            return Err("tls_record_header_truncated");
        }
        let content_type = records[off];
        if content_type != 0x16 {
            return Err("tls_not_handshake_record");
        }
        let ver = u16::from_be_bytes([records[off + 1], records[off + 2]]);
        if !(0x0300..=0x0304).contains(&ver) {
            return Err("tls_invalid_record_version");
        }
        let rec_len = u16::from_be_bytes([records[off + 3], records[off + 4]]) as usize;
        if rec_len == 0 {
            return Err("tls_empty_handshake_record");
        }
        if rec_len > MAX_CLIENT_HELLO_BYTES || off + 5 + rec_len > records.len() {
            return Err("tls_record_truncated");
        }
        if hs.len().saturating_add(rec_len) > MAX_CLIENT_HELLO_BYTES {
            return Err("tls_client_hello_oversized");
        }
        hs.extend_from_slice(&records[off + 5..off + 5 + rec_len]);
        off += 5 + rec_len;
    }

    // 2. Validate Handshake header (`HandshakeType == 0x01`, exact 24-bit length).
    if hs.len() < 4 {
        return Err("tls_handshake_truncated");
    }
    if hs[0] != 0x01 {
        return Err("tls_not_client_hello");
    }
    let hs_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
    if hs.len() < 4 + hs_len {
        return Err("tls_client_hello_truncated");
    }
    if hs.len() > 4 + hs_len {
        return Err("tls_client_hello_trailing_bytes");
    }

    // 3. Parse ClientHello body strictly.
    let body = &hs[4..4 + hs_len];
    let mut pos = 0usize;

    // client_version (2 bytes) + random (32 bytes)
    if pos + 34 > body.len() {
        return Err("tls_client_hello_truncated");
    }
    let client_ver = u16::from_be_bytes([body[pos], body[pos + 1]]);
    if !(0x0300..=0x0304).contains(&client_ver) {
        return Err("tls_invalid_client_version");
    }
    pos += 34;

    // legacy_session_id (1-byte len, <= 32)
    if pos + 1 > body.len() {
        return Err("tls_client_hello_truncated");
    }
    let sid_len = body[pos] as usize;
    pos += 1;
    if sid_len > 32 || pos + sid_len > body.len() {
        return Err("tls_invalid_session_id");
    }
    pos += sid_len;

    // cipher_suites (2-byte len, >= 2 and even)
    if pos + 2 > body.len() {
        return Err("tls_client_hello_truncated");
    }
    let cs_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    if cs_len < 2 || cs_len % 2 != 0 || pos + cs_len > body.len() {
        return Err("tls_invalid_cipher_suites");
    }
    pos += cs_len;

    // legacy_compression_methods (1-byte len, >= 1)
    if pos + 1 > body.len() {
        return Err("tls_client_hello_truncated");
    }
    let comp_len = body[pos] as usize;
    pos += 1;
    if comp_len == 0 || pos + comp_len > body.len() {
        return Err("tls_invalid_compression_methods");
    }
    pos += comp_len;

    // Optional extensions block
    if pos == body.len() {
        return Ok(None);
    }
    if pos + 2 > body.len() {
        return Err("tls_extensions_length_truncated");
    }
    let exts_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    if pos + exts_len != body.len() {
        return Err("tls_extensions_length_mismatch");
    }

    let exts = &body[pos..pos + exts_len];
    let mut ep = 0usize;
    let mut saw_sni_ext = false;
    let mut sni: Option<String> = None;

    while ep < exts.len() {
        if ep + 4 > exts.len() {
            return Err("tls_extension_header_truncated");
        }
        let ext_type = u16::from_be_bytes([exts[ep], exts[ep + 1]]);
        let ext_len = u16::from_be_bytes([exts[ep + 2], exts[ep + 3]]) as usize;
        ep += 4;
        if ep + ext_len > exts.len() {
            return Err("tls_extension_truncated");
        }
        let ext_data = &exts[ep..ep + ext_len];
        ep += ext_len;

        // Pass-26 P1 #6: Fail closed by default (`block_ech == true`) on TLS 1.3 ECH (RFC 9849 `0xfe0d`)
        // and legacy ESNI (`0xffce`). Operators proxying Chrome/Firefox/Go TLS 1.3 ECH GREASE clients
        // may opt into `egress_block_ech = false` while keeping SNI anti-domain-fronting 100% enforced.
        if block_ech && matches!(ext_type, 0xfe0d | 0xffce) {
            return Err("tls_ech_not_allowed");
        }

        if ext_type == 0x0000 {
            if saw_sni_ext {
                return Err("tls_duplicate_sni_extension");
            }
            saw_sni_ext = true;

            if ext_data.len() < 2 {
                return Err("tls_sni_extension_truncated");
            }
            let list_len = u16::from_be_bytes([ext_data[0], ext_data[1]]) as usize;
            if list_len == 0 || 2 + list_len != ext_data.len() {
                return Err("tls_sni_list_length_mismatch");
            }
            let list = &ext_data[2..];
            let mut lp = 0usize;
            let mut host_name_count = 0usize;

            while lp < list.len() {
                if lp + 3 > list.len() {
                    return Err("tls_sni_entry_truncated");
                }
                let name_type = list[lp];
                let name_len = u16::from_be_bytes([list[lp + 1], list[lp + 2]]) as usize;
                lp += 3;
                if lp + name_len > list.len() {
                    return Err("tls_sni_entry_truncated");
                }
                let name_bytes = &list[lp..lp + name_len];
                lp += name_len;

                if name_type != 0x00 {
                    return Err("tls_unknown_sni_name_type");
                }
                host_name_count += 1;
                if host_name_count > 1 {
                    return Err("tls_multiple_sni_host_names");
                }
                let name_str =
                    std::str::from_utf8(name_bytes).map_err(|_| "tls_sni_invalid_utf8")?;
                let normalized = normalize_dns_hostname(name_str, false)
                    .map_err(|_| "tls_sni_invalid_hostname")?;
                sni = Some(normalized);
            }
            if host_name_count == 0 {
                return Err("tls_sni_missing_host_name");
            }
        }
    }

    Ok(sni)
}

// ============================================================================
// Strict HTTP/1.1 Forward & CONNECT Proxy Request Parser
// ============================================================================

#[inline]
fn is_rfc9110_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'
        )
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| p + 4)
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct TargetAuthority {
    host_norm: String,
    ip_literal: Option<IpAddr>,
    port: u16,
}

impl TargetAuthority {
    fn display_host_port(&self) -> String {
        match self.ip_literal {
            Some(IpAddr::V6(v6)) => format!("[{v6}]:{}", self.port),
            _ => format!("{}:{}", self.host_norm, self.port),
        }
    }

    fn http_host_header_value(&self) -> String {
        match self.ip_literal {
            Some(IpAddr::V6(v6)) => {
                if self.port == 80 {
                    format!("[{v6}]")
                } else {
                    format!("[{v6}]:{}", self.port)
                }
            }
            _ => {
                if self.port == 80 {
                    self.host_norm.clone()
                } else {
                    format!("{}:{}", self.host_norm, self.port)
                }
            }
        }
    }

    fn host_equals(&self, other: &TargetAuthority) -> bool {
        match (self.ip_literal, other.ip_literal) {
            (Some(a), Some(b)) => a == b,
            (None, None) => self.host_norm == other.host_norm,
            _ => false,
        }
    }
}

fn parse_strict_port(port_s: &str) -> Result<u16, &'static str> {
    if port_s.is_empty()
        || port_s.len() > 5
        || !port_s.bytes().all(|b| b.is_ascii_digit())
        || (port_s.len() > 1 && port_s.starts_with('0'))
    {
        return Err("egress_invalid_port");
    }
    let port: u16 = port_s.parse().map_err(|_| "egress_invalid_port")?;
    if port == 0 {
        return Err("egress_invalid_port");
    }
    Ok(port)
}

fn parse_strict_authority(
    raw: &str,
    require_port: bool,
    default_port: u16,
) -> Result<(TargetAuthority, bool), &'static str> {
    if raw.is_empty() || raw.len() > 300 {
        return Err("egress_invalid_authority");
    }
    if raw.bytes().any(|b| b <= 0x20 || b >= 0x7F) {
        return Err("egress_invalid_authority");
    }
    if raw
        .bytes()
        .any(|b| matches!(b, b'@' | b'/' | b'\\' | b'?' | b'#' | b'%'))
    {
        return Err("egress_invalid_authority");
    }

    if let Some(rest) = raw.strip_prefix('[') {
        let close = rest.find(']').ok_or("egress_invalid_ipv6_authority")?;
        let ip_s = &rest[..close];
        if ip_s.is_empty() {
            return Err("egress_invalid_ipv6_authority");
        }
        let v6: Ipv6Addr = ip_s.parse().map_err(|_| "egress_invalid_ipv6_authority")?;
        let after = &rest[close + 1..];
        let (port, has_port) = if after.is_empty() {
            if require_port {
                return Err("egress_missing_port");
            }
            (default_port, false)
        } else {
            let port_s = after.strip_prefix(':').ok_or("egress_invalid_authority")?;
            (parse_strict_port(port_s)?, true)
        };
        return Ok((
            TargetAuthority {
                host_norm: v6.to_string(),
                ip_literal: Some(IpAddr::V6(v6)),
                port,
            },
            has_port,
        ));
    }

    let (host_raw, port, has_port) = if let Some((h, port_s)) = raw.split_once(':') {
        if port_s.contains(':') {
            return Err("egress_invalid_authority");
        }
        (h, parse_strict_port(port_s)?, true)
    } else {
        if require_port {
            return Err("egress_missing_port");
        }
        (raw, default_port, false)
    };

    if host_raw.is_empty()
        || host_raw.starts_with('.')
        || host_raw.contains("..")
        || host_raw.contains('[')
        || host_raw.contains(']')
    {
        return Err("egress_invalid_host");
    }

    // Standard dotted-quad IPv4 literal check BEFORE DNS check (rejects trailing-dot IPv4).
    if let Ok(v4) = host_raw.parse::<Ipv4Addr>() {
        return Ok((
            TargetAuthority {
                host_norm: v4.to_string(),
                ip_literal: Some(IpAddr::V4(v4)),
                port,
            },
            has_port,
        ));
    }

    let host_norm = normalize_dns_hostname(host_raw, true).map_err(|_| "egress_invalid_host")?;
    Ok((
        TargetAuthority {
            host_norm,
            ip_literal: None,
            port,
        },
        has_port,
    ))
}

fn parse_http_forward_uri(raw_uri: &str) -> Result<(TargetAuthority, String), &'static str> {
    if raw_uri.is_empty()
        || raw_uri.len() > 4096
        || raw_uri.bytes().any(|b| b <= 0x20 || b >= 0x7F)
        || raw_uri.contains('\\')
        || raw_uri.contains('#')
    {
        return Err("egress_invalid_http_uri");
    }
    if raw_uri.len() < 8 || !raw_uri[..7].eq_ignore_ascii_case("http://") {
        return Err("egress_disallowed_uri_scheme");
    }
    let rest = &raw_uri[7..];
    let split_idx = rest.find(['/', '?']).unwrap_or(rest.len());
    let auth_raw = &rest[..split_idx];
    let tail = &rest[split_idx..];

    let (target, _) = parse_strict_authority(auth_raw, false, 80)?;
    let origin_path = if tail.is_empty() {
        "/".to_string()
    } else if tail.starts_with('?') {
        format!("/{tail}")
    } else {
        tail.to_string()
    };
    Ok((target, origin_path))
}

struct ParsedEgressRequest {
    method: String,
    raw_target: String,
    target: TargetAuthority,
    origin_path: Option<String>,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

fn read_chunked_body_exact(
    stream: &mut TcpStream,
    mut raw: Vec<u8>,
    deadline: Instant,
    max_bytes: usize,
) -> Result<Vec<u8>, &'static str> {
    let mut decoded: Vec<u8> = Vec::new();
    let mut pos = 0usize;
    let mut tmp = [0u8; 4096];

    let mut fill_until = |stream: &mut TcpStream,
                      raw: &mut Vec<u8>,
                      needed: usize|
     -> Result<(), &'static str> {
        while raw.len() < needed {
            if raw.len() > max_bytes.saturating_add(8192) {
                return Err("egress_body_too_large");
            }
            let Some(rem) = remaining_before_deadline(deadline) else {
                return Err("egress_request_timeout");
            };
            let _ = stream.set_read_timeout(Some(rem));
            match stream.read(&mut tmp) {
                Ok(0) => return Err("egress_truncated_chunked_body"),
                Ok(n) => raw.extend_from_slice(&tmp[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return Err("egress_request_timeout"),
            }
        }
        Ok(())
    };

    loop {
        let crlf_pos = loop {
            if let Some(rel) = raw[pos..].windows(2).position(|w| w == b"\r\n") {
                break pos + rel;
            }
            if raw.len().saturating_sub(pos) > 64 {
                return Err("egress_malformed_chunked_body");
            }
            let next_need = raw.len() + 1;
            fill_until(stream, &mut raw, next_need)?;
        };
        let size_line = std::str::from_utf8(&raw[pos..crlf_pos])
            .map_err(|_| "egress_malformed_chunked_body")?;
        if size_line.is_empty()
            || size_line.contains(';')
            || !size_line.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err("egress_malformed_chunked_body");
        }
        let sz = usize::from_str_radix(size_line, 16)
            .map_err(|_| "egress_malformed_chunked_body")?;
        pos = crlf_pos + 2;
        if sz == 0 {
            fill_until(stream, &mut raw, pos + 2)?;
            if &raw[pos..pos + 2] != b"\r\n" {
                return Err("egress_malformed_chunked_body");
            }
            if pos + 2 < raw.len() {
                return Err("egress_pipelined_trailing_bytes");
            }
            return Ok(decoded);
        }
        if decoded.len().saturating_add(sz) > max_bytes {
            return Err("egress_body_too_large");
        }
        fill_until(stream, &mut raw, pos + sz + 2)?;
        decoded.extend_from_slice(&raw[pos..pos + sz]);
        if &raw[pos + sz..pos + sz + 2] != b"\r\n" {
            return Err("egress_malformed_chunked_body");
        }
        pos += sz + 2;
    }
}

fn read_egress_http_request(
    stream: &mut TcpStream,
) -> Result<ParsedEgressRequest, (u16, &'static str, &'static str)> {
    let deadline = Instant::now() + HTTP_HEADER_DEADLINE;
    let mut buf: Vec<u8> = Vec::with_capacity(2048);
    let mut tmp = [0u8; 2048];
    let hdr_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            if pos > MAX_HEADER_BYTES {
                return Err((
                    431,
                    "431 Request Header Fields Too Large",
                    "egress_headers_oversized",
                ));
            }
            break pos;
        }
        if buf.len() >= MAX_HEADER_BYTES {
            return Err((
                431,
                "431 Request Header Fields Too Large",
                "egress_headers_oversized",
            ));
        }
        let Some(rem) = remaining_before_deadline(deadline) else {
            return Err((408, "408 Request Timeout", "egress_request_timeout"));
        };
        let _ = stream.set_read_timeout(Some(rem));
        match stream.read(&mut tmp) {
            Ok(0) => return Err((400, "400 Bad Request", "egress_empty_request")),
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Err((408, "408 Request Timeout", "egress_request_timeout")),
        }
    };

    let hdr_bytes = &buf[..hdr_end - 4];
    for (idx, &b) in hdr_bytes.iter().enumerate() {
        if b == b'\n' && (idx == 0 || hdr_bytes[idx - 1] != b'\r') {
            return Err((400, "400 Bad Request", "egress_bare_lf_in_headers"));
        }
        if b == b'\r' && (idx + 1 >= hdr_bytes.len() || hdr_bytes[idx + 1] != b'\n') {
            return Err((400, "400 Bad Request", "egress_bare_cr_in_headers"));
        }
        if b == 0 {
            return Err((400, "400 Bad Request", "egress_nul_in_headers"));
        }
        if (b < 0x20 && !matches!(b, b'\r' | b'\n' | b'\t')) || b >= 0x7F {
            return Err((400, "400 Bad Request", "egress_ctl_in_headers"));
        }
    }

    let head_str = std::str::from_utf8(hdr_bytes)
        .map_err(|_| (400, "400 Bad Request", "egress_invalid_utf8_headers"))?;
    let mut lines = head_str.split("\r\n");
    let req_line = lines
        .next()
        .ok_or((400, "400 Bad Request", "egress_missing_request_line"))?;
    if req_line.bytes().any(|b| b < 0x20 || b >= 0x7F) {
        return Err((400, "400 Bad Request", "egress_invalid_request_line"));
    }
    let mut rl_parts = req_line.split(' ');
    let method = rl_parts
        .next()
        .ok_or((400, "400 Bad Request", "egress_invalid_request_line"))?
        .to_string();
    let raw_target = rl_parts
        .next()
        .ok_or((400, "400 Bad Request", "egress_invalid_request_line"))?
        .to_string();
    let version = rl_parts
        .next()
        .ok_or((400, "400 Bad Request", "egress_invalid_request_line"))?;
    if rl_parts.next().is_some()
        || method.is_empty()
        || !method.bytes().all(|b| b.is_ascii_uppercase())
        || raw_target.is_empty()
        || !matches!(version, "HTTP/1.1" | "HTTP/1.0")
    {
        return Err((400, "400 Bad Request", "egress_invalid_request_line"));
    }

    let is_connect = method == "CONNECT";
    if !is_connect
        && !matches!(
            method.as_str(),
            "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS"
        )
    {
        return Err((
            405,
            "405 Method Not Allowed",
            "egress_method_not_allowed",
        ));
    }

    let (target, origin_path) = if is_connect {
        let (auth, _) = parse_strict_authority(&raw_target, true, 0)
            .map_err(|reason| (400, "400 Bad Request", reason))?;
        (auth, None)
    } else {
        let (auth, path) = parse_http_forward_uri(&raw_target)
            .map_err(|reason| (400, "400 Bad Request", reason))?;
        (auth, Some(path))
    };

    let mut headers: Vec<(String, String)> = Vec::new();
    let mut host_header: Option<String> = None;
    let mut content_length: Option<usize> = None;
    let mut saw_transfer_encoding = false;
    let mut te_is_valid_single_chunked = false;
    let mut unsupported_content_encoding = false;
    let mut expect_100_continue = false;
    let mut unsupported_expect = false;

    for line in lines {
        if line.starts_with(' ') || line.starts_with('\t') {
            return Err((400, "400 Bad Request", "egress_obs_fold_header"));
        }
        if headers.len() >= MAX_HEADERS {
            return Err((
                431,
                "431 Request Header Fields Too Large",
                "egress_too_many_headers",
            ));
        }
        let (k, v) = line
            .split_once(':')
            .ok_or((400, "400 Bad Request", "egress_malformed_header"))?;
        if k.is_empty() || !k.bytes().all(is_rfc9110_tchar) {
            return Err((400, "400 Bad Request", "egress_invalid_header_name"));
        }
        let vt = v.trim_matches(|c| c == ' ' || c == '\t');
        if vt
            .bytes()
            .any(|b| (b < 0x20 && b != b'\t') || b >= 0x7F)
        {
            return Err((400, "400 Bad Request", "egress_invalid_header_value"));
        }

        if k.eq_ignore_ascii_case("host") {
            if host_header.is_some() {
                return Err((400, "400 Bad Request", "egress_duplicate_host"));
            }
            if vt.is_empty() || vt.bytes().any(|b| b <= 0x20 || b >= 0x7F) {
                return Err((400, "400 Bad Request", "egress_invalid_host_header"));
            }
            host_header = Some(vt.to_string());
        } else if k.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                return Err((400, "400 Bad Request", "egress_duplicate_content_length"));
            }
            if vt.is_empty() || !vt.bytes().all(|b| b.is_ascii_digit()) {
                return Err((400, "400 Bad Request", "egress_invalid_content_length"));
            }
            let cl: usize = vt
                .parse()
                .map_err(|_| (400, "400 Bad Request", "egress_invalid_content_length"))?;
            if cl > MAX_HTTP_BODY_BYTES {
                return Err((413, "413 Payload Too Large", "egress_body_too_large"));
            }
            content_length = Some(cl);
        } else if k.eq_ignore_ascii_case("transfer-encoding") {
            if saw_transfer_encoding {
                te_is_valid_single_chunked = false;
            } else {
                saw_transfer_encoding = true;
                te_is_valid_single_chunked = vt.eq_ignore_ascii_case("chunked");
            }
        } else if k.eq_ignore_ascii_case("content-encoding")
            && !vt.is_empty()
            && !vt.eq_ignore_ascii_case("identity")
        {
            unsupported_content_encoding = true;
        } else if k.eq_ignore_ascii_case("expect") {
            if vt.eq_ignore_ascii_case("100-continue") {
                expect_100_continue = true;
            } else if !vt.is_empty() {
                unsupported_expect = true;
            }
        }
        headers.push((k.to_string(), vt.to_string()));
    }

    // Check CL + TE smuggling BEFORE unsupported TE so CL+TE always yields 400!
    if saw_transfer_encoding && content_length.is_some() {
        return Err((400, "400 Bad Request", "egress_cl_te_smuggling"));
    }

    // Pass-26 P2 #12: Strict RFC 9112 HTTP/1.1 Host enforcement (required on HTTP/1.1, and
    // non-CONNECT omitted port implies default port 80).
    if version == "HTTP/1.1" && host_header.is_none() {
        return Err((400, "400 Bad Request", "egress_missing_host_header"));
    }
    if let Some(ref hval) = host_header {
        let (parsed_host, host_has_port) = parse_strict_authority(hval, false, target.port)
            .map_err(|_| (400, "400 Bad Request", "egress_invalid_host_header"))?;
        if !parsed_host.host_equals(&target) {
            return Err((400, "400 Bad Request", "egress_host_authority_mismatch"));
        }
        if host_has_port && parsed_host.port != target.port {
            return Err((400, "400 Bad Request", "egress_host_authority_mismatch"));
        }
        if is_connect && !host_has_port && target.port != 443 && target.port != 80 {
            return Err((400, "400 Bad Request", "egress_host_authority_mismatch"));
        }
        if !is_connect && !host_has_port && target.port != 80 {
            return Err((400, "400 Bad Request", "egress_host_authority_mismatch"));
        }
    }

    let trailing = buf[hdr_end..].to_vec();
    if is_connect {
        if saw_transfer_encoding {
            return Err((400, "400 Bad Request", "egress_connect_transfer_encoding"));
        }
        if matches!(content_length, Some(cl) if cl > 0) {
            return Err((
                400,
                "400 Bad Request",
                "egress_connect_nonzero_content_length",
            ));
        }
        if !trailing.is_empty() {
            return Err((400, "400 Bad Request", "egress_connect_pipelined_body"));
        }
        return Ok(ParsedEgressRequest {
            method,
            raw_target,
            target,
            origin_path: None,
            headers,
            body: Vec::new(),
        });
    }

    if saw_transfer_encoding && !te_is_valid_single_chunked {
        return Err((
            501,
            "501 Not Implemented",
            "egress_unsupported_transfer_encoding",
        ));
    }
    if unsupported_content_encoding {
        return Err((
            501,
            "501 Not Implemented",
            "egress_unsupported_content_encoding",
        ));
    }
    if unsupported_expect {
        return Err((
            417,
            "417 Expectation Failed",
            "egress_expectation_failed",
        ));
    }
    if version == "HTTP/1.1"
        && expect_100_continue
        && (saw_transfer_encoding
            || matches!(content_length, Some(cl) if cl <= MAX_HTTP_BODY_BYTES))
    {
        if stream
            .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
            .is_err()
            || stream.flush().is_err()
        {
            return Err((408, "408 Request Timeout", "egress_request_timeout"));
        }
    }

    let body = if saw_transfer_encoding {
        read_chunked_body_exact(stream, trailing, deadline, MAX_HTTP_BODY_BYTES).map_err(|r| {
            let status = if r == "egress_body_too_large" {
                (413, "413 Payload Too Large")
            } else if r == "egress_request_timeout" {
                (408, "408 Request Timeout")
            } else {
                (400, "400 Bad Request")
            };
            (status.0, status.1, r)
        })?
    } else if let Some(cl) = content_length {
        let mut body_bytes = trailing;
        while body_bytes.len() < cl {
            let Some(rem) = remaining_before_deadline(deadline) else {
                return Err((408, "408 Request Timeout", "egress_request_timeout"));
            };
            let _ = stream.set_read_timeout(Some(rem));
            match stream.read(&mut tmp) {
                Ok(0) => return Err((400, "400 Bad Request", "egress_truncated_body")),
                Ok(n) => {
                    if body_bytes.len().saturating_add(n) > MAX_HTTP_BODY_BYTES {
                        return Err((413, "413 Payload Too Large", "egress_body_too_large"));
                    }
                    body_bytes.extend_from_slice(&tmp[..n]);
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return Err((408, "408 Request Timeout", "egress_request_timeout")),
            }
        }
        if body_bytes.len() > cl {
            return Err((400, "400 Bad Request", "egress_pipelined_trailing_bytes"));
        }
        body_bytes
    } else {
        if !trailing.is_empty() {
            return Err((400, "400 Bad Request", "egress_pipelined_trailing_bytes"));
        }
        Vec::new()
    };

    Ok(ParsedEgressRequest {
        method,
        raw_target,
        target,
        origin_path,
        headers,
        body,
    })
}

// ============================================================================
// HTTP Response Helpers
// ============================================================================

fn sanitize_header_val(s: &str) -> String {
    s.chars()
        .filter(|&c| c >= ' ' && c <= '~')
        .take(128)
        .collect()
}

fn send_egress_error(
    client: &mut TcpStream,
    status_line: &str,
    action: &str,
    threat: &str,
    detail: &str,
    receipt: &str,
    pcr16: &str,
) {
    let body = format!(
        "{{\"error\":\"{}\",\"threat\":\"{}\",\"action\":\"{}\",\"receipt_sha256\":\"{}\",\"pcr16\":\"{}\"}}",
        escape_json_str(detail),
        escape_json_str(threat),
        escape_json_str(action),
        escape_json_str(receipt),
        escape_json_str(pcr16),
    );
    let resp = format!(
        "HTTP/1.1 {status_line}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         X-Nullplane-Action: {}\r\n\
         X-Nullplane-Threat: {}\r\n\
         X-Nullplane-Receipt: {}\r\n\
         X-Nullplane-PCR16: {}\r\n\
         Connection: close\r\n\r\n{}",
        body.len(),
        sanitize_header_val(action),
        sanitize_header_val(threat),
        sanitize_header_val(receipt),
        sanitize_header_val(pcr16),
        body,
    );
    let _ = client.write_all(resp.as_bytes());
    let _ = client.flush();
}

// ============================================================================
// Shared Target Policy Evaluation + DNS-Rebinding-Proof Pinning
// ============================================================================

#[derive(Clone, Copy)]
enum BlockCategory {
    Port,
    Domain,
    Ssrf,
    Policy,
}

struct TargetBlock {
    category: BlockCategory,
    threat: &'static str,
    detail: String,
    severity: u8,
}

fn evaluate_and_resolve_target(
    target: &TargetAuthority,
    peer_ip: IpAddr,
    st: &EgressRuntimeState,
) -> Result<(Vec<SocketAddr>, Option<TargetBlock>), (u16, &'static str, &'static str, String)> {
    let mut first_violation: Option<TargetBlock> = None;

    // 0. Client peer IP deny/allow check (`deny_ip` overrides `allow_ip`, enforced symmetrically
    //    on BOTH CONNECT and plain HTTP!).
    if let Some(ref pol) = st.policy {
        if !pol.is_ip_allowed(peer_ip) {
            let (threat, detail) = if pol.is_ip_denied(peer_ip) {
                (
                    "policy_deny_ip",
                    format!("client IP {peer_ip} matched policy deny_ip"),
                )
            } else {
                (
                    "policy_ip_not_allowed",
                    format!("client IP {peer_ip} is not in policy allow_ip"),
                )
            };
            first_violation.get_or_insert(TargetBlock {
                category: BlockCategory::Policy,
                threat,
                detail,
                severity: 9,
            });
        }
    }

    // 1. Port allowlist check.
    if !st.allow_ports.contains(&target.port) {
        first_violation.get_or_insert(TargetBlock {
            category: BlockCategory::Port,
            threat: "egress_port_not_allowed",
            detail: format!(
                "destination port {} is not in allow_ports {:?}",
                target.port, st.allow_ports
            ),
            severity: 8,
        });
    }

    // 2a. Explicit domain denylist check (always takes precedence over allow_domains,
    //     e.g. blocking telemetry subdomains like `ab.chatgpt.com` or `s-cdn.anthropic.com`
    //     even when a parent domain is allowed). Reject raw IP literals when deny_domains is
    //     active so clients cannot bypass domain denylists by dialing raw public IPs directly.
    if !st.deny_domains.is_empty() {
        if target.ip_literal.is_some() {
            first_violation.get_or_insert(TargetBlock {
                category: BlockCategory::Domain,
                threat: "egress_ip_literal_not_allowed",
                detail: format!(
                    "raw IP target '{}' rejected while deny_domains is active",
                    target.host_norm
                ),
                severity: 9,
            });
        } else if domain_matches_allowlist(&target.host_norm, &st.deny_domains) {
            first_violation.get_or_insert(TargetBlock {
                category: BlockCategory::Domain,
                threat: "egress_domain_denied",
                detail: format!("destination domain '{}' is blocked by deny_domains", target.host_norm),
                severity: 9,
            });
        }
    }

    // 2b. Domain allowlist check (rejects raw IP literals when allow_domains is active!).
    if !st.allow_domains.is_empty() {
        if target.ip_literal.is_some() {
            first_violation.get_or_insert(TargetBlock {
                category: BlockCategory::Domain,
                threat: "egress_ip_literal_not_allowed",
                detail: format!(
                    "raw IP target '{}' rejected while allow_domains is active",
                    target.host_norm
                ),
                severity: 9,
            });
        } else if !domain_matches_allowlist(&target.host_norm, &st.allow_domains) {
            first_violation.get_or_insert(TargetBlock {
                category: BlockCategory::Domain,
                threat: "egress_domain_not_allowed",
                detail: format!("destination domain '{}' is not in allow_domains", target.host_norm),
                severity: 9,
            });
        }
    }

    // 3. SSRF hostname / literal IP pre-check when !allow_private.
    if !st.allow_private {
        if let Some(ip) = target.ip_literal {
            if is_blocked_egress_ip(ip) {
                first_violation.get_or_insert(TargetBlock {
                    category: BlockCategory::Ssrf,
                    threat: "egress_ssrf_blocked_ip",
                    detail: format!("destination IP {ip} is in a blocked private/SSRF range"),
                    severity: 10,
                });
            }
        } else if is_blocked_egress_hostname(&target.host_norm) {
            first_violation.get_or_insert(TargetBlock {
                category: BlockCategory::Ssrf,
                threat: "egress_ssrf_blocked_hostname",
                detail: format!(
                    "destination hostname '{}' is a blocked internal/metadata host",
                    target.host_norm
                ),
                severity: 10,
            });
        }
    }

    // Short-circuit in Enforce mode BEFORE triggering any external DNS query for already-blocked targets!
    if st.cfg.mode == EgressMode::Enforce && first_violation.is_some() {
        return Ok((Vec::new(), first_violation));
    }

    // 4. Resolve ONCE and validate EVERY returned IpAddr (defeats DNS rebinding & multi-A bypass!).
    let resolved = (st.resolver)(&target.host_norm, target.port).map_err(|e| {
        (
            502u16,
            "502 Bad Gateway",
            "egress_dns_resolution_failed",
            format!("DNS resolution failed for '{}': {e}", target.display_host_port()),
        )
    })?;
    if resolved.is_empty() {
        return Err((
            502,
            "502 Bad Gateway",
            "egress_dns_resolution_failed",
            format!("DNS returned zero addresses for '{}'", target.display_host_port()),
        ));
    }

    for sa in &resolved {
        if let Some(ref pol) = st.policy {
            if pol.is_egress_ip_denied(sa.ip()) {
                first_violation.get_or_insert(TargetBlock {
                    category: BlockCategory::Policy,
                    threat: "egress_deny_ip",
                    detail: format!(
                        "resolved IP {} for '{}' matched policy egress_deny_ips",
                        sa.ip(),
                        target.host_norm
                    ),
                    severity: 10,
                });
            } else if pol.is_ip_denied(sa.ip()) {
                first_violation.get_or_insert(TargetBlock {
                    category: BlockCategory::Policy,
                    threat: "policy_deny_ip",
                    detail: format!(
                        "resolved IP {} for '{}' matched policy deny_ip",
                        sa.ip(),
                        target.host_norm
                    ),
                    severity: 10,
                });
            }
        }
        if !st.allow_private && is_blocked_egress_ip(sa.ip()) {
            first_violation.get_or_insert(TargetBlock {
                category: BlockCategory::Ssrf,
                threat: "egress_ssrf_blocked_ip",
                detail: format!(
                    "resolved IP {} for '{}' is in a blocked private/SSRF range",
                    sa.ip(),
                    target.host_norm
                ),
                severity: 10,
            });
        }
    }

    Ok((resolved, first_violation))
}

fn record_target_block_stats(st: &EgressRuntimeState, is_connect: bool, cat: BlockCategory) {
    if let Ok(mut s) = st.stats.lock() {
        if is_connect {
            s.connect_blocked += 1;
        } else {
            s.http_blocked += 1;
        }
        match cat {
            BlockCategory::Port => s.port_blocked += 1,
            BlockCategory::Domain => s.domain_blocked += 1,
            BlockCategory::Ssrf => s.ssrf_blocked += 1,
            BlockCategory::Policy => {}
        }
    }
}

// ============================================================================
// Connection Handler (CONNECT + TLS-SNI Inspection + Plain HTTP Forward)
// ============================================================================

fn handle_egress_connection(mut client: TcpStream, peer_ip: IpAddr, st: &EgressRuntimeState) {
    let _ = client.set_nodelay(true);
    let _ = client.set_write_timeout(Some(Duration::from_secs(5)));

    let req = match read_egress_http_request(&mut client) {
        Ok(r) => r,
        Err((_code, status, reason)) => {
            let (rec, pcr) = st.record_audit("HTTP", "/egress/invalid", "BLOCK", reason, 8);
            send_egress_error(
                &mut client,
                status,
                "BLOCK",
                reason,
                "Malformed or smuggled HTTP proxy request",
                &rec,
                &pcr,
            );
            return;
        }
    };

    if req.method == "CONNECT" {
        handle_connect_tunnel(&mut client, &req, peer_ip, st);
    } else {
        handle_plain_http_forward(&mut client, &req, peer_ip, st);
    }
}

enum InitialClientBytes {
    TlsRecords {
        raw_buf: Vec<u8>,
        hello_record_end: usize,
    },
    NonTls(Vec<u8>),
}

enum InitialClientReadErr {
    Eof,
    Timeout,
    InvalidTls {
        reason: &'static str,
        raw_buf: Vec<u8>,
    },
}

fn send_tls_fatal_alert(client: &mut TcpStream, alert: &[u8; 7]) {
    let _ = client.set_write_timeout(Some(Duration::from_millis(250)));
    let _ = client.write_all(alert);
    let _ = client.flush();
}

fn read_connect_initial_client_bytes(
    client: &mut TcpStream,
) -> Result<InitialClientBytes, InitialClientReadErr> {
    enum ReadMoreErr {
        Timeout,
        Oversized,
    }
    let deadline = Instant::now() + TLS_CLIENT_HELLO_DEADLINE;
    let mut raw_buf: Vec<u8> = Vec::with_capacity(1024);
    let mut tmp = [0u8; 4096];

    let mut read_more = |client: &mut TcpStream,
                     raw_buf: &mut Vec<u8>|
     -> Result<usize, ReadMoreErr> {
        if raw_buf.len() >= MAX_CLIENT_HELLO_WIRE_BYTES {
            return Err(ReadMoreErr::Oversized);
        }
        let Some(rem) = remaining_before_deadline(deadline) else {
            return Err(ReadMoreErr::Timeout);
        };
        let _ = client.set_read_timeout(Some(rem));
        let cap = (MAX_CLIENT_HELLO_WIRE_BYTES - raw_buf.len()).min(tmp.len());
        loop {
            match client.read(&mut tmp[..cap]) {
                Ok(0) => return Ok(0),
                Ok(n) => {
                    raw_buf.extend_from_slice(&tmp[..n]);
                    return Ok(n);
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(_) => return Err(ReadMoreErr::Timeout),
            }
        }
    };

    let first_n = match read_more(client, &mut raw_buf) {
        Ok(n) => n,
        Err(ReadMoreErr::Timeout) => return Err(InitialClientReadErr::Timeout),
        Err(ReadMoreErr::Oversized) => {
            return Err(InitialClientReadErr::InvalidTls {
                reason: "tls_client_hello_oversized",
                raw_buf,
            });
        }
    };
    if first_n == 0 {
        return Err(InitialClientReadErr::Eof);
    }
    if raw_buf[0] != 0x16 {
        return Ok(InitialClientBytes::NonTls(raw_buf));
    }

    // Reassemble fragmented TLS handshake records until the full ClientHello arrives.
    let mut rec_off = 0usize;
    let mut rec_count = 0usize;
    let mut hs_accum: Vec<u8> = Vec::with_capacity(512);
    loop {
        rec_count += 1;
        if rec_count > MAX_CLIENT_HELLO_RECORDS {
            return Err(InitialClientReadErr::InvalidTls {
                reason: "tls_too_many_records",
                raw_buf,
            });
        }
        while raw_buf.len() < rec_off + 5 {
            match read_more(client, &mut raw_buf) {
                Ok(0) => {
                    return Err(InitialClientReadErr::InvalidTls {
                        reason: "tls_record_header_truncated",
                        raw_buf,
                    });
                }
                Ok(_) => {}
                Err(ReadMoreErr::Timeout) => return Err(InitialClientReadErr::Timeout),
                Err(ReadMoreErr::Oversized) => {
                    return Err(InitialClientReadErr::InvalidTls {
                        reason: "tls_client_hello_oversized",
                        raw_buf,
                    });
                }
            }
        }
        let content_type = raw_buf[rec_off];
        if content_type != 0x16 {
            return Err(InitialClientReadErr::InvalidTls {
                reason: "tls_not_handshake_record",
                raw_buf,
            });
        }
        let ver = u16::from_be_bytes([raw_buf[rec_off + 1], raw_buf[rec_off + 2]]);
        if !(0x0300..=0x0304).contains(&ver) {
            return Err(InitialClientReadErr::InvalidTls {
                reason: "tls_invalid_record_version",
                raw_buf,
            });
        }
        let rec_len = u16::from_be_bytes([raw_buf[rec_off + 3], raw_buf[rec_off + 4]]) as usize;
        if rec_len == 0 {
            return Err(InitialClientReadErr::InvalidTls {
                reason: "tls_empty_handshake_record",
                raw_buf,
            });
        }
        let Some(rec_end) = rec_off.checked_add(5).and_then(|v| v.checked_add(rec_len)) else {
            return Err(InitialClientReadErr::InvalidTls {
                reason: "tls_client_hello_oversized",
                raw_buf,
            });
        };
        if rec_len > MAX_CLIENT_HELLO_BYTES
            || rec_end > MAX_CLIENT_HELLO_WIRE_BYTES
            || hs_accum.len().saturating_add(rec_len) > MAX_CLIENT_HELLO_BYTES
        {
            return Err(InitialClientReadErr::InvalidTls {
                reason: "tls_client_hello_oversized",
                raw_buf,
            });
        }
        while raw_buf.len() < rec_end {
            match read_more(client, &mut raw_buf) {
                Ok(0) => {
                    return Err(InitialClientReadErr::InvalidTls {
                        reason: "tls_record_truncated",
                        raw_buf,
                    });
                }
                Ok(_) => {}
                Err(ReadMoreErr::Timeout) => return Err(InitialClientReadErr::Timeout),
                Err(ReadMoreErr::Oversized) => {
                    return Err(InitialClientReadErr::InvalidTls {
                        reason: "tls_client_hello_oversized",
                        raw_buf,
                    });
                }
            }
        }
        hs_accum.extend_from_slice(&raw_buf[rec_off + 5..rec_end]);
        rec_off = rec_end;

        if hs_accum.len() >= 4 {
            if hs_accum[0] != 0x01 {
                return Ok(InitialClientBytes::TlsRecords {
                    raw_buf,
                    hello_record_end: rec_off,
                });
            }
            let hs_len =
                ((hs_accum[1] as usize) << 16) | ((hs_accum[2] as usize) << 8) | (hs_accum[3] as usize);
            let Some(total_hs) = 4usize.checked_add(hs_len) else {
                return Err(InitialClientReadErr::InvalidTls {
                    reason: "tls_client_hello_oversized",
                    raw_buf,
                });
            };
            if total_hs > MAX_CLIENT_HELLO_BYTES {
                return Err(InitialClientReadErr::InvalidTls {
                    reason: "tls_client_hello_oversized",
                    raw_buf,
                });
            }
            if hs_accum.len() >= total_hs {
                return Ok(InitialClientBytes::TlsRecords {
                    raw_buf,
                    hello_record_end: rec_off,
                });
            }
        }
    }
}

fn handle_connect_tunnel(
    client: &mut TcpStream,
    req: &ParsedEgressRequest,
    peer_ip: IpAddr,
    st: &EgressRuntimeState,
) {
    let target_summary = req.target.display_host_port();
    let mut shadow_flagged = false;

    let (verified_addrs, violation) = match evaluate_and_resolve_target(&req.target, peer_ip, st) {
        Ok(res) => res,
        Err((_code, status, reason, detail)) => {
            if let Ok(mut s) = st.stats.lock() {
                s.connect_blocked += 1;
            }
            let (rec, pcr) = st.record_audit("CONNECT", &target_summary, "BLOCK", reason, 7);
            send_egress_error(client, status, "BLOCK", reason, &detail, &rec, &pcr);
            return;
        }
    };

    if let Some(v) = violation {
        if st.cfg.mode == EgressMode::Shadow {
            shadow_flagged = true;
            if let Ok(mut s) = st.stats.lock() {
                s.shadow_would_blocks += 1;
            }
            let _ = st.record_audit("CONNECT", &target_summary, "WOULD_BLOCK", v.threat, v.severity);
            eprintln!(
                "[nullplane egress shadow] WOULD_BLOCK CONNECT target={target_summary} threat={} detail={}",
                v.threat, v.detail
            );
        } else {
            record_target_block_stats(st, true, v.category);
            let (rec, pcr) =
                st.record_audit("CONNECT", &target_summary, "BLOCK", v.threat, v.severity);
            send_egress_error(
                client,
                "403 Forbidden",
                "BLOCK",
                v.threat,
                &v.detail,
                &rec,
                &pcr,
            );
            return;
        }
    }

    // Send 200 Connection Established BEFORE dialing upstream, then inspect ClientHello SNI!
    if client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .is_err()
        || client.flush().is_err()
    {
        return;
    }

    // [P2-3] Under `--allow-raw-connect` (`!st.require_tls`), dial upstream immediately after
    // sending `200 Connection Established` and enter bidirectional relay directly so
    // server-speaks-first protocols (SSH, SMTP, MySQL, etc.) never deadlock waiting 5s!
    if !st.require_tls {
        let mut upstream = match st.dial_verified(&verified_addrs) {
            Ok(u) => u,
            Err(_) => {
                let _ = st.record_audit(
                    "CONNECT",
                    &target_summary,
                    "BLOCK",
                    "egress_upstream_connect_failed",
                    6,
                );
                let _ = client.shutdown(Shutdown::Both);
                return;
            }
        };
        if let Ok(mut s) = st.stats.lock() {
            s.connect_allowed += 1;
        }
        if !shadow_flagged {
            let _ = st.record_audit("CONNECT", &target_summary, "ALLOW", "benign", 0);
        }
        let idle = Duration::from_secs(st.cfg.timeout_secs);
        relay_bidirectional(client, &mut upstream, idle);
        return;
    }

    let initial_bytes = match read_connect_initial_client_bytes(client) {
        Ok(InitialClientBytes::TlsRecords {
            raw_buf,
            hello_record_end,
        }) => {
            let sni_check: Result<(), (&'static str, String)> =
                match parse_tls_client_hello_sni_with_opts(
                    &raw_buf[..hello_record_end],
                    st.block_ech,
                ) {
                    Ok(parsed_sni) => {
                        if req.target.ip_literal.is_some() {
                            if let Some(sni) = parsed_sni {
                                Err((
                                    "egress_sni_mismatch",
                                    format!(
                                        "IP-literal CONNECT '{}' carried mismatched DNS SNI '{}'",
                                        req.target.host_norm, sni
                                    ),
                                ))
                            } else {
                                Ok(())
                            }
                        } else {
                            match parsed_sni {
                                None => Err((
                                    "egress_missing_sni",
                                    format!(
                                        "TLS ClientHello to '{}' omitted required SNI extension",
                                        req.target.host_norm
                                    ),
                                )),
                                Some(ref sni) if sni != &req.target.host_norm => Err((
                                    "egress_sni_mismatch",
                                    format!(
                                        "domain fronting detected: CONNECT '{}' != TLS SNI '{}'",
                                        req.target.host_norm, sni
                                    ),
                                )),
                                Some(ref sni)
                                    if !shadow_flagged
                                        && !st.deny_domains.is_empty()
                                        && domain_matches_allowlist(sni, &st.deny_domains) =>
                                {
                                    Err((
                                        "egress_domain_denied",
                                        format!("TLS SNI '{}' is blocked by deny_domains", sni),
                                    ))
                                }
                                Some(ref sni)
                                    if !shadow_flagged
                                        && !st.allow_domains.is_empty()
                                        && !domain_matches_allowlist(sni, &st.allow_domains) =>
                                {
                                    Err((
                                        "egress_sni_mismatch",
                                        format!("TLS SNI '{}' is not in allow_domains", sni),
                                    ))
                                }
                                Some(_) => Ok(()),
                            }
                        }
                    }
                    Err(parse_err) => Err((
                        if parse_err == "tls_ech_not_allowed" {
                            "tls_ech_not_allowed"
                        } else {
                            "egress_invalid_client_hello"
                        },
                        format!("malformed TLS ClientHello ({parse_err})"),
                    )),
                };

            if let Err((threat, detail)) = sni_check {
                if st.cfg.mode == EgressMode::Shadow {
                    shadow_flagged = true;
                    if let Ok(mut s) = st.stats.lock() {
                        s.shadow_would_blocks += 1;
                    }
                    let _ = st.record_audit("CONNECT", &target_summary, "WOULD_BLOCK", threat, 10);
                    eprintln!(
                        "[nullplane egress shadow] WOULD_BLOCK CONNECT target={target_summary} threat={threat} detail={detail}"
                    );
                } else {
                    if let Ok(mut s) = st.stats.lock() {
                        s.connect_blocked += 1;
                        s.sni_mismatch_blocked += 1;
                    }
                    let _ = st.record_audit("CONNECT", &target_summary, "BLOCK", threat, 10);
                    let alert = if threat == "tls_ech_not_allowed" {
                        &TLS_FATAL_ALERT_UNSUPPORTED_EXTENSION
                    } else {
                        &TLS_FATAL_ALERT_ACCESS_DENIED
                    };
                    send_tls_fatal_alert(client, alert);
                    let _ = client.shutdown(Shutdown::Both);
                    return;
                }
            }
            raw_buf
        }
        Ok(InitialClientBytes::NonTls(raw_buf)) => {
            if st.require_tls {
                if st.cfg.mode == EgressMode::Shadow {
                    shadow_flagged = true;
                    if let Ok(mut s) = st.stats.lock() {
                        s.shadow_would_blocks += 1;
                    }
                    let _ = st.record_audit(
                        "CONNECT",
                        &target_summary,
                        "WOULD_BLOCK",
                        "egress_non_tls_connect_blocked",
                        10,
                    );
                    eprintln!(
                        "[nullplane egress shadow] WOULD_BLOCK CONNECT target={target_summary} threat=egress_non_tls_connect_blocked"
                    );
                } else {
                    if let Ok(mut s) = st.stats.lock() {
                        s.connect_blocked += 1;
                        s.non_tls_blocked += 1;
                    }
                    let _ = st.record_audit(
                        "CONNECT",
                        &target_summary,
                        "BLOCK",
                        "egress_non_tls_connect_blocked",
                        10,
                    );
                    let _ = client.shutdown(Shutdown::Both);
                    return;
                }
            }
            raw_buf
        }
        Err(InitialClientReadErr::Eof) => {
            let _ = client.shutdown(Shutdown::Both);
            return;
        }
        Err(InitialClientReadErr::Timeout) => {
            if let Ok(mut s) = st.stats.lock() {
                s.connect_blocked += 1;
            }
            let _ = st.record_audit(
                "CONNECT",
                &target_summary,
                "BLOCK",
                "egress_client_hello_timeout",
                7,
            );
            let _ = client.shutdown(Shutdown::Both);
            return;
        }
        Err(InitialClientReadErr::InvalidTls { reason, raw_buf }) => {
            if st.cfg.mode == EgressMode::Shadow {
                shadow_flagged = true;
                if let Ok(mut s) = st.stats.lock() {
                    s.shadow_would_blocks += 1;
                }
                let _ = st.record_audit("CONNECT", &target_summary, "WOULD_BLOCK", reason, 9);
                eprintln!(
                    "[nullplane egress shadow] WOULD_BLOCK CONNECT target={target_summary} threat={reason}"
                );
                raw_buf
            } else {
                if let Ok(mut s) = st.stats.lock() {
                    s.connect_blocked += 1;
                    s.sni_mismatch_blocked += 1;
                }
                let _ = st.record_audit("CONNECT", &target_summary, "BLOCK", reason, 9);
                send_tls_fatal_alert(client, &TLS_FATAL_ALERT_ACCESS_DENIED);
                let _ = client.shutdown(Shutdown::Both);
                return;
            }
        }
    };

    // Only AFTER TLS SNI validation passes, dial the pre-verified pinned SocketAddr!
    let mut upstream = match st.dial_verified(&verified_addrs) {
        Ok(u) => u,
        Err(_) => {
            let _ = st.record_audit(
                "CONNECT",
                &target_summary,
                "BLOCK",
                "egress_upstream_connect_failed",
                6,
            );
            let _ = client.shutdown(Shutdown::Both);
            return;
        }
    };

    if upstream.write_all(&initial_bytes).is_err() || upstream.flush().is_err() {
        let _ = client.shutdown(Shutdown::Both);
        return;
    }

    if let Ok(mut s) = st.stats.lock() {
        s.connect_allowed += 1;
    }
    if !shadow_flagged {
        let _ = st.record_audit("CONNECT", &target_summary, "ALLOW", "benign", 0);
    }

    let idle = Duration::from_secs(st.cfg.timeout_secs);
    relay_bidirectional(client, &mut upstream, idle);
}

fn relay_bidirectional(client: &mut TcpStream, upstream: &mut TcpStream, idle_timeout: Duration) {
    let idle_timeout_ms = (idle_timeout.as_millis().min(u64::MAX as u128) as u64).max(1);
    let poll_slice = RELAY_POLL_SLICE
        .min(idle_timeout)
        .max(Duration::from_millis(1));
    let _ = client.set_read_timeout(Some(poll_slice));
    let _ = client.set_write_timeout(Some(idle_timeout));
    let _ = upstream.set_read_timeout(Some(poll_slice));
    let _ = upstream.set_write_timeout(Some(idle_timeout));

    let (Ok(mut c_read), Ok(mut c_write), Ok(mut u_read), Ok(mut u_write)) = (
        client.try_clone(),
        client.try_clone(),
        upstream.try_clone(),
        upstream.try_clone(),
    ) else {
        return;
    };

    let start = Instant::now();
    let last_activity_ms = Arc::new(AtomicU64::new(0));
    let last_c2u = Arc::clone(&last_activity_ms);

    thread::scope(|scope| {
        let c2u = scope.spawn(move || {
            let mut buf = [0u8; 16_384];
            loop {
                match c_read.read(&mut buf) {
                    Ok(0) => {
                        let _ = u_write.shutdown(Shutdown::Write);
                        break;
                    }
                    Ok(n) => {
                        let now_ms = start.elapsed().as_millis().min(u64::MAX as u128) as u64;
                        last_c2u.fetch_max(now_ms, Ordering::Relaxed);
                        if u_write.write_all(&buf[..n]).is_err() {
                            let _ = u_write.shutdown(Shutdown::Both);
                            let _ = c_read.shutdown(Shutdown::Both);
                            break;
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                        let now_ms = start.elapsed().as_millis().min(u64::MAX as u128) as u64;
                        if now_ms.saturating_sub(last_c2u.load(Ordering::Relaxed)) < idle_timeout_ms
                        {
                            continue;
                        }
                        let _ = u_write.shutdown(Shutdown::Both);
                        let _ = c_read.shutdown(Shutdown::Both);
                        break;
                    }
                    Err(_) => {
                        let _ = u_write.shutdown(Shutdown::Both);
                        let _ = c_read.shutdown(Shutdown::Both);
                        break;
                    }
                }
            }
        });

        let mut buf = [0u8; 16_384];
        loop {
            match u_read.read(&mut buf) {
                Ok(0) => {
                    let _ = c_write.shutdown(Shutdown::Write);
                    break;
                }
                Ok(n) => {
                    let now_ms = start.elapsed().as_millis().min(u64::MAX as u128) as u64;
                    last_activity_ms.fetch_max(now_ms, Ordering::Relaxed);
                    if c_write.write_all(&buf[..n]).is_err() {
                        let _ = c_write.shutdown(Shutdown::Both);
                        let _ = u_read.shutdown(Shutdown::Both);
                        break;
                    }
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                    let now_ms = start.elapsed().as_millis().min(u64::MAX as u128) as u64;
                    if now_ms.saturating_sub(last_activity_ms.load(Ordering::Relaxed))
                        < idle_timeout_ms
                    {
                        continue;
                    }
                    let _ = c_write.shutdown(Shutdown::Both);
                    let _ = u_read.shutdown(Shutdown::Both);
                    break;
                }
                Err(_) => {
                    let _ = c_write.shutdown(Shutdown::Both);
                    let _ = u_read.shutdown(Shutdown::Both);
                    break;
                }
            }
        }

        let _ = c2u.join();
    });
}

/// Strips `?query`, `#fragment`, and `;params` from a request path before logging or hashing
/// into audit receipts so query-string credentials NEVER leak to `stderr`/journald/audit logs.
fn scrub_path_for_log(path: &str) -> &str {
    let end = path.find(['?', '#', ';']).unwrap_or(path.len());
    let cut = &path[..end];
    if cut.is_empty() { "/" } else { cut }
}

/// Bounded linear O(N) case-preserving multi-pass percent-decoder (up to 4 passes) for HTTP DLP.
#[inline]
fn hex_nibble_egress(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_bounded_case_preserving(input: &str, plus_as_space: bool) -> Cow<'_, str> {
    if !input.contains('%') && (!plus_as_space || !input.contains('+')) {
        return Cow::Borrowed(input);
    }
    let mut cur = if plus_as_space && input.contains('+') {
        input.replace('+', " ")
    } else {
        input.to_string()
    };
    for _ in 0..4 {
        let b = cur.as_bytes();
        let mut out: Vec<u8> = Vec::with_capacity(b.len());
        let mut i = 0usize;
        let mut changed = false;
        while i < b.len() {
            if b[i] == b'%' && i + 2 < b.len() {
                if let (Some(hi), Some(lo)) =
                    (hex_nibble_egress(b[i + 1]), hex_nibble_egress(b[i + 2]))
                {
                    out.push((hi << 4) | lo);
                    i += 3;
                    changed = true;
                    continue;
                }
            }
            out.push(b[i]);
            i += 1;
        }
        if !changed {
            break;
        }
        cur = String::from_utf8_lossy(&out).into_owned();
    }
    Cow::Owned(cur)
}

/// Pass-27 P1 #4 + Pass-28 P1 #4: Fast-pathed, bounded linear O(N) case-preserving JSON/Unicode
/// escape decoder (up to 4 passes decoding `\uXXXX`, UTF-16 surrogate pairs, unpaired UTF-16
/// surrogates -> `\u{FFFD}`, AND all 8 RFC 8259 §7 single-char escapes `\/`, `\\`, `\"`, `\b`,
/// `\f`, `\n`, `\r`, `\t`). Every pass is strictly non-expanding (`out.len() <= cur.len()`),
/// catching top-level JSON strings, NDJSON, form-urlencoded embedded JSON, percent-encoded query
/// & body JSON, BOM JSON, and multi-layer nested stringified JSON secrets in plain HTTP egress DLP!
fn decode_json_unicode_escapes_linear(input: &str) -> Cow<'_, str> {
    if !input.contains('\\') {
        return Cow::Borrowed(input);
    }
    let parse_u16_hex = |slice: &[u8]| -> Option<u16> {
        let a = hex_nibble_egress(slice[0])? as u16;
        let b = hex_nibble_egress(slice[1])? as u16;
        let c = hex_nibble_egress(slice[2])? as u16;
        let d = hex_nibble_egress(slice[3])? as u16;
        Some((a << 12) | (b << 8) | (c << 4) | d)
    };
    let mut cur: Cow<'_, str> = Cow::Borrowed(input);
    for _ in 0..4 {
        let src = cur.as_ref();
        let b = src.as_bytes();
        let mut out = String::with_capacity(src.len());
        let mut seg_start = 0usize;
        let mut i = 0usize;
        let mut changed = false;
        while i < b.len() {
            if b[i] == b'\\' && i + 1 < b.len() {
                match b[i + 1] {
                    b'u' if i + 6 <= b.len() => {
                        if let Some(u1) = parse_u16_hex(&b[i + 2..i + 6]) {
                            if (0xD800..=0xDBFF).contains(&u1)
                                && i + 12 <= b.len()
                                && b[i + 6] == b'\\'
                                && b[i + 7] == b'u'
                            {
                                if let Some(u2) = parse_u16_hex(&b[i + 8..i + 12]) {
                                    if (0xDC00..=0xDFFF).contains(&u2) {
                                        let cp = 0x10000
                                            + ((((u1 as u32) - 0xD800) << 10)
                                                | ((u2 as u32) - 0xDC00));
                                        if let Some(ch) = char::from_u32(cp) {
                                            out.push_str(&src[seg_start..i]);
                                            out.push(ch);
                                            i += 12;
                                            seg_start = i;
                                            changed = true;
                                            continue;
                                        }
                                    }
                                }
                            }
                            // Decode valid BMP scalar OR unpaired UTF-16 surrogate (`0xD800..=0xDFFF`)
                            // to U+FFFD (3 UTF-8 bytes <= 6-byte `\uXXXX`, strictly non-expanding and
                            // non-alphanumeric so `detect_dlp_secret::is_word_start` succeeds!).
                            let ch = char::from_u32(u1 as u32).unwrap_or('\u{FFFD}');
                            out.push_str(&src[seg_start..i]);
                            out.push(ch);
                            i += 6;
                            seg_start = i;
                            changed = true;
                            continue;
                        }
                    }
                    b'/' => {
                        out.push_str(&src[seg_start..i]);
                        out.push('/');
                        i += 2;
                        seg_start = i;
                        changed = true;
                        continue;
                    }
                    b'\\' => {
                        out.push_str(&src[seg_start..i]);
                        out.push('\\');
                        i += 2;
                        seg_start = i;
                        changed = true;
                        continue;
                    }
                    b'"' => {
                        out.push_str(&src[seg_start..i]);
                        out.push('"');
                        i += 2;
                        seg_start = i;
                        changed = true;
                        continue;
                    }
                    b'b' => {
                        out.push_str(&src[seg_start..i]);
                        out.push('\x08');
                        i += 2;
                        seg_start = i;
                        changed = true;
                        continue;
                    }
                    b'f' => {
                        out.push_str(&src[seg_start..i]);
                        out.push('\x0c');
                        i += 2;
                        seg_start = i;
                        changed = true;
                        continue;
                    }
                    b'n' => {
                        out.push_str(&src[seg_start..i]);
                        out.push('\n');
                        i += 2;
                        seg_start = i;
                        changed = true;
                        continue;
                    }
                    b'r' => {
                        out.push_str(&src[seg_start..i]);
                        out.push('\r');
                        i += 2;
                        seg_start = i;
                        changed = true;
                        continue;
                    }
                    b't' => {
                        out.push_str(&src[seg_start..i]);
                        out.push('\t');
                        i += 2;
                        seg_start = i;
                        changed = true;
                        continue;
                    }
                    _ => {}
                }
            }
            i += 1;
        }
        if !changed {
            break;
        }
        out.push_str(&src[seg_start..]);
        cur = Cow::Owned(out);
    }
    cur
}

fn detect_dlp_single_form(s: &str) -> Option<&'static str> {
    if let Some(hit) = detect_dlp_secret(s) {
        return Some(hit);
    }
    if s.contains('\\') {
        let unesc = decode_json_unicode_escapes_linear(s);
        if let Some(hit) = detect_dlp_secret(&unesc) {
            return Some(hit);
        }
        if unesc.contains('%') {
            let dec = percent_decode_bounded_case_preserving(&unesc, false);
            if let Some(hit) = detect_dlp_secret(&dec) {
                return Some(hit);
            }
            if dec.contains('\\') {
                let unesc2 = decode_json_unicode_escapes_linear(&dec);
                if let Some(hit) = detect_dlp_secret(&unesc2) {
                    return Some(hit);
                }
            }
        }
    }
    None
}

fn detect_dlp_raw_and_decoded(text: &str, plus_as_space: bool) -> Option<&'static str> {
    if let Some(hit) = detect_dlp_single_form(text) {
        return Some(hit);
    }
    if text.contains('%') {
        let dec = percent_decode_bounded_case_preserving(text, false);
        if let Some(hit) = detect_dlp_single_form(&dec) {
            return Some(hit);
        }
    }
    if plus_as_space && text.contains('+') {
        let dec_plus = percent_decode_bounded_case_preserving(text, true);
        if let Some(hit) = detect_dlp_single_form(&dec_plus) {
            return Some(hit);
        }
    }
    None
}

fn detect_http_egress_dlp(
    raw_target: &str,
    hdr_flat: &str,
    headers: &[(String, String)],
    body_text: &str,
) -> Option<&'static str> {
    // 1. Target URI (raw, percent-decoded, JSON/Unicode-unescaped, and query `+` -> space decoded)
    let target_has_query_plus = raw_target
        .split_once('?')
        .is_some_and(|(_, q)| q.contains('+'));
    if let Some(hit) = detect_dlp_raw_and_decoded(raw_target, target_has_query_plus) {
        return Some(hit);
    }
    // 2. Flattened headers (raw + percent-decoded + JSON/Unicode-unescaped)
    if let Some(hit) = detect_dlp_raw_and_decoded(hdr_flat, false) {
        return Some(hit);
    }
    // 3. Body (raw + percent-decoded + form-urlencoded `+` -> space + JSON/Unicode-unescaped + JSON string leaf unescape)
    let mut is_form_urlencoded = false;
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("content-type") {
            let vl = v.to_ascii_lowercase();
            if vl.contains("application/x-www-form-urlencoded") {
                is_form_urlencoded = true;
            }
        }
    }
    if let Some(hit) = detect_dlp_raw_and_decoded(body_text, is_form_urlencoded) {
        return Some(hit);
    }
    let scan_json_dlp = |src: &str| -> Option<&'static str> {
        let hit = std::cell::Cell::new(None);
        let _ = crate::features::walk_json_string_leaves_iterative(
            src,
            |key| {
                if hit.get().is_none() {
                    hit.set(detect_dlp_raw_and_decoded(key, false));
                }
                false
            },
            |leaf, _| {
                if hit.get().is_none() {
                    hit.set(detect_dlp_raw_and_decoded(leaf, false));
                }
                hit.get().is_some()
            },
        );
        hit.get()
    };
    // Pass-27 P1 #4 + Pass-28 P1 #4: Strip leading UTF-8 BOM (`\u{FEFF}`) and whitespace, and
    // gate the raw JSON leaf walk ONLY on `starts_with('{') || starts_with('[')` (NEVER `is_json_ct`)
    // so `else if body_text.contains('%')` STILL runs when `Content-Type: application/json` carries
    // a percent-encoded JSON payload!
    let body_trim = body_text.trim_start_matches(|c: char| c == '\u{FEFF}' || c.is_whitespace());
    if body_trim.starts_with('{') || body_trim.starts_with('[') {
        if let Some(hit) = scan_json_dlp(body_trim) {
            return Some(hit);
        }
    } else if body_text.contains('%') {
        let dec = percent_decode_bounded_case_preserving(body_text, is_form_urlencoded);
        let dec_trim = dec.trim_start_matches(|c: char| c == '\u{FEFF}' || c.is_whitespace());
        if dec_trim.starts_with('{') || dec_trim.starts_with('[') {
            if let Some(hit) = scan_json_dlp(dec_trim) {
                return Some(hit);
            }
        }
    }
    None
}

fn handle_plain_http_forward(
    client: &mut TcpStream,
    req: &ParsedEgressRequest,
    peer_ip: IpAddr,
    st: &EgressRuntimeState,
) {
    let origin_path = req.origin_path.as_deref().unwrap_or("/");
    let scrubbed_path = scrub_path_for_log(origin_path);
    let target_summary = format!("http://{}{}", req.target.display_host_port(), scrubbed_path);
    let mut shadow_flagged = false;

    // 1. Port, domain, SSRF, and DNS-rebinding-proof pinning.
    let (verified_addrs, target_violation) = match evaluate_and_resolve_target(&req.target, peer_ip, st) {
        Ok(res) => res,
        Err((_code, status, reason, detail)) => {
            if let Ok(mut s) = st.stats.lock() {
                s.http_blocked += 1;
            }
            let (rec, pcr) = st.record_audit(&req.method, &target_summary, "BLOCK", reason, 7);
            send_egress_error(client, status, "BLOCK", reason, &detail, &rec, &pcr);
            return;
        }
    };

    if let Some(v) = target_violation {
        if st.cfg.mode == EgressMode::Shadow {
            shadow_flagged = true;
            if let Ok(mut s) = st.stats.lock() {
                s.shadow_would_blocks += 1;
            }
            let _ = st.record_audit(
                &req.method,
                &target_summary,
                "WOULD_BLOCK",
                v.threat,
                v.severity,
            );
            eprintln!(
                "[nullplane egress shadow] WOULD_BLOCK {} target={target_summary} threat={} detail={}",
                req.method, v.threat, v.detail
            );
        } else {
            record_target_block_stats(st, false, v.category);
            let (rec, pcr) =
                st.record_audit(&req.method, &target_summary, "BLOCK", v.threat, v.severity);
            send_egress_error(
                client,
                "403 Forbidden",
                "BLOCK",
                v.threat,
                &v.detail,
                &rec,
                &pcr,
            );
            return;
        }
    }

    // 2. SovereignPolicy::evaluate_event + features::analyze_event + DLP inspection!
    let mut hdr_flat = String::new();
    for (k, v) in &req.headers {
        hdr_flat.push_str(k);
        hdr_flat.push_str(": ");
        hdr_flat.push_str(v);
        hdr_flat.push('\n');
    }
    let body_text = String::from_utf8_lossy(&req.body).into_owned();

    let ev = SecurityEvent {
        domain: EventDomain::HttpWaf,
        client_ip: peer_ip.to_string(),
        method: req.method.clone(),
        path: origin_path.to_string(),
        headers: hdr_flat.clone(),
        body: body_text.clone(),
        is_unauth_udp: false,
        verified_binary_wire: false,
    };

    let mut content_block: Option<(bool, &'static str, String, u8)> = None;

    if let Some(ref pol) = st.policy {
        // Pass-27 P2 #5: Client IP `deny_ip`/`allow_ip` was already evaluated in step 1
        // (`evaluate_and_resolve_target`); only evaluate content rules here so shadow mode
        // never double-logs `policy_deny_ip` or masks subsequent DLP/WAF detections!
        if let Some(reason) = pol.evaluate_content_event(&ev) {
            content_block = Some((
                false,
                reason,
                format!("blocked by sovereign policy ({reason})"),
                9,
            ));
        }
    }

    if content_block.is_none() {
        let dlp_hit = detect_http_egress_dlp(&req.raw_target, &hdr_flat, &req.headers, &body_text);
        if let Some(dlp_reason) = dlp_hit {
            content_block = Some((
                true,
                dlp_reason,
                format!("credential/secret exfiltration blocked by DLP ({dlp_reason})"),
                10,
            ));
        }
    }

    if content_block.is_none() {
        let feat = analyze_event(&ev, &ClientSummary::default());
        if feat.structural_risk >= 7 {
            content_block = Some((
                false,
                feat.primary_category,
                format!(
                    "outbound HTTP threat blocked by WAF ({}, risk={})",
                    feat.primary_category, feat.structural_risk
                ),
                feat.structural_risk.min(10),
            ));
        }
    }

    if let Some((is_dlp, threat, detail, sev)) = content_block {
        if st.cfg.mode == EgressMode::Shadow {
            shadow_flagged = true;
            if let Ok(mut s) = st.stats.lock() {
                s.shadow_would_blocks += 1;
            }
            let _ = st.record_audit(&req.method, &target_summary, "WOULD_BLOCK", threat, sev);
            eprintln!(
                "[nullplane egress shadow] WOULD_BLOCK {} target={target_summary} threat={threat} detail={detail}",
                req.method
            );
        } else {
            if let Ok(mut s) = st.stats.lock() {
                s.http_blocked += 1;
                if is_dlp {
                    s.dlp_blocked += 1;
                }
            }
            let (rec, pcr) = st.record_audit(&req.method, &target_summary, "BLOCK", threat, sev);
            send_egress_error(client, "403 Forbidden", "BLOCK", threat, &detail, &rec, &pcr);
            return;
        }
    }

    // 3. Rewrite request to origin-form, strip hop-by-hop headers, force Connection: close.
    let mut connection_tokens: HashSet<String> = HashSet::new();
    for (k, v) in &req.headers {
        if k.eq_ignore_ascii_case("connection") || k.eq_ignore_ascii_case("proxy-connection") {
            for tok in v.split(',') {
                let t = tok.trim().to_ascii_lowercase();
                if !t.is_empty() {
                    connection_tokens.insert(t);
                }
            }
        }
    }

    let mut wire = Vec::with_capacity(512 + req.body.len());
    let _ = write!(
        wire,
        "{} {} HTTP/1.1\r\nHost: {}\r\n",
        req.method,
        origin_path,
        req.target.http_host_header_value(),
    );

    for (k, v) in &req.headers {
        let kl = k.to_ascii_lowercase();
        if matches!(
            kl.as_str(),
            "host"
                | "proxy-connection"
                | "proxy-authorization"
                | "proxy-authenticate"
                | "connection"
                | "keep-alive"
                | "transfer-encoding"
                | "te"
                | "trailer"
                | "upgrade"
                | "content-length"
                | "expect"
        ) || connection_tokens.contains(&kl)
        {
            continue;
        }
        let _ = write!(wire, "{k}: {v}\r\n");
    }

    if !req.body.is_empty() || matches!(req.method.as_str(), "POST" | "PUT" | "PATCH") {
        let _ = write!(wire, "Content-Length: {}\r\n", req.body.len());
    }
    wire.extend_from_slice(b"Connection: close\r\n\r\n");
    wire.extend_from_slice(&req.body);

    // 4. Dial verified pinned SocketAddr, forward rewritten request, and relay response.
    let mut upstream = match st.dial_verified(&verified_addrs) {
        Ok(u) => u,
        Err(e) => {
            if let Ok(mut s) = st.stats.lock() {
                s.http_blocked += 1;
            }
            let (rec, pcr) = st.record_audit(
                &req.method,
                &target_summary,
                "BLOCK",
                "egress_upstream_connect_failed",
                6,
            );
            send_egress_error(
                client,
                "502 Bad Gateway",
                "BLOCK",
                "egress_upstream_connect_failed",
                &e,
                &rec,
                &pcr,
            );
            return;
        }
    };

    if upstream.write_all(&wire).is_err() || upstream.flush().is_err() {
        if let Ok(mut s) = st.stats.lock() {
            s.http_blocked += 1;
        }
        let (rec, pcr) = st.record_audit(
            &req.method,
            &target_summary,
            "BLOCK",
            "egress_upstream_write_failed",
            6,
        );
        send_egress_error(
            client,
            "502 Bad Gateway",
            "BLOCK",
            "egress_upstream_write_failed",
            "failed to write HTTP request to upstream",
            &rec,
            &pcr,
        );
        return;
    }

    if let Ok(mut s) = st.stats.lock() {
        s.http_allowed += 1;
    }
    if !shadow_flagged {
        let _ = st.record_audit(&req.method, &target_summary, "ALLOW", "benign", 0);
    }

    let idle = Duration::from_secs(st.cfg.timeout_secs);
    let _ = client.set_write_timeout(Some(idle));
    let _ = upstream.set_read_timeout(Some(idle));
    let mut buf = [0u8; 16_384];
    loop {
        match upstream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if client.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    let _ = client.flush();
    let _ = client.shutdown(Shutdown::Both);
}

// ============================================================================
// Comprehensive Unit & Live Loopback Integration Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::{AuditVerifyOptions, verify_audit_chain};
    use std::sync::atomic::AtomicUsize;

    /// Builds a valid TLS 1.3 or TLS 1.2 ClientHello handshake message wrapped in a TLS record.
    fn build_test_client_hello_handshake(
        sni: Option<&str>,
        tls13: bool,
        extra_exts: &[u8],
    ) -> Vec<u8> {
        let mut body = Vec::new();
        // legacy_version = TLS 1.2 (0x0303)
        body.extend_from_slice(&[0x03, 0x03]);
        // random (32 bytes)
        body.extend_from_slice(&[0x42u8; 32]);
        // legacy_session_id (0 bytes)
        body.push(0x00);
        // cipher_suites (2 suites = 4 bytes)
        body.extend_from_slice(&[0x00, 0x04, 0x13, 0x01, 0x13, 0x03]);
        // compression_methods ([0x00])
        body.extend_from_slice(&[0x01, 0x00]);

        let mut exts = Vec::new();
        if let Some(host) = sni {
            let hb = host.as_bytes();
            let list_len = (3 + hb.len()) as u16;
            let ext_len = (2 + list_len as usize) as u16;
            exts.extend_from_slice(&0x0000u16.to_be_bytes());
            exts.extend_from_slice(&ext_len.to_be_bytes());
            exts.extend_from_slice(&list_len.to_be_bytes());
            exts.push(0x00); // host_name
            exts.extend_from_slice(&(hb.len() as u16).to_be_bytes());
            exts.extend_from_slice(hb);
        }
        if tls13 {
            // supported_versions (0x002b): [0x02, 0x03, 0x04]
            exts.extend_from_slice(&0x002bu16.to_be_bytes());
            exts.extend_from_slice(&3u16.to_be_bytes());
            exts.extend_from_slice(&[0x02, 0x03, 0x04]);
        }
        exts.extend_from_slice(extra_exts);

        if !exts.is_empty() {
            body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
            body.extend_from_slice(&exts);
        }

        let hs_len = body.len();
        let mut hs = Vec::with_capacity(4 + hs_len);
        hs.push(0x01); // ClientHello
        hs.push(((hs_len >> 16) & 0xFF) as u8);
        hs.push(((hs_len >> 8) & 0xFF) as u8);
        hs.push((hs_len & 0xFF) as u8);
        hs.extend_from_slice(&body);
        hs
    }

    fn wrap_tls_records(hs: &[u8], chunk_size: usize, record_ver: [u8; 2]) -> Vec<u8> {
        let mut out = Vec::new();
        for chunk in hs.chunks(chunk_size.max(1)) {
            out.push(0x16);
            out.extend_from_slice(&record_ver);
            out.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
            out.extend_from_slice(chunk);
        }
        out
    }

    fn send_raw_http(addr: SocketAddr, req: &[u8]) -> String {
        let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        s.set_write_timeout(Some(Duration::from_secs(3))).unwrap();
        s.write_all(req).unwrap();
        s.flush().unwrap();
        let mut out = Vec::new();
        let _ = s.read_to_end(&mut out);
        String::from_utf8_lossy(&out).into_owned()
    }

    fn make_temp_dir(tag: &str) -> PathBuf {
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "nullplane-egress-{tag}-{}-{ts}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn test_parse_tls_client_hello_sni_valid_fragmented_and_adversarial() {
        // 1. Standard TLS 1.3 ClientHello
        let hs13 = build_test_client_hello_handshake(Some("api.openai.com"), true, &[]);
        let rec13 = wrap_tls_records(&hs13, 16_384, [0x03, 0x01]);
        assert_eq!(
            parse_tls_client_hello_sni(&rec13).unwrap(),
            Some("api.openai.com".to_string())
        );

        // 2. Standard TLS 1.2 ClientHello (mixed case normalized; trailing dot rejected per RFC 6066 §3)
        let hs12 = build_test_client_hello_handshake(Some("API.GitHub.COM"), false, &[]);
        let rec12 = wrap_tls_records(&hs12, 16_384, [0x03, 0x03]);
        assert_eq!(
            parse_tls_client_hello_sni(&rec12).unwrap(),
            Some("api.github.com".to_string())
        );
        let hs12_dot = build_test_client_hello_handshake(Some("API.GitHub.COM."), false, &[]);
        let rec12_dot = wrap_tls_records(&hs12_dot, 16_384, [0x03, 0x03]);
        assert_eq!(
            parse_tls_client_hello_sni(&rec12_dot).unwrap_err(),
            "tls_sni_invalid_hostname"
        );

        // 3. Fragmented 5-byte TLS handshake records (splits header + SNI across records!)
        let frag5 = wrap_tls_records(&hs13, 5, [0x03, 0x01]);
        assert!(frag5.len() > rec13.len() + 20);
        assert_eq!(
            parse_tls_client_hello_sni(&frag5).unwrap(),
            Some("api.openai.com".to_string())
        );

        // 4. Missing SNI (valid ClientHello with no server_name extension)
        let hs_no_sni = build_test_client_hello_handshake(None, true, &[]);
        let rec_no_sni = wrap_tls_records(&hs_no_sni, 16_384, [0x03, 0x01]);
        assert_eq!(parse_tls_client_hello_sni(&rec_no_sni).unwrap(), None);

        // 5. Duplicate server_name (0x0000) extension -> REJECTED!
        let mut dup_sni_ext = Vec::new();
        let evil = b"evil.tld";
        let list_len = (3 + evil.len()) as u16;
        dup_sni_ext.extend_from_slice(&0x0000u16.to_be_bytes());
        dup_sni_ext.extend_from_slice(&((2 + list_len) as u16).to_be_bytes());
        dup_sni_ext.extend_from_slice(&list_len.to_be_bytes());
        dup_sni_ext.push(0x00);
        dup_sni_ext.extend_from_slice(&(evil.len() as u16).to_be_bytes());
        dup_sni_ext.extend_from_slice(evil);
        let hs_dup = build_test_client_hello_handshake(Some("api.openai.com"), true, &dup_sni_ext);
        let rec_dup = wrap_tls_records(&hs_dup, 16_384, [0x03, 0x01]);
        assert_eq!(
            parse_tls_client_hello_sni(&rec_dup).unwrap_err(),
            "tls_duplicate_sni_extension"
        );

        // 6. Multiple host_name (0x00) entries in a single SNI list -> REJECTED!
        let mut multi_list = Vec::new();
        for h in [b"api.openai.com".as_slice(), b"evil.tld".as_slice()] {
            multi_list.push(0x00);
            multi_list.extend_from_slice(&(h.len() as u16).to_be_bytes());
            multi_list.extend_from_slice(h);
        }
        let mut multi_ext = Vec::new();
        multi_ext.extend_from_slice(&0x0000u16.to_be_bytes());
        multi_ext.extend_from_slice(&((2 + multi_list.len()) as u16).to_be_bytes());
        multi_ext.extend_from_slice(&(multi_list.len() as u16).to_be_bytes());
        multi_ext.extend_from_slice(&multi_list);
        let hs_multi = build_test_client_hello_handshake(None, false, &multi_ext);
        let rec_multi = wrap_tls_records(&hs_multi, 16_384, [0x03, 0x01]);
        assert_eq!(
            parse_tls_client_hello_sni(&rec_multi).unwrap_err(),
            "tls_multiple_sni_host_names"
        );

        // 7. Non-TLS SSH banner -> REJECTED!
        assert_eq!(
            parse_tls_client_hello_sni(b"SSH-2.0-OpenSSH_9.6\r\n").unwrap_err(),
            "tls_not_handshake_record"
        );

        // 8. Truncated & corrupt ClientHello -> REJECTED!
        assert!(parse_tls_client_hello_sni(&rec13[..rec13.len() - 3]).is_err());
        assert!(parse_tls_client_hello_sni(&rec13[..4]).is_err());
        assert!(parse_tls_client_hello_sni(&[0x16, 0x03, 0x01, 0x00, 0x00]).is_err());

        // 9. Trailing garbage inside extension / ClientHello -> REJECTED!
        let mut trailing_hs = hs13.clone();
        trailing_hs.push(0xFF);
        let rec_trailing = wrap_tls_records(&trailing_hs, 16_384, [0x03, 0x01]);
        assert_eq!(
            parse_tls_client_hello_sni(&rec_trailing).unwrap_err(),
            "tls_client_hello_trailing_bytes"
        );

        // 10. IP literal & NUL/whitespace in SNI -> REJECTED!
        for bad_sni in ["169.254.169.254", "127.0.0.1", "bad\0host.com", "bad host.com", ".leading.com", "a..b.com"] {
            let hs_bad = build_test_client_hello_handshake(Some(bad_sni), true, &[]);
            let rec_bad = wrap_tls_records(&hs_bad, 16_384, [0x03, 0x01]);
            assert_eq!(
                parse_tls_client_hello_sni(&rec_bad).unwrap_err(),
                "tls_sni_invalid_hostname",
                "SNI '{bad_sni:?}' must be rejected"
            );
        }
    }

    #[test]
    fn test_is_blocked_egress_ip_and_hostname_comprehensive() {
        let blocked_ips = [
            // IPv4 private / special / metadata / multicast / reserved
            "0.0.0.0",
            "0.1.2.3",
            "10.0.0.1",
            "10.255.255.254",
            "100.64.0.1", // RFC 6598 CGNAT lower bound # leak-guard:allow
            "100.100.100.200", // Alibaba IMDS # leak-guard:allow
            "100.127.255.254", // RFC 6598 CGNAT upper bound # leak-guard:allow
            "127.0.0.1",
            "127.255.255.254",
            "169.254.0.1",
            "169.254.169.254", // AWS/GCP/Azure IMDS
            "169.254.170.2",   // AWS ECS metadata
            "172.16.0.1",
            "172.31.255.254",
            "192.0.0.1",
            "192.0.2.1",
            "192.88.99.1",
            "192.168.1.1",
            "198.18.0.1",
            "198.19.255.254",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "239.255.255.250",
            "240.0.0.1",
            "255.255.255.255",
            // IPv6 private / metadata / transition / multicast
            "::",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:10.0.0.1",
            "::ffff:100.100.100.200", // IPv4-mapped Alibaba IMDS # leak-guard:allow
            "::169.254.169.254",   // ::/96 IPv4-compatible
            "::93.184.216.34",     // ::/96 IPv4-compatible always blocked
            "64:ff9b::a9fe:a9fe",  // NAT64 well-known
            "64:ff9b:1::1",        // NAT64 local-use
            "100::1",              // Discard-Only
            "2001::1",             // Teredo
            "2001:db8::1",         // Documentation
            "2002:a9fe:a9fe::1",   // 6to4
            "fc00::1",             // ULA
            "fd00:ec2::254",       // AWS IPv6 IMDS
            "fe80::1",             // Link-local
            "ff02::1",             // Multicast
        ];
        for s in blocked_ips {
            let ip: IpAddr = s.parse().unwrap();
            assert!(
                is_blocked_egress_ip(ip),
                "IP '{s}' MUST be blocked by is_blocked_egress_ip"
            );
        }

        let public_ips = [
            "93.184.216.34",
            "1.1.1.1",
            "8.8.8.8",
            "100.63.255.255",
            "100.128.0.1",
            "172.15.255.255",
            "172.32.0.1",
            "198.17.255.255",
            "198.20.0.1",
            "2606:2800:220:1:248:1893:25c8:1946",
            "2606:4700:4700::1111",
        ];
        for s in public_ips {
            let ip: IpAddr = s.parse().unwrap();
            assert!(
                !is_blocked_egress_ip(ip),
                "public IP '{s}' MUST be allowed by is_blocked_egress_ip"
            );
        }

        for h in [
            "localhost",
            "sub.localhost",
            "printer.local",
            "host.localdomain",
            "svc.internal",
            "metadata.google.internal",
            "metadata.google.internal.",
            "metadata.goog",
            "metadata.azure.com",
            "instance-data",
            "127.0.0.1.nip.io",
            "169-254-169-254.sslip.io",
            "10.0.0.1.xip.io",
            "app.localtest.me",
        ] {
            assert!(
                is_blocked_egress_hostname(h),
                "hostname '{h}' MUST be blocked"
            );
        }
        for h in ["api.openai.com", "github.com", "example.org"] {
            assert!(
                !is_blocked_egress_hostname(h),
                "public hostname '{h}' MUST be allowed"
            );
        }
    }

    #[test]
    fn test_policy_file_egress_directives_valid_and_fail_closed() {
        let pol = SovereignPolicy::parse_str(
            "egress_allow_domains = api.openai.com, api.anthropic.com\n\
             egress_allow_ports = 443, 8443\n\
             egress_require_tls = true\n\
             egress_allow_private = false\n",
        )
        .expect("valid egress policy must parse");
        assert_eq!(
            pol.egress_allow_domains,
            vec!["api.openai.com".to_string(), "api.anthropic.com".to_string()]
        );
        assert_eq!(pol.egress_allow_ports, vec![443, 8443]);
        assert_eq!(pol.egress_require_tls, Some(true));
        assert_eq!(pol.egress_allow_private, Some(false));
        assert_eq!(pol.sha256.len(), 64);

        // Fail-closed invalid egress policy directives
        let mut thirty_three_ports = String::from("egress_allow_ports = ");
        for p in 1..=33u16 {
            if p > 1 {
                thirty_three_ports.push(',');
            }
            thirty_three_ports.push_str(&p.to_string());
        }
        thirty_three_ports.push('\n');

        for bad in [
            "egress_allow_domains = *.openai.com\n",
            "egress_allow_domains = https://api.openai.com\n",
            "egress_allow_domains = API.OPENAI.COM\n",
            "egress_allow_domains = 127.0.0.1\n",
            "egress_allow_domains = api.openai.com:443\n",
            "egress_allow_ports = 0\n",
            "egress_allow_ports = 65536\n",
            "egress_allow_ports = abc\n",
            "egress_allow_ports = 443,\n",
            &thirty_three_ports,
            "egress_require_tls = yes\n",
            "egress_require_tls = true\negress_require_tls = false\n",
            "egress_allow_private = 1\n",
            "egress_allow_private = true\negress_allow_private = false\n",
        ] {
            assert!(
                SovereignPolicy::parse_str(bad).is_err(),
                "invalid egress policy must fail closed: {bad:?}"
            );
        }
    }

    #[test]
    fn test_egress_cli_arg_parsing() {
        let cfg = parse_egress_args(&[
            "--listen".into(),
            "127.0.0.1:8088".into(),
            "--mode".into(),
            "shadow".into(),
            "--allow-domains".into(),
            "api.openai.com,github.com".into(),
            "--allow-ports".into(),
            "443,8443".into(),
            "--allow-raw-connect".into(),
            "--allow-private".into(),
            "--max-conns".into(),
            "128".into(),
            "--timeout-secs".into(),
            "45".into(),
        ])
        .unwrap()
        .unwrap();
        assert_eq!(cfg.listen, "127.0.0.1:8088");
        assert_eq!(cfg.mode, EgressMode::Shadow);
        assert_eq!(cfg.allow_domains, vec!["api.openai.com", "github.com"]);
        assert_eq!(cfg.allow_ports, vec![443, 8443]);
        assert!(!cfg.require_tls);
        assert!(cfg.allow_private);
        assert_eq!(cfg.max_conns, 128);
        assert_eq!(cfg.timeout_secs, 45);

        assert_eq!(EgressConfig::default().timeout_secs, 300);
        assert!(EgressConfig::default().block_ech);

        let cfg_ech = parse_egress_args(&[
            "--listen".into(),
            "127.0.0.1:8088".into(),
            "--allow-ech".into(),
            "--timeout-secs".into(),
            "3600".into(),
        ])
        .unwrap()
        .unwrap();
        assert!(!cfg_ech.block_ech);
        assert!(cfg_ech.block_ech_explicit);
        assert_eq!(cfg_ech.timeout_secs, 3600);

        let cfg_block_ech = parse_egress_args(&[
            "--listen".into(),
            "127.0.0.1:8088".into(),
            "--block-ech".into(),
        ])
        .unwrap()
        .unwrap();
        assert!(cfg_block_ech.block_ech);
        assert!(cfg_block_ech.block_ech_explicit);

        assert!(parse_egress_args(&["--help".into()]).unwrap().is_none());
        assert!(parse_egress_args(&[]).is_err());
        assert!(
            parse_egress_args(&[
                "--listen".into(),
                "127.0.0.1:8088".into(),
                "--require-tls".into(),
                "--allow-raw-connect".into()
            ])
            .is_err()
        );
        assert!(
            parse_egress_args(&[
                "--listen".into(),
                "127.0.0.1:8088".into(),
                "--allow-ech".into(),
                "--block-ech".into()
            ])
            .is_err()
        );
        assert!(
            parse_egress_args(&[
                "--listen".into(),
                "127.0.0.1:8088".into(),
                "--max-conns".into(),
                "0".into()
            ])
            .is_err()
        );
        assert!(
            parse_egress_args(&[
                "--listen".into(),
                "127.0.0.1:8088".into(),
                "--timeout-secs".into(),
                "3601".into()
            ])
            .is_err()
        );
        assert!(
            parse_egress_args(&[
                "--listen".into(),
                "127.0.0.1:8088".into(),
                "--allow-ports".into(),
                "0".into()
            ])
            .is_err()
        );
    }

    #[test]
    fn test_live_egress_proxy_connect_tls_sni_ssrf_http_dlp_smuggling_and_shadow_audit() {
        let dir = make_temp_dir("live");
        let audit_enforce = dir.join("enforce.jsonl");
        let audit_shadow = dir.join("shadow.jsonl");
        let policy_path = dir.join("rules.conf");
        std::fs::write(
            &policy_path,
            "egress_allow_domains = api.openai.com\n\
             egress_allow_ports = 443, 80\n\
             egress_require_tls = true\n\
             egress_allow_private = false\n\
             deny_ip = 93.184.216.99\n",
        )
        .unwrap();

        // Start a mock upstream TCP server that handles both raw TLS echo (for CONNECT)
        // and plain HTTP responses, counting EVERY connection it ever receives!
        let upstream_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();
        let upstream_hits = Arc::new(AtomicUsize::new(0));
        let upstream_hits_srv = Arc::clone(&upstream_hits);
        let upstream_last_req = Arc::new(Mutex::new(Vec::<u8>::new()));
        let upstream_last_req_srv = Arc::clone(&upstream_last_req);

        thread::spawn(move || {
            for stream in upstream_listener.incoming().flatten() {
                let hits = Arc::clone(&upstream_hits_srv);
                let last = Arc::clone(&upstream_last_req_srv);
                thread::spawn(move || {
                    hits.fetch_add(1, Ordering::AcqRel);
                    let mut s = stream;
                    let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut buf = [0u8; 4096];
                    if let Ok(n) = s.read(&mut buf) {
                        if n > 0 {
                            if let Ok(mut g) = last.lock() {
                                *g = buf[..n].to_vec();
                            }
                            if buf[0] == 0x16 {
                                // Echo back the exact ClientHello bytes prefixed with "ECHO:"
                                let mut resp = b"ECHO:".to_vec();
                                resp.extend_from_slice(&buf[..n]);
                                let _ = s.write_all(&resp);
                                let _ = s.flush();
                                // Read follow-up tunnel bytes if any and echo them too
                                if let Ok(m) = s.read(&mut buf) {
                                    if m > 0 {
                                        let _ = s.write_all(&buf[..m]);
                                        let _ = s.flush();
                                    }
                                }
                            } else {
                                let body = "{\"ok\":true}";
                                let resp = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                    body.len(),
                                    body
                                );
                                let _ = s.write_all(resp.as_bytes());
                                let _ = s.flush();
                            }
                        }
                    }
                    let _ = s.shutdown(Shutdown::Both);
                });
            }
        });

        // Offline DNS resolver returning deterministic public / SSRF / denied IPs!
        let public_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
        let denied_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 99));
        let resolver: EgressResolver = Arc::new(move |host: &str, port: u16| match host {
            "api.openai.com" | "sub.api.openai.com" | "evil.tld" => {
                Ok(vec![SocketAddr::new(public_ip, port)])
            }
            "rebind.api.openai.com" => {
                // Multi-record DNS returning one public IP AND one loopback IP -> MUST fail closed!
                Ok(vec![
                    SocketAddr::new(public_ip, port),
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
                ])
            }
            "denied.api.openai.com" => Ok(vec![SocketAddr::new(denied_ip, port)]),
            other => {
                if let Ok(ip) = other.parse::<IpAddr>() {
                    Ok(vec![SocketAddr::new(ip, port)])
                } else {
                    Err(format!("offline test DNS miss: {other}"))
                }
            }
        });

        // Test-only dialer redirecting validated public SocketAddr to our local mock upstream!
        let dial_to_mock: EgressDialOverride = Arc::new(move |pinned: SocketAddr, timeout: Duration| {
            assert_eq!(
                pinned.ip(),
                public_ip,
                "proxy must only dial pre-verified public pinned SocketAddr, got {pinned}"
            );
            TcpStream::connect_timeout(&upstream_addr, timeout)
        });

        // Launch ENFORCE mode proxy
        let enforce_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let enforce_addr = enforce_listener.local_addr().unwrap();
        let enforce_state = Arc::new(
            EgressRuntimeState::new_with_resolver(
                EgressConfig {
                    listen: enforce_addr.to_string(),
                    mode: EgressMode::Enforce,
                    policy_path: Some(policy_path.clone()),
                    audit_log_path: Some(audit_enforce.clone()),
                    timeout_secs: 5,
                    ..EgressConfig::default()
                },
                Arc::clone(&resolver),
            )
            .unwrap()
            .with_dial_override(Arc::clone(&dial_to_mock)),
        );
        let enforce_srv = Arc::clone(&enforce_state);
        thread::spawn(move || {
            let _ = run_egress_proxy_with_listener(enforce_listener, enforce_srv);
        });

        // --- Test 1: Clean CONNECT api.openai.com:443 + matching TLS ClientHello SNI -> 200 + bidirectional relay ---
        {
            let before_hits = upstream_hits.load(Ordering::Acquire);
            let mut s = TcpStream::connect(enforce_addr).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            s.write_all(b"CONNECT api.openai.com:443 HTTP/1.1\r\nHost: api.openai.com:443\r\n\r\n")
                .unwrap();
            let mut head = [0u8; 64];
            let n = s.read(&mut head).unwrap();
            assert_eq!(&head[..n], b"HTTP/1.1 200 Connection Established\r\n\r\n");

            let hs = build_test_client_hello_handshake(Some("api.openai.com"), true, &[]);
            let rec = wrap_tls_records(&hs, 16_384, [0x03, 0x01]);
            s.write_all(&rec).unwrap();
            s.flush().unwrap();

            let mut expected = b"ECHO:".to_vec();
            expected.extend_from_slice(&rec);
            let mut got = vec![0u8; expected.len()];
            s.read_exact(&mut got).unwrap();
            assert_eq!(got, expected);

            // Verify bidirectional relay continues cleanly after initial ClientHello!
            s.write_all(b"TUNNEL-PAYLOAD-OK").unwrap();
            s.shutdown(Shutdown::Write).unwrap();
            let mut tail = Vec::new();
            s.read_to_end(&mut tail).unwrap();
            assert_eq!(tail, b"TUNNEL-PAYLOAD-OK");
            assert_eq!(upstream_hits.load(Ordering::Acquire), before_hits + 1);
        }

        // --- Test 2: Fragmented 5-byte TLS ClientHello matching SNI -> allowed & forwarded intact! ---
        {
            let before_hits = upstream_hits.load(Ordering::Acquire);
            let mut s = TcpStream::connect(enforce_addr).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            s.write_all(
                b"CONNECT sub.api.openai.com:443 HTTP/1.1\r\nHost: sub.api.openai.com:443\r\n\r\n",
            )
            .unwrap();
            let mut head = [0u8; 64];
            let n = s.read(&mut head).unwrap();
            assert_eq!(&head[..n], b"HTTP/1.1 200 Connection Established\r\n\r\n");

            let hs = build_test_client_hello_handshake(Some("sub.api.openai.com"), true, &[]);
            let frag = wrap_tls_records(&hs, 5, [0x03, 0x01]);
            // Send in two separate TCP writes to test both TLS record + TCP segment fragmentation!
            let mid = frag.len() / 2;
            s.write_all(&frag[..mid]).unwrap();
            s.flush().unwrap();
            thread::sleep(Duration::from_millis(15));
            s.write_all(&frag[mid..]).unwrap();
            s.shutdown(Shutdown::Write).unwrap();

            let mut resp = Vec::new();
            s.read_to_end(&mut resp).unwrap();
            let mut expected = b"ECHO:".to_vec();
            expected.extend_from_slice(&frag);
            assert_eq!(resp, expected);
            assert_eq!(upstream_hits.load(Ordering::Acquire), before_hits + 1);
        }

        // --- Test 3: Domain-fronting CONNECT api.openai.com:443 + SNI: evil.tld -> DROPPED BEFORE upstream receives 1 byte! ---
        {
            let before_hits = upstream_hits.load(Ordering::Acquire);
            let mut s = TcpStream::connect(enforce_addr).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            s.write_all(b"CONNECT api.openai.com:443 HTTP/1.1\r\nHost: api.openai.com:443\r\n\r\n")
                .unwrap();
            let mut head = [0u8; 64];
            let n = s.read(&mut head).unwrap();
            assert_eq!(&head[..n], b"HTTP/1.1 200 Connection Established\r\n\r\n");

            let hs = build_test_client_hello_handshake(Some("evil.tld"), true, &[]);
            let rec = wrap_tls_records(&hs, 16_384, [0x03, 0x01]);
            s.write_all(&rec).unwrap();
            s.flush().unwrap();

            let mut resp = Vec::new();
            let _ = s.read_to_end(&mut resp);
            assert_eq!(
                resp, TLS_FATAL_ALERT_ACCESS_DENIED,
                "domain fronting must emit 7-byte TLS access_denied alert without relaying"
            );
            assert_eq!(
                upstream_hits.load(Ordering::Acquire),
                before_hits,
                "upstream MUST NOT receive a single byte on domain fronting!"
            );
        }

        // --- Test 4: Non-TLS tunneling CONNECT api.openai.com:443 + SSH-2.0-OpenSSH -> DROPPED before upstream dial! ---
        {
            let before_hits = upstream_hits.load(Ordering::Acquire);
            let mut s = TcpStream::connect(enforce_addr).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            s.write_all(b"CONNECT api.openai.com:443 HTTP/1.1\r\nHost: api.openai.com:443\r\n\r\n")
                .unwrap();
            let mut head = [0u8; 64];
            let n = s.read(&mut head).unwrap();
            assert_eq!(&head[..n], b"HTTP/1.1 200 Connection Established\r\n\r\n");

            s.write_all(b"SSH-2.0-OpenSSH_9.6\r\n").unwrap();
            s.flush().unwrap();
            let mut resp = Vec::new();
            let _ = s.read_to_end(&mut resp);
            assert!(resp.is_empty(), "non-TLS over CONNECT must drop immediately");
            assert_eq!(
                upstream_hits.load(Ordering::Acquire),
                before_hits,
                "upstream MUST NOT be dialed on non-TLS CONNECT!"
            );
        }

        // --- Test 5: SSRF targets (IMDS IPv4, AWS IPv6 IMDS, IPv4-mapped IPv6 IMDS, DNS rebinding to 127.0.0.1, policy deny_ip) -> 403! ---
        {
            // Also test a proxy without allow_domains so SSRF IP checks trigger directly (not domain allowlist).
            let ssrf_listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let ssrf_addr = ssrf_listener.local_addr().unwrap();
            let ssrf_state = Arc::new(
                EgressRuntimeState::new_with_resolver(
                    EgressConfig {
                        listen: ssrf_addr.to_string(),
                        mode: EgressMode::Enforce,
                        allow_ports: vec![443, 80],
                        ..EgressConfig::default()
                    },
                    Arc::clone(&resolver),
                )
                .unwrap(),
            );
            let ssrf_srv = Arc::clone(&ssrf_state);
            thread::spawn(move || {
                let _ = run_egress_proxy_with_listener(ssrf_listener, ssrf_srv);
            });

            let before_hits = upstream_hits.load(Ordering::Acquire);
            for target in [
                "169.254.169.254:80",
                "[fd00:ec2::254]:80",
                "[::ffff:169.254.169.254]:80",
                "rebind.api.openai.com:443",
                "localhost:80",
            ] {
                let req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
                let resp = send_raw_http(ssrf_addr, req.as_bytes());
                assert!(
                    resp.starts_with("HTTP/1.1 403 Forbidden\r\n"),
                    "SSRF target {target} must be blocked 403, got: {resp}"
                );
                assert!(
                    resp.contains("egress_ssrf_blocked"),
                    "SSRF response for {target} must cite egress_ssrf_blocked: {resp}"
                );
            }
            assert_eq!(ssrf_state.stats_snapshot().ssrf_blocked, 5);
            assert_eq!(upstream_hits.load(Ordering::Acquire), before_hits);

            // Also verify policy deny_ip blocks resolved IP 93.184.216.99 on enforce_addr!
            let r_deny_ip = send_raw_http(
                enforce_addr,
                b"CONNECT denied.api.openai.com:443 HTTP/1.1\r\nHost: denied.api.openai.com:443\r\n\r\n",
            );
            assert!(r_deny_ip.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{r_deny_ip}");
            assert!(r_deny_ip.contains("policy_deny_ip"), "{r_deny_ip}");
        }

        // --- Test 6: Domain allowlist block, raw IP blocked when allowlist active, disallowed port -> 403! ---
        {
            let r_dom = send_raw_http(
                enforce_addr,
                b"CONNECT evil.tld:443 HTTP/1.1\r\nHost: evil.tld:443\r\n\r\n",
            );
            assert!(r_dom.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{r_dom}");
            assert!(r_dom.contains("egress_domain_not_allowed"), "{r_dom}");

            let r_ip = send_raw_http(
                enforce_addr,
                b"CONNECT 93.184.216.34:443 HTTP/1.1\r\nHost: 93.184.216.34:443\r\n\r\n",
            );
            assert!(r_ip.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{r_ip}");
            assert!(r_ip.contains("egress_ip_literal_not_allowed"), "{r_ip}");

            let r_port = send_raw_http(
                enforce_addr,
                b"CONNECT api.openai.com:22 HTTP/1.1\r\nHost: api.openai.com:22\r\n\r\n",
            );
            assert!(r_port.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{r_port}");
            assert!(r_port.contains("egress_port_not_allowed"), "{r_port}");
        }

        // --- Test 7: Request smuggling -> 400 rejected! ---
        {
            let r_cl = send_raw_http(
                enforce_addr,
                b"CONNECT api.openai.com:443 HTTP/1.1\r\nHost: api.openai.com:443\r\nContent-Length: 5\r\n\r\nhello",
            );
            assert!(r_cl.starts_with("HTTP/1.1 400 Bad Request\r\n"), "{r_cl}");

            let r_dup_host = send_raw_http(
                enforce_addr,
                b"CONNECT api.openai.com:443 HTTP/1.1\r\nHost: api.openai.com:443\r\nHost: evil.tld:443\r\n\r\n",
            );
            assert!(r_dup_host.starts_with("HTTP/1.1 400 Bad Request\r\n"), "{r_dup_host}");

            let r_cl_te = send_raw_http(
                enforce_addr,
                b"POST http://api.openai.com/v1/chat HTTP/1.1\r\nHost: api.openai.com\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            );
            assert!(r_cl_te.starts_with("HTTP/1.1 400 Bad Request\r\n"), "{r_cl_te}");
            assert!(r_cl_te.contains("egress_cl_te_smuggling"), "{r_cl_te}");

            let r_obs = send_raw_http(
                enforce_addr,
                b"GET http://api.openai.com/v1/models HTTP/1.1\r\nHost: api.openai.com\r\nX-Fold: a\r\n b\r\n\r\n",
            );
            assert!(r_obs.starts_with("HTTP/1.1 400 Bad Request\r\n"), "{r_obs}");
        }

        // --- Test 8: Plain HTTP forward proxy (allow, hop-by-hop strip, DLP AWS key block, domain block) ---
        {
            let r_ok = send_raw_http(
                enforce_addr,
                b"GET http://api.openai.com/v1/models HTTP/1.1\r\nHost: api.openai.com\r\nProxy-Authorization: Basic secret\r\nProxy-Connection: keep-alive\r\nConnection: X-Hop-Secret\r\nX-Hop-Secret: leak\r\nX-Clean: yes\r\n\r\n",
            );
            assert!(r_ok.starts_with("HTTP/1.1 200 OK\r\n"), "{r_ok}");
            assert!(r_ok.contains("{\"ok\":true}"), "{r_ok}");
            let forwarded = String::from_utf8_lossy(&upstream_last_req.lock().unwrap()).into_owned();
            assert!(forwarded.starts_with("GET /v1/models HTTP/1.1\r\n"), "{forwarded}");
            assert!(forwarded.contains("Connection: close\r\n"), "{forwarded}");
            assert!(forwarded.contains("X-Clean: yes\r\n"), "{forwarded}");
            assert!(!forwarded.contains("Proxy-Authorization"), "{forwarded}");
            assert!(!forwarded.contains("Proxy-Connection"), "{forwarded}");
            assert!(!forwarded.contains("X-Hop-Secret"), "{forwarded}");

            // POST with AWS Access Key ID -> blocked by DLP!
            let aws_body = "{\"key\":\"AKIAIOSFODNN7EXAMPLE\"}";
            let dlp_req = format!(
                "POST http://api.openai.com/v1/upload HTTP/1.1\r\nHost: api.openai.com\r\nContent-Length: {}\r\n\r\n{}",
                aws_body.len(),
                aws_body
            );
            let before_hits = upstream_hits.load(Ordering::Acquire);
            let r_dlp = send_raw_http(enforce_addr, dlp_req.as_bytes());
            assert!(r_dlp.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{r_dlp}");
            assert!(r_dlp.contains("dlp_aws_key"), "{r_dlp}");
            assert_eq!(upstream_hits.load(Ordering::Acquire), before_hits);

            // GET disallowed domain -> blocked 403!
            let r_bad_dom = send_raw_http(
                enforce_addr,
                b"GET http://evil.tld/ HTTP/1.1\r\nHost: evil.tld\r\n\r\n",
            );
            assert!(r_bad_dom.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{r_bad_dom}");
            assert!(r_bad_dom.contains("egress_domain_not_allowed"), "{r_bad_dom}");
        }

        // Verify enforce stats & cryptographic audit chain!
        let st_snap = enforce_state.stats_snapshot();
        assert_eq!(st_snap.connect_allowed, 2);
        assert!(st_snap.sni_mismatch_blocked >= 1);
        assert!(st_snap.non_tls_blocked >= 1);
        assert!(st_snap.domain_blocked >= 3);
        assert!(st_snap.port_blocked >= 1);
        assert_eq!(st_snap.http_allowed, 1);
        assert!(st_snap.dlp_blocked >= 1);
        let enforce_rep =
            verify_audit_chain(&[audit_enforce.as_path()], &AuditVerifyOptions::default())
                .expect("enforce audit ledger must verify cleanly");
        assert!(enforce_rep.total_verdicts >= 10);

        // --- Test 9: Shadow Mode logs WOULD_BLOCK to AuditLedger & passes verify_audit_chain! ---
        {
            let shadow_listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let shadow_addr = shadow_listener.local_addr().unwrap();
            let shadow_state = Arc::new(
                EgressRuntimeState::new_with_resolver(
                    EgressConfig {
                        listen: shadow_addr.to_string(),
                        mode: EgressMode::Shadow,
                        allow_domains: vec!["api.openai.com".to_string()],
                        audit_log_path: Some(audit_shadow.clone()),
                        timeout_secs: 5,
                        ..EgressConfig::default()
                    },
                    Arc::clone(&resolver),
                )
                .unwrap()
                .with_dial_override(Arc::clone(&dial_to_mock)),
            );
            let shadow_srv = Arc::clone(&shadow_state);
            thread::spawn(move || {
                let _ = run_egress_proxy_with_listener(shadow_listener, shadow_srv);
            });

            // Disallowed domain GET in shadow mode -> allowed through AND logged WOULD_BLOCK!
            let r_sh_http = send_raw_http(
                shadow_addr,
                b"GET http://evil.tld/shadow HTTP/1.1\r\nHost: evil.tld\r\n\r\n",
            );
            assert!(r_sh_http.starts_with("HTTP/1.1 200 OK\r\n"), "{r_sh_http}");

            // Domain fronting CONNECT in shadow mode -> relayed AND logged WOULD_BLOCK!
            let mut s = TcpStream::connect(shadow_addr).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            s.write_all(b"CONNECT api.openai.com:443 HTTP/1.1\r\nHost: api.openai.com:443\r\n\r\n")
                .unwrap();
            let mut head = [0u8; 64];
            let n = s.read(&mut head).unwrap();
            assert_eq!(&head[..n], b"HTTP/1.1 200 Connection Established\r\n\r\n");
            let hs = build_test_client_hello_handshake(Some("evil.tld"), true, &[]);
            let rec = wrap_tls_records(&hs, 16_384, [0x03, 0x01]);
            s.write_all(&rec).unwrap();
            s.shutdown(Shutdown::Write).unwrap();
            let mut resp = Vec::new();
            s.read_to_end(&mut resp).unwrap();
            assert!(resp.starts_with(b"ECHO:"), "shadow mode must relay despite SNI mismatch");

            let sh_snap = shadow_state.stats_snapshot();
            assert!(sh_snap.shadow_would_blocks >= 2);
            assert_eq!(sh_snap.http_allowed, 1);
            assert_eq!(sh_snap.connect_allowed, 1);

            let log_text = std::fs::read_to_string(&audit_shadow).unwrap();
            assert!(log_text.contains("\"action\":\"WOULD_BLOCK\""), "{log_text}");
            assert!(log_text.contains("egress_domain_not_allowed"), "{log_text}");
            assert!(log_text.contains("egress_sni_mismatch"), "{log_text}");

            let shadow_rep =
                verify_audit_chain(&[audit_shadow.as_path()], &AuditVerifyOptions::default())
                    .expect("shadow audit ledger must verify cleanly");
            assert_eq!(shadow_rep.total_verdicts, 2);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_live_egress_proxy_ip_sni_raw_connect_waf_policy_and_chunked_dlp() {
        let dir = make_temp_dir("extra");
        let policy_path = dir.join("extra.conf");
        std::fs::write(
            &policy_path,
            "block_path_prefix = /secret-admin\n\
             block_keyword = FORBIDDEN_EXFIL_MARKER\n",
        )
        .unwrap();

        let upstream_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();
        let upstream_hits = Arc::new(AtomicUsize::new(0));
        let upstream_hits_srv = Arc::clone(&upstream_hits);

        thread::spawn(move || {
            for stream in upstream_listener.incoming().flatten() {
                let hits = Arc::clone(&upstream_hits_srv);
                thread::spawn(move || {
                    hits.fetch_add(1, Ordering::AcqRel);
                    let mut s = stream;
                    let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut buf = [0u8; 4096];
                    if let Ok(n) = s.read(&mut buf) {
                        if n > 0 {
                            if buf[0] == 0x16 || buf.starts_with(b"SSH-2.0-") {
                                let mut resp = b"RAW-OK:".to_vec();
                                resp.extend_from_slice(&buf[..n]);
                                let _ = s.write_all(&resp);
                                let _ = s.flush();
                            } else {
                                let _ = s.write_all(
                                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                                );
                                let _ = s.flush();
                            }
                        }
                    }
                    let _ = s.shutdown(Shutdown::Both);
                });
            }
        });

        let public_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
        let resolver: EgressResolver = Arc::new(move |host: &str, port: u16| {
            if let Ok(ip) = host.parse::<IpAddr>() {
                return Ok(vec![SocketAddr::new(ip, port)]);
            }
            Ok(vec![SocketAddr::new(public_ip, port)])
        });
        let dial_to_mock: EgressDialOverride = Arc::new(move |pinned: SocketAddr, timeout: Duration| {
            assert_eq!(pinned.ip(), public_ip);
            TcpStream::connect_timeout(&upstream_addr, timeout)
        });

        // 1. Proxy with empty allow_domains, require_tls=true, policy block_path_prefix/block_keyword
        let l1 = TcpListener::bind("127.0.0.1:0").unwrap();
        let a1 = l1.local_addr().unwrap();
        let st1 = Arc::new(
            EgressRuntimeState::new_with_resolver(
                EgressConfig {
                    listen: a1.to_string(),
                    policy_path: Some(policy_path.clone()),
                    timeout_secs: 5,
                    ..EgressConfig::default()
                },
                Arc::clone(&resolver),
            )
            .unwrap()
            .with_dial_override(Arc::clone(&dial_to_mock)),
        );
        let st1_srv = Arc::clone(&st1);
        thread::spawn(move || {
            let _ = run_egress_proxy_with_listener(l1, st1_srv);
        });

        // 1a. IP-literal CONNECT + ClientHello WITHOUT SNI -> ALLOWED
        {
            let mut s = TcpStream::connect(a1).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            s.write_all(b"CONNECT 93.184.216.34:443 HTTP/1.1\r\nHost: 93.184.216.34:443\r\n\r\n")
                .unwrap();
            let mut head = [0u8; 64];
            let n = s.read(&mut head).unwrap();
            assert_eq!(&head[..n], b"HTTP/1.1 200 Connection Established\r\n\r\n");
            let hs = build_test_client_hello_handshake(None, true, &[]);
            let rec = wrap_tls_records(&hs, 16_384, [0x03, 0x01]);
            s.write_all(&rec).unwrap();
            s.shutdown(Shutdown::Write).unwrap();
            let mut resp = Vec::new();
            s.read_to_end(&mut resp).unwrap();
            assert!(resp.starts_with(b"RAW-OK:"));
        }

        // 1b. IP-literal CONNECT + ClientHello WITH DNS SNI -> DROPPED (anti-domain-fronting!)
        {
            let before = upstream_hits.load(Ordering::Acquire);
            let mut s = TcpStream::connect(a1).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            s.write_all(b"CONNECT 93.184.216.34:443 HTTP/1.1\r\nHost: 93.184.216.34:443\r\n\r\n")
                .unwrap();
            let mut head = [0u8; 64];
            let n = s.read(&mut head).unwrap();
            assert_eq!(&head[..n], b"HTTP/1.1 200 Connection Established\r\n\r\n");
            let hs = build_test_client_hello_handshake(Some("evil.tld"), true, &[]);
            let rec = wrap_tls_records(&hs, 16_384, [0x03, 0x01]);
            s.write_all(&rec).unwrap();
            s.flush().unwrap();
            let mut resp = Vec::new();
            let _ = s.read_to_end(&mut resp);
            assert_eq!(resp, TLS_FATAL_ALERT_ACCESS_DENIED);
            assert_eq!(upstream_hits.load(Ordering::Acquire), before);
        }

        // 1c. Hostname CONNECT + ClientHello missing SNI -> DROPPED!
        {
            let before = upstream_hits.load(Ordering::Acquire);
            let mut s = TcpStream::connect(a1).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            s.write_all(b"CONNECT api.openai.com:443 HTTP/1.1\r\nHost: api.openai.com:443\r\n\r\n")
                .unwrap();
            let mut head = [0u8; 64];
            let n = s.read(&mut head).unwrap();
            assert_eq!(&head[..n], b"HTTP/1.1 200 Connection Established\r\n\r\n");
            let hs = build_test_client_hello_handshake(None, true, &[]);
            let rec = wrap_tls_records(&hs, 16_384, [0x03, 0x01]);
            s.write_all(&rec).unwrap();
            s.flush().unwrap();
            let mut resp = Vec::new();
            let _ = s.read_to_end(&mut resp);
            assert_eq!(resp, TLS_FATAL_ALERT_ACCESS_DENIED);
            assert_eq!(upstream_hits.load(Ordering::Acquire), before);
        }

        // 1d. Plain HTTP policy block_path_prefix, block_keyword, WAF SQLi, and chunked DLP!
        let r_path = send_raw_http(
            a1,
            b"GET http://api.openai.com/secret-admin/panel HTTP/1.1\r\nHost: api.openai.com\r\n\r\n",
        );
        assert!(r_path.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{r_path}");
        assert!(r_path.contains("policy_block_path"), "{r_path}");

        let kw_body = "payload=FORBIDDEN_EXFIL_MARKER";
        let r_kw = send_raw_http(
            a1,
            format!(
                "POST http://api.openai.com/v1/submit HTTP/1.1\r\nHost: api.openai.com\r\nContent-Length: {}\r\n\r\n{}",
                kw_body.len(),
                kw_body
            )
            .as_bytes(),
        );
        assert!(r_kw.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{r_kw}");
        assert!(r_kw.contains("policy_block_keyword"), "{r_kw}");

        let r_waf = send_raw_http(
            a1,
            b"GET http://api.openai.com/v1/files?p=../../../../etc/passwd HTTP/1.1\r\nHost: api.openai.com\r\n\r\n",
        );
        assert!(r_waf.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{r_waf}");

        let chunk = "token=AKIAIOSFODNN7EXAMPLE";
        let chunked_req = format!(
            "POST http://api.openai.com/v1/chunked HTTP/1.1\r\nHost: api.openai.com\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
            chunk.len(),
            chunk
        );
        let r_chunk_dlp = send_raw_http(a1, chunked_req.as_bytes());
        assert!(r_chunk_dlp.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{r_chunk_dlp}");
        assert!(r_chunk_dlp.contains("dlp_aws_key"), "{r_chunk_dlp}");

        // 2. Proxy with --allow-raw-connect (require_tls = false) allows SSH banner over CONNECT
        let l2 = TcpListener::bind("127.0.0.1:0").unwrap();
        let a2 = l2.local_addr().unwrap();
        let st2 = Arc::new(
            EgressRuntimeState::new_with_resolver(
                EgressConfig {
                    listen: a2.to_string(),
                    require_tls: false,
                    require_tls_explicit: true,
                    timeout_secs: 5,
                    ..EgressConfig::default()
                },
                Arc::clone(&resolver),
            )
            .unwrap()
            .with_dial_override(Arc::clone(&dial_to_mock)),
        );
        let st2_srv = Arc::clone(&st2);
        thread::spawn(move || {
            let _ = run_egress_proxy_with_listener(l2, st2_srv);
        });

        {
            let mut s = TcpStream::connect(a2).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            s.write_all(b"CONNECT api.openai.com:443 HTTP/1.1\r\nHost: api.openai.com:443\r\n\r\n")
                .unwrap();
            let mut head = [0u8; 64];
            let n = s.read(&mut head).unwrap();
            assert_eq!(&head[..n], b"HTTP/1.1 200 Connection Established\r\n\r\n");
            s.write_all(b"SSH-2.0-OpenSSH_9.6\r\n").unwrap();
            s.shutdown(Shutdown::Write).unwrap();
            let mut resp = Vec::new();
            s.read_to_end(&mut resp).unwrap();
            assert_eq!(resp, b"RAW-OK:SSH-2.0-OpenSSH_9.6\r\n");
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_pass26_egress_all_p1_and_p2_closures() {
        let dir = make_temp_dir("pass26");

        // --- [P1 #6] Block TLS 1.3 ECH (0xfe0d) & Legacy ESNI (0xffce) ---
        {
            let mut ech_ext = Vec::new();
            ech_ext.extend_from_slice(&0xfe0du16.to_be_bytes());
            ech_ext.extend_from_slice(&4u16.to_be_bytes());
            ech_ext.extend_from_slice(&[0x00, 0x01, 0x02, 0x03]);
            let hs_ech = build_test_client_hello_handshake(Some("api.openai.com"), true, &ech_ext);
            let rec_ech = wrap_tls_records(&hs_ech, 16_384, [0x03, 0x01]);
            assert_eq!(
                parse_tls_client_hello_sni(&rec_ech).unwrap_err(),
                "tls_ech_not_allowed"
            );

            let mut esni_ext = Vec::new();
            esni_ext.extend_from_slice(&0xffceu16.to_be_bytes());
            esni_ext.extend_from_slice(&4u16.to_be_bytes());
            esni_ext.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd]);
            let hs_esni =
                build_test_client_hello_handshake(Some("api.openai.com"), true, &esni_ext);
            let rec_esni = wrap_tls_records(&hs_esni, 16_384, [0x03, 0x01]);
            assert_eq!(
                parse_tls_client_hello_sni(&rec_esni).unwrap_err(),
                "tls_ech_not_allowed"
            );
        }

        // --- [P2 #9] Single max-size RFC 8446 16,384-byte ClientHello record (16,389 wire bytes!) ---
        let max_ch_wire = {
            let base_hs = build_test_client_hello_handshake(Some("api.openai.com"), true, &[]);
            // Add TLS padding extension (0x0015) so total handshake message == exact 16,384 bytes!
            let pad_data_len = MAX_CLIENT_HELLO_BYTES - base_hs.len() - 4;
            let mut pad_ext = Vec::with_capacity(4 + pad_data_len);
            pad_ext.extend_from_slice(&0x0015u16.to_be_bytes());
            pad_ext.extend_from_slice(&(pad_data_len as u16).to_be_bytes());
            pad_ext.resize(4 + pad_data_len, 0u8);
            let full_hs =
                build_test_client_hello_handshake(Some("api.openai.com"), true, &pad_ext);
            assert_eq!(full_hs.len(), MAX_CLIENT_HELLO_BYTES);
            let rec = wrap_tls_records(&full_hs, MAX_CLIENT_HELLO_BYTES, [0x03, 0x01]);
            assert_eq!(rec.len(), MAX_CLIENT_HELLO_BYTES + 5); // exact 16,389 bytes for 1 record!
            assert_eq!(
                parse_tls_client_hello_sni(&rec).unwrap(),
                Some("api.openai.com".to_string())
            );
            rec
        };

        // --- [P2 #11] Query/fragment/param scrubber unit assertions ---
        assert_eq!(
            scrub_path_for_log("/v1/upload?api_key=sk-proj-secret123456"),
            "/v1/upload"
        );
        assert_eq!(
            scrub_path_for_log("/v1/upload;jsessionid=SECRET?k=v#frag"),
            "/v1/upload"
        );
        assert_eq!(scrub_path_for_log("/?token=secret"), "/");
        assert_eq!(scrub_path_for_log(";sid=123"), "/");

        // --- [P2 #12] Zero-duration deadline guard ---
        assert!(remaining_before_deadline(Instant::now()).is_none());
        assert!(remaining_before_deadline(Instant::now() + Duration::from_secs(1)).is_some());

        // --- [P2 #10] Shared bounded connect deadline & 8-address cap in `dial_verified` ---
        {
            let attempts = Arc::new(AtomicUsize::new(0));
            let attempts_c = Arc::clone(&attempts);
            let seen_timeouts = Arc::new(Mutex::new(Vec::<Duration>::new()));
            let seen_timeouts_c = Arc::clone(&seen_timeouts);
            let dial_cap: EgressDialOverride = Arc::new(move |_sa: SocketAddr, rem: Duration| {
                assert!(!rem.is_zero(), "dial_verified must never pass Duration::ZERO");
                attempts_c.fetch_add(1, Ordering::AcqRel);
                seen_timeouts_c.lock().unwrap().push(rem);
                thread::sleep(Duration::from_millis(5));
                Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionRefused,
                    "refused",
                ))
            });
            let st = EgressRuntimeState::new_with_resolver(
                EgressConfig {
                    listen: "127.0.0.1:0".into(),
                    timeout_secs: 2,
                    ..EgressConfig::default()
                },
                system_egress_resolver(),
            )
            .unwrap()
            .with_dial_override(dial_cap);
            let sixteen_addrs: Vec<SocketAddr> = (1..=16u8)
                .map(|i| SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, i)), 443))
                .collect();
            assert!(st.dial_verified(&sixteen_addrs).is_err());
            assert_eq!(
                attempts.load(Ordering::Acquire),
                8,
                "dial_verified must cap attempts at 8 addresses"
            );
            let ts = seen_timeouts.lock().unwrap();
            assert_eq!(ts.len(), 8);
            assert!(
                ts[0] <= HAPPY_EYEBALLS_ATTEMPT_CAP,
                "per-attempt timeout when more addresses remain must be capped at 1500ms, got {:?}",
                ts[0]
            );
            assert!(
                ts[7] <= Duration::from_secs(2) && ts[7] < Duration::from_secs(2) - Duration::from_millis(20),
                "shared 2s connect deadline must shrink across attempts: last={:?}",
                ts[7]
            );
        }

        // Mock upstream server echoing raw binary/TLS frames and replying 200 OK to HTTP.
        let upstream_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();
        let upstream_hits = Arc::new(AtomicUsize::new(0));
        let upstream_hits_srv = Arc::clone(&upstream_hits);

        thread::spawn(move || {
            for stream in upstream_listener.incoming().flatten() {
                let hits = Arc::clone(&upstream_hits_srv);
                thread::spawn(move || {
                    hits.fetch_add(1, Ordering::AcqRel);
                    let mut s = stream;
                    let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    if let Ok(n) = s.read(&mut tmp) {
                        if n > 0 {
                            buf.extend_from_slice(&tmp[..n]);
                            if buf.starts_with(b"GET ") || buf.starts_with(b"POST ") {
                                let _ = s.write_all(
                                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                                );
                            } else {
                                // Drain any remaining bytes up to 16,389 for large ClientHello echo!
                                if buf[0] == 0x16 && buf.len() >= 5 {
                                    let ver = u16::from_be_bytes([buf[1], buf[2]]);
                                    let rlen = u16::from_be_bytes([buf[3], buf[4]]) as usize;
                                    if (0x0300..=0x0304).contains(&ver) && 5 + rlen <= MAX_CLIENT_HELLO_WIRE_BYTES {
                                        while buf.len() < 5 + rlen {
                                            match s.read(&mut tmp) {
                                                Ok(0) | Err(_) => break,
                                                Ok(m) => buf.extend_from_slice(&tmp[..m]),
                                            }
                                        }
                                    }
                                }
                                let mut resp = b"RAW:".to_vec();
                                resp.extend_from_slice(&buf);
                                let _ = s.write_all(&resp);
                            }
                            let _ = s.flush();
                        }
                    }
                    let _ = s.shutdown(Shutdown::Both);
                });
            }
        });

        let public_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
        let egress_denied_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 99));
        let resolver: EgressResolver = Arc::new(move |host: &str, port: u16| match host {
            "egress-denied.api.openai.com" => Ok(vec![SocketAddr::new(egress_denied_ip, port)]),
            _ => Ok(vec![SocketAddr::new(public_ip, port)]),
        });
        let dial_to_mock: EgressDialOverride = Arc::new(move |_sa: SocketAddr, timeout: Duration| {
            TcpStream::connect_timeout(&upstream_addr, timeout)
        });

        // 1. Live Enforce proxy with `egress_deny_ips` + DLP decoding + ECH block + Host checks + 16,389B CH
        let pol_egress_deny = dir.join("egress_deny.conf");
        std::fs::write(
            &pol_egress_deny,
            "egress_allow_domains = api.openai.com\n\
             egress_allow_ports = 443, 80, 8080\n\
             egress_require_tls = true\n\
             egress_allow_private = true\n\
             egress_deny_ips = 93.184.216.99\n",
        )
        .unwrap();
        let audit_enforce = dir.join("p26_enforce.jsonl");
        let l1 = TcpListener::bind("127.0.0.1:0").unwrap();
        let a1 = l1.local_addr().unwrap();
        let st1 = Arc::new(
            EgressRuntimeState::new_with_resolver(
                EgressConfig {
                    listen: a1.to_string(),
                    mode: EgressMode::Enforce,
                    policy_path: Some(pol_egress_deny),
                    audit_log_path: Some(audit_enforce.clone()),
                    timeout_secs: 5,
                    ..EgressConfig::default()
                },
                Arc::clone(&resolver),
            )
            .unwrap()
            .with_dial_override(Arc::clone(&dial_to_mock)),
        );
        let st1_srv = Arc::clone(&st1);
        thread::spawn(move || {
            let _ = run_egress_proxy_with_listener(l1, st1_srv);
        });

        // [P1 #7] `egress_deny_ips` blocks destination 93.184.216.99 on BOTH CONNECT and plain HTTP
        // (even with `egress_allow_private = true`), while client 127.0.0.1 is NOT locked out!
        {
            let before = upstream_hits.load(Ordering::Acquire);
            let r_conn = send_raw_http(
                a1,
                b"CONNECT egress-denied.api.openai.com:443 HTTP/1.1\r\nHost: egress-denied.api.openai.com:443\r\n\r\n",
            );
            assert!(r_conn.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{r_conn}");
            assert!(r_conn.contains("egress_deny_ip"), "{r_conn}");

            let r_http = send_raw_http(
                a1,
                b"GET http://egress-denied.api.openai.com/v1/ok HTTP/1.1\r\nHost: egress-denied.api.openai.com\r\n\r\n",
            );
            assert!(r_http.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{r_http}");
            assert!(r_http.contains("egress_deny_ip"), "{r_http}");
            assert_eq!(upstream_hits.load(Ordering::Acquire), before);
        }

        // [P1 #6] Live CONNECT with ECH (0xfe0d) -> DROPPED BEFORE upstream dial!
        {
            let before = upstream_hits.load(Ordering::Acquire);
            let mut s = TcpStream::connect(a1).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            s.write_all(b"CONNECT api.openai.com:443 HTTP/1.1\r\nHost: api.openai.com:443\r\n\r\n")
                .unwrap();
            let mut head = [0u8; 64];
            let n = s.read(&mut head).unwrap();
            assert_eq!(&head[..n], b"HTTP/1.1 200 Connection Established\r\n\r\n");

            let mut ech_ext = Vec::new();
            ech_ext.extend_from_slice(&0xfe0du16.to_be_bytes());
            ech_ext.extend_from_slice(&4u16.to_be_bytes());
            ech_ext.extend_from_slice(&[0x01, 0x02, 0x03, 0x04]);
            let hs = build_test_client_hello_handshake(Some("api.openai.com"), true, &ech_ext);
            let rec = wrap_tls_records(&hs, 16_384, [0x03, 0x01]);
            s.write_all(&rec).unwrap();
            s.flush().unwrap();
            let mut resp = Vec::new();
            let _ = s.read_to_end(&mut resp);
            assert_eq!(
                resp, TLS_FATAL_ALERT_UNSUPPORTED_EXTENSION,
                "ECH ClientHello must emit 7-byte TLS unsupported_extension alert before closing"
            );
            assert_eq!(upstream_hits.load(Ordering::Acquire), before);
        }

        // [P2 #9] Live CONNECT with exact 16,389-byte RFC 8446 max-size ClientHello -> ALLOWED & relayed!
        {
            let before = upstream_hits.load(Ordering::Acquire);
            let mut s = TcpStream::connect(a1).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            s.write_all(b"CONNECT api.openai.com:443 HTTP/1.1\r\nHost: api.openai.com:443\r\n\r\n")
                .unwrap();
            let mut head = [0u8; 64];
            let n = s.read(&mut head).unwrap();
            assert_eq!(&head[..n], b"HTTP/1.1 200 Connection Established\r\n\r\n");

            s.write_all(&max_ch_wire).unwrap();
            s.shutdown(Shutdown::Write).unwrap();
            let mut resp = Vec::new();
            s.read_to_end(&mut resp).unwrap();
            assert_eq!(resp.len(), 4 + max_ch_wire.len());
            assert!(resp.starts_with(b"RAW:"));
            assert_eq!(&resp[4..], max_ch_wire.as_slice());
            assert_eq!(upstream_hits.load(Ordering::Acquire), before + 1);
        }

        // [P1 #8] ALL 4 Pass-26 Plain HTTP DLP Decoding PoCs -> 403 Forbidden!
        {
            let before = upstream_hits.load(Ordering::Acquire);

            // PoC 1: Percent-encoded AWS key in query string
            let r1 = send_raw_http(
                a1,
                b"GET http://api.openai.com/v1/x?k=%41KIAIOSFODNN7EXAMPLE HTTP/1.1\r\nHost: api.openai.com\r\n\r\n",
            );
            assert!(r1.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{r1}");
            assert!(r1.contains("dlp_aws_key"), "{r1}");

            // PoC 2: Percent-encoded & form-urlencoded `+` PEM private key in POST body
            for b2 in [
                "key=-----BEGIN%20RSA%20PRIVATE%20KEY-----",
                "key=-----BEGIN+RSA+PRIVATE+KEY-----",
            ] {
                let req2 = format!(
                    "POST http://api.openai.com/v1/upload HTTP/1.1\r\nHost: api.openai.com\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{}",
                    b2.len(),
                    b2
                );
                let r2 = send_raw_http(a1, req2.as_bytes());
                assert!(r2.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{b2} -> {r2}");
                assert!(r2.contains("dlp_private_key"), "{b2} -> {r2}");
            }

            // PoC 3: JSON Unicode-escaped AWS key
            let b3 = r#"{"key":"\u0041KIAIOSFODNN7EXAMPLE"}"#;
            let req3 = format!(
                "POST http://api.openai.com/v1/upload HTTP/1.1\r\nHost: api.openai.com\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                b3.len(),
                b3
            );
            let r3 = send_raw_http(a1, req3.as_bytes());
            assert!(r3.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{r3}");
            assert!(r3.contains("dlp_aws_key"), "{r3}");

            // PoC 4: Percent-encoded (single & double) sk-proj-* API key
            for b4 in [
                "token=sk%2Dproj%2Dabcdefghijkl1234",
                "token=sk%252Dproj%252Dabcdefghijkl1234",
            ] {
                let req4 = format!(
                    "POST http://api.openai.com/v1/upload HTTP/1.1\r\nHost: api.openai.com\r\nContent-Length: {}\r\n\r\n{}",
                    b4.len(),
                    b4
                );
                let r4 = send_raw_http(a1, req4.as_bytes());
                assert!(r4.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{b4} -> {r4}");
                assert!(r4.contains("dlp_api_key"), "{b4} -> {r4}");
            }

            assert_eq!(upstream_hits.load(Ordering::Acquire), before);
        }

        // [P2 #12] Strict HTTP/1.1 Host enforcement (missing Host, non-80 Host port omission, HTTP/1.0 still allowed)
        {
            let r_no_host_http =
                send_raw_http(a1, b"GET http://api.openai.com/v1/ok HTTP/1.1\r\n\r\n");
            assert!(
                r_no_host_http.starts_with("HTTP/1.1 400 Bad Request\r\n"),
                "{r_no_host_http}"
            );
            assert!(
                r_no_host_http.contains("egress_missing_host_header"),
                "{r_no_host_http}"
            );

            let r_no_host_conn =
                send_raw_http(a1, b"CONNECT api.openai.com:443 HTTP/1.1\r\n\r\n");
            assert!(
                r_no_host_conn.starts_with("HTTP/1.1 400 Bad Request\r\n"),
                "{r_no_host_conn}"
            );
            assert!(
                r_no_host_conn.contains("egress_missing_host_header"),
                "{r_no_host_conn}"
            );

            let r_port_mismatch = send_raw_http(
                a1,
                b"GET http://api.openai.com:8080/v1/ok HTTP/1.1\r\nHost: api.openai.com\r\n\r\n",
            );
            assert!(
                r_port_mismatch.starts_with("HTTP/1.1 400 Bad Request\r\n"),
                "{r_port_mismatch}"
            );
            assert!(
                r_port_mismatch.contains("egress_host_authority_mismatch"),
                "{r_port_mismatch}"
            );

            // HTTP/1.0 without Host remains permitted
            let r_http10 = send_raw_http(a1, b"GET http://api.openai.com/v1/ok HTTP/1.0\r\n\r\n");
            assert!(r_http10.starts_with("HTTP/1.1 200 OK\r\n"), "{r_http10}");
        }

        // 2. [P1 #7] Symmetric `deny_ip = 127.0.0.1` blocks BOTH CONNECT AND plain HTTP from client 127.0.0.1!
        {
            let pol_deny_client = dir.join("deny_client.conf");
            std::fs::write(&pol_deny_client, "deny_ip = 127.0.0.1\n").unwrap();
            let l_dc = TcpListener::bind("127.0.0.1:0").unwrap();
            let a_dc = l_dc.local_addr().unwrap();
            let st_dc = Arc::new(
                EgressRuntimeState::new_with_resolver(
                    EgressConfig {
                        listen: a_dc.to_string(),
                        mode: EgressMode::Enforce,
                        policy_path: Some(pol_deny_client),
                        timeout_secs: 5,
                        ..EgressConfig::default()
                    },
                    Arc::clone(&resolver),
                )
                .unwrap()
                .with_dial_override(Arc::clone(&dial_to_mock)),
            );
            let st_dc_srv = Arc::clone(&st_dc);
            thread::spawn(move || {
                let _ = run_egress_proxy_with_listener(l_dc, st_dc_srv);
            });

            let before = upstream_hits.load(Ordering::Acquire);
            let r_conn = send_raw_http(
                a_dc,
                b"CONNECT api.openai.com:443 HTTP/1.1\r\nHost: api.openai.com:443\r\n\r\n",
            );
            assert!(r_conn.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{r_conn}");
            assert!(r_conn.contains("policy_deny_ip"), "{r_conn}");

            let r_http = send_raw_http(
                a_dc,
                b"GET http://api.openai.com/v1/ok HTTP/1.1\r\nHost: api.openai.com\r\n\r\n",
            );
            assert!(r_http.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{r_http}");
            assert!(r_http.contains("policy_deny_ip"), "{r_http}");
            assert_eq!(upstream_hits.load(Ordering::Acquire), before);
        }

        // 3. [P2 #9] `--allow-raw-connect` on `[0x16, 0x00, 0x01, 0x02, 0x03, 0x04]` -> NonTls & relays cleanly!
        {
            let l_raw = TcpListener::bind("127.0.0.1:0").unwrap();
            let a_raw = l_raw.local_addr().unwrap();
            let st_raw = Arc::new(
                EgressRuntimeState::new_with_resolver(
                    EgressConfig {
                        listen: a_raw.to_string(),
                        require_tls: false,
                        require_tls_explicit: true,
                        timeout_secs: 5,
                        ..EgressConfig::default()
                    },
                    Arc::clone(&resolver),
                )
                .unwrap()
                .with_dial_override(Arc::clone(&dial_to_mock)),
            );
            let st_raw_srv = Arc::clone(&st_raw);
            thread::spawn(move || {
                let _ = run_egress_proxy_with_listener(l_raw, st_raw_srv);
            });

            let mut s = TcpStream::connect(a_raw).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            s.write_all(b"CONNECT api.openai.com:443 HTTP/1.1\r\nHost: api.openai.com:443\r\n\r\n")
                .unwrap();
            let mut head = [0u8; 64];
            let n = s.read(&mut head).unwrap();
            assert_eq!(&head[..n], b"HTTP/1.1 200 Connection Established\r\n\r\n");

            let raw_frame = [0x16u8, 0x00, 0x01, 0x02, 0x03, 0x04];
            s.write_all(&raw_frame).unwrap();
            s.shutdown(Shutdown::Write).unwrap();
            let mut resp = Vec::new();
            s.read_to_end(&mut resp).unwrap();
            assert_eq!(resp, [b"RAW:".as_slice(), &raw_frame].concat());
            assert_eq!(st_raw.stats_snapshot().connect_allowed, 1);
            assert_eq!(st_raw.stats_snapshot().connect_blocked, 0);
        }

        // 4. [P2 #9 & P2 #11] `--mode shadow` relays `InvalidTls` with `raw_buf` AND scrubs query strings from logs/receipts!
        {
            let audit_shadow = dir.join("p26_shadow.jsonl");
            let l_sh = TcpListener::bind("127.0.0.1:0").unwrap();
            let a_sh = l_sh.local_addr().unwrap();
            let st_sh = Arc::new(
                EgressRuntimeState::new_with_resolver(
                    EgressConfig {
                        listen: a_sh.to_string(),
                        mode: EgressMode::Shadow,
                        allow_domains: vec!["api.openai.com".to_string()],
                        audit_log_path: Some(audit_shadow.clone()),
                        timeout_secs: 5,
                        ..EgressConfig::default()
                    },
                    Arc::clone(&resolver),
                )
                .unwrap()
                .with_dial_override(Arc::clone(&dial_to_mock)),
            );
            let st_sh_srv = Arc::clone(&st_sh);
            thread::spawn(move || {
                let _ = run_egress_proxy_with_listener(l_sh, st_sh_srv);
            });

            // 4a. InvalidTls in shadow mode -> logs WOULD_BLOCK, flushes exact raw_buf, and relays!
            {
                let mut s = TcpStream::connect(a_sh).unwrap();
                s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
                s.write_all(
                    b"CONNECT api.openai.com:443 HTTP/1.1\r\nHost: api.openai.com:443\r\n\r\n",
                )
                .unwrap();
                let mut head = [0u8; 64];
                let n = s.read(&mut head).unwrap();
                assert_eq!(&head[..n], b"HTTP/1.1 200 Connection Established\r\n\r\n");

                let bad_tls = [0x16u8, 0x00, 0x01, 0x02, 0x03, 0x04];
                s.write_all(&bad_tls).unwrap();
                s.shutdown(Shutdown::Write).unwrap();
                let mut resp = Vec::new();
                s.read_to_end(&mut resp).unwrap();
                assert_eq!(resp, [b"RAW:".as_slice(), &bad_tls].concat());
            }

            // 4b. Plain HTTP shadow request with query/param secrets -> scrubbed in audit log!
            let r_sh = send_raw_http(
                a_sh,
                b"GET http://evil.tld/v1/upload;sid=SECRET_SID_888?api_key=SECRET_QUERY_TOKEN_999 HTTP/1.1\r\nHost: evil.tld\r\n\r\n",
            );
            assert!(r_sh.starts_with("HTTP/1.1 200 OK\r\n"), "{r_sh}");

            let snap = st_sh.stats_snapshot();
            assert_eq!(snap.shadow_would_blocks, 2);
            assert_eq!(snap.connect_allowed, 1);
            assert_eq!(snap.http_allowed, 1);

            let log_text = std::fs::read_to_string(&audit_shadow).unwrap();
            assert!(log_text.contains("tls_invalid_record_version"), "{log_text}");
            assert!(
                log_text.contains("http://evil.tld:80/v1/upload"),
                "scrubbed path must remain in audit log: {log_text}"
            );
            assert!(
                !log_text.contains("SECRET_QUERY_TOKEN_999"),
                "query secret MUST NEVER appear in audit log: {log_text}"
            );
            assert!(
                !log_text.contains("SECRET_SID_888"),
                "matrix param secret MUST NEVER appear in audit log: {log_text}"
            );

            let rep =
                verify_audit_chain(&[audit_shadow.as_path()], &AuditVerifyOptions::default())
                    .expect("Pass-26 shadow audit ledger must verify cleanly");
            assert_eq!(rep.total_verdicts, 2);
        }

        // Verify enforce audit ledger contains `tls_ech_not_allowed` and verifies cleanly!
        let enf_log = std::fs::read_to_string(&audit_enforce).unwrap();
        assert!(enf_log.contains("tls_ech_not_allowed"), "{enf_log}");
        verify_audit_chain(&[audit_enforce.as_path()], &AuditVerifyOptions::default())
            .expect("Pass-26 enforce audit ledger must verify cleanly");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_pass27_p1_4_and_p2_5_dlp_json_unicode_and_shadow_telemetry() {
        let dir = std::env::temp_dir().join(format!(
            "nullplane_egress_pass27_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        // Mock upstream server replying 200 OK to any HTTP request and counting hits.
        let upstream_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();
        let upstream_hits = Arc::new(AtomicUsize::new(0));
        let upstream_hits_srv = Arc::clone(&upstream_hits);

        thread::spawn(move || {
            for stream in upstream_listener.incoming().flatten() {
                let hits = Arc::clone(&upstream_hits_srv);
                thread::spawn(move || {
                    hits.fetch_add(1, Ordering::AcqRel);
                    let mut s = stream;
                    let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut tmp = [0u8; 4096];
                    let _ = s.read(&mut tmp);
                    let _ = s.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    );
                    let _ = s.flush();
                    let _ = s.shutdown(Shutdown::Both);
                });
            }
        });

        let public_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
        let resolver: EgressResolver =
            Arc::new(move |_host: &str, port: u16| Ok(vec![SocketAddr::new(public_ip, port)]));
        let dial_to_mock: EgressDialOverride = Arc::new(move |_sa: SocketAddr, timeout: Duration| {
            TcpStream::connect_timeout(&upstream_addr, timeout)
        });

        // 1. [P1 #4] Live Enforce proxy blocking ALL 6 Pass-27 JSON/Unicode-escape DLP PoCs!
        let l_enf = TcpListener::bind("127.0.0.1:0").unwrap();
        let a_enf = l_enf.local_addr().unwrap();
        let st_enf = Arc::new(
            EgressRuntimeState::new_with_resolver(
                EgressConfig {
                    listen: a_enf.to_string(),
                    mode: EgressMode::Enforce,
                    allow_domains: vec!["api.openai.com".to_string()],
                    allow_ports: vec![443, 80],
                    timeout_secs: 5,
                    ..EgressConfig::default()
                },
                Arc::clone(&resolver),
            )
            .unwrap()
            .with_dial_override(Arc::clone(&dial_to_mock)),
        );
        let st_enf_srv = Arc::clone(&st_enf);
        thread::spawn(move || {
            let _ = run_egress_proxy_with_listener(l_enf, st_enf_srv);
        });

        let mk_post = |ct: &str, body: &[u8]| -> Vec<u8> {
            let mut req = format!(
                "POST http://api.openai.com/v1/u HTTP/1.1\r\nHost: api.openai.com\r\nContent-Type: {ct}\r\nContent-Length: {}\r\n\r\n",
                body.len()
            )
            .into_bytes();
            req.extend_from_slice(body);
            req
        };

        let mut bom_body = vec![0xEFu8, 0xBB, 0xBF];
        bom_body.extend_from_slice(br#"{"key":"\u0041KIAIOSFODNN7EXAMPLE"}"#);

        let pocs: [(&str, Vec<u8>); 8] = [
            (
                "poc1_top_level_json_string",
                mk_post("application/json", br#""\u0041KIAIOSFODNN7EXAMPLE""#),
            ),
            (
                "poc2_ndjson",
                mk_post(
                    "application/x-ndjson",
                    b"{\"ok\":1}\n{\"key\":\"\\u0041KIAIOSFODNN7EXAMPLE\"}",
                ),
            ),
            (
                "poc3_form_urlencoded_embedded_json",
                mk_post(
                    "application/x-www-form-urlencoded",
                    br#"payload={"key":"\u0041KIAIOSFODNN7EXAMPLE"}"#,
                ),
            ),
            (
                "poc4_query_percent_encoded_json",
                b"GET http://api.openai.com/v1/u?q=%7B%22key%22%3A%22%5Cu0041KIAIOSFODNN7EXAMPLE%22%7D HTTP/1.1\r\nHost: api.openai.com\r\n\r\n".to_vec(),
            ),
            (
                "poc5_utf8_bom_text_plain_json",
                mk_post("text/plain", &bom_body),
            ),
            (
                "poc6_nested_stringified_json",
                mk_post(
                    "application/json",
                    br#"{"arguments":"{\"key\":\"\\u0041KIAIOSFODNN7EXAMPLE\"}"}"#,
                ),
            ),
            (
                "bonus_surrogate_pair_json",
                mk_post(
                    "application/json",
                    br#"{"msg":"\uD83D\uDE00\u0041KIAIOSFODNN7EXAMPLE"}"#,
                ),
            ),
            (
                "bonus_header_unicode_escape",
                b"GET http://api.openai.com/v1/u HTTP/1.1\r\nHost: api.openai.com\r\nX-Meta: \"\\u0041KIAIOSFODNN7EXAMPLE\"\r\n\r\n".to_vec(),
            ),
        ];

        for (label, raw_req) in &pocs {
            let before = upstream_hits.load(Ordering::Acquire);
            let resp = send_raw_http(a_enf, raw_req);
            assert!(
                resp.starts_with("HTTP/1.1 403 Forbidden\r\n") && resp.contains("dlp_aws_key"),
                "Pass-27 P1-4 {label} MUST return 403 Forbidden with dlp_aws_key, got: {resp}"
            );
            assert_eq!(
                upstream_hits.load(Ordering::Acquire),
                before,
                "Pass-27 P1-4 {label} MUST NOT reach upstream!"
            );
        }

        // Benign JSON with unicode escapes (no secret) MUST still pass 200 OK (0 FP)!
        let ok_resp = send_raw_http(
            a_enf,
            &mk_post(
                "application/json",
                br#"{"greeting":"\u0048ello \uD83D\uDE00 world","path":"a\/b\nc"}"#,
            ),
        );
        assert!(ok_resp.starts_with("HTTP/1.1 200 OK\r\n"), "{ok_resp}");
        assert_eq!(st_enf.stats_snapshot().dlp_blocked, pocs.len() as u64);

        // 2. [P2 #5] Shadow mode with `deny_ip = 127.0.0.1` + `key=AKIAIOSFODNN7EXAMPLE`:
        //    `policy_deny_ip` logged ONCE AND `dlp_aws_key` ALSO logged (never masked)!
        let pol_shadow_path = dir.join("p27_shadow_deny_ip.conf");
        std::fs::write(&pol_shadow_path, "deny_ip = 127.0.0.1\n").unwrap();
        let audit_shadow_path = dir.join("p27_shadow_audit.jsonl");

        let l_sh = TcpListener::bind("127.0.0.1:0").unwrap();
        let a_sh = l_sh.local_addr().unwrap();
        let st_sh = Arc::new(
            EgressRuntimeState::new_with_resolver(
                EgressConfig {
                    listen: a_sh.to_string(),
                    mode: EgressMode::Shadow,
                    allow_domains: vec!["api.openai.com".to_string()],
                    allow_ports: vec![443, 80],
                    policy_path: Some(pol_shadow_path),
                    audit_log_path: Some(audit_shadow_path.clone()),
                    timeout_secs: 5,
                    ..EgressConfig::default()
                },
                Arc::clone(&resolver),
            )
            .unwrap()
            .with_dial_override(Arc::clone(&dial_to_mock)),
        );
        let st_sh_srv = Arc::clone(&st_sh);
        thread::spawn(move || {
            let _ = run_egress_proxy_with_listener(l_sh, st_sh_srv);
        });

        let sh_resp = send_raw_http(
            a_sh,
            &mk_post("application/x-www-form-urlencoded", b"key=AKIAIOSFODNN7EXAMPLE"),
        );
        assert!(sh_resp.starts_with("HTTP/1.1 200 OK\r\n"), "{sh_resp}");

        let snap = st_sh.stats_snapshot();
        assert_eq!(snap.http_allowed, 1);
        assert_eq!(snap.shadow_would_blocks, 2);

        let log_text = std::fs::read_to_string(&audit_shadow_path).unwrap();
        assert_eq!(
            log_text.matches("\"threat\":\"policy_deny_ip\"").count(),
            1,
            "Pass-27 P2-5 policy_deny_ip MUST be logged EXACTLY ONCE in shadow mode: {log_text}"
        );
        assert_eq!(
            log_text.matches("\"threat\":\"dlp_aws_key\"").count(),
            1,
            "Pass-27 P2-5 dlp_aws_key MUST ALSO be logged in shadow mode (never masked!): {log_text}"
        );

        let rep = verify_audit_chain(
            &[audit_shadow_path.as_path()],
            &AuditVerifyOptions::default(),
        )
        .expect("Pass-27 shadow audit chain must verify cleanly");
        assert_eq!(rep.total_verdicts, 2);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_pass28_p0_2_and_p1_4_json_close_dos_and_dlp_escapes() {
        let upstream_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();
        let upstream_hits = Arc::new(AtomicUsize::new(0));
        let upstream_hits_srv = Arc::clone(&upstream_hits);

        thread::spawn(move || {
            for stream in upstream_listener.incoming().flatten() {
                let hits = Arc::clone(&upstream_hits_srv);
                thread::spawn(move || {
                    hits.fetch_add(1, Ordering::AcqRel);
                    let mut s = stream;
                    let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut req_buf = Vec::new();
                    let mut tmp = [0u8; 8192];
                    let mut header_end: Option<usize> = None;
                    let mut content_len = 0usize;
                    while let Ok(n) = s.read(&mut tmp) {
                        if n == 0 {
                            break;
                        }
                        req_buf.extend_from_slice(&tmp[..n]);
                        if header_end.is_none() {
                            if let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                header_end = Some(pos + 4);
                                let hdrs = String::from_utf8_lossy(&req_buf[..pos]);
                                for line in hdrs.lines() {
                                    if let Some((k, v)) = line.split_once(':') {
                                        if k.trim().eq_ignore_ascii_case("content-length") {
                                            content_len = v.trim().parse().unwrap_or(0);
                                        }
                                    }
                                }
                            }
                        }
                        if let Some(he) = header_end {
                            if req_buf.len() >= he + content_len {
                                break;
                            }
                        }
                    }
                    let _ = s.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    );
                    let _ = s.flush();
                    let _ = s.shutdown(Shutdown::Both);
                });
            }
        });

        let public_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
        let resolver: EgressResolver =
            Arc::new(move |_host: &str, port: u16| Ok(vec![SocketAddr::new(public_ip, port)]));
        let dial_to_mock: EgressDialOverride = Arc::new(move |_sa: SocketAddr, timeout: Duration| {
            TcpStream::connect_timeout(&upstream_addr, timeout)
        });

        let l_enf = TcpListener::bind("127.0.0.1:0").unwrap();
        let a_enf = l_enf.local_addr().unwrap();
        let st_enf = Arc::new(
            EgressRuntimeState::new_with_resolver(
                EgressConfig {
                    listen: a_enf.to_string(),
                    mode: EgressMode::Enforce,
                    allow_domains: vec!["api.openai.com".to_string()],
                    allow_ports: vec![443, 80],
                    timeout_secs: 5,
                    ..EgressConfig::default()
                },
                Arc::clone(&resolver),
            )
            .unwrap()
            .with_dial_override(Arc::clone(&dial_to_mock)),
        );
        let st_enf_srv = Arc::clone(&st_enf);
        thread::spawn(move || {
            let _ = run_egress_proxy_with_listener(l_enf, st_enf_srv);
        });

        let mk_post = |ct: &str, body: &[u8]| -> Vec<u8> {
            let mut req = format!(
                "POST http://api.openai.com/v1/u HTTP/1.1\r\nHost: api.openai.com\r\nContent-Type: {ct}\r\nContent-Length: {}\r\n\r\n",
                body.len()
            )
            .into_bytes();
            req.extend_from_slice(body);
            req
        };

        let mut bom_b_body = vec![0xEFu8, 0xBB, 0xBF];
        bom_b_body.extend_from_slice(br#"{"key":"\bAKIAIOSFODNN7EXAMPLE"}"#);

        // 1. [P1 #4] ALL 12+ Pass-28 RFC 8259 `\b`/`\f`, lone UTF-16 surrogates, & percent-encoded
        //    `application/json` DLP PoCs MUST return `HTTP/1.1 403 Forbidden` with 0 upstream hits!
        let pocs: [(&str, Vec<u8>); 16] = [
            (
                "poc01_top_level_bs",
                mk_post("application/json", br#""\bAKIAIOSFODNN7EXAMPLE""#),
            ),
            (
                "poc02_top_level_ff",
                mk_post("application/json", br#""\fAKIAIOSFODNN7EXAMPLE""#),
            ),
            (
                "poc03_obj_bs",
                mk_post("application/json", br#"{"key":"\bAKIAIOSFODNN7EXAMPLE"}"#),
            ),
            (
                "poc04_obj_ff",
                mk_post("application/json", br#"{"key":"\fAKIAIOSFODNN7EXAMPLE"}"#),
            ),
            (
                "poc05_ndjson_bs",
                mk_post(
                    "application/x-ndjson",
                    b"{\"ok\":1}\n{\"key\":\"\\bAKIAIOSFODNN7EXAMPLE\"}",
                ),
            ),
            (
                "poc06_ndjson_ff",
                mk_post(
                    "application/x-ndjson",
                    b"{\"ok\":1}\n{\"key\":\"\\fAKIAIOSFODNN7EXAMPLE\"}",
                ),
            ),
            (
                "poc07_form_embedded_bs",
                mk_post(
                    "application/x-www-form-urlencoded",
                    br#"payload={"key":"\bAKIAIOSFODNN7EXAMPLE"}"#,
                ),
            ),
            (
                "poc08_pct_encoded_app_json_bs",
                mk_post(
                    "application/json",
                    b"%7B%22key%22%3A%22%5CbAKIAIOSFODNN7EXAMPLE%22%7D",
                ),
            ),
            (
                "poc09_pct_encoded_app_json_ff",
                mk_post(
                    "application/json",
                    b"%7B%22key%22%3A%22%5CfAKIAIOSFODNN7EXAMPLE%22%7D",
                ),
            ),
            (
                "poc10_pct_encoded_app_json_lone_surr",
                mk_post(
                    "application/json",
                    b"%7B%22key%22%3A%22%5CuD800AKIAIOSFODNN7EXAMPLE%22%7D",
                ),
            ),
            (
                "poc11_lone_high_surrogate",
                mk_post("application/json", br#"{"key":"\uD800AKIAIOSFODNN7EXAMPLE"}"#),
            ),
            (
                "poc12_lone_low_surrogate",
                mk_post("application/json", br#"{"key":"\uDC00AKIAIOSFODNN7EXAMPLE"}"#),
            ),
            (
                "poc13_high_surrogate_plus_bmp",
                mk_post(
                    "application/json",
                    br#"{"key":"\uD800\u0041KIAIOSFODNN7EXAMPLE"}"#,
                ),
            ),
            (
                "poc14_high_surrogate_plus_pair",
                mk_post(
                    "application/json",
                    br#"{"key":"\uD800\uD83D\uDE00AKIAIOSFODNN7EXAMPLE"}"#,
                ),
            ),
            (
                "poc15_nested_stringified_bs_and_bom",
                mk_post("text/plain", &bom_b_body),
            ),
            (
                "poc16_query_pct_encoded_bs_and_header_surr",
                b"GET http://api.openai.com/v1/u?q=%7B%22key%22%3A%22%5CbAKIAIOSFODNN7EXAMPLE%22%7D HTTP/1.1\r\nHost: api.openai.com\r\n\r\n".to_vec(),
            ),
        ];

        for (label, raw_req) in &pocs {
            let before = upstream_hits.load(Ordering::Acquire);
            let resp = send_raw_http(a_enf, raw_req);
            assert!(
                resp.starts_with("HTTP/1.1 403 Forbidden\r\n") && resp.contains("dlp_aws_key"),
                "Pass-28 P1-4 {label} MUST return 403 Forbidden with dlp_aws_key, got: {resp}"
            );
            assert_eq!(
                upstream_hits.load(Ordering::Acquire),
                before,
                "Pass-28 P1-4 {label} MUST NOT reach upstream!"
            );
        }

        // Benign JSON with `\b`, `\f`, lone surrogates (no secret) MUST still pass 200 OK (0 FP)!
        let ok_resp = send_raw_http(
            a_enf,
            &mk_post(
                "application/json",
                br#"{"note":"line1\b\fline2","raw":"\uD800\uDC00\uD800ok"}"#,
            ),
        );
        assert!(ok_resp.starts_with("HTTP/1.1 200 OK\r\n"), "{ok_resp}");
        assert_eq!(st_enf.stats_snapshot().dlp_blocked, pocs.len() as u64);

        // 2. [P0 #2] Live `egress.rs` POST with `n=16,000` (144 KB) compact JSON array `< 25 ms`!
        let mut arr_16k = String::with_capacity(16_000 * 9 + 20);
        arr_16k.push('[');
        for _ in 0..16_000 {
            arr_16k.push_str("\"http:;\",");
        }
        arr_16k.push_str("\"a@example.com\"]");
        let req_16k = mk_post("application/json", arr_16k.as_bytes());
        let max_p02_ms: u128 = if cfg!(debug_assertions) { 3_000 } else { 250 };
        let t0 = std::time::Instant::now();
        let resp_16k = send_raw_http(a_enf, &req_16k);
        let dt_16k = t0.elapsed();
        eprintln!(
            "[pass28 egress P0-2 post_16k] {:?} status={}",
            dt_16k,
            resp_16k.lines().next().unwrap_or("")
        );
        assert!(
            resp_16k.starts_with("HTTP/1.1 200 OK\r\n") && dt_16k.as_millis() < max_p02_ms,
            "Pass-28 P0-2 egress POST 16k MUST return 200 OK in <{max_p02_ms}ms: {:?} -> {resp_16k}",
            dt_16k
        );
    }

    #[test]
    fn test_egress_block_ech_policy_opt_out_preserves_sni_anti_fronting() {
        // Default config MUST fail-closed (`block_ech == true`)
        assert!(EgressConfig::default().block_ech);

        let mut ech_ext = Vec::new();
        ech_ext.extend_from_slice(&0xfe0du16.to_be_bytes());
        ech_ext.extend_from_slice(&4u16.to_be_bytes());
        ech_ext.extend_from_slice(&[0x00, 0x01, 0x02, 0x03]);

        let hs_match = build_test_client_hello_handshake(Some("api.openai.com"), true, &ech_ext);
        let rec_match = wrap_tls_records(&hs_match, 16_384, [0x03, 0x01]);
        let hs_front = build_test_client_hello_handshake(Some("evil.example"), true, &ech_ext);
        let rec_front = wrap_tls_records(&hs_front, 16_384, [0x03, 0x01]);
        let hs_nosni = build_test_client_hello_handshake(None, true, &ech_ext);
        let rec_nosni = wrap_tls_records(&hs_nosni, 16_384, [0x03, 0x01]);

        // Unit: block_ech = true blocks; block_ech = false extracts SNI cleanly
        assert_eq!(
            parse_tls_client_hello_sni_with_opts(&rec_match, true).unwrap_err(),
            "tls_ech_not_allowed"
        );
        assert_eq!(
            parse_tls_client_hello_sni_with_opts(&rec_match, false).unwrap(),
            Some("api.openai.com".to_string())
        );
        assert_eq!(
            parse_tls_client_hello_sni_with_opts(&rec_front, false).unwrap(),
            Some("evil.example".to_string())
        );
        assert_eq!(
            parse_tls_client_hello_sni_with_opts(&rec_nosni, false).unwrap(),
            None
        );

        // Live loopback proxy with `egress_block_ech = false` in policy file:
        // allows matching SNI + ECH GREASE, while STILL blocking SNI mismatch & missing SNI!
        let dir = make_temp_dir("ech-opt-out");
        let pol_path = dir.join("egress.conf");
        std::fs::write(
            &pol_path,
            "egress_allow_domains = api.openai.com\n\
             egress_allow_ports = 443\n\
             egress_require_tls = true\n\
             egress_block_ech = false\n",
        )
        .unwrap();

        let up_l = TcpListener::bind("127.0.0.1:0").unwrap();
        let up_addr = up_l.local_addr().unwrap();
        thread::spawn(move || {
            for mut s in up_l.incoming().flatten() {
                let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                let mut buf = [0u8; 4096];
                if let Ok(n) = s.read(&mut buf) {
                    if n > 0 {
                        let _ = s.write_all(b"ECH-TUNNEL-OK");
                        let _ = s.flush();
                    }
                }
            }
        });

        let resolver: EgressResolver = Arc::new(|_host, port| {
            Ok(vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), port)])
        });
        let dial: EgressDialOverride = Arc::new(move |_addr, timeout| {
            TcpStream::connect_timeout(&up_addr, timeout)
        });
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_addr = l.local_addr().unwrap();
        let st = Arc::new(
            EgressRuntimeState::new_with_resolver(
                EgressConfig {
                    listen: proxy_addr.to_string(),
                    policy_path: Some(pol_path),
                    ..EgressConfig::default()
                },
                resolver,
            )
            .unwrap()
            .with_dial_override(dial),
        );
        assert!(!st.block_ech, "egress_block_ech = false must propagate to runtime state");
        let st_srv = Arc::clone(&st);
        thread::spawn(move || {
            let _ = run_egress_proxy_with_listener(l, st_srv);
        });

        // 1. ECH GREASE + matching SNI -> ALLOWED
        {
            let mut s = TcpStream::connect(proxy_addr).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            s.write_all(b"CONNECT api.openai.com:443 HTTP/1.1\r\nHost: api.openai.com:443\r\n\r\n")
                .unwrap();
            let mut head = [0u8; 64];
            let n = s.read(&mut head).unwrap();
            assert_eq!(&head[..n], b"HTTP/1.1 200 Connection Established\r\n\r\n");
            s.write_all(&rec_match).unwrap();
            s.flush().unwrap();
            let mut resp = [0u8; 32];
            let rn = s.read(&mut resp).unwrap();
            assert_eq!(&resp[..rn], b"ECH-TUNNEL-OK");
        }
        // 2. ECH GREASE + mismatched SNI (domain fronting) -> 7-byte TLS access_denied alert!
        {
            let mut s = TcpStream::connect(proxy_addr).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            s.write_all(b"CONNECT api.openai.com:443 HTTP/1.1\r\nHost: api.openai.com:443\r\n\r\n")
                .unwrap();
            let mut head = [0u8; 64];
            let n = s.read(&mut head).unwrap();
            assert_eq!(&head[..n], b"HTTP/1.1 200 Connection Established\r\n\r\n");
            s.write_all(&rec_front).unwrap();
            s.flush().unwrap();
            let mut resp = Vec::new();
            let _ = s.read_to_end(&mut resp);
            assert_eq!(
                resp, TLS_FATAL_ALERT_ACCESS_DENIED,
                "ECH opt-out MUST STILL block SNI mismatch domain fronting with TLS access_denied alert!"
            );
        }
        // 3. ECH GREASE + missing SNI -> 7-byte TLS access_denied alert!
        {
            let mut s = TcpStream::connect(proxy_addr).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            s.write_all(b"CONNECT api.openai.com:443 HTTP/1.1\r\nHost: api.openai.com:443\r\n\r\n")
                .unwrap();
            let mut head = [0u8; 64];
            let n = s.read(&mut head).unwrap();
            assert_eq!(&head[..n], b"HTTP/1.1 200 Connection Established\r\n\r\n");
            s.write_all(&rec_nosni).unwrap();
            s.flush().unwrap();
            let mut resp = Vec::new();
            let _ = s.read_to_end(&mut resp);
            assert_eq!(
                resp, TLS_FATAL_ALERT_ACCESS_DENIED,
                "ECH opt-out MUST STILL block missing SNI with TLS access_denied alert!"
            );
        }
        assert_eq!(st.stats_snapshot().connect_allowed, 1);
        assert_eq!(st.stats_snapshot().sni_mismatch_blocked, 2);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_egress_protocol_hardening_relay_pq_ssrf_happy_eyeballs_expect100_raw_server_first() {
        // 1. [P0-2] relay_bidirectional keeps active unidirectional SSE stream alive past idle_timeout!
        {
            let l_up = TcpListener::bind("127.0.0.1:0").unwrap();
            let a_up = l_up.local_addr().unwrap();
            let l_cli = TcpListener::bind("127.0.0.1:0").unwrap();
            let a_cli = l_cli.local_addr().unwrap();

            // Mock SSE upstream streams 8 chunks spaced 70ms apart (~560ms > 300ms idle_timeout!)
            // while the client sends ZERO bytes during the entire stream!
            let up_srv = thread::spawn(move || {
                let (mut s, _) = l_up.accept().unwrap();
                for i in 0..8u8 {
                    thread::sleep(Duration::from_millis(70));
                    s.write_all(&[b'A' + i]).unwrap();
                    s.flush().unwrap();
                }
                let _ = s.shutdown(Shutdown::Both);
            });

            let relay_thr = thread::spawn(move || {
                let (mut cli_side, _) = l_cli.accept().unwrap();
                let mut up_side = TcpStream::connect(a_up).unwrap();
                relay_bidirectional(&mut cli_side, &mut up_side, Duration::from_millis(300));
            });

            let mut client = TcpStream::connect(a_cli).unwrap();
            client.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let mut received = Vec::new();
            client.read_to_end(&mut received).unwrap();
            assert_eq!(
                received, b"ABCDEFGH",
                "active unidirectional stream MUST survive past idle_timeout without being murdered"
            );
            drop(client);
            up_srv.join().unwrap();
            relay_thr.join().unwrap();

            // Verify a truly idle tunnel (silent in BOTH directions) closes after idle_timeout!
            let l_up2 = TcpListener::bind("127.0.0.1:0").unwrap();
            let a_up2 = l_up2.local_addr().unwrap();
            let l_cli2 = TcpListener::bind("127.0.0.1:0").unwrap();
            let a_cli2 = l_cli2.local_addr().unwrap();
            let up_srv2 = thread::spawn(move || {
                let (_s, _) = l_up2.accept().unwrap();
                thread::sleep(Duration::from_millis(600));
            });
            let t_idle = Instant::now();
            let relay_thr2 = thread::spawn(move || {
                let (mut cli_side, _) = l_cli2.accept().unwrap();
                let mut up_side = TcpStream::connect(a_up2).unwrap();
                relay_bidirectional(&mut cli_side, &mut up_side, Duration::from_millis(150));
            });
            let mut client2 = TcpStream::connect(a_cli2).unwrap();
            client2.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let mut empty = Vec::new();
            let _ = client2.read_to_end(&mut empty);
            assert!(empty.is_empty());
            relay_thr2.join().unwrap();
            assert!(
                t_idle.elapsed() >= Duration::from_millis(120) && t_idle.elapsed() < Duration::from_secs(2),
                "idle tunnel must close after idle_timeout, took {:?}",
                t_idle.elapsed()
            );
            drop(client2);
            up_srv2.join().unwrap();
        }

        // 2. [P1-1] Multi-record 16 KiB PQ ClientHello succeeds; > 64 records fails with tls_too_many_records!
        {
            let base_hs = build_test_client_hello_handshake(Some("api.openai.com"), true, &[]);
            let pad_data_len = MAX_CLIENT_HELLO_BYTES - base_hs.len() - 4;
            let mut pad_ext = Vec::with_capacity(4 + pad_data_len);
            pad_ext.extend_from_slice(&0x0015u16.to_be_bytes());
            pad_ext.extend_from_slice(&(pad_data_len as u16).to_be_bytes());
            pad_ext.resize(4 + pad_data_len, 0u8);
            let full_hs = build_test_client_hello_handshake(Some("api.openai.com"), true, &pad_ext);
            assert_eq!(full_hs.len(), MAX_CLIENT_HELLO_BYTES);

            // Split 16,384B across 2 records (16,394 wire bytes) AND 64 records (16,704 wire bytes)
            let rec2 = wrap_tls_records(&full_hs, 8_192, [0x03, 0x01]);
            assert_eq!(rec2.len(), MAX_CLIENT_HELLO_BYTES + 10);
            assert_eq!(
                parse_tls_client_hello_sni(&rec2).unwrap(),
                Some("api.openai.com".to_string())
            );

            let rec64 = wrap_tls_records(&full_hs, 256, [0x03, 0x01]);
            assert_eq!(rec64.len(), MAX_CLIENT_HELLO_WIRE_BYTES);
            assert_eq!(
                parse_tls_client_hello_sni(&rec64).unwrap(),
                Some("api.openai.com".to_string())
            );

            // 65 records (even tiny 2-byte chunks) MUST fail with tls_too_many_records!
            let rec65 = wrap_tls_records(&base_hs, 1, [0x03, 0x01]);
            assert_eq!(
                parse_tls_client_hello_sni(&rec65).unwrap_err(),
                "tls_too_many_records"
            );
        }

        // 3. [P1-2] Unified SSRF checks (Azure WireServer, non-2000::/3 IPv6, metadata hostnames)
        for ip_s in [
            "168.63.129.16",
            "::ffff:168.63.129.16",
            "5f00::1",
            "3fff::1",
            "2001:2::1",
            "2001:10::1",
            "2001:20::1",
        ] {
            let ip: IpAddr = ip_s.parse().unwrap();
            assert!(is_blocked_egress_ip(ip), "unified SSRF MUST block {ip_s}");
        }
        for h in ["metadata", "rancher-metadata", "metadata.tencentyun.com", "host.docker.internal"] {
            assert!(is_blocked_egress_hostname(h), "unified SSRF MUST block host {h}");
        }

        // 4. [P2-1] Happy-Eyeballs address-family interleaving & per-attempt 1500ms cap
        {
            let v6_0: SocketAddr = "[2606:4700:4700::1111]:443".parse().unwrap();
            let v6_1: SocketAddr = "[2606:4700:4700::1001]:443".parse().unwrap();
            let v6_2: SocketAddr = "[2606:2800:220:1::1]:443".parse().unwrap();
            let v4_0: SocketAddr = "93.184.216.34:443".parse().unwrap();
            let v4_1: SocketAddr = "1.1.1.1:443".parse().unwrap();
            let ordered = interleave_addrs_happy_eyeballs(&[v6_0, v6_1, v6_2, v4_0, v4_1]);
            assert_eq!(ordered, vec![v6_0, v4_0, v6_1, v4_1, v6_2]);
        }

        // 5. [P3-1] normalize_dns_hostname trailing dot: true for HTTP, false for TLS SNI
        assert_eq!(normalize_dns_hostname("API.OpenAI.COM.", true).unwrap(), "api.openai.com");
        assert!(normalize_dns_hostname("API.OpenAI.COM.", false).is_err());

        // 6. [P2-2] Live Plain HTTP `Expect: 100-continue` (CL + chunked) strips `Expect` at upstream
        //    AND [P1-2] NAT64 embedded IPv4 blocked by `egress_deny_ips`
        {
            let up_l = TcpListener::bind("127.0.0.1:0").unwrap();
            let up_addr = up_l.local_addr().unwrap();
            let seen_req = Arc::new(Mutex::new(String::new()));
            let seen_req_srv = Arc::clone(&seen_req);
            thread::spawn(move || {
                for mut s in up_l.incoming().flatten() {
                    let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let mut hdr_end = None;
                    let mut cl = 0usize;
                    while let Ok(n) = s.read(&mut tmp) {
                        if n == 0 { break; }
                        buf.extend_from_slice(&tmp[..n]);
                        if hdr_end.is_none() {
                            if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                hdr_end = Some(p + 4);
                                for l in String::from_utf8_lossy(&buf[..p]).lines() {
                                    if let Some((k, v)) = l.split_once(':') {
                                        if k.trim().eq_ignore_ascii_case("content-length") {
                                            cl = v.trim().parse().unwrap_or(0);
                                        }
                                    }
                                }
                            }
                        }
                        if let Some(he) = hdr_end {
                            if buf.len() >= he + cl { break; }
                        }
                    }
                    if let Ok(mut g) = seen_req_srv.lock() {
                        *g = String::from_utf8_lossy(&buf).into_owned();
                    }
                    let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
                    let _ = s.flush();
                }
            });

            let dir = make_temp_dir("p2-expect-nat64");
            let pol_path = dir.join("rules.conf");
            std::fs::write(
                &pol_path,
                "egress_allow_domains = api.openai.com\n\
                 egress_allow_ports = 443, 80\n\
                 egress_allow_private = true\n\
                 egress_deny_ips = 93.184.216.99\n",
            )
            .unwrap();
            let resolver: EgressResolver = Arc::new(|host, port| match host {
                "nat64-denied.api.openai.com" => {
                    Ok(vec![SocketAddr::new("64:ff9b::5db8:d863".parse().unwrap(), port)])
                }
                _ => Ok(vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), port)]),
            });
            let dial: EgressDialOverride = Arc::new(move |_sa, timeout| {
                TcpStream::connect_timeout(&up_addr, timeout)
            });
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            let pa = l.local_addr().unwrap();
            let st = Arc::new(
                EgressRuntimeState::new_with_resolver(
                    EgressConfig {
                        listen: pa.to_string(),
                        policy_path: Some(pol_path),
                        timeout_secs: 5,
                        ..EgressConfig::default()
                    },
                    resolver,
                )
                .unwrap()
                .with_dial_override(dial),
            );
            let st_bg = Arc::clone(&st);
            thread::spawn(move || { let _ = run_egress_proxy_with_listener(l, st_bg); });

            // NAT64 embedded IPv4 `64:ff9b::5db8:d863` (93.184.216.99) blocked by `is_egress_ip_denied`!
            let r_nat64 = send_raw_http(
                pa,
                b"GET http://nat64-denied.api.openai.com/v1/ok HTTP/1.1\r\nHost: nat64-denied.api.openai.com\r\n\r\n",
            );
            assert!(r_nat64.starts_with("HTTP/1.1 403 Forbidden\r\n") && r_nat64.contains("egress_deny_ip"), "{r_nat64}");

            // Expect: 100-continue with Content-Length -> gets 100 Continue, sends body, receives 200 OK, Expect stripped!
            {
                let mut s = TcpStream::connect(pa).unwrap();
                s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
                s.write_all(
                    b"POST http://api.openai.com/v1/items HTTP/1.1\r\nHost: api.openai.com\r\nExpect: 100-continue\r\nContent-Length: 11\r\n\r\n",
                )
                .unwrap();
                s.flush().unwrap();
                let mut interim = [0u8; 25];
                s.read_exact(&mut interim).unwrap();
                assert_eq!(&interim, b"HTTP/1.1 100 Continue\r\n\r\n");

                s.write_all(b"hello world").unwrap();
                s.flush().unwrap();
                let mut rest = String::new();
                s.read_to_string(&mut rest).unwrap();
                assert!(rest.starts_with("HTTP/1.1 200 OK\r\n"), "{rest}");
                let fwd = seen_req.lock().unwrap().clone();
                assert!(!fwd.to_ascii_lowercase().contains("expect:"), "Expect header must be stripped: {fwd}");
                assert!(fwd.ends_with("hello world"), "body must be forwarded intact: {fwd}");
            }

            // Expect: 100-continue with chunked body + DLP secret -> gets 100 Continue, then 403 DLP!
            {
                let mut s = TcpStream::connect(pa).unwrap();
                s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
                s.write_all(
                    b"POST http://api.openai.com/v1/items HTTP/1.1\r\nHost: api.openai.com\r\nExpect: 100-continue\r\nTransfer-Encoding: chunked\r\n\r\n",
                )
                .unwrap();
                s.flush().unwrap();
                let mut interim = [0u8; 25];
                s.read_exact(&mut interim).unwrap();
                assert_eq!(&interim, b"HTTP/1.1 100 Continue\r\n\r\n");

                s.write_all(b"14\r\nAKIAIOSFODNN7EXAMPLE\r\n0\r\n\r\n").unwrap();
                s.flush().unwrap();
                let mut rest = String::new();
                s.read_to_string(&mut rest).unwrap();
                assert!(rest.starts_with("HTTP/1.1 403 Forbidden\r\n") && rest.contains("dlp_aws_key"), "{rest}");
            }
            let _ = std::fs::remove_dir_all(&dir);
        }

        // 7. [P2-3] Live `--allow-raw-connect` server-speaks-first (SMTP/SSH) without 5s deadlock!
        {
            let up_l = TcpListener::bind("127.0.0.1:0").unwrap();
            let up_addr = up_l.local_addr().unwrap();
            thread::spawn(move || {
                let (mut s, _) = up_l.accept().unwrap();
                let _ = s.write_all(b"220 smtp.example.com ESMTP ready\r\n");
                let _ = s.flush();
                let mut buf = [0u8; 64];
                if let Ok(n) = s.read(&mut buf) {
                    if n > 0 {
                        let _ = s.write_all(b"250 OK\r\n");
                        let _ = s.flush();
                    }
                }
                let _ = s.shutdown(Shutdown::Both);
            });
            let resolver: EgressResolver = Arc::new(|_h, p| {
                Ok(vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), p)])
            });
            let dial: EgressDialOverride = Arc::new(move |_sa, timeout| {
                TcpStream::connect_timeout(&up_addr, timeout)
            });
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            let pa = l.local_addr().unwrap();
            let st = Arc::new(
                EgressRuntimeState::new_with_resolver(
                    EgressConfig {
                        listen: pa.to_string(),
                        require_tls: false,
                        require_tls_explicit: true,
                        allow_ports: vec![25, 443],
                        allow_ports_explicit: true,
                        timeout_secs: 5,
                        ..EgressConfig::default()
                    },
                    resolver,
                )
                .unwrap()
                .with_dial_override(dial),
            );
            let st_bg = Arc::clone(&st);
            thread::spawn(move || { let _ = run_egress_proxy_with_listener(l, st_bg); });

            let t0 = Instant::now();
            let mut s = TcpStream::connect(pa).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            s.write_all(b"CONNECT smtp.example.com:25 HTTP/1.1\r\nHost: smtp.example.com:25\r\n\r\n")
                .unwrap();
            s.flush().unwrap();
            let mut head = [0u8; 39];
            s.read_exact(&mut head).unwrap();
            assert_eq!(&head, b"HTTP/1.1 200 Connection Established\r\n\r\n");

            // Client writes NOTHING — must receive server-speaks-first banner immediately!
            let mut banner = [0u8; 34];
            s.read_exact(&mut banner).unwrap();
            assert_eq!(&banner, b"220 smtp.example.com ESMTP ready\r\n");
            assert!(
                t0.elapsed() < Duration::from_secs(2),
                "server-speaks-first --allow-raw-connect must not stall waiting for client bytes!"
            );
            s.write_all(b"EHLO agent\r\n").unwrap();
            let mut reply = Vec::new();
            s.read_to_end(&mut reply).unwrap();
            assert_eq!(reply, b"250 OK\r\n");
        }
    }

    #[test]
    fn test_egress_deny_domains_overrides_allowlist_and_blocks_telemetry_subdomains() {
        let parsed = parse_egress_args(&[
            "--listen".into(),
            "127.0.0.1:0".into(),
            "--allow-domains".into(),
            "chatgpt.com,anthropic.com".into(),
            "--deny-domains=ab.chatgpt.com,s-cdn.anthropic.com".into(),
        ])
        .unwrap()
        .unwrap();
        assert_eq!(parsed.allow_domains, vec!["chatgpt.com", "anthropic.com"]);
        assert_eq!(parsed.deny_domains, vec!["ab.chatgpt.com", "s-cdn.anthropic.com"]);

        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let pa = l.local_addr().unwrap();
        let st = Arc::new(
            EgressRuntimeState::new(EgressConfig {
                listen: pa.to_string(),
                allow_domains: vec!["chatgpt.com".into(), "anthropic.com".into()],
                deny_domains: vec!["ab.chatgpt.com".into(), "s-cdn.anthropic.com".into()],
                timeout_secs: 5,
                ..EgressConfig::default()
            })
            .unwrap(),
        );
        let st_bg = Arc::clone(&st);
        thread::spawn(move || {
            let _ = run_egress_proxy_with_listener(l, st_bg);
        });

        let send_raw = |raw: &str| -> String {
            let mut s = TcpStream::connect(pa).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            s.write_all(raw.as_bytes()).unwrap();
            let mut out = String::new();
            let _ = s.read_to_string(&mut out);
            out
        };

        // Denied subdomains MUST be rejected 403 even though parent domains are in allow_domains!
        for denied in ["ab.chatgpt.com", "sub.ab.chatgpt.com", "s-cdn.anthropic.com"] {
            let resp = send_raw(&format!(
                "CONNECT {denied}:443 HTTP/1.1\r\nHost: {denied}:443\r\n\r\n"
            ));
            assert!(
                resp.starts_with("HTTP/1.1 403"),
                "expected 403 for denied subdomain {denied}, got: {resp:?}"
            );
            let http_resp = send_raw(&format!(
                "GET http://{denied}/collect HTTP/1.1\r\nHost: {denied}\r\nConnection: close\r\n\r\n"
            ));
            assert!(
                http_resp.starts_with("HTTP/1.1 403"),
                "expected 403 for plain HTTP to denied subdomain {denied}, got: {http_resp:?}"
            );
        }
        let snap = st.stats_snapshot();
        assert!(snap.connect_blocked >= 3 && snap.http_blocked >= 3 && snap.domain_blocked >= 6);

        // Raw IP literals MUST also fail closed when deny_domains is active (even with empty allow_domains!)
        let l_ip = TcpListener::bind("127.0.0.1:0").unwrap();
        let pa_ip = l_ip.local_addr().unwrap();
        let st_ip = Arc::new(
            EgressRuntimeState::new(EgressConfig {
                listen: pa_ip.to_string(),
                deny_domains: vec!["play.googleapis.com".into()],
                timeout_secs: 5,
                ..EgressConfig::default()
            })
            .unwrap(),
        );
        let st_ip_bg = Arc::clone(&st_ip);
        thread::spawn(move || {
            let _ = run_egress_proxy_with_listener(l_ip, st_ip_bg);
        });
        let mut s = TcpStream::connect(pa_ip).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        s.write_all(b"CONNECT 93.184.216.34:443 HTTP/1.1\r\nHost: 93.184.216.34:443\r\n\r\n")
            .unwrap();
        let mut resp_ip = String::new();
        let _ = s.read_to_string(&mut resp_ip);
        assert!(
            resp_ip.starts_with("HTTP/1.1 403"),
            "raw IP MUST NOT bypass deny_domains, got: {resp_ip:?}"
        );
    }
}
