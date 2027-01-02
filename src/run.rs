//! One-Command "Safe YOLO Mode" Agent Wrapper (`nullplane run`).

#![forbid(unsafe_code)]

use crate::audit::{AuditLedger, AuditReopenVerify};
use crate::egress::{self, EgressConfig, EgressMode, EgressRuntimeState};
use crate::policy::GuardMode;
use crate::policy_file::{SovereignPolicy, is_valid_policy_domain_suffix};
use crate::pool::GuardPool;
use crate::transport::TlsTransportConfig;
use crate::{mysql, platform, postgres, redis};
use std::collections::BTreeMap;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::thread;

const VIBE_DOMAINS: &[&str] = &[
    "api.anthropic.com",
    "api.openai.com",
    "generativelanguage.googleapis.com",
    "api.x.ai",
    "claude.ai",
    "console.anthropic.com",
    "platform.claude.com",
    "downloads.claude.ai",
    "chatgpt.com",
    "auth.openai.com",
    "api.github.com",
    "github.com",
    "raw.githubusercontent.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "codeload.github.com",
    "media.githubusercontent.com",
    "registry.npmjs.org",
    "nodejs.org",
    "pypi.org",
    "files.pythonhosted.org",
    "crates.io",
    "static.crates.io",
    "index.crates.io",
    "api.supabase.com",
];
const STRICT_DOMAINS: &[&str] = &[
    "api.anthropic.com", "api.openai.com", "generativelanguage.googleapis.com", "api.x.ai",
];
/// Known AI-provider and developer telemetry hosts denied by default in `nullplane run`
/// (takes precedence over parent-domain allowlist entries like `chatgpt.com` or `github.com`,
/// or user `--allow-host googleapis.com` / `anthropic.com`, unless `--allow-telemetry` is set).
const DEFAULT_TELEMETRY_DENY_DOMAINS: &[&str] = &[
    // Anthropic third-party / hidden telemetry & error reporting
    "s-cdn.anthropic.com",
    "statsigapi.net",
    "api.statsig.com",
    "events.statsigapi.net",
    "sentry.io",
    "sift.com",
    "api.segment.io",
    "cdn.segment.com",
    // Google Clearcut / Firebase / client telemetry
    "play.googleapis.com",
    "firebaselogging-pa.googleapis.com",
    "clientmetrics-pa.googleapis.com",
    // OpenAI / ChatGPT analytics subdomains
    "ab.chatgpt.com",
    "oai-analytics.openai.com",
    // GitHub & common developer telemetry collectors
    "collector.github.com",
    "telemetry.individual.githubcopilot.com",
];
/// Standard client opt-out environment variables injected into spawned agents by default
/// (disabled when `--allow-telemetry` is passed).
const TELEMETRY_OPTOUT_ENV_VARS: &[(&str, &str)] = &[
    ("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "1"),
    ("DISABLE_TELEMETRY", "1"),
    ("DISABLE_ERROR_REPORTING", "1"),
    ("DISABLE_BUG_COMMAND", "1"),
    ("OTEL_SDK_DISABLED", "true"),
    ("GEMINI_TELEMETRY_ENABLED", "false"),
    ("DO_NOT_TRACK", "1"),
    ("TELEMETRY_DISABLED", "1"),
];
const SECRET_CLOAK_WALK_MAX_DEPTH: usize = 4;
const SECRET_CLOAK_WALK_MAX_ENTRIES: usize = 4096;
const SECRET_CLOAK_SKIP_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    "dist",
    "build",
    ".next",
    ".nuxt",
    ".venv",
    "venv",
    "vendor",
    "__pycache__",
    ".cache",
];
const HOME_SECRET_DIRS: &[&str] = &[
    ".ssh",
    ".aws",
    ".gnupg",
    ".kube",
    ".azure",
    ".config/gcloud",
];
const HOME_SECRET_FILES: &[&str] = &[
    ".netrc",
    ".npmrc",
    ".pypirc",
    ".docker/config.json",
    ".git-credentials",
    ".config/gh/hosts.yml",
];
/// Static agent MCP config paths mounted read-only inside `--sandbox` so a compromised bash tool
/// cannot unwrap or tamper with Nullplane MCP wrappers. (`~/.claude.json` is intentionally omitted
/// because Claude Code updates session state in it on startup.)
const RO_PROTECTED_CWD_FILES: &[&str] = &[
    ".mcp.json",
    ".vscode/mcp.json",
    ".cursor/mcp.json",
];
const RO_PROTECTED_HOME_FILES: &[&str] = &[
    ".codex/config.toml",
    ".openclaw/openclaw.json",
    ".config/openclaw/config.json",
    ".gemini/config/mcp_config.json",
    ".gemini/antigravity/mcp_config.json",
    ".config/Claude/claude_desktop_config.json",
    "Library/Application Support/Claude/claude_desktop_config.json",
];
const PINNED_NO_PROXY: &str = "localhost,127.0.0.1,::1,[::1]";
const DEFAULT_RUN_MAX_CONNS: usize = 256;
const DEFAULT_RUN_TIMEOUT_SECS: u64 = 300;
const MAX_RUN_TIMEOUT_SECS: u64 = 3600;
const DB_URL_ENV_VARS: &[&str] = &[
    "DATABASE_URL",
    "DIRECT_URL",
    "DATABASE_URL_UNPOOLED",
    "POSTGRES_PRISMA_URL",
    "POSTGRES_URL_NON_POOLING",
    "POSTGRES_URL",
    "POSTGRESQL_URL",
    "REDIS_URL",
    "MYSQL_URL",
];
const RAW_DB_HOST_ENV_VARS: &[&str] = &[
    "PGHOST",
    "PGHOSTADDR",
    "PGSERVICE",
    "PGSERVICEFILE",
    "REDIS_HOST",
    "REDIS_URI",
    "MYSQL_HOST",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunPreset { Vibe, Strict, Readonly }

impl RunPreset {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "vibe" => Ok(Self::Vibe),
            "strict" => Ok(Self::Strict),
            "readonly" => Ok(Self::Readonly),
            o => Err(format!("invalid --preset '{o}' (expected vibe|strict|readonly)")),
        }
    }
    pub const fn as_str(self) -> &'static str {
        match self { Self::Vibe => "vibe", Self::Strict => "strict", Self::Readonly => "readonly" }
    }
    pub fn base_allow_domains(self) -> &'static [&'static str] {
        match self { Self::Vibe => VIBE_DOMAINS, Self::Strict | Self::Readonly => STRICT_DOMAINS }
    }
    pub fn allow_ports(self) -> Vec<u16> {
        match self { Self::Vibe => vec![443, 80], Self::Strict | Self::Readonly => vec![443] }
    }
    pub const fn db_readonly(self) -> bool { matches!(self, Self::Readonly) }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunConfig {
    pub preset: RunPreset,
    pub mode: EgressMode,
    pub allow_hosts: Vec<String>,
    pub audit_log: Option<PathBuf>,
    pub audit_log_explicit: bool,
    pub no_egress: bool,
    pub no_db: bool,
    pub allow_unproxied_db: bool,
    pub allow_ech: bool,
    pub allow_telemetry: bool,
    pub sandbox: bool,
    pub hide_secrets: bool,
    pub hide_paths: Vec<PathBuf>,
    pub timeout_secs: u64,
    pub dry_run: bool,
    pub child_cmd: Vec<String>,
}

pub fn run_usage_line() -> &'static str {
    "  nullplane run          [--preset vibe|strict|readonly] [--mode enforce|shadow] [--allow-host <domain>] [--audit-log <path>] [--no-egress] [--no-db] [--allow-unproxied-db] [--allow-ech] [--allow-telemetry] [--sandbox] [--hide-secrets] [--hide-path <path>] [--timeout-secs <1..=3600>] [--dry-run] -- <cmd> [args...]"
}

fn print_run_help() {
    println!(
        "nullplane v{} - One-Command Safe YOLO Mode Agent Shield\nUsage:\n{}\n\nOptions:\n  --preset vibe|strict|readonly  Security preset (default: vibe)\n  --mode enforce|shadow          Enforcement mode (default: enforce)\n  --allow-host <domain>          Additional allowed egress domain (repeatable)\n  --audit-log <path>             Audit JSONL path (default: ~/.nullplane/audit.jsonl)\n  --no-egress                    Disable local HTTPS/HTTP egress proxy\n  --no-db                        Disable automatic DB URL interception\n  --allow-unproxied-db           Warn instead of failing closed on TLS/multi-host/raw DB env vars\n  --allow-ech                    Allow TLS 1.3 ECH extensions through egress proxy (default: blocked)\n  --allow-telemetry              Disable automatic telemetry opt-out env vars & telemetry host denylist\n  --sandbox                      Kernel-enforced network, PID & FS isolation (Linux bwrap --unshare-net --unshare-pid + Unix socket bridge / macOS Seatbelt deny network-outbound; implies --hide-secrets + RO ~/.nullplane & MCP configs)\n  --hide-secrets                 OS-cloak .env/.env.* (keeping .env.example readable) & ~/.ssh, ~/.aws, ~/.kube, ~/.netrc, ~/.npmrc (Linux bwrap / macOS Seatbelt)\n  --hide-path <path>             Additional file or directory to OS-cloak (repeatable; implies --hide-secrets)\n  --timeout-secs <1..=3600>      Egress tunnel idle timeout in seconds (default: 300)\n  --dry-run                      Print resolved shield plan without executing child\n  -h, --help                     Show this help message\n\nThreat Model:\n  Default mode sets local proxy env vars (HTTPS_PROXY/HTTP_PROXY/NODE_USE_ENV_PROXY/npm/cargo) for standard clients.\n  With --sandbox, the OS kernel blocks direct network bypasses (curl --noproxy '*', raw sockets, DNS exfil), pkill, config tampering, and .env reads.",
        env!("CARGO_PKG_VERSION"),
        run_usage_line()
    );
}

fn take_flag_val<'a>(args: &'a [String], i: &mut usize, flag: &str) -> Result<&'a str, String> {
    if let Some(rest) = args[*i].strip_prefix(flag).and_then(|s| s.strip_prefix('=')) {
        return Ok(rest);
    }
    *i += 1;
    args.get(*i).map(String::as_str).ok_or_else(|| format!("missing value after {flag}"))
}

pub fn parse_run_args(args: &[String]) -> Result<Option<RunConfig>, String> {
    let before = args.split(|a| a == "--").next().unwrap_or(args);
    if before.iter().any(|a| a == "-h" || a == "--help") {
        print_run_help();
        return Ok(None);
    }
    let (mut preset, mut preset_seen) = (RunPreset::Vibe, false);
    let (mut mode, mut mode_seen) = (EgressMode::Enforce, false);
    let mut allow_hosts: Vec<String> = Vec::new();
    let (mut audit_log, mut audit_log_explicit) = (None, false);
    let (mut no_egress, mut no_db, mut allow_unproxied_db, mut allow_ech, mut allow_telemetry, mut sandbox, mut hide_secrets, mut dry_run) =
        (false, false, false, false, false, false, false, false);
    let mut hide_paths: Vec<PathBuf> = Vec::new();
    let (mut timeout_secs, mut timeout_seen) = (DEFAULT_RUN_TIMEOUT_SECS, false);
    let mut child_cmd: Option<Vec<String>> = None;

    let mut i = 0usize;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--" {
            let cmd = args[i + 1..].to_vec();
            if cmd.is_empty() || cmd[0].is_empty() {
                return Err("missing command after '--'".into());
            }
            child_cmd = Some(cmd);
            break;
        } else if a == "--preset" || a.starts_with("--preset=") {
            if preset_seen { return Err("duplicate --preset flag".into()); }
            preset_seen = true;
            preset = RunPreset::parse(take_flag_val(args, &mut i, "--preset")?)?;
        } else if a == "--mode" || a.starts_with("--mode=") {
            if mode_seen { return Err("duplicate --mode flag".into()); }
            mode_seen = true;
            mode = EgressMode::parse(take_flag_val(args, &mut i, "--mode")?)?;
        } else if a == "--allow-host" || a.starts_with("--allow-host=") {
            let raw = take_flag_val(args, &mut i, "--allow-host")?;
            let norm = raw.trim().to_ascii_lowercase();
            if norm.is_empty() || !is_valid_policy_domain_suffix(&norm) {
                return Err(format!("invalid --allow-host '{raw}'"));
            }
            if !allow_hosts.iter().any(|x| x == &norm) { allow_hosts.push(norm); }
        } else if a == "--audit-log" || a.starts_with("--audit-log=") {
            if audit_log_explicit { return Err("duplicate --audit-log flag".into()); }
            let v = take_flag_val(args, &mut i, "--audit-log")?;
            if v.is_empty() || v.starts_with('-') { return Err(format!("invalid --audit-log '{v}'")); }
            audit_log = Some(PathBuf::from(v));
            audit_log_explicit = true;
        } else if a == "--timeout-secs" || a.starts_with("--timeout-secs=") {
            if timeout_seen { return Err("duplicate --timeout-secs flag".into()); }
            timeout_seen = true;
            let raw = take_flag_val(args, &mut i, "--timeout-secs")?;
            let n: u64 = raw
                .parse()
                .map_err(|_| format!("invalid --timeout-secs '{raw}' (expected integer in 1..={MAX_RUN_TIMEOUT_SECS})"))?;
            if !(1..=MAX_RUN_TIMEOUT_SECS).contains(&n) {
                return Err(format!("--timeout-secs must be in 1..={MAX_RUN_TIMEOUT_SECS} (got {n})"));
            }
            timeout_secs = n;
        } else if a == "--no-egress" { no_egress = true; }
        else if a == "--no-db" { no_db = true; }
        else if a == "--allow-unproxied-db" { allow_unproxied_db = true; }
        else if a == "--allow-ech" { allow_ech = true; }
        else if a == "--allow-telemetry" { allow_telemetry = true; }
        else if a == "--sandbox" { sandbox = true; hide_secrets = true; }
        else if a == "--hide-secrets" { hide_secrets = true; }
        else if a == "--hide-path" || a.starts_with("--hide-path=") {
            let v = take_flag_val(args, &mut i, "--hide-path")?;
            if v.trim().is_empty() || v.bytes().any(|b| matches!(b, b'\0' | b'\r' | b'\n')) {
                return Err(format!("invalid --hide-path '{v}'"));
            }
            hide_secrets = true;
            let p = PathBuf::from(v);
            if !hide_paths.iter().any(|x| x == &p) {
                hide_paths.push(p);
            }
        }
        else if a == "--dry-run" { dry_run = true; }
        else { return Err(format!("unknown run flag '{a}' (use '-- <cmd> [args...]')")); }
        i += 1;
    }

    let child_cmd = child_cmd.ok_or("nullplane run requires '-- <command> [args...]'")?;
    if !audit_log_explicit {
        audit_log = platform::home_dir().map(|h| h.join(".nullplane").join("audit.jsonl"));
    }
    Ok(Some(RunConfig {
        preset,
        mode,
        allow_hosts,
        audit_log,
        audit_log_explicit,
        no_egress,
        no_db,
        allow_unproxied_db,
        allow_ech,
        allow_telemetry,
        sandbox,
        hide_secrets,
        hide_paths,
        timeout_secs,
        dry_run,
        child_cmd,
    }))
}

pub fn resolve_allow_domains_with_policy(
    cfg: &RunConfig,
    policy: Option<&SovereignPolicy>,
) -> Vec<String> {
    let mut out: Vec<String> = cfg
        .preset
        .base_allow_domains()
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    if let Some(pol) = policy {
        for d in &pol.egress_allow_domains {
            if !out.iter().any(|existing| existing == d) {
                out.push(d.clone());
            }
        }
    }
    for h in &cfg.allow_hosts {
        if !out.iter().any(|d| d == h) {
            out.push(h.clone());
        }
    }
    out
}

fn resolve_allow_domains_with_policies(
    cfg: &RunConfig,
    policies: &[SovereignPolicy],
) -> Vec<String> {
    let mut out: Vec<String> = cfg
        .preset
        .base_allow_domains()
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    for pol in policies {
        for d in &pol.egress_allow_domains {
            if !out.iter().any(|existing| existing == d) {
                out.push(d.clone());
            }
        }
    }
    for h in &cfg.allow_hosts {
        if !out.iter().any(|d| d == h) {
            out.push(h.clone());
        }
    }
    out
}

fn default_saved_policy_paths() -> Vec<PathBuf> {
    let Some(home) = platform::home_dir() else {
        return Vec::new();
    };
    let dir = home.join(".nullplane");
    vec![dir.join("policy.conf"), dir.join("rules.conf")]
}

fn load_saved_policies_from_paths(paths: &[PathBuf]) -> Vec<SovereignPolicy> {
    let mut loaded = Vec::new();
    for path in paths {
        match std::fs::symlink_metadata(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                eprintln!(
                    "[nullplane run] WARNING: ignoring unreadable saved policy '{}': {e}",
                    path.display()
                );
                continue;
            }
            Ok(_) => {}
        }
        match SovereignPolicy::load_file(path) {
            Ok(pol) => loaded.push(pol),
            Err(e) => {
                eprintln!(
                    "[nullplane run] WARNING: ignoring invalid saved policy '{}': {e}",
                    path.display()
                );
            }
        }
    }
    loaded
}

fn resolve_allow_domains_from_paths(cfg: &RunConfig, paths: &[PathBuf]) -> Vec<String> {
    let policies = load_saved_policies_from_paths(paths);
    resolve_allow_domains_with_policies(cfg, &policies)
}

pub fn resolve_allow_domains(cfg: &RunConfig) -> Vec<String> {
    resolve_allow_domains_with_policy(cfg, None)
}

pub fn build_preset_db_policy(_preset: RunPreset) -> Result<SovereignPolicy, String> {
    SovereignPolicy::parse_str(
        "block_keyword = pg_shadow\nblock_keyword = pg_authid\nblock_keyword = drop table\n\
         block_keyword = drop database\nblock_keyword = drop schema\nblock_keyword = drop role\n\
         block_keyword = drop user\nblock_keyword = truncate\nblock_keyword = set role\n\
         block_keyword = set session authorization\nblock_keyword = into outfile\n\
         block_keyword = load_file\nblock_keyword = flushall\nblock_keyword = flushdb\n\
         block_keyword = config set\n"
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum DbProto { Postgres, Redis, Mysql }

impl DbProto {
    pub const fn as_str(self) -> &'static str {
        match self { Self::Postgres => "postgres", Self::Redis => "redis", Self::Mysql => "mysql" }
    }
    const fn default_port(self) -> u16 {
        match self { Self::Postgres => 5432, Self::Redis => 6379, Self::Mysql => 3306 }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedDbUrl {
    pub proto: DbProto,
    pub scheme: String,
    pub userinfo: Option<String>,
    pub host: String,
    pub port: u16,
    pub is_ipv6: bool,
    pub suffix: String,
}

fn percent_decode_query_token(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).trim().to_ascii_lowercase()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn split_suffix_parts(suffix: &str) -> (&str, Option<&str>, &str) {
    let (before_frag, frag) = match suffix.find('#') {
        Some(idx) => (&suffix[..idx], &suffix[idx..]),
        None => (suffix, ""),
    };
    match before_frag.find('?') {
        Some(qidx) => (&before_frag[..qidx], Some(&before_frag[qidx + 1..]), frag),
        None => (before_frag, None, frag),
    }
}

fn pg_query_has_host_override(suffix: &str) -> bool {
    let (_, Some(query), _) = split_suffix_parts(suffix) else {
        return false;
    };
    query.split('&').any(|pair| {
        if pair.is_empty() {
            return false;
        }
        let key_raw = pair.split_once('=').map(|(k, _)| k).unwrap_or(pair);
        let key = percent_decode_query_token(key_raw);
        matches!(key.as_str(), "host" | "hostaddr")
    })
}

fn pg_query_sslmode(suffix: &str) -> Option<String> {
    let (_, Some(query), _) = split_suffix_parts(suffix) else {
        return None;
    };
    let mut last: Option<String> = None;
    for pair in query.split('&') {
        let Some((k_raw, v_raw)) = pair.split_once('=') else {
            continue;
        };
        if percent_decode_query_token(k_raw) == "sslmode" {
            last = Some(percent_decode_query_token(v_raw));
        }
    }
    last
}

fn pg_query_requires_tls(suffix: &str) -> Option<String> {
    pg_query_sslmode(suffix)
        .filter(|mode| matches!(mode.as_str(), "require" | "verify-ca" | "verify-full"))
}

fn mysql_query_requires_tls(suffix: &str) -> Option<String> {
    let (_, Some(query), _) = split_suffix_parts(suffix) else {
        return None;
    };
    for pair in query.split('&') {
        let Some((k_raw, v_raw)) = pair.split_once('=') else {
            continue;
        };
        let key = percent_decode_query_token(k_raw);
        let val = percent_decode_query_token(v_raw);
        match key.as_str() {
            "ssl-mode" | "sslmode" => {
                if matches!(
                    val.as_str(),
                    "required"
                        | "require"
                        | "verify_ca"
                        | "verify-ca"
                        | "verify_identity"
                        | "verify-identity"
                        | "verify-full"
                ) {
                    return Some(format!("{key}={val}"));
                }
            }
            "tls" => {
                if matches!(
                    val.as_str(),
                    "true"
                        | "1"
                        | "required"
                        | "skip-verify"
                        | "verify_ca"
                        | "verify-ca"
                        | "verify_identity"
                        | "verify-identity"
                ) {
                    return Some(format!("tls={val}"));
                }
            }
            "ssl" => {
                if matches!(
                    val.as_str(),
                    "true"
                        | "1"
                        | "required"
                        | "verify_ca"
                        | "verify-ca"
                        | "verify_identity"
                        | "verify-identity"
                ) || val.starts_with('{')
                {
                    return Some(format!(
                        "ssl={}",
                        if val.starts_with('{') { "{...}" } else { val.as_str() }
                    ));
                }
            }
            _ => {}
        }
    }
    None
}

fn strip_libpq_host_query_params(suffix: &str) -> String {
    let (path, Some(query), frag) = split_suffix_parts(suffix) else {
        return suffix.to_string();
    };
    let kept: Vec<&str> = query
        .split('&')
        .filter(|pair| {
            if pair.is_empty() {
                return false;
            }
            let key_raw = pair.split_once('=').map(|(k, _)| k).unwrap_or(pair);
            let key = percent_decode_query_token(key_raw);
            !matches!(key.as_str(), "host" | "hostaddr")
        })
        .collect();
    if kept.is_empty() {
        format!("{path}{frag}")
    } else {
        format!("{path}?{}{frag}", kept.join("&"))
    }
}

impl ParsedDbUrl {
    pub fn parse(raw: &str) -> Option<Self> {
        let (scheme, rest) = raw.trim().split_once("://")?;
        let proto = match scheme.to_ascii_lowercase().as_str() {
            "postgres" | "postgresql" => DbProto::Postgres,
            "redis" => DbProto::Redis,
            "mysql" => DbProto::Mysql,
            _ => return None,
        };
        if rest.is_empty() || rest.bytes().any(|b| b <= 0x20 || b == 0x7F) { return None; }
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let (auth, suffix) = (&rest[..end], &rest[end..]);
        if proto == DbProto::Postgres
            && (pg_query_has_host_override(suffix) || pg_query_requires_tls(suffix).is_some())
        {
            return None;
        }
        if proto == DbProto::Mysql && mysql_query_requires_tls(suffix).is_some() {
            return None;
        }
        if auth.is_empty() { return None; }
        let (userinfo, hp) = match auth.rsplit_once('@') {
            Some((u, h)) => (Some(u.to_string()), h),
            None => (None, auth),
        };
        if hp.is_empty() || hp.contains(',') { return None; }
        let (host, port, is_ipv6) = if let Some(after) = hp.strip_prefix('[') {
            let close = after.find(']')?;
            let h = &after[..close];
            if h.is_empty() { return None; }
            let rem = &after[close + 1..];
            let p = if rem.is_empty() { proto.default_port() }
            else { let v: u16 = rem.strip_prefix(':')?.parse().ok()?; if v == 0 { return None; } v };
            (h.to_string(), p, true)
        } else if let Some((h, ps)) = hp.split_once(':') {
            if h.is_empty() || ps.contains(':') { return None; }
            let v: u16 = ps.parse().ok()?;
            if v == 0 { return None; }
            (h.to_string(), v, false)
        } else {
            (hp.to_string(), proto.default_port(), false)
        };
        Some(Self { proto, scheme: scheme.to_string(), userinfo, host, port, is_ipv6, suffix: suffix.to_string() })
    }

    pub fn upstream_addr(&self) -> String {
        if self.is_ipv6 { format!("[{}]:{}", self.host, self.port) } else { format!("{}:{}", self.host, self.port) }
    }

    pub fn rewrite_to_loopback(&self, local_port: u16) -> String {
        let safe_suffix = if self.proto == DbProto::Postgres {
            strip_libpq_host_query_params(&self.suffix)
        } else {
            self.suffix.clone()
        };
        match &self.userinfo {
            Some(u) => format!("{}://{}@127.0.0.1:{local_port}{safe_suffix}", self.scheme, u),
            None => format!("{}://127.0.0.1:{local_port}{safe_suffix}", self.scheme),
        }
    }

    pub fn redacted_target(&self) -> String {
        format!("{} -> {}", self.proto.as_str(), self.upstream_addr())
    }
}

#[derive(Clone, Debug)]
pub struct DiscoveredDbVar {
    pub env_var: String,
    pub parsed: ParsedDbUrl,
}

#[derive(Clone, Debug, Default)]
pub struct DbEnvScanResult {
    pub targets: Vec<DiscoveredDbVar>,
    pub warnings: Vec<String>,
    pub blocking_errors: Vec<String>,
}

fn record_unproxied_db_issue(res: &mut DbEnvScanResult, msg: String, fail_closed: bool) {
    if fail_closed {
        res.blocking_errors.push(msg.clone());
    }
    res.warnings.push(msg);
}

fn inspect_db_env_vars_from<I: IntoIterator<Item = (String, String)>>(
    vars: I,
    fail_closed_unproxied: bool,
) -> DbEnvScanResult {
    let map: BTreeMap<String, String> = vars.into_iter().collect();
    let mut res = DbEnvScanResult::default();
    let ambient_pg_tls_mode = map
        .get("PGSSLMODE")
        .map(|v| v.trim().to_ascii_lowercase())
        .filter(|m| matches!(m.as_str(), "require" | "verify-ca" | "verify-full"));

    for &k in DB_URL_ENV_VARS {
        let Some(v) = map.get(k) else { continue; };
        let trimmed = v.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some((scheme, rest)) = trimmed.split_once("://") {
            let low_scheme = scheme.to_ascii_lowercase();
            if matches!(low_scheme.as_str(), "rediss" | "mysqls") {
                let msg = format!(
                    "{k} uses TLS-only scheme '{low_scheme}://' which nullplane run cannot transparently proxy without TLS downgrade; leaving {k} unproxied (pass --no-db or --allow-unproxied-db, or bridge upstream TLS via an external terminator like Envoy/stunnel/WireGuard in front of nullplane)."
                );
                record_unproxied_db_issue(&mut res, msg, fail_closed_unproxied);
                continue;
            }
            if matches!(low_scheme.as_str(), "postgres" | "postgresql") {
                let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
                let (auth, suffix) = (&rest[..end], &rest[end..]);
                let hp = match auth.rsplit_once('@') {
                    Some((_, h)) => h,
                    None => auth,
                };
                if pg_query_has_host_override(suffix) {
                    let msg = format!(
                        "{k} contains libpq ?host=/?hostaddr= query parameter which can bypass 127.0.0.1 loopback proxy rewriting; remove host/hostaddr from {k} or pass --no-db."
                    );
                    res.warnings.push(msg.clone());
                    res.blocking_errors.push(msg);
                    continue;
                }
                if hp.contains(',') {
                    let msg = format!(
                        "{k} uses a multi-host libpq URL which nullplane run cannot transparently proxy; leaving {k} unproxied (use a single-host URL, run a standalone nullplane postgres proxy, or pass --no-db / --allow-unproxied-db)."
                    );
                    record_unproxied_db_issue(&mut res, msg, fail_closed_unproxied);
                    continue;
                }
                if let Some(sslmode) = pg_query_requires_tls(suffix) {
                    let msg = format!(
                        "{k} requires upstream TLS (sslmode={sslmode}) which nullplane run cannot transparently proxy without TLS downgrade; leaving {k} unproxied (pass --no-db or --allow-unproxied-db, or bridge upstream TLS via Envoy/stunnel/WireGuard in front of standalone nullplane postgres)."
                    );
                    record_unproxied_db_issue(&mut res, msg, fail_closed_unproxied);
                    continue;
                }
                if pg_query_sslmode(suffix).is_none() {
                    if let Some(ref amb) = ambient_pg_tls_mode {
                        let msg = format!(
                            "{k} inherits ambient PGSSLMODE={amb} requiring upstream TLS which nullplane run cannot transparently proxy without TLS downgrade; leaving {k} unproxied (pass --no-db or --allow-unproxied-db, or bridge upstream TLS via Envoy/stunnel/WireGuard in front of standalone nullplane postgres)."
                        );
                        record_unproxied_db_issue(&mut res, msg, fail_closed_unproxied);
                        continue;
                    }
                }
            }
            if low_scheme == "mysql" {
                let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
                let suffix = &rest[end..];
                if let Some(tls_opt) = mysql_query_requires_tls(suffix) {
                    let msg = format!(
                        "{k} requires upstream TLS ({tls_opt}) which nullplane run cannot transparently proxy without TLS downgrade; leaving {k} unproxied (pass --no-db or --allow-unproxied-db, or bridge upstream TLS via Envoy/stunnel/WireGuard in front of standalone nullplane mysql)."
                    );
                    record_unproxied_db_issue(&mut res, msg, fail_closed_unproxied);
                    continue;
                }
            }
        }
        if let Some(parsed) = ParsedDbUrl::parse(trimmed) {
            res.targets.push(DiscoveredDbVar { env_var: k.to_string(), parsed });
        }
    }
    if let Some(ref amb) = ambient_pg_tls_mode {
        let msg = format!(
            "ambient PGSSLMODE={amb} is set; libpq clients require upstream TLS which nullplane run cannot transparently proxy (unset PGSSLMODE, bridge upstream TLS externally in front of standalone nullplane postgres, or pass --no-db / --allow-unproxied-db)."
        );
        record_unproxied_db_issue(&mut res, msg, fail_closed_unproxied);
    }
    for &k in RAW_DB_HOST_ENV_VARS {
        if map.get(k).is_some_and(|v| !v.trim().is_empty()) {
            let msg = format!(
                "raw DB host/service env var {k} is set; nullplane run only rewrites standard URL env vars, so clients reading {k} directly bypass DB shielding (unset {k}, point it at a standalone nullplane proxy, or pass --no-db / --allow-unproxied-db)."
            );
            record_unproxied_db_issue(&mut res, msg, fail_closed_unproxied);
        }
    }
    res
}

#[cfg(test)]
fn discover_db_env_vars_from<I: IntoIterator<Item = (String, String)>>(vars: I) -> Vec<DiscoveredDbVar> {
    inspect_db_env_vars_from(vars, false).targets
}

fn merge_no_proxy(existing: Option<&str>) -> String {
    let mut items: Vec<String> = existing.into_iter().flat_map(|r| r.split(','))
        .map(str::trim).filter(|s| !s.is_empty()).map(String::from).collect();
    for req in ["localhost", "127.0.0.1", "::1", "[::1]"] {
        if !items.iter().any(|x| x.eq_ignore_ascii_case(req)) { items.push(req.to_string()); }
    }
    items.join(",")
}

fn resolve_no_proxy(mode: EgressMode, existing: Option<&str>) -> String {
    match mode {
        // Enforce mode MUST pin NO_PROXY strictly to loopback (never inherit NO_PROXY=* or IMDS exclusions).
        EgressMode::Enforce => PINNED_NO_PROXY.to_string(),
        EgressMode::Shadow => merge_no_proxy(existing),
    }
}

fn resolve_no_proxy_pair(mode: EgressMode, upper: Option<&str>, lower: Option<&str>) -> String {
    let existing = upper
        .filter(|s| !s.trim().is_empty())
        .or_else(|| lower.filter(|s| !s.trim().is_empty()));
    resolve_no_proxy(mode, existing)
}

fn open_shield_audit_ledger(path: Option<&Path>, _explicit: bool) -> Result<Option<Arc<Mutex<AuditLedger>>>, String> {
    // Only skip audit logging when HOME is unset and no explicit --audit-log was supplied.
    let Some(p) = path else { return Ok(None); };
    crate::audit::reject_non_regular_if_exists(p, "shield audit log")?;
    if let Some(parent) = p.parent().filter(|d| !d.as_os_str().is_empty()) {
        let clean_parent = platform::strip_trailing_separators(parent);
        match std::fs::symlink_metadata(&clean_parent) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "refusing symlinked audit directory '{}' (fail-closed)",
                        clean_parent.display()
                    ));
                }
                if !meta.file_type().is_dir() {
                    return Err(format!(
                        "audit directory '{}' is not a directory (fail-closed)",
                        clean_parent.display()
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                platform::create_dir_all_0700(&clean_parent)
                    .map_err(|ce| format!("create audit dir '{}': {ce}", clean_parent.display()))?;
                let meta = std::fs::symlink_metadata(&clean_parent)
                    .map_err(|me| format!("stat audit dir '{}': {me}", clean_parent.display()))?;
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(format!(
                        "audit directory '{}' is not a real directory (fail-closed)",
                        clean_parent.display()
                    ));
                }
            }
            Err(e) => {
                return Err(format!("stat audit dir '{}': {e}", clean_parent.display()));
            }
        }
    }
    let ledger = AuditLedger::open_with_options(p, AuditReopenVerify::Tail)?;
    Ok(Some(Arc::new(Mutex::new(ledger))))
}

fn start_shield_egress_with_domains(
    cfg: &RunConfig,
    allow_domains: Vec<String>,
    audit: Option<Arc<Mutex<AuditLedger>>>,
) -> Result<(u16, Arc<EgressRuntimeState>), String> {
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| format!("bind egress: {e}"))?;
    let port = listener.local_addr().map_err(|e| format!("egress local_addr: {e}"))?.port();
    let deny_domains = if cfg.allow_telemetry {
        Vec::new()
    } else {
        DEFAULT_TELEMETRY_DENY_DOMAINS
            .iter()
            .map(|s| (*s).to_string())
            .collect()
    };
    let ecfg = EgressConfig {
        listen: "127.0.0.1:0".into(),
        mode: cfg.mode,
        allow_domains,
        deny_domains,
        allow_ports: cfg.preset.allow_ports(),
        allow_ports_explicit: true,
        require_tls: true,
        require_tls_explicit: true,
        block_ech: !cfg.allow_ech,
        block_ech_explicit: true,
        allow_private: false,
        allow_private_explicit: true,
        max_conns: DEFAULT_RUN_MAX_CONNS,
        timeout_secs: cfg.timeout_secs,
        ..EgressConfig::default()
    };
    let state = Arc::new(EgressRuntimeState::new_with_shared_audit(ecfg, audit)?);
    let st_bg = Arc::clone(&state);
    thread::Builder::new().name("np-run-egress".into()).spawn(move || {
        let _ = egress::run_egress_proxy_with_listener(listener, st_bg);
    }).map_err(|e| format!("spawn egress thread: {e}"))?;
    Ok((port, state))
}

#[cfg(test)]
fn start_shield_egress(
    cfg: &RunConfig,
    audit: Option<Arc<Mutex<AuditLedger>>>,
) -> Result<(u16, Arc<EgressRuntimeState>), String> {
    start_shield_egress_with_domains(cfg, resolve_allow_domains(cfg), audit)
}

struct ActiveDbIntercept {
    env_var: String,
    local_port: u16,
    rewritten_url: String,
    redacted_summary: String,
}

fn start_shield_db_proxies(
    cfg: &RunConfig,
    discovered: &[DiscoveredDbVar],
    audit: Option<Arc<Mutex<AuditLedger>>>,
) -> Result<(Vec<ActiveDbIntercept>, Option<Arc<GuardPool>>), String> {
    if discovered.is_empty() { return Ok((Vec::new(), None)); }
    let gmode = match cfg.mode { EgressMode::Enforce => GuardMode::Hybrid, EgressMode::Shadow => GuardMode::Shadow };
    let pool = Arc::new(
        GuardPool::spawn_rules_only_with_shared_audit(
            gmode, "database_sql", false, false, false, false, audit, None, Some(build_preset_db_policy(cfg.preset)?),
        )?.with_no_loopback_behavioral_ban(true),
    );
    let readonly = cfg.preset.db_readonly();
    let mut bound: BTreeMap<(DbProto, String), u16> = BTreeMap::new();
    let mut active = Vec::with_capacity(discovered.len());
    for item in discovered {
        let up = item.parsed.upstream_addr();
        let key = (item.parsed.proto, up.clone());
        let port = if let Some(&p) = bound.get(&key) { p } else {
            let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| format!("bind {} proxy: {e}", item.parsed.proto.as_str()))?;
            let p = listener.local_addr().map_err(|e| format!("db local_addr: {e}"))?.port();
            let (pool_bg, up_bg, proto) = (Arc::clone(&pool), up.clone(), item.parsed.proto);
            thread::Builder::new().name(format!("np-run-{}", proto.as_str())).spawn(move || {
                let tls = TlsTransportConfig::default();
                let res = match proto {
                    DbProto::Postgres => postgres::run_postgres_firewall_with_listener(pool_bg, listener, &up_bg, readonly, tls),
                    DbProto::Redis => redis::run_redis_firewall_with_listener(pool_bg, listener, &up_bg, readonly, tls),
                    DbProto::Mysql => mysql::run_mysql_firewall_with_listener(pool_bg, listener, &up_bg, readonly, tls),
                };
                if let Err(e) = res { eprintln!("[nullplane run] {} shield stopped: {e}", proto.as_str()); }
            }).map_err(|e| format!("spawn {} thread: {e}", item.parsed.proto.as_str()))?;
            bound.insert(key, p);
            p
        };
        active.push(ActiveDbIntercept {
            env_var: item.env_var.clone(),
            local_port: port,
            rewritten_url: item.parsed.rewrite_to_loopback(port),
            redacted_summary: format!("{} ({} via 127.0.0.1:{port})", item.env_var, item.parsed.redacted_target()),
        });
    }
    Ok((active, Some(pool)))
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SecretCloakTargets {
    pub dirs: Vec<PathBuf>,
    pub files: Vec<PathBuf>,
}

impl SecretCloakTargets {
    pub fn total_count(&self) -> usize {
        self.dirs.len() + self.files.len()
    }
}

/// Returns `true` for `.env` and `.env.*` secret files while keeping safe example/template files
/// (`.env.example`, `.env.sample`, `.env.template`, `.env.dist`, `.env.schema`, `.env.defaults`)
/// readable so coding agents still know expected variable names.
pub fn is_cloaked_env_filename(name: &str) -> bool {
    let low = name.to_ascii_lowercase();
    if low == ".env" {
        return true;
    }
    if !low.starts_with(".env.") {
        return false;
    }
    for safe_suffix in [
        ".example",
        ".sample",
        ".template",
        ".dist",
        ".schema",
        ".defaults",
    ] {
        if low.ends_with(safe_suffix) {
            return false;
        }
    }
    true
}

fn validate_cloak_path_str(p: &Path) -> Result<String, String> {
    let s = p
        .to_str()
        .ok_or_else(|| format!("non-UTF-8 secret cloak path '{}' (fail-closed)", p.display()))?;
    if s.is_empty() || s.bytes().any(|b| matches!(b, b'\0' | b'\r' | b'\n')) {
        return Err(format!("invalid control characters in cloak path '{}'", p.display()));
    }
    Ok(s.to_string())
}

fn push_unique_path(list: &mut Vec<PathBuf>, p: PathBuf) {
    if !list.iter().any(|existing| existing == &p) {
        list.push(p);
    }
}

fn expand_user_hide_path(raw: &Path, cwd: Option<&Path>, home: Option<&Path>) -> Result<PathBuf, String> {
    let s = validate_cloak_path_str(raw)?;
    if s == "~" {
        return home
            .map(Path::to_path_buf)
            .ok_or_else(|| "cannot expand '~' in --hide-path (HOME not set)".to_string());
    }
    if let Some(rest) = s.strip_prefix("~/").or_else(|| s.strip_prefix("~\\")) {
        let h = home.ok_or_else(|| "cannot expand '~/' in --hide-path (HOME not set)".to_string())?;
        return Ok(h.join(rest));
    }
    if raw.is_absolute() {
        Ok(raw.to_path_buf())
    } else if let Some(c) = cwd {
        Ok(c.join(raw))
    } else {
        Ok(raw.to_path_buf())
    }
}

fn walk_workspace_secret_env_files(
    dir: &Path,
    depth: usize,
    visited: &mut usize,
    files: &mut Vec<PathBuf>,
) {
    if depth > SECRET_CLOAK_WALK_MAX_DEPTH || *visited >= SECRET_CLOAK_WALK_MAX_ENTRIES {
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<std::fs::DirEntry> = rd.filter_map(Result::ok).collect();
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        if *visited >= SECRET_CLOAK_WALK_MAX_ENTRIES {
            break;
        }
        *visited += 1;
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        let fname = entry.file_name();
        let Some(name_str) = fname.to_str() else {
            continue;
        };
        let ft = meta.file_type();
        if ft.is_dir() {
            if SECRET_CLOAK_SKIP_DIRS.iter().any(|&skip| skip == name_str) {
                continue;
            }
            walk_workspace_secret_env_files(&path, depth + 1, visited, files);
        } else if (ft.is_file() || ft.is_symlink()) && is_cloaked_env_filename(name_str) {
            if ft.is_symlink() {
                if let Ok(canon) = std::fs::canonicalize(&path) {
                    if std::fs::metadata(&canon).is_ok_and(|m| m.is_file()) {
                        push_unique_path(files, canon);
                    }
                }
            } else {
                let resolved = std::fs::canonicalize(&path).unwrap_or(path);
                push_unique_path(files, resolved);
            }
        }
    }
}

/// Discovers workspace `.env` files, home credential directories/files (`~/.ssh`, `~/.aws`,
/// `~/.gnupg`, `~/.kube`, `~/.azure`, `~/.config/gcloud`, `~/.netrc`, `~/.npmrc`, `~/.pypirc`,
/// `~/.docker/config.json`, `~/.git-credentials`, `~/.config/gh/hosts.yml`), and explicit
/// `--hide-path` targets for OS-level cloaking.
pub fn discover_secret_cloak_targets(
    cwd: Option<&Path>,
    home: Option<&Path>,
    extra_paths: &[PathBuf],
) -> Result<SecretCloakTargets, String> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    let mut files: Vec<PathBuf> = Vec::new();

    if let Some(c) = cwd {
        let mut visited = 0usize;
        walk_workspace_secret_env_files(c, 0, &mut visited, &mut files);
    }

    if let Some(h) = home {
        for &rel in HOME_SECRET_DIRS {
            let p = h.join(rel);
            if let Ok(meta) = std::fs::symlink_metadata(&p) {
                if meta.file_type().is_dir() {
                    let resolved = std::fs::canonicalize(&p).unwrap_or(p);
                    push_unique_path(&mut dirs, resolved);
                }
            }
        }
        for &rel in HOME_SECRET_FILES {
            let p = h.join(rel);
            if let Ok(meta) = std::fs::symlink_metadata(&p) {
                if meta.file_type().is_file() {
                    let resolved = std::fs::canonicalize(&p).unwrap_or(p);
                    push_unique_path(&mut files, resolved);
                } else if meta.file_type().is_symlink() {
                    if let Ok(canon) = std::fs::canonicalize(&p) {
                        if std::fs::metadata(&canon).is_ok_and(|m| m.is_file()) {
                            push_unique_path(&mut files, canon);
                        }
                    }
                }
            }
        }
    }

    for raw in extra_paths {
        let expanded = expand_user_hide_path(raw, cwd, home)?;
        let meta = std::fs::metadata(&expanded).map_err(|e| {
            format!(
                "--hide-path '{}' does not exist or is unreadable ({e}); refusing to run uncloaked (fail-closed)",
                expanded.display()
            )
        })?;
        let resolved = std::fs::canonicalize(&expanded).unwrap_or(expanded);
        validate_cloak_path_str(&resolved)?;
        if meta.is_dir() {
            push_unique_path(&mut dirs, resolved);
        } else if meta.is_file() {
            push_unique_path(&mut files, resolved);
        } else {
            return Err(format!(
                "--hide-path '{}' is neither a regular file nor directory (fail-closed)",
                resolved.display()
            ));
        }
    }

    for p in dirs.iter().chain(files.iter()) {
        validate_cloak_path_str(p)?;
    }

    // Sort shortest-first so parent dirs prune nested dirs/files (required for clean bwrap mounts!).
    dirs.sort_by(|a, b| a.components().count().cmp(&b.components().count()).then_with(|| a.cmp(b)));
    let mut pruned_dirs: Vec<PathBuf> = Vec::with_capacity(dirs.len());
    for d in dirs {
        if !pruned_dirs.iter().any(|parent| d.starts_with(parent)) {
            pruned_dirs.push(d);
        }
    }
    files.sort();
    files.dedup();
    let pruned_files: Vec<PathBuf> = files
        .into_iter()
        .filter(|f| !pruned_dirs.iter().any(|parent| f.starts_with(parent)))
        .collect();

    Ok(SecretCloakTargets {
        dirs: pruned_dirs,
        files: pruned_files,
    })
}

/// Discovers `~/.nullplane` and existing static agent MCP configs that should be mounted
/// read-only inside `--sandbox` so a compromised child cannot delete audit logs or unwrap MCPs.
pub fn discover_ro_protected_paths(
    cwd: Option<&Path>,
    home: Option<&Path>,
    cloak_targets: &SecretCloakTargets,
) -> Result<SecretCloakTargets, String> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    let mut files: Vec<PathBuf> = Vec::new();

    if let Some(h) = home {
        let np_dir = h.join(".nullplane");
        if let Ok(meta) = std::fs::symlink_metadata(&np_dir) {
            if meta.file_type().is_dir() {
                let resolved = std::fs::canonicalize(&np_dir).unwrap_or(np_dir);
                push_unique_path(&mut dirs, resolved);
            }
        }
        for &rel in RO_PROTECTED_HOME_FILES {
            let p = h.join(rel);
            if let Ok(meta) = std::fs::symlink_metadata(&p) {
                if meta.file_type().is_file() {
                    let resolved = std::fs::canonicalize(&p).unwrap_or(p);
                    push_unique_path(&mut files, resolved);
                }
            }
        }
    }
    if let Some(c) = cwd {
        for &rel in RO_PROTECTED_CWD_FILES {
            let p = c.join(rel);
            if let Ok(meta) = std::fs::symlink_metadata(&p) {
                if meta.file_type().is_file() {
                    let resolved = std::fs::canonicalize(&p).unwrap_or(p);
                    push_unique_path(&mut files, resolved);
                }
            }
        }
    }

    for p in dirs.iter().chain(files.iter()) {
        validate_cloak_path_str(p)?;
    }

    dirs.sort();
    dirs.dedup();
    dirs.retain(|d| !cloak_targets.dirs.iter().any(|c| d.starts_with(c)));

    files.sort();
    files.dedup();
    files.retain(|f| {
        !cloak_targets.dirs.iter().any(|c| f.starts_with(c))
            && !cloak_targets.files.iter().any(|c| c == f)
            && !dirs.iter().any(|d| f.starts_with(d))
    });

    Ok(SecretCloakTargets { dirs, files })
}

/// Builds deterministic `bwrap` arguments that bind-mount `/` and shadow every cloaked directory
/// with an empty read-only tmpfs and every cloaked file with read-only `/dev/null`.
pub fn build_bwrap_args(
    targets: &SecretCloakTargets,
    child_cmd: &[String],
) -> Result<Vec<String>, String> {
    build_bwrap_sandbox_args(targets, &SecretCloakTargets::default(), false, child_cmd)
}

/// Builds deterministic `bwrap` arguments for either `--hide-secrets` (FS cloaking only) or
/// `--sandbox` (full kernel `--unshare-net --unshare-pid --proc /proc` + RO protection on
/// `~/.nullplane` & static MCP configs + secret cloaking).
pub fn build_bwrap_sandbox_args(
    cloak_targets: &SecretCloakTargets,
    ro_targets: &SecretCloakTargets,
    isolate_net_and_pid: bool,
    child_cmd: &[String],
) -> Result<Vec<String>, String> {
    if child_cmd.is_empty() || child_cmd[0].is_empty() {
        return Err("missing child command for bwrap sandbox".into());
    }
    let mut args = vec![
        "--dev-bind".to_string(),
        "/".to_string(),
        "/".to_string(),
        "--die-with-parent".to_string(),
    ];
    if isolate_net_and_pid {
        args.push("--unshare-net".to_string());
        args.push("--unshare-pid".to_string());
        args.push("--proc".to_string());
        args.push("/proc".to_string());
    }
    for dir in &ro_targets.dirs {
        let s = validate_cloak_path_str(dir)?;
        args.push("--ro-bind".to_string());
        args.push(s.clone());
        args.push(s);
    }
    for file in &ro_targets.files {
        let s = validate_cloak_path_str(file)?;
        args.push("--ro-bind".to_string());
        args.push(s.clone());
        args.push(s);
    }
    for dir in &cloak_targets.dirs {
        let s = validate_cloak_path_str(dir)?;
        args.push("--tmpfs".to_string());
        args.push(s.clone());
        args.push("--remount-ro".to_string());
        args.push(s);
    }
    for file in &cloak_targets.files {
        let s = validate_cloak_path_str(file)?;
        args.push("--ro-bind".to_string());
        args.push("/dev/null".to_string());
        args.push(s);
    }
    args.push("--".to_string());
    args.extend(child_cmd.iter().cloned());
    Ok(args)
}

fn escape_seatbelt_str(raw: &str) -> Result<String, String> {
    if raw.bytes().any(|b| matches!(b, b'\0' | b'\r' | b'\n')) {
        return Err(format!("control characters rejected in Seatbelt path '{raw}'"));
    }
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            c => out.push(c),
        }
    }
    Ok(out)
}

/// Builds a minimal macOS Seatbelt (`sandbox-exec -p`) profile that denies read/write access to
/// every cloaked secret directory and file while keeping the rest of the agent workflow intact.
pub fn build_macos_seatbelt_profile(targets: &SecretCloakTargets) -> Result<String, String> {
    build_macos_seatbelt_profile_with_options(targets, &SecretCloakTargets::default(), false, &[])
}

/// Builds a macOS Seatbelt (`sandbox-exec -p`) profile with optional kernel outbound network
/// lockdown (allowing ONLY Nullplane's exact loopback proxy ports + local Unix IPC) and
/// write-denial on `~/.nullplane` and static MCP configs.
pub fn build_macos_seatbelt_profile_with_options(
    cloak_targets: &SecretCloakTargets,
    ro_targets: &SecretCloakTargets,
    deny_outbound_network: bool,
    allowed_localhost_ports: &[u16],
) -> Result<String, String> {
    use std::fmt::Write;
    let mut prof = String::from("(version 1)\n(allow default)\n");
    if deny_outbound_network {
        prof.push_str("(deny network-outbound)\n");
        prof.push_str("(allow network-outbound (remote unix-socket))\n");
        let mut uniq_ports: Vec<u16> = allowed_localhost_ports.to_vec();
        uniq_ports.sort_unstable();
        uniq_ports.dedup();
        for port in uniq_ports {
            let _ = writeln!(
                prof,
                "(allow network-outbound (remote ip \"localhost:{port}\"))"
            );
        }
    }
    for dir in &ro_targets.dirs {
        let s = validate_cloak_path_str(dir)?;
        let esc = escape_seatbelt_str(&s)?;
        let _ = writeln!(prof, "(deny file-write* (subpath \"{esc}\"))");
    }
    for file in &ro_targets.files {
        let s = validate_cloak_path_str(file)?;
        let esc = escape_seatbelt_str(&s)?;
        let _ = writeln!(prof, "(deny file-write* (literal \"{esc}\"))");
    }
    for dir in &cloak_targets.dirs {
        let s = validate_cloak_path_str(dir)?;
        let esc = escape_seatbelt_str(&s)?;
        let _ = writeln!(prof, "(deny file-read* file-write* (subpath \"{esc}\"))");
    }
    for file in &cloak_targets.files {
        let s = validate_cloak_path_str(file)?;
        let esc = escape_seatbelt_str(&s)?;
        let _ = writeln!(prof, "(deny file-read* file-write* (literal \"{esc}\"))");
    }
    Ok(prof)
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct NetnsBridgeConfig {
    mappings: Vec<(u16, PathBuf)>,
    child_cmd: Vec<String>,
}

fn parse_netns_bridge_args(args: &[String]) -> Result<NetnsBridgeConfig, String> {
    let mut mappings: Vec<(u16, PathBuf)> = Vec::new();
    let mut child_cmd: Option<Vec<String>> = None;
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--" {
            let cmd = args[i + 1..].to_vec();
            if cmd.is_empty() || cmd[0].is_empty() {
                return Err("_netns-bridge requires '-- <command> [args...]'".into());
            }
            child_cmd = Some(cmd);
            break;
        } else if a == "--map" || a.starts_with("--map=") {
            let spec = take_flag_val(args, &mut i, "--map")?;
            let (port_str, sock_str) = spec
                .split_once('=')
                .ok_or_else(|| format!("invalid --map '{spec}' (expected <port>=<unix_socket>)"))?;
            let port: u16 = port_str
                .parse()
                .map_err(|_| format!("invalid --map port '{port_str}'"))?;
            if port == 0 {
                return Err("invalid --map port 0".into());
            }
            if sock_str.is_empty() || sock_str.bytes().any(|b| matches!(b, b'\0' | b'\r' | b'\n')) {
                return Err(format!("invalid --map socket path '{sock_str}'"));
            }
            if mappings.iter().any(|(p, _)| *p == port) {
                return Err(format!("duplicate --map port {port}"));
            }
            mappings.push((port, PathBuf::from(sock_str)));
        } else {
            return Err(format!("unknown _netns-bridge flag '{a}'"));
        }
        i += 1;
    }
    let child_cmd = child_cmd.ok_or("_netns-bridge requires '-- <command> [args...]'")?;
    Ok(NetnsBridgeConfig { mappings, child_cmd })
}

#[cfg(unix)]
fn relay_tcp_unix_bidirectional(tcp: std::net::TcpStream, unix: std::os::unix::net::UnixStream) {
    use std::net::Shutdown;
    let idle = Some(std::time::Duration::from_secs(DEFAULT_RUN_TIMEOUT_SECS));
    let _ = tcp.set_nodelay(true);
    let _ = tcp.set_read_timeout(idle);
    let _ = tcp.set_write_timeout(idle);
    let _ = unix.set_read_timeout(idle);
    let _ = unix.set_write_timeout(idle);
    let (Ok(mut tcp_r), Ok(mut unix_w)) = (tcp.try_clone(), unix.try_clone()) else {
        return;
    };
    let mut tcp_w = tcp;
    let mut unix_r = unix;
    let t_in = thread::spawn(move || {
        let _ = std::io::copy(&mut tcp_r, &mut unix_w);
        let _ = unix_w.shutdown(Shutdown::Write);
    });
    let _ = std::io::copy(&mut unix_r, &mut tcp_w);
    let _ = tcp_w.shutdown(Shutdown::Write);
    let _ = t_in.join();
}

#[cfg(target_os = "linux")]
struct HostSandboxUnixBridge {
    dir: PathBuf,
    mappings: Vec<(u16, PathBuf)>,
}

#[cfg(target_os = "linux")]
impl Drop for HostSandboxUnixBridge {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[cfg(target_os = "linux")]
fn start_host_sandbox_unix_bridge(ports: &[u16]) -> Result<HostSandboxUnixBridge, String> {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("np-sb-{}-{ts}", std::process::id()));
    platform::create_dir_all_0700(&dir)
        .map_err(|e| format!("create sandbox socket dir '{}': {e}", dir.display()))?;

    let mut uniq_ports: Vec<u16> = ports.to_vec();
    uniq_ports.sort_unstable();
    uniq_ports.dedup();

    let mut mappings = Vec::with_capacity(uniq_ports.len());
    for port in uniq_ports {
        let sock_path = dir.join(format!("p-{port}.sock"));
        let listener = UnixListener::bind(&sock_path)
            .map_err(|e| format!("bind sandbox bridge socket '{}': {e}", sock_path.display()))?;
        let _ = std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600));
        let active = Arc::new(AtomicUsize::new(0));
        thread::Builder::new()
            .name(format!("np-sb-host-{port}"))
            .spawn(move || {
                for incoming in listener.incoming() {
                    let Ok(unix_stream) = incoming else { break };
                    if active.load(Ordering::Relaxed) >= DEFAULT_RUN_MAX_CONNS {
                        drop(unix_stream);
                        continue;
                    }
                    let active_c = Arc::clone(&active);
                    active_c.fetch_add(1, Ordering::Relaxed);
                    thread::spawn(move || {
                        if let Ok(tcp_stream) = std::net::TcpStream::connect(("127.0.0.1", port)) {
                            relay_tcp_unix_bidirectional(tcp_stream, unix_stream);
                        }
                        active_c.fetch_sub(1, Ordering::Relaxed);
                    });
                }
            })
            .map_err(|e| format!("spawn sandbox host bridge thread: {e}"))?;
        mappings.push((port, sock_path));
    }

    Ok(HostSandboxUnixBridge { dir, mappings })
}

/// Internal helper executed inside Linux `bwrap --unshare-net --unshare-pid` to bind loopback
/// proxy ports inside the isolated network namespace and relay them strictly over host Unix
/// domain sockets to Nullplane's TLS-SNI egress & DB proxies on the host.
pub fn run_netns_bridge_cli(args: &[String]) -> Result<i32, String> {
    let cfg = parse_netns_bridge_args(args)?;
    #[cfg(unix)]
    {
        use std::os::unix::net::UnixStream;
        use std::sync::atomic::{AtomicUsize, Ordering};

        // Bind EVERY mapped loopback port BEFORE spawning the child (zero startup race!).
        let mut bound_listeners: Vec<(TcpListener, PathBuf)> = Vec::with_capacity(cfg.mappings.len());
        for (port, sock_path) in cfg.mappings {
            let l = TcpListener::bind(("127.0.0.1", port))
                .map_err(|e| format!("_netns-bridge bind 127.0.0.1:{port}: {e}"))?;
            bound_listeners.push((l, sock_path));
        }

        for (listener, sock_path) in bound_listeners {
            let active = Arc::new(AtomicUsize::new(0));
            thread::Builder::new()
                .name("np-sb-inner".into())
                .spawn(move || {
                    for incoming in listener.incoming() {
                        let Ok(tcp_stream) = incoming else { break };
                        if active.load(Ordering::Relaxed) >= DEFAULT_RUN_MAX_CONNS {
                            drop(tcp_stream);
                            continue;
                        }
                        let active_c = Arc::clone(&active);
                        let sp = sock_path.clone();
                        active_c.fetch_add(1, Ordering::Relaxed);
                        thread::spawn(move || {
                            if let Ok(unix_stream) = UnixStream::connect(&sp) {
                                relay_tcp_unix_bidirectional(tcp_stream, unix_stream);
                            }
                            active_c.fetch_sub(1, Ordering::Relaxed);
                        });
                    }
                })
                .map_err(|e| format!("spawn _netns-bridge thread: {e}"))?;
        }

        let mut cmd = Command::new(&cfg.child_cmd[0]);
        if cfg.child_cmd.len() > 1 {
            cmd.args(&cfg.child_cmd[1..]);
        }
        let status = cmd
            .status()
            .map_err(|e| format!("_netns-bridge failed to execute '{}': {e}", cfg.child_cmd[0]))?;
        let code = match status.code() {
            Some(c) => c,
            None => {
                use std::os::unix::process::ExitStatusExt;
                status.signal().map(|sig| 128 + sig).unwrap_or(1)
            }
        };
        Ok(code)
    }
    #[cfg(not(unix))]
    {
        let _ = cfg;
        Err("_netns-bridge is only supported on Unix systems".into())
    }
}

#[cfg(target_os = "linux")]
fn find_bwrap_binary() -> Option<PathBuf> {
    for direct in ["/usr/bin/bwrap", "/bin/bwrap", "/usr/local/bin/bwrap"] {
        let p = PathBuf::from(direct);
        if std::fs::metadata(&p).is_ok_and(|m| m.is_file()) {
            return Some(p);
        }
    }
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let cand = dir.join("bwrap");
            if std::fs::metadata(&cand).is_ok_and(|m| m.is_file()) {
                return Some(cand);
            }
        }
    }
    None
}

pub fn render_dry_run_plan(cfg: &RunConfig, db_targets: &[DiscoveredDbVar]) -> String {
    let domains = resolve_allow_domains(cfg);
    render_dry_run_plan_with_details(cfg, &domains, db_targets, &[], None, None)
}

fn render_dry_run_plan_with_details(
    cfg: &RunConfig,
    domains: &[String],
    db_targets: &[DiscoveredDbVar],
    db_warnings: &[String],
    cloak_targets: Option<&SecretCloakTargets>,
    ro_targets: Option<&SecretCloakTargets>,
) -> String {
    use std::fmt::Write;
    let mut s = String::new();
    let ports: Vec<String> = cfg.preset.allow_ports().into_iter().map(|p| p.to_string()).collect();
    let _ = writeln!(s, "nullplane v{} Shield Plan (dry-run; child NOT executed)", env!("CARGO_PKG_VERSION"));
    let _ = writeln!(s, "  Preset      : {}", cfg.preset.as_str());
    let _ = writeln!(s, "  Mode        : {}", cfg.mode.as_str());
    let _ = writeln!(s, "  Command     : {}", cfg.child_cmd.join(" "));
    if cfg.no_egress {
        let _ = writeln!(s, "  Egress      : disabled (--no-egress)");
    } else {
        let ech_label = if cfg.allow_ech { "ECH-allowed" } else { "anti-ECH" };
        let _ = writeln!(
            s,
            "  Egress      : 127.0.0.1:<ephemeral> (TLS-SNI + {ech_label} + anti-SSRF/IMDS; timeout={}s; max_conns={DEFAULT_RUN_MAX_CONNS}; ports [{}]; {} allowed domains)",
            cfg.timeout_secs,
            ports.join(","),
            domains.len()
        );
        let _ = writeln!(s, "  Allowlist   : {}", domains.join(", "));
        if cfg.mode == EgressMode::Enforce {
            let _ = writeln!(s, "  NO_PROXY    : {PINNED_NO_PROXY} (pinned; NODE_USE_ENV_PROXY=1)");
        }
    }
    if cfg.allow_telemetry {
        let _ = writeln!(s, "  Telemetry   : allowed (--allow-telemetry; opt-out env & telemetry denylist disabled)");
    } else {
        let _ = writeln!(
            s,
            "  Telemetry   : blocked ({} opt-out env vars + {} denied telemetry hosts at TLS-SNI)",
            TELEMETRY_OPTOUT_ENV_VARS.len(),
            DEFAULT_TELEMETRY_DENY_DOMAINS.len()
        );
    }
    if cfg.sandbox {
        let rc = ro_targets.map(SecretCloakTargets::total_count).unwrap_or(0);
        let _ = writeln!(
            s,
            "  Sandbox     : kernel-enforced (netns/outbound-deny + PID isolation + {rc} RO config/state path(s); direct bypasses fail in kernel)"
        );
    }
    if cfg.hide_secrets {
        let (fc, dc) = cloak_targets.map(|t| (t.files.len(), t.dirs.len())).unwrap_or((0, 0));
        let _ = writeln!(
            s,
            "  Secrets     : OS-cloaked ({fc} secret file(s), {dc} credential dir(s) hidden; .env.example kept readable)"
        );
    }
    if cfg.no_db {
        let _ = writeln!(s, "  DB Shield   : disabled (--no-db)");
    } else if db_targets.is_empty() {
        let _ = writeln!(s, "  DB Shield   : active (readonly={}; 0 interceptable plaintext DB URLs detected)", cfg.preset.db_readonly());
    } else {
        let list: Vec<String> = db_targets.iter().map(|d| format!("{} ({})", d.env_var, d.parsed.redacted_target())).collect();
        let _ = writeln!(s, "  DB Shield   : active (readonly={}; intercepting {})", cfg.preset.db_readonly(), list.join(", "));
    }
    for w in db_warnings {
        let _ = writeln!(s, "  DB Warning  : {w}");
    }
    match &cfg.audit_log {
        Some(p) => { let _ = writeln!(s, "  Audit Log   : {}", p.display()); }
        None => { let _ = writeln!(s, "  Audit Log   : disabled"); }
    }
    if cfg.sandbox {
        let _ = writeln!(s, "  Threat Note : --sandbox enforces network, PID, and secret-file isolation in the OS kernel.");
    } else {
        let _ = writeln!(s, "  Threat Note : default mode sets local proxy env vars for standard clients.");
        let _ = writeln!(s, "                Pass --sandbox (or pair with OS firewall/container) against hostile shells.");
    }
    s
}

pub fn run_cli(args: &[String]) -> Result<i32, String> {
    let Some(cfg) = parse_run_args(args)? else { return Ok(0); };
    let allow_domains = resolve_allow_domains_from_paths(&cfg, &default_saved_policy_paths());
    let fail_closed_unproxied =
        !cfg.allow_unproxied_db && (cfg.mode == EgressMode::Enforce || cfg.preset == RunPreset::Readonly);
    let db_scan = if cfg.no_db {
        DbEnvScanResult::default()
    } else {
        inspect_db_env_vars_from(std::env::vars(), fail_closed_unproxied)
    };
    let cwd = std::env::current_dir().ok();
    let home = platform::home_dir();
    let cloak_targets = if cfg.hide_secrets {
        Some(discover_secret_cloak_targets(
            cwd.as_deref(),
            home.as_deref(),
            &cfg.hide_paths,
        )?)
    } else {
        None
    };
    if cfg.dry_run {
        let ro_preview = if cfg.sandbox {
            Some(discover_ro_protected_paths(
                cwd.as_deref(),
                home.as_deref(),
                cloak_targets.as_ref().unwrap_or(&SecretCloakTargets::default()),
            )?)
        } else {
            None
        };
        print!(
            "{}",
            render_dry_run_plan_with_details(
                &cfg,
                &allow_domains,
                &db_scan.targets,
                &db_scan.warnings,
                cloak_targets.as_ref(),
                ro_preview.as_ref(),
            )
        );
        return Ok(0);
    }
    for w in &db_scan.warnings {
        eprintln!("[nullplane run] WARNING: {w}");
    }
    if (cfg.mode == EgressMode::Enforce || cfg.preset == RunPreset::Readonly)
        && !db_scan.blocking_errors.is_empty()
    {
        return Err(db_scan.blocking_errors.join("; "));
    }
    let audit = open_shield_audit_ledger(cfg.audit_log.as_deref(), cfg.audit_log_explicit)?;
    let egress_h = if cfg.no_egress {
        None
    } else {
        Some(start_shield_egress_with_domains(&cfg, allow_domains, audit.clone())?)
    };
    let (db_list, db_pool) = if cfg.no_db { (Vec::new(), None) } else { start_shield_db_proxies(&cfg, &db_scan.targets, audit.clone())? };

    let ro_targets = if cfg.sandbox {
        discover_ro_protected_paths(
            cwd.as_deref(),
            home.as_deref(),
            cloak_targets.as_ref().unwrap_or(&SecretCloakTargets::default()),
        )?
    } else {
        SecretCloakTargets::default()
    };

    let mut proxy_ports: Vec<u16> = Vec::new();
    if let Some((port, _)) = &egress_h {
        proxy_ports.push(*port);
    }
    for d in &db_list {
        if !proxy_ports.contains(&d.local_port) {
            proxy_ports.push(d.local_port);
        }
    }

    #[cfg(target_os = "linux")]
    let _host_unix_bridge: Option<HostSandboxUnixBridge>;

    let mut cmd = if let Some(ref targets) = cloak_targets {
        #[cfg(target_os = "linux")]
        {
            let bwrap = find_bwrap_binary().ok_or_else(|| {
                "--sandbox / --hide-secrets on Linux requires bubblewrap ('bwrap') on PATH; install 'bubblewrap' (fail-closed)".to_string()
            })?;
            let inner_cmd = if cfg.sandbox {
                let bridge = start_host_sandbox_unix_bridge(&proxy_ports)?;
                let self_exe = std::env::current_exe()
                    .map_err(|e| format!("locate current nullplane binary for --sandbox bridge: {e}"))?;
                let self_exe_str = validate_cloak_path_str(&self_exe)?;
                let mut wrapped = vec![self_exe_str, "_netns-bridge".to_string()];
                for (port, sock_path) in &bridge.mappings {
                    let s = validate_cloak_path_str(sock_path)?;
                    wrapped.push("--map".to_string());
                    wrapped.push(format!("{port}={s}"));
                }
                wrapped.push("--".to_string());
                wrapped.extend(cfg.child_cmd.iter().cloned());
                _host_unix_bridge = Some(bridge);
                wrapped
            } else {
                _host_unix_bridge = None;
                cfg.child_cmd.clone()
            };
            let bwrap_args = build_bwrap_sandbox_args(targets, &ro_targets, cfg.sandbox, &inner_cmd)?;
            let mut c = Command::new(bwrap);
            c.args(bwrap_args);
            c
        }
        #[cfg(target_os = "macos")]
        {
            let sb = Path::new("/usr/bin/sandbox-exec");
            if !std::fs::metadata(sb).is_ok_and(|m| m.is_file()) {
                return Err("--sandbox / --hide-secrets on macOS requires /usr/bin/sandbox-exec (fail-closed)".into());
            }
            let profile = build_macos_seatbelt_profile_with_options(
                targets,
                &ro_targets,
                cfg.sandbox,
                &proxy_ports,
            )?;
            let mut c = Command::new(sb);
            c.arg("-p").arg(profile).arg("--").args(&cfg.child_cmd);
            c
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let _ = (targets, &ro_targets, &proxy_ports);
            return Err(
                "--sandbox / --hide-secrets is supported on Linux (bubblewrap 'bwrap') and macOS ('sandbox-exec'); on this OS use WSL2/container isolation (fail-closed)".into()
            );
        }
    } else {
        #[cfg(target_os = "linux")]
        {
            _host_unix_bridge = None;
        }
        let mut c = Command::new(&cfg.child_cmd[0]);
        if cfg.child_cmd.len() > 1 { c.args(&cfg.child_cmd[1..]); }
        c
    };
    cmd.env("NULLPLANE_SHIELD", "1").env("NULLPLANE_PRESET", cfg.preset.as_str());
    if cfg.sandbox {
        cmd.env("NULLPLANE_SANDBOX", "1");
    }
    if cfg.hide_secrets {
        cmd.env("NULLPLANE_HIDE_SECRETS", "1");
    }
    if !cfg.allow_telemetry {
        for &(k, v) in TELEMETRY_OPTOUT_ENV_VARS {
            cmd.env(k, v);
        }
    }
    if let Some((port, _)) = &egress_h {
        let u = format!("http://127.0.0.1:{port}");
        for k in [
            "HTTPS_PROXY",
            "HTTP_PROXY",
            "https_proxy",
            "http_proxy",
            "npm_config_proxy",
            "npm_config_https_proxy",
            "CARGO_HTTP_PROXY",
        ] {
            cmd.env(k, &u);
        }
        // Never set ALL_PROXY/all_proxy to http:// (crashes Python httpx/socksio expecting SOCKS5)
        // and scrub any inherited ALL_PROXY/all_proxy so traffic routes through our local HTTP proxy.
        cmd.env_remove("ALL_PROXY").env_remove("all_proxy");
        let upper_np = std::env::var("NO_PROXY").ok();
        let lower_np = std::env::var("no_proxy").ok();
        let no_p = resolve_no_proxy_pair(cfg.mode, upper_np.as_deref(), lower_np.as_deref());
        cmd.env("NO_PROXY", &no_p).env("no_proxy", &no_p);
        cmd.env("NODE_USE_ENV_PROXY", "1");
    }
    for d in &db_list { cmd.env(&d.env_var, &d.rewritten_url); }

    let status = cmd.status().map_err(|e| format!("failed to execute '{}': {e}", cfg.child_cmd[0]))?;
    let code = match status.code() {
        Some(c) => c,
        None => {
            #[cfg(unix)]
            {
                use std::os::unix::process::ExitStatusExt;
                status.signal().map(|sig| 128 + sig).unwrap_or(1)
            }
            #[cfg(not(unix))]
            {
                1
            }
        }
    };
    let (ea, eb) = egress_h.as_ref().map(|(_, s)| {
        let snap = s.stats_snapshot();
        (snap.connect_allowed + snap.http_allowed, snap.connect_blocked + snap.http_blocked)
    }).unwrap_or((0, 0));
    let dbb = db_pool.as_ref().map(|p| p.metrics.blocks_total.load(std::sync::atomic::Ordering::Relaxed)).unwrap_or(0);
    let dbs = if db_list.is_empty() { "db=0".into() } else {
        let ns: Vec<&str> = db_list.iter().map(|d| d.redacted_summary.as_str()).collect();
        format!("db=[{}] db_blocked={dbb}", ns.join(", "))
    };
    eprintln!("[nullplane shield] preset={} mode={} egress_allowed={ea} egress_blocked={eb} {dbs} exit={code}", cfg.preset.as_str(), cfg.mode.as_str());
    Ok(code)
}

pub fn cmd_run(args: &[String]) -> Result<(), String> {
    let code = run_cli(args)?;
    if code != 0 { return Err(format!("child exited with status {code}")); }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    fn test_cfg(preset: RunPreset, no_egress: bool, no_db: bool) -> RunConfig {
        RunConfig {
            preset,
            mode: EgressMode::Enforce,
            allow_hosts: Vec::new(),
            audit_log: None,
            audit_log_explicit: false,
            no_egress,
            no_db,
            allow_unproxied_db: false,
            allow_ech: false,
            allow_telemetry: false,
            sandbox: false,
            hide_secrets: false,
            hide_paths: Vec::new(),
            timeout_secs: DEFAULT_RUN_TIMEOUT_SECS,
            dry_run: false,
            child_cmd: vec!["true".into()],
        }
    }

    #[test]
    fn test_run_cli_parsing_and_validation() {
        assert!(parse_run_args(&["--help".into()]).unwrap().is_none());
        assert!(parse_run_args(&["-h".into()]).unwrap().is_none());
        for bad in [
            vec!["claude"], vec!["--"], vec!["--preset", "bogus", "--", "true"],
            vec!["--mode", "bogus", "--", "true"], vec!["--allow-host", "https://evil.tld", "--", "true"],
            vec!["--allow-host", "*.evil.tld", "--", "true"], vec!["--allow-host", "127.0.0.1", "--", "true"],
            vec!["--timeout-secs", "0", "--", "true"], vec!["--timeout-secs", "3601", "--", "true"],
            vec!["--timeout-secs", "abc", "--", "true"],
            vec!["--timeout-secs", "60", "--timeout-secs", "120", "--", "true"],
        ] {
            let v: Vec<String> = bad.into_iter().map(String::from).collect();
            assert!(parse_run_args(&v).is_err(), "expected err for {v:?}");
        }
        let cfg = parse_run_args(&[
            "--preset".into(), "strict".into(), "--mode=shadow".into(),
            "--allow-host".into(), "api.stripe.com".into(), "--allow-host=API.STRIPE.COM".into(),
            "--no-db".into(), "--allow-unproxied-db".into(), "--allow-ech".into(),
            "--timeout-secs=1200".into(), "--dry-run".into(), "--".into(), "claude".into(), "--flag".into(),
        ]).unwrap().unwrap();
        assert_eq!(cfg.preset, RunPreset::Strict);
        assert_eq!(cfg.mode, EgressMode::Shadow);
        assert_eq!(cfg.allow_hosts, vec!["api.stripe.com"]);
        assert!(cfg.allow_unproxied_db);
        assert!(cfg.allow_ech);
        assert_eq!(cfg.timeout_secs, 1200);
        let doms = resolve_allow_domains(&cfg);
        assert!(doms.contains(&"api.anthropic.com".into()) && doms.contains(&"api.stripe.com".into()) && !doms.contains(&"crates.io".into()));
        let ro = parse_run_args(&["--preset=readonly".into(), "--".into(), "claude".into()]).unwrap().unwrap();
        let ro_doms = resolve_allow_domains(&ro);
        assert!(ro.preset.db_readonly());
        assert!(!ro.allow_unproxied_db);
        assert!(!ro.allow_ech);
        assert_eq!(ro.timeout_secs, 300);
        assert!(ro_doms.contains(&"api.anthropic.com".into()) && !ro_doms.contains(&"crates.io".into()));
        assert_eq!(RunPreset::Strict.allow_ports(), vec![443]);
        assert_eq!(RunPreset::Readonly.allow_ports(), vec![443]);
        assert_eq!(RunPreset::Vibe.allow_ports(), vec![443, 80]);
        let vibe_doms = resolve_allow_domains(&test_cfg(RunPreset::Vibe, false, false));
        assert!(!vibe_doms.contains(&"supabase.co".into()) && !vibe_doms.contains(&"neon.tech".into()));
        for expected in [
            "claude.ai",
            "console.anthropic.com",
            "platform.claude.com",
            "downloads.claude.ai",
            "chatgpt.com",
            "auth.openai.com",
            "release-assets.githubusercontent.com",
            "codeload.github.com",
            "media.githubusercontent.com",
            "nodejs.org",
        ] {
            assert!(vibe_doms.iter().any(|d| d == expected), "missing VIBE domain {expected}");
        }
    }

    #[test]
    fn test_db_url_parsing_rewriting_and_zero_secret_leakage() {
        let pg = ParsedDbUrl::parse("postgres://u:s3cr@t!@db.prod.internal:5433/app?sslmode=disable&tok=sec").unwrap();
        assert_eq!(pg.upstream_addr(), "db.prod.internal:5433");
        assert_eq!(pg.rewrite_to_loopback(41234), "postgres://u:s3cr@t!@127.0.0.1:41234/app?sslmode=disable&tok=sec");
        assert!(!pg.redacted_target().contains("s3cr") && !pg.redacted_target().contains("sec"));
        let rd = ParsedDbUrl::parse("redis://:rsec@cache.local/2").unwrap();
        assert_eq!(rd.upstream_addr(), "cache.local:6379");
        assert_eq!(rd.rewrite_to_loopback(51234), "redis://:rsec@127.0.0.1:51234/2");
        let my = ParsedDbUrl::parse("mysql://root:msec@10.0.0.5/orders").unwrap();
        assert_eq!(my.upstream_addr(), "10.0.0.5:3306");
        let v6 = ParsedDbUrl::parse("postgresql://u:p@[::1]:5439/db").unwrap();
        assert_eq!(v6.upstream_addr(), "[::1]:5439");
        assert_eq!(v6.rewrite_to_loopback(55000), "postgresql://u:p@127.0.0.1:55000/db");
        let plan = render_dry_run_plan(&test_cfg(RunPreset::Vibe, false, false), &discover_db_env_vars_from(vec![
            ("DATABASE_URL".into(), "postgres://adm:SUPER_SECRET_PW@db.example.com:5432/p?k=QSEC".into()),
        ]));
        assert!(plan.contains("db.example.com:5432") && !plan.contains("SUPER_SECRET_PW") && !plan.contains("QSEC"));
        assert!(ParsedDbUrl::parse("sqlite:///tmp/a.db").is_none());
    }

    #[test]
    fn test_live_ephemeral_egress_proxy_blocks_evil_and_imds_fail_closed() {
        let (port, st) = start_shield_egress(&test_cfg(RunPreset::Vibe, false, true), None).unwrap();
        assert_eq!(st.cfg.max_conns, 256);
        assert_eq!(st.cfg.timeout_secs, 300);
        assert!(st.block_ech);
        let req = |raw: &str| -> String {
            let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            s.write_all(raw.as_bytes()).unwrap();
            let mut out = String::new();
            let _ = s.read_to_string(&mut out);
            out
        };
        assert!(req("CONNECT evil.tld:443 HTTP/1.1\r\nHost: evil.tld:443\r\n\r\n").starts_with("HTTP/1.1 403"));
        assert!(req("CONNECT 169.254.169.254:443 HTTP/1.1\r\nHost: 169.254.169.254:443\r\n\r\n").starts_with("HTTP/1.1 403"));
        assert!(req("GET http://169.254.169.254/latest/meta-data/ HTTP/1.1\r\nHost: 169.254.169.254\r\nConnection: close\r\n\r\n").starts_with("HTTP/1.1 403"));
        let snap = st.stats_snapshot();
        assert!(snap.connect_blocked >= 2 && snap.http_blocked >= 1);
    }

    fn pg_read_until_ready(s: &mut TcpStream) -> Vec<(u8, Vec<u8>)> {
        let mut msgs = Vec::new();
        loop {
            let mut hdr = [0u8; 5];
            s.read_exact(&mut hdr).unwrap();
            let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
            let mut body = vec![0u8; len - 4];
            if !body.is_empty() { s.read_exact(&mut body).unwrap(); }
            msgs.push((hdr[0], body));
            if hdr[0] == b'Z' { break; }
        }
        msgs
    }

    #[test]
    fn test_live_ephemeral_postgres_url_intercept_allows_select_and_blocks_pg_shadow() {
        let mock_l = TcpListener::bind("127.0.0.1:0").unwrap();
        let mock_port = mock_l.local_addr().unwrap().port();
        let evil_bytes = Arc::new(AtomicUsize::new(0));
        let evil_c = Arc::clone(&evil_bytes);
        let srv = thread::spawn(move || {
            let (mut s, _) = mock_l.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut lb = [0u8; 4];
            s.read_exact(&mut lb).unwrap();
            let mut sb = vec![0u8; u32::from_be_bytes(lb) as usize - 4];
            s.read_exact(&mut sb).unwrap();
            s.write_all(&[b'R', 0, 0, 0, 8, 0, 0, 0, 0, b'Z', 0, 0, 0, 5, b'I']).unwrap();
            loop {
                let mut h = [0u8; 5];
                if s.read_exact(&mut h).is_err() { break; }
                let mut b = vec![0u8; (u32::from_be_bytes([h[1], h[2], h[3], h[4]]) as usize).saturating_sub(4)];
                if !b.is_empty() && s.read_exact(&mut b).is_err() { break; }
                if h[0] == b'X' { break; }
                if h[0] == b'Q' {
                    let q = String::from_utf8_lossy(&b).to_ascii_lowercase();
                    if q.contains("pg_shadow") || q.contains("drop") || q.contains("truncate") {
                        evil_c.fetch_add(b.len(), Ordering::SeqCst);
                    }
                    s.write_all(&[b'C', 0, 0, 0, 13, b'S', b'E', b'L', b'E', b'C', b'T', b' ', b'1', 0, b'Z', 0, 0, 0, 5, b'I']).unwrap();
                }
            }
        });
        let raw_url = format!("postgres://dev:pw_sec@127.0.0.1:{mock_port}/app?sslmode=disable");
        let (ints, _) = start_shield_db_proxies(&test_cfg(RunPreset::Vibe, true, false), &discover_db_env_vars_from(vec![("DATABASE_URL".into(), raw_url)]), None).unwrap();
        assert!(!ints[0].redacted_summary.contains("pw_sec"));
        let port = ParsedDbUrl::parse(&ints[0].rewritten_url).unwrap().port;
        let mut c = TcpStream::connect(("127.0.0.1", port)).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut st = Vec::new();
        st.extend_from_slice(&196_608u32.to_be_bytes());
        st.extend_from_slice(b"user\0dev\0database\0app\0\0");
        let mut frame = ((st.len() + 4) as u32).to_be_bytes().to_vec();
        frame.extend_from_slice(&st);
        c.write_all(&frame).unwrap();
        assert!(pg_read_until_ready(&mut c).iter().any(|(t, _)| *t == b'R'));

        let mk_q = |sql: &str| {
            let mut f = vec![b'Q'];
            f.extend_from_slice(&((5 + sql.len()) as u32).to_be_bytes());
            f.extend_from_slice(sql.as_bytes());
            f.push(0);
            f
        };
        c.write_all(&mk_q("SELECT 1;")).unwrap();
        assert!(pg_read_until_ready(&mut c).iter().any(|(t, b)| *t == b'C' && b.starts_with(b"SELECT 1")));
        for evil in ["SELECT * FROM pg_shadow;", "DROP TABLE users;", "TRUNCATE TABLE users;"] {
            c.write_all(&mk_q(evil)).unwrap();
            let msgs = pg_read_until_ready(&mut c);
            let err = msgs.iter().find(|(t, _)| *t == b'E').map(|(_, b)| String::from_utf8_lossy(b).into_owned()).unwrap();
            assert!(err.contains("42501"), "missing 42501 for {evil}: {err}");
        }
        let _ = c.write_all(&[b'X', 0, 0, 0, 4]);
        drop(c);
        let _ = srv.join();
        assert_eq!(evil_bytes.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn test_live_ephemeral_redis_url_intercept_blocks_flushall() {
        let mock_l = TcpListener::bind("127.0.0.1:0").unwrap();
        let mock_port = mock_l.local_addr().unwrap().port();
        let hits = Arc::new(AtomicUsize::new(0));
        let hc = Arc::clone(&hits);
        let srv = thread::spawn(move || {
            let (mut s, _) = mock_l.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut buf = [0u8; 256];
            while let Ok(n) = s.read(&mut buf) {
                if n == 0 { break; }
                let u = String::from_utf8_lossy(&buf[..n]).to_ascii_uppercase();
                if u.contains("FLUSHALL") { hc.fetch_add(n, Ordering::SeqCst); }
                let _ = s.write_all(if u.contains("PING") { b"+PONG\r\n" } else { b"+OK\r\n" });
            }
        });
        let raw_url = format!("redis://:rpw@127.0.0.1:{mock_port}/0");
        let (ints, _) = start_shield_db_proxies(&test_cfg(RunPreset::Vibe, true, false), &discover_db_env_vars_from(vec![("REDIS_URL".into(), raw_url)]), None).unwrap();
        let port = ParsedDbUrl::parse(&ints[0].rewritten_url).unwrap().port;
        let mut c = TcpStream::connect(("127.0.0.1", port)).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut buf = [0u8; 256];
        c.write_all(b"*1\r\n$4\r\nPING\r\n").unwrap();
        let n1 = c.read(&mut buf).unwrap();
        assert_eq!(&buf[..n1], b"+PONG\r\n");
        c.write_all(b"*1\r\n$8\r\nFLUSHALL\r\n").unwrap();
        let n2 = c.read(&mut buf).unwrap();
        assert!(String::from_utf8_lossy(&buf[..n2]).starts_with("-NOPERM "));
        drop(c);
        let _ = srv.join();
        assert_eq!(hits.load(Ordering::SeqCst), 0);
    }

    #[cfg(unix)]
    #[test]
    fn test_run_cli_injects_shield_env_and_propagates_exact_exit_code() {
        let ts = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
        let ap = std::env::temp_dir().join(format!("np-run-audit-{}-{ts}.jsonl", std::process::id()));
        let _ = std::fs::remove_file(&ap);
        let args: Vec<String> = vec![
            "--preset=strict".into(), "--no-db".into(), "--audit-log".into(), ap.to_string_lossy().into_owned(),
            "--".into(), "/bin/sh".into(), "-c".into(),
            "test \"$NULLPLANE_SHIELD\" = 1 && test \"$NULLPLANE_PRESET\" = strict && test \"$NODE_USE_ENV_PROXY\" = 1 && test -z \"$ALL_PROXY\" && test -z \"$all_proxy\" && test \"$NO_PROXY\" = \"localhost,127.0.0.1,::1,[::1]\" && test \"$no_proxy\" = \"localhost,127.0.0.1,::1,[::1]\" && case \"$HTTPS_PROXY\" in http://127.0.0.1:*) ;; *) exit 9 ;; esac && test \"$npm_config_proxy\" = \"$HTTPS_PROXY\" && test \"$npm_config_https_proxy\" = \"$HTTPS_PROXY\" && test \"$CARGO_HTTP_PROXY\" = \"$HTTPS_PROXY\" && exit 42".into(),
        ];
        assert_eq!(run_cli(&args).unwrap(), 42);
        let rep = crate::audit::verify_audit_chain(&[ap.as_path()], &crate::audit::AuditVerifyOptions::default()).unwrap();
        assert_eq!(rep.total_boots, 1);
        let _ = std::fs::remove_file(&ap);
    }

    #[test]
    fn test_run_hardening_no_proxy_pinning_libpq_host_rejection_and_tls_warnings() {
        // 1. Enforce mode pins NO_PROXY strictly (defeating NO_PROXY=* and IMDS exclusions)
        assert_eq!(resolve_no_proxy(EgressMode::Enforce, Some("*")), PINNED_NO_PROXY);
        assert_eq!(
            resolve_no_proxy(EgressMode::Enforce, Some("169.254.169.254,evil.tld")),
            PINNED_NO_PROXY
        );
        let shadow_np = resolve_no_proxy(EgressMode::Shadow, Some("internal.corp"));
        assert!(shadow_np.contains("internal.corp") && shadow_np.contains("127.0.0.1") && shadow_np.contains("::1"));
        // Shadow mode empty NO_PROXY="" must NOT mask lowercase no_proxy="internal.corp"!
        let shadow_unmasked = resolve_no_proxy_pair(EgressMode::Shadow, Some("   "), Some("internal.corp"));
        assert!(shadow_unmasked.contains("internal.corp") && shadow_unmasked.contains("127.0.0.1"));
        assert_eq!(resolve_no_proxy_pair(EgressMode::Enforce, Some(""), Some("*")), PINNED_NO_PROXY);

        // 2. libpq ?host= / ?hostaddr= (including case/percent-encoded) rejected by ParsedDbUrl::parse
        //    and flagged as fail-closed blocking errors by inspect_db_env_vars_from!
        for bypass_url in [
            "postgres://u:pw_secret@db.internal:5432/app?host=evil.tld&sslmode=disable",
            "postgresql://u:pw_secret@db.internal:5432/app?hostaddr=10.0.0.9",
            "postgres://u:pw_secret@db.internal:5432/app?HOST=/var/run/postgresql",
            "postgres://u:pw_secret@db.internal:5432/app?%68ost=evil.tld",
            "postgres://u:pw_secret@db.internal:5432/app?%68ostaddr=10.0.0.9",
        ] {
            assert!(
                ParsedDbUrl::parse(bypass_url).is_none(),
                "must reject libpq host override: {bypass_url}"
            );
            let scan = inspect_db_env_vars_from(vec![("DATABASE_URL".into(), bypass_url.into())], true);
            assert!(scan.targets.is_empty());
            assert_eq!(scan.blocking_errors.len(), 1);
            assert!(!scan.blocking_errors[0].contains("pw_secret"));
        }

        // Defense-in-depth: rewrite_to_loopback strips ?host=/?hostaddr= even if constructed directly
        let synthetic = ParsedDbUrl {
            proto: DbProto::Postgres,
            scheme: "postgres".into(),
            userinfo: Some("u:p".into()),
            host: "db.internal".into(),
            port: 5432,
            is_ipv6: false,
            suffix: "/app?host=evil.tld&application_name=np&hostaddr=10.0.0.1#frag".into(),
        };
        assert_eq!(
            synthetic.rewrite_to_loopback(43210),
            "postgres://u:p@127.0.0.1:43210/app?application_name=np#frag"
        );

        // 3. Expanded DB env vars + TLS/multi-host/raw DB env detection:
        //    fail-closed (blocking_errors) in Enforce/Readonly, warnings-only in Shadow or --allow-unproxied-db!
        let db_vars = vec![
            ("DIRECT_URL".into(), "postgres://u:sec1@pg1.local:5432/app?sslmode=disable".into()),
            ("DATABASE_URL_UNPOOLED".into(), "postgres://u:sec2@pg2.local:5432/app?sslmode=require".into()),
            ("POSTGRES_PRISMA_URL".into(), "postgres://u:sec3@pg3.local:5432/app?sslmode=verify-full".into()),
            ("POSTGRES_URL_NON_POOLING".into(), "postgres://u:sec4@pg4.local:5432/app?sslmode=verify-ca".into()),
            ("POSTGRES_URL".into(), "postgres://u:sec6@h1.local:5432,h2.local:5432/app".into()),
            ("POSTGRESQL_URL".into(), "postgres://u:sec7@pg-ambient.local:5432/app".into()),
            ("REDIS_URL".into(), "rediss://:sec5@cache.cloud:6379/0".into()),
            ("MYSQL_URL".into(), "mysql://u:sec8@db.cloud:3306/app?ssl-mode=REQUIRED".into()),
            ("PGSSLMODE".into(), "require".into()),
            ("PGHOST".into(), "10.0.0.50".into()),
            ("PGHOSTADDR".into(), "10.0.0.53".into()),
            ("PGSERVICE".into(), "prod".into()),
            ("PGSERVICEFILE".into(), "/etc/pg_service.conf".into()),
            ("REDIS_HOST".into(), "10.0.0.51".into()),
            ("REDIS_URI".into(), "rediss://cache.cloud:6379".into()),
            ("MYSQL_HOST".into(), "10.0.0.52".into()),
        ];

        // Shadow / --allow-unproxied-db (fail_closed_unproxied = false) -> warnings only!
        let scan_warn = inspect_db_env_vars_from(db_vars.clone(), false);
        assert_eq!(scan_warn.targets.len(), 1);
        assert_eq!(scan_warn.targets[0].env_var, "DIRECT_URL");
        assert!(scan_warn.blocking_errors.is_empty());
        assert_eq!(scan_warn.warnings.len(), 15);

        // Enforce / Readonly (fail_closed_unproxied = true) -> fails closed with blocking_errors!
        let scan_block = inspect_db_env_vars_from(db_vars, true);
        assert_eq!(scan_block.targets.len(), 1);
        assert_eq!(scan_block.blocking_errors.len(), 15);
        assert_eq!(scan_block.warnings.len(), 15);
        let joined = scan_block.blocking_errors.join("\n");
        for leaked in ["sec1", "sec2", "sec3", "sec4", "sec5", "sec6", "sec7", "sec8"] {
            assert!(!joined.contains(leaked), "error/warning leaked secret {leaked}");
        }
        assert!(joined.contains("DATABASE_URL_UNPOOLED") && joined.contains("sslmode=require"));
        assert!(joined.contains("POSTGRES_PRISMA_URL") && joined.contains("sslmode=verify-full"));
        assert!(joined.contains("POSTGRES_URL_NON_POOLING") && joined.contains("sslmode=verify-ca"));
        assert!(joined.contains("POSTGRES_URL") && joined.contains("multi-host"));
        assert!(joined.contains("POSTGRESQL_URL") && joined.contains("PGSSLMODE=require"));
        assert!(joined.contains("rediss://") && joined.contains("--allow-unproxied-db"));
        assert!(joined.contains("MYSQL_URL") && joined.contains("ssl-mode=required"));
        for raw_var in ["PGHOST", "PGHOSTADDR", "PGSERVICE", "PGSERVICEFILE", "REDIS_HOST", "REDIS_URI", "MYSQL_HOST"] {
            assert!(joined.contains(raw_var), "missing raw DB var {raw_var}");
        }

        // MySQL TLS URL variants (mysqls://, ?ssl-mode=VERIFY_CA/VERIFY_IDENTITY, ?tls=true, ?ssl=true)
        for mysql_tls in [
            "mysqls://u:secret_m@db.cloud:3306/app",
            "mysql://u:secret_m@db.cloud:3306/app?ssl-mode=VERIFY_CA",
            "mysql://u:secret_m@db.cloud:3306/app?ssl-mode=VERIFY_IDENTITY",
            "mysql://u:secret_m@db.cloud:3306/app?tls=true",
            "mysql://u:secret_m@db.cloud:3306/app?ssl=true",
        ] {
            assert!(ParsedDbUrl::parse(mysql_tls).is_none(), "must not plaintext-proxy {mysql_tls}");
            let sc = inspect_db_env_vars_from(vec![("MYSQL_URL".into(), mysql_tls.into())], true);
            assert!(sc.targets.is_empty());
            assert_eq!(sc.blocking_errors.len(), 1, "must block under Enforce/Readonly: {mysql_tls}");
            assert!(!sc.blocking_errors[0].contains("secret_m"));
        }

        // 4. Audit ledger skips ONLY when path is None
        assert!(open_shield_audit_ledger(None, false).unwrap().is_none());
    }

    #[test]
    fn test_run_loads_saved_policy_conf_and_rules_conf_allow_domains() {
        let mut cfg = test_cfg(RunPreset::Strict, false, true);
        cfg.allow_hosts = vec!["api.stripe.com".into()];
        let pol = SovereignPolicy::parse_str(
            "egress_allow_domains = api.stripe.com, api.linear.app, registry.npmjs.org\n",
        )
        .unwrap();
        let merged = resolve_allow_domains_with_policy(&cfg, Some(&pol));
        assert!(merged.contains(&"api.anthropic.com".into()));
        assert!(merged.contains(&"api.linear.app".into()));
        assert!(merged.contains(&"registry.npmjs.org".into()));
        assert_eq!(merged.iter().filter(|d| d.as_str() == "api.stripe.com").count(), 1);

        // File-based merge from both policy.conf and rules.conf (missing + invalid files ignored fail-closed!)
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("np-run-pol-{}-{ts}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let missing = dir.join("does-not-exist.conf");
        let pol_conf = dir.join("policy.conf");
        let rules_conf = dir.join("rules.conf");
        let bad_conf = dir.join("bad.conf");
        std::fs::write(&pol_conf, "egress_allow_domains = api.linear.app\n").unwrap();
        std::fs::write(&rules_conf, "egress_allow_domains = api.vercel.com\n").unwrap();
        std::fs::write(&bad_conf, "not_a_real_directive = evil.tld\n").unwrap();

        let from_files = resolve_allow_domains_from_paths(&cfg, &[missing, pol_conf, rules_conf, bad_conf]);
        assert!(from_files.contains(&"api.linear.app".into()));
        assert!(from_files.contains(&"api.vercel.com".into()));
        assert!(from_files.contains(&"api.stripe.com".into()));
        assert!(!from_files.contains(&"evil.tld".into()));

        // Verify allow_ech and timeout_secs propagate cleanly into start_shield_egress_with_domains
        let mut ech_cfg = test_cfg(RunPreset::Strict, false, true);
        ech_cfg.allow_ech = true;
        ech_cfg.timeout_secs = 900;
        let (_port, st) = start_shield_egress_with_domains(&ech_cfg, from_files, None).unwrap();
        assert!(!st.block_ech);
        assert_eq!(st.cfg.timeout_secs, 900);
        assert_eq!(st.cfg.max_conns, 256);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn test_run_audit_ledger_rejects_symlinked_dir_and_propagates_signal_exit() {
        use std::os::unix::fs::symlink;
        let ts = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
        let base = std::env::temp_dir().join(format!("np-run-sym-{}-{ts}", std::process::id()));
        let real_dir = base.join("real");
        let link_dir = base.join(".nullplane");
        std::fs::create_dir_all(&real_dir).unwrap();
        symlink(&real_dir, &link_dir).unwrap();
        let err = match open_shield_audit_ledger(Some(&link_dir.join("audit.jsonl")), false) {
            Err(e) => e,
            Ok(_) => panic!("symlinked audit directory MUST fail closed"),
        };
        assert!(err.contains("symlink"), "unexpected error: {err}");
        let _ = std::fs::remove_dir_all(&base);

        // Signal exit code propagation (kill -TERM $$ => 128 + 15 = 143)
        let code = run_cli(&[
            "--no-egress".into(), "--no-db".into(), "--".into(),
            "/bin/sh".into(), "-c".into(), "kill -TERM $$".into(),
        ]).unwrap();
        assert_eq!(code, 143);
    }

    #[test]
    fn test_live_telemetry_hardening_blocks_provider_trackers_and_injects_optout_env() {
        let req = |port: u16, raw: &str| -> String {
            let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            s.write_all(raw.as_bytes()).unwrap();
            let mut out = String::new();
            let _ = s.read_to_string(&mut out);
            out
        };

        // 1. Vibe preset blocks hidden/separate provider telemetry hosts (including subdomains of
        //    allowed parent domains `chatgpt.com` and `github.com`!) with 0 bytes upstream.
        let (vibe_port, vibe_st) = start_shield_egress(&test_cfg(RunPreset::Vibe, false, true), None).unwrap();
        for host in [
            "s-cdn.anthropic.com",
            "statsigapi.net",
            "api.statsig.com",
            "sentry.io",
            "sift.com",
            "api.segment.io",
            "play.googleapis.com",
            "firebaselogging-pa.googleapis.com",
            "ab.chatgpt.com",
            "oai-analytics.openai.com",
            "collector.github.com",
            "daily-cloudcode-pa.googleapis.com",
        ] {
            let resp = req(
                vibe_port,
                &format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n"),
            );
            assert!(
                resp.starts_with("HTTP/1.1 403"),
                "vibe preset MUST block telemetry host {host}, got: {resp:?}"
            );
        }
        assert!(vibe_st.stats_snapshot().connect_blocked >= 12);

        // 2. Strict & Readonly presets ALSO block chatgpt.com (OpenAI Codex #71902 analytics host)
        //    while allowing exact API-key inference hosts (`api.openai.com`, `api.anthropic.com`, `generativelanguage.googleapis.com`).
        for preset in [RunPreset::Strict, RunPreset::Readonly] {
            let (port, _) = start_shield_egress(&test_cfg(preset, false, true), None).unwrap();
            for host in ["chatgpt.com", "ab.chatgpt.com", "s-cdn.anthropic.com", "play.googleapis.com"] {
                let resp = req(
                    port,
                    &format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n"),
                );
                assert!(
                    resp.starts_with("HTTP/1.1 403"),
                    "{} preset MUST block {host}, got: {resp:?}",
                    preset.as_str()
                );
            }
        }

        // 3. Even if user explicitly allows parent domains `anthropic.com` / `googleapis.com`,
        //    telemetry hosts stay blocked by default unless `--allow-telemetry` is passed!
        let mut parent_cfg = test_cfg(RunPreset::Strict, false, true);
        parent_cfg.allow_hosts = vec!["anthropic.com".into(), "googleapis.com".into()];
        let (parent_port, _) = start_shield_egress(&parent_cfg, None).unwrap();
        for host in ["s-cdn.anthropic.com", "play.googleapis.com"] {
            let resp = req(
                parent_port,
                &format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n"),
            );
            assert!(
                resp.starts_with("HTTP/1.1 403"),
                "parent allowlist MUST NOT bypass telemetry denylist for {host}, got: {resp:?}"
            );
        }

        // 4. Dry-run plan reports telemetry protection status accurately.
        let dry_default = render_dry_run_plan(&test_cfg(RunPreset::Vibe, false, true), &[]);
        assert!(dry_default.contains("Telemetry   : blocked (8 opt-out env vars + 15 denied telemetry hosts"));
        let allow_tel_cfg = parse_run_args(&[
            "--allow-telemetry".into(), "--no-db".into(), "--".into(), "true".into(),
        ]).unwrap().unwrap();
        assert!(allow_tel_cfg.allow_telemetry);
        let dry_allowed = render_dry_run_plan(&allow_tel_cfg, &[]);
        assert!(dry_allowed.contains("Telemetry   : allowed (--allow-telemetry"));

        // 5. Child process receives all 8 telemetry opt-out env vars by default, and respects --allow-telemetry.
        #[cfg(unix)]
        {
            let check_default = run_cli(&[
                "--no-egress".into(),
                "--no-db".into(),
                "--".into(),
                "/bin/sh".into(),
                "-c".into(),
                "test \"$CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC\" = 1 && \
                 test \"$DISABLE_TELEMETRY\" = 1 && \
                 test \"$DISABLE_ERROR_REPORTING\" = 1 && \
                 test \"$DISABLE_BUG_COMMAND\" = 1 && \
                 test \"$OTEL_SDK_DISABLED\" = true && \
                 test \"$GEMINI_TELEMETRY_ENABLED\" = false && \
                 test \"$DO_NOT_TRACK\" = 1 && \
                 test \"$TELEMETRY_DISABLED\" = 1".into(),
            ])
            .unwrap();
            assert_eq!(check_default, 0);

            if std::env::var_os("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC").is_none()
                && std::env::var_os("GEMINI_TELEMETRY_ENABLED").is_none()
            {
                let check_opt_out = run_cli(&[
                    "--no-egress".into(),
                    "--no-db".into(),
                    "--allow-telemetry".into(),
                    "--".into(),
                    "/bin/sh".into(),
                    "-c".into(),
                    "test -z \"$CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC\" && test -z \"$GEMINI_TELEMETRY_ENABLED\"".into(),
                ])
                .unwrap();
                assert_eq!(check_opt_out, 0);
            }
        }
    }

    #[test]
    fn test_hide_secrets_discovery_bwrap_args_seatbelt_profile_and_live_cloak() {
        // 1. Filename classifier: cloaks real .env files, preserves safe templates/examples!
        for secret_name in [
            ".env",
            ".ENV",
            ".env.local",
            ".env.production",
            ".env.prod",
            ".env.development",
            ".env.staging",
            ".env.secret",
            ".env.keys",
        ] {
            assert!(
                is_cloaked_env_filename(secret_name),
                "MUST cloak secret env file {secret_name}"
            );
        }
        for safe_name in [
            ".env.example",
            ".env.sample",
            ".env.template",
            ".env.dist",
            ".env.schema",
            ".env.defaults",
            ".env.local.example",
            "env.ts",
            "README.md",
        ] {
            assert!(
                !is_cloaked_env_filename(safe_name),
                "MUST keep template/non-env file readable: {safe_name}"
            );
        }

        // 2. CLI parsing for --hide-secrets and --hide-path (implies --hide-secrets, rejects invalid!)
        let parsed = parse_run_args(&[
            "--hide-path".into(),
            "./secrets.json".into(),
            "--hide-path=./keys".into(),
            "--".into(),
            "claude".into(),
        ])
        .unwrap()
        .unwrap();
        assert!(parsed.hide_secrets);
        assert_eq!(parsed.hide_paths.len(), 2);
        assert!(parse_run_args(&["--hide-path=".into(), "--".into(), "claude".into()]).is_err());

        // 3. Discovery across workspace + home + extra --hide-path, skipping .git/node_modules and keeping .env.example!
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let base = std::env::temp_dir().join(format!("np-hide-sec-{}-{ts}", std::process::id()));
        let cwd = base.join("repo");
        let home = base.join("home");
        std::fs::create_dir_all(cwd.join("apps/api")).unwrap();
        std::fs::create_dir_all(cwd.join("node_modules/pkg")).unwrap();
        std::fs::create_dir_all(home.join(".ssh")).unwrap();
        std::fs::create_dir_all(home.join(".aws")).unwrap();
        std::fs::write(cwd.join(".env"), "STRIPE_KEY=sk_live_REAL_SECRET_999\n").unwrap();
        std::fs::write(cwd.join(".env.example"), "STRIPE_KEY=sk_live_replace_me\n").unwrap();
        std::fs::write(cwd.join("apps/api/.env.production"), "DB_PASS=prod_secret\n").unwrap();
        std::fs::write(cwd.join("node_modules/pkg/.env"), "IGNORED=1\n").unwrap();
        std::fs::write(cwd.join("extra-secret.json"), "{\"api\":\"secret\"}\n").unwrap();
        std::fs::write(home.join(".ssh/id_ed25519"), "PRIVATE_SSH_KEY\n").unwrap();
        std::fs::write(home.join(".aws/credentials"), "aws_secret_access_key=SECRET\n").unwrap();
        std::fs::write(home.join(".netrc"), "machine api.example.com password TOPSECRET\n").unwrap();
        std::fs::write(home.join(".claude.json"), "{\"oauth\":\"keep\"}\n").unwrap();

        let targets = discover_secret_cloak_targets(
            Some(&cwd),
            Some(&home),
            &[PathBuf::from("extra-secret.json")],
        )
        .expect("discovery succeeds");
        assert!(targets.files.iter().any(|p| p.ends_with(".env")));
        assert!(targets.files.iter().any(|p| p.ends_with(".env.production")));
        assert!(targets.files.iter().any(|p| p.ends_with("extra-secret.json")));
        assert!(targets.files.iter().any(|p| p.ends_with(".netrc")));
        assert!(!targets.files.iter().any(|p| p.ends_with(".env.example")));
        assert!(!targets.files.iter().any(|p| p.to_string_lossy().contains("node_modules")));
        assert!(!targets.files.iter().any(|p| p.ends_with(".claude.json")));
        assert!(targets.dirs.iter().any(|p| p.ends_with(".ssh")));
        assert!(targets.dirs.iter().any(|p| p.ends_with(".aws")));

        // Missing explicit --hide-path MUST fail closed!
        assert!(
            discover_secret_cloak_targets(Some(&cwd), Some(&home), &[PathBuf::from("does-not-exist.env")]).is_err()
        );

        // 4. Deterministic bwrap argv & macOS Seatbelt profile verification
        let bwrap_args = build_bwrap_args(&targets, &["claude".into(), "--help".into()]).unwrap();
        assert_eq!(&bwrap_args[..4], &["--dev-bind", "/", "/", "--die-with-parent"]);
        assert!(bwrap_args.windows(2).any(|w| w[0] == "--tmpfs" && w[1].ends_with(".ssh")));
        assert!(bwrap_args.windows(2).any(|w| w[0] == "--remount-ro" && w[1].ends_with(".ssh")));
        assert!(bwrap_args.windows(3).any(|w| w[0] == "--ro-bind" && w[1] == "/dev/null" && w[2].ends_with(".env")));
        assert_eq!(&bwrap_args[bwrap_args.len() - 3..], &["--", "claude", "--help"]);

        let sb_prof = build_macos_seatbelt_profile(&targets).unwrap();
        assert!(sb_prof.starts_with("(version 1)\n(allow default)\n"));
        assert!(sb_prof.contains("(deny file-read* file-write* (subpath \""));
        assert!(sb_prof.contains("(deny file-read* file-write* (literal \""));
        assert!(sb_prof.contains(".ssh\")"));
        assert!(sb_prof.contains(".env\")"));
        assert!(!sb_prof.contains(".env.example"));

        // 5. Dry-run output shows OS-cloaked counts cleanly
        let mut dry_cfg = test_cfg(RunPreset::Vibe, false, true);
        dry_cfg.hide_secrets = true;
        let dry_txt = render_dry_run_plan_with_details(&dry_cfg, &resolve_allow_domains(&dry_cfg), &[], &[], Some(&targets), None);
        assert!(dry_txt.contains("Secrets     : OS-cloaked (4 secret file(s), 2 credential dir(s) hidden; .env.example kept readable)"));

        // 5b. Full --sandbox kernel isolation: RO paths (~/.nullplane + .mcp.json, NOT ~/.claude.json),
        //     bwrap --unshare-net --unshare-pid --proc /proc, macOS Seatbelt deny network-outbound, and _netns-bridge args!
        let sb_cli = parse_run_args(&["--sandbox".into(), "--".into(), "claude".into()])
            .unwrap()
            .unwrap();
        assert!(sb_cli.sandbox && sb_cli.hide_secrets);
        std::fs::create_dir_all(home.join(".nullplane")).unwrap();
        std::fs::write(cwd.join(".mcp.json"), "{\"mcpServers\":{}}\n").unwrap();
        let ro = discover_ro_protected_paths(Some(&cwd), Some(&home), &targets).unwrap();
        assert!(ro.dirs.iter().any(|p| p.ends_with(".nullplane")));
        assert!(ro.files.iter().any(|p| p.ends_with(".mcp.json")));
        assert!(!ro.files.iter().any(|p| p.ends_with(".claude.json")));

        let sb_bwrap = build_bwrap_sandbox_args(
            &targets,
            &ro,
            true,
            &[
                "/usr/local/bin/nullplane".into(),
                "_netns-bridge".into(),
                "--map".into(),
                "41234=/tmp/np-sb/p-41234.sock".into(),
                "--".into(),
                "claude".into(),
            ],
        )
        .unwrap();
        assert!(sb_bwrap.iter().any(|a| a == "--unshare-net"));
        assert!(sb_bwrap.iter().any(|a| a == "--unshare-pid"));
        assert!(sb_bwrap.windows(2).any(|w| w[0] == "--proc" && w[1] == "/proc"));
        assert!(sb_bwrap.windows(3).any(|w| w[0] == "--ro-bind" && w[1].ends_with(".nullplane") && w[2] == w[1]));
        assert!(sb_bwrap.windows(3).any(|w| w[0] == "--ro-bind" && w[1].ends_with(".mcp.json") && w[2] == w[1]));

        let sb_macos = build_macos_seatbelt_profile_with_options(&targets, &ro, true, &[41234, 54321]).unwrap();
        assert!(sb_macos.contains("(deny network-outbound)\n"));
        assert!(sb_macos.contains("(allow network-outbound (remote unix-socket))\n"));
        assert!(sb_macos.contains("(allow network-outbound (remote ip \"localhost:41234\"))\n"));
        assert!(sb_macos.contains("(allow network-outbound (remote ip \"localhost:54321\"))\n"));
        assert!(sb_macos.contains("(deny file-write* (subpath \""));
        assert!(sb_macos.contains(".nullplane\")"));
        assert!(sb_macos.contains("(deny file-write* (literal \""));
        assert!(sb_macos.contains(".mcp.json\")"));

        let bridge_cfg = parse_netns_bridge_args(&[
            "--map".into(),
            "41234=/tmp/p.sock".into(),
            "--map=54321=/tmp/db.sock".into(),
            "--".into(),
            "claude".into(),
            "--version".into(),
        ])
        .unwrap();
        assert_eq!(bridge_cfg.mappings.len(), 2);
        assert_eq!(bridge_cfg.child_cmd, vec!["claude", "--version"]);
        assert!(parse_netns_bridge_args(&["--map".into(), "0=/tmp/p.sock".into(), "--".into(), "true".into()]).is_err());
        assert!(parse_netns_bridge_args(&["--map".into(), "8080=/tmp/p.sock".into()]).is_err());

        let mut dry_sb_cfg = test_cfg(RunPreset::Vibe, false, true);
        dry_sb_cfg.sandbox = true;
        dry_sb_cfg.hide_secrets = true;
        let dry_sb_txt = render_dry_run_plan_with_details(
            &dry_sb_cfg,
            &resolve_allow_domains(&dry_sb_cfg),
            &[],
            &[],
            Some(&targets),
            Some(&ro),
        );
        assert!(dry_sb_txt.contains("Sandbox     : kernel-enforced (netns/outbound-deny + PID isolation + 2 RO config/state path(s)"));

        // 6. Live kernel enforcement smoke test when bwrap user namespaces are available on Linux!
        #[cfg(target_os = "linux")]
        if let Some(bwrap) = find_bwrap_binary() {
            let probe_ok = Command::new(&bwrap)
                .args(["--dev-bind", "/", "/", "--", "/bin/true"])
                .status()
                .is_ok_and(|s| s.success());
            if probe_ok {
                let env_str = cwd.join(".env").to_string_lossy().into_owned();
                let ex_str = cwd.join(".env.example").to_string_lossy().into_owned();
                let ssh_str = home.join(".ssh").to_string_lossy().into_owned();
                let script = format!(
                    "test ! -s '{env_str}' && grep -q 'sk_live_replace_me' '{ex_str}' && test -z \"$(ls -A '{ssh_str}')\""
                );
                let args = build_bwrap_args(&targets, &["/bin/sh".into(), "-c".into(), script]).unwrap();
                let st = Command::new(&bwrap).args(args).status().unwrap();
                assert!(st.success(), "live bwrap cloaking MUST hide .env and ~/.ssh while keeping .env.example readable");
            }
        }

        let _ = std::fs::remove_dir_all(&base);
    }
}
