//! `nullplane`: Deterministic wire-level runtime firewall for AI agents
//! (MCP, PostgreSQL, MySQL, Redis, HTTP/Envoy, A2A) in zero-dependency `#![forbid(unsafe_code)]` Rust.
//!
//! Operates standalone with deterministic L1 wire inspection, L2 Sovereign Policy/DLP,
//! CaMeL information-flow provenance, cross-turn secret taint tracking, SHA-256 hash-chained
//! audit logs, and RFC 5424 Syslog alerting.

#![forbid(unsafe_code)]

pub mod a2a;
pub mod audit;
pub mod camel;
pub mod console;
pub mod demo;
mod doctor;
pub mod egress;
pub mod features;
pub mod hash;
pub mod mcp;
pub mod mcp_wrap;
pub mod mysql;
pub mod platform;
pub mod policy;
pub mod policy_file;
pub mod pool;
pub mod postgres;
pub mod proxy_v2;
pub mod redis;
pub mod run;
pub mod sbom;
pub mod scan;
pub mod server;
pub mod siem;
pub mod tracker;
pub mod transport;
#[cfg(test)]
mod fuzz_tests;
#[cfg(kani)]
mod proofs;

use audit::{AuditLedger, AuditVerifyOptions, verify_audit_chain};
use policy::GuardMode;
use policy_file::SovereignPolicy;
use pool::GuardPool;
use siem::{SiemAlerter, SiemConfig};
use std::path::PathBuf;
use std::sync::Arc;

pub fn run() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        print_usage();
        std::process::exit(1);
    }

    if args[1] == "scan" {
        match scan::run_scan_cli(&args[2..]) {
            Ok(code) => {
                if code != 0 {
                    std::process::exit(code);
                }
                return;
            }
            Err(e) => {
                eprintln!("error: {e}");
                std::process::exit(1);
            }
        }
    }

    if args[1] == "run" {
        match run::run_cli(&args[2..]) {
            Ok(code) => {
                if code != 0 {
                    std::process::exit(code);
                }
                return;
            }
            Err(e) => {
                eprintln!("error: {e}");
                std::process::exit(1);
            }
        }
    }

    if args[1] == "_netns-bridge" {
        match run::run_netns_bridge_cli(&args[2..]) {
            Ok(code) => {
                if code != 0 {
                    std::process::exit(code);
                }
                return;
            }
            Err(e) => {
                eprintln!("error: {e}");
                std::process::exit(1);
            }
        }
    }

    if let Err(e) = dispatch_cli(&args[1..]) {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

pub fn dispatch_cli(args: &[String]) -> Result<(), String> {
    let Some(cmd) = args.first() else {
        print_usage();
        return Err("missing subcommand".into());
    };
    let sub_args = &args[1..];
    let sub_help_requested = sub_args
        .split(|a| a == "--")
        .next()
        .unwrap_or(sub_args)
        .iter()
        .any(|a| a == "-h" || a == "--help");
    match cmd.as_str() {
        "-h" | "--help" | "help" => {
            print_usage_stdout();
            Ok(())
        }
        "-V" | "--version" => {
            println!("nullplane {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        "envoy" => cmd_run(sub_args, RunKind::Envoy),
        "proxy" | "serve" => cmd_run(sub_args, RunKind::Proxy),
        "postgres" => cmd_run(sub_args, RunKind::Postgres),
        "redis" => cmd_run(sub_args, RunKind::Redis),
        "mysql" => cmd_run(sub_args, RunKind::Mysql),
        "mcp" => cmd_run(sub_args, RunKind::Mcp),
        "mcp-stdio" => cmd_run(sub_args, RunKind::McpStdio),
        "mcp-wrap" => mcp_wrap::cmd_mcp_wrap(sub_args),
        "a2a-proxy" => a2a::cmd_a2a_proxy(sub_args),
        "egress" => egress::cmd_egress(sub_args),
        "init" => mcp_wrap::cmd_init(sub_args),
        "protect" => mcp_wrap::cmd_protect(sub_args),
        "unprotect" => mcp_wrap::cmd_unprotect(sub_args),
        "allow" => policy_file::cmd_allow(sub_args),
        "run" => run::cmd_run(sub_args),
        "scan" => scan::cmd_scan(sub_args),
        "console" => console::cmd_console(sub_args),
        "demo" => demo::cmd_demo(sub_args),
        "verify-audit" => cmd_verify_audit(sub_args),
        "verify-license" => features::cmd_verify_license(sub_args),
        "keygen" | "tls-keygen" => {
            if sub_help_requested {
                print_usage_stdout();
                return Ok(());
            }
            Err(format!(
                "{} Use OpenSSL (`openssl genpkey` / `openssl req`), mkcert, or Sigstore `cosign` for asymmetric keys and TLS certificates.",
                transport::BUILTIN_TLS_REMOVED_MSG
            ))
        }
        "doctor" => doctor::cmd_doctor(sub_args),
        "sbom" => {
            if sub_help_requested {
                print_usage_stdout();
                return Ok(());
            }
            sbom::run_sbom(sub_args)
        }
        _ => {
            print_usage();
            Err(format!("unknown subcommand '{cmd}'"))
        }
    }
}

#[derive(Clone, Copy)]
enum RunKind {
    Envoy,
    Proxy,
    Postgres,
    Redis,
    Mysql,
    Mcp,
    McpStdio,
}

fn usage_text() -> String {
    let mut s = String::new();
    use std::fmt::Write;
    let _ = writeln!(
        s,
        "nullplane v{} - Deterministic wire-level runtime firewall for AI agents",
        env!("CARGO_PKG_VERSION")
    );
    let _ = writeln!(
        s,
        "Zero external crates | Zero hand-rolled encryption | #![forbid(unsafe_code)] | Apache-2.0"
    );
    let _ = writeln!(s);
    let _ = writeln!(s, "Usage:");
    let _ = writeln!(s, "  nullplane <command> [options]");
    let _ = writeln!(s, "  nullplane --help | -h | --version | -V");
    let _ = writeln!(s);
    let _ = writeln!(s, "Core Commands (AI Agents, MCP, Databases, HTTP/A2A):");
    let _ = writeln!(s, "{}", demo::demo_usage_line());
    let _ = writeln!(s, "{}", run::run_usage_line());
    let _ = writeln!(s, "{}", scan::scan_usage_line());
    let _ = writeln!(s, "{}", mcp_wrap::init_usage_line());
    let _ = writeln!(s, "{}", mcp_wrap::protect_usage_line());
    let _ = writeln!(s, "{}", mcp_wrap::unprotect_usage_line());
    let _ = writeln!(s, "{}", policy_file::allow_usage_line());
    let _ = writeln!(s, "{}", mcp_wrap::mcp_wrap_usage_line());
    let _ = writeln!(s, "  nullplane mcp          --bind <addr> --upstream <addr> [--mode shadow|hybrid] [--readonly] [--camel-mode off|audit|balanced|strict] [--policy <rules.conf>]");
    let _ = writeln!(s, "  nullplane mcp-stdio    [--mode shadow|hybrid] [--readonly] [--camel-mode off|audit|balanced|strict] [--policy <rules.conf>] -- <cmd...>");
    let _ = writeln!(s, "  nullplane postgres     --bind <addr> --upstream <addr> [--mode shadow|hybrid] [--readonly] [--policy <rules.conf>] [--audit-log <audit.jsonl>]");
    let _ = writeln!(s, "  nullplane mysql        --bind <addr> --upstream <addr> [--mode shadow|hybrid] [--readonly] [--policy <rules.conf>] [--audit-log <audit.jsonl>]");
    let _ = writeln!(s, "  nullplane redis        --bind <addr> --upstream <addr> [--mode shadow|hybrid] [--readonly] [--policy <rules.conf>] [--audit-log <audit.jsonl>]");
    let _ = writeln!(s, "  nullplane proxy        --bind <addr|unix:path> --upstream <addr> [--mode shadow|hybrid] [--tls-offload] [--policy <rules.conf>]");
    let _ = writeln!(s, "  nullplane envoy        --bind <addr|unix:path> [--envoy-prefix /_ext_authz] [--mode shadow|hybrid] [--tls-offload] [--policy <rules.conf>]");
    let _ = writeln!(s, "{}", a2a::a2a_proxy_usage_line());
    let _ = writeln!(s, "{}", egress::egress_usage_line());
    let _ = writeln!(s, "{}", console::console_usage_line());
    let _ = writeln!(s, "  nullplane verify-audit <seg0.sealed> [... <active.jsonl>] [--expected-policy-sha256 <64-hex>]");
    let _ = writeln!(s, "{}", features::verify_license_usage_line());
    let _ = writeln!(s, "  nullplane doctor       [--policy <rules.conf>] [--json]");
    let _ = writeln!(s);
    let _ = writeln!(s, "Supply-Chain & SBOM:");
    let _ = writeln!(s, "  nullplane sbom         [--format cyclonedx|spdx] [--cargo-lock <Cargo.lock>] [--transport-profile fips_offload_proxy_v2|loopback_uds] [-o <sbom.cdx.json>]");
    let _ = writeln!(s);
    let _ = writeln!(s, "Common Runtime Flags (all live proxies):");
    let _ = writeln!(s, "  --rules-only                     Run deterministic L1 wire + L2 policy/DLP (default in Open Core)");
    let _ = writeln!(s, "  --mode shadow|hybrid             Start non-blocking in shadow mode (log WOULD_BLOCK without dropping traffic)");
    let _ = writeln!(s, "  --max-conns <1..=4096>           Global concurrent connection cap (--max-per-ip <1..=4096>; --no-loopback-behavioral-ban)");
    let _ = writeln!(s, "  --audit-log <audit.jsonl>        Hash-chained tamper-evident audit log (verify offline with `nullplane verify-audit`)");
    let _ = writeln!(s, "  --syslog <udp|tcp://h:p>         RFC 5424 SIEM alerting (--syslog-all for ALLOW+BLOCK)");
    let _ = writeln!(s);
    let _ = writeln!(s, "TLS & Transport Note:");
    let _ = writeln!(s, "  Nullplane intentionally contains zero hand-rolled encryption, TLS, or asymmetric cryptography");
    let _ = writeln!(s, "  (keyless NIST FIPS 180-4 SHA-256 and SHA-512 hashing only). Bind on loopback/WireGuard, or");
    let _ = writeln!(s, "  terminate external/FIPS 140-3 TLS on an audited terminator (Envoy, Caddy, Nginx, HAProxy) with");
    let _ = writeln!(s, "  --tls-offload (PROXY Protocol v2 over 0600 unix:<path> for proxy/envoy).");
    s
}

fn print_usage() {
    eprint!("{}", usage_text());
}

fn print_usage_stdout() {
    print!("{}", usage_text());
}

fn cmd_verify_audit(args: &[String]) -> Result<(), String> {
    let mut paths: Vec<PathBuf> = Vec::new();
    let mut opts = AuditVerifyOptions::default();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_usage_stdout();
                return Ok(());
            }
            "--expected-model-sha256" => {
                if opts.expected_model_sha256.is_some() {
                    return Err("duplicate --expected-model-sha256 flag".into());
                }
                i += 1;
                opts.expected_model_sha256 = Some(
                    args.get(i)
                        .ok_or("missing 64-hex digest after --expected-model-sha256")?
                        .clone(),
                );
            }
            "--expected-policy-sha256" => {
                if opts.expected_policy_sha256.is_some() {
                    return Err("duplicate --expected-policy-sha256 flag".into());
                }
                i += 1;
                opts.expected_policy_sha256 = Some(
                    args.get(i)
                        .ok_or("missing 64-hex digest after --expected-policy-sha256")?
                        .clone(),
                );
            }
            "--expected-pcr16" => {
                i += 1;
                let spec = args
                    .get(i)
                    .ok_or("missing <slot>:<epoch>:<64-hex> after --expected-pcr16")?;
                let parts: Vec<&str> = spec.split(':').collect();
                if parts.len() != 3 {
                    return Err(format!(
                        "--expected-pcr16 expects <slot>:<epoch>:<64-hex>, got '{spec}'"
                    ));
                }
                let eid: usize = parts[0]
                    .parse()
                    .map_err(|_| "invalid slot_id in --expected-pcr16")?;
                let ep: u64 = parts[1]
                    .parse()
                    .map_err(|_| "invalid boot_epoch in --expected-pcr16")?;
                opts.expected_pcr16.push((eid, ep, parts[2].to_string()));
            }
            arg if arg.starts_with('-') => {
                return Err(format!("unknown verify-audit flag '{arg}'"));
            }
            arg => {
                paths.push(PathBuf::from(arg));
            }
        }
        i += 1;
    }

    if paths.is_empty() {
        return Err(
            "usage: nullplane verify-audit <seg0.sealed> [... <active.jsonl>] [--expected-policy-sha256 <64-hex>] [--expected-model-sha256 <64-hex>]"
                .into(),
        );
    }
    let path_refs: Vec<&std::path::Path> = paths.iter().map(PathBuf::as_path).collect();
    let rep = verify_audit_chain(&path_refs, &opts)?;
    print!("{}", format_verify_audit_summary(&path_refs, &rep));
    Ok(())
}

pub fn format_verify_audit_summary(
    path_refs: &[&std::path::Path],
    rep: &audit::AuditVerifyReport,
) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(512);
    let all_epochs_software_only = !rep.enclave_epochs.is_empty()
        && rep.enclave_epochs.iter().all(|e| {
            e.attestation_mode.as_deref()
                == Some(audit::AttestationMode::SoftwareHashChainOnly.as_str())
        });
    let is_software_only = rep.attested_verdicts == 0
        && (rep.software_chained_verdicts > 0 || all_epochs_software_only);
    let is_mixed = !is_software_only && rep.software_chained_verdicts > 0;

    let _ = writeln!(out, "==========================================================================");
    if is_software_only {
        let _ = writeln!(out, " NULLPLANE CRYPTOGRAPHIC AUDIT HASH-CHAIN VERIFICATION (SOFTWARE-ONLY)");
    } else if is_mixed {
        let _ = writeln!(out, " NULLPLANE CRYPTOGRAPHIC AUDIT VERIFICATION (MIXED SOFTWARE + ATTESTED)");
    } else {
        let _ = writeln!(out, " NULLPLANE CRYPTOGRAPHIC AUDIT HASH-CHAIN VERIFICATION");
    }
    let _ = writeln!(out, "==========================================================================");
    if is_software_only {
        let _ = writeln!(
            out,
            " Status           : SHA-256 HASH CHAIN VALID (TPM 2.0: NOT_APPLICABLE_SOFTWARE_ONLY)"
        );
    } else if is_mixed {
        let _ = writeln!(
            out,
            " Status           : VALID (MIXED: attested={}, software_only={})",
            rep.attested_verdicts, rep.software_chained_verdicts
        );
    } else {
        let _ = writeln!(out, " Status           : VALID (full-metadata SHA-256 hash chain verified)");
    }
    if path_refs.len() > 1 {
        let _ = writeln!(out, " Segments Verified: {} ordered audit segments", path_refs.len());
    }
    let _ = writeln!(out, " Boot Geneses     : {}", rep.total_boots);
    if is_software_only {
        let _ = writeln!(
            out,
            " Chained Verdicts : {} (software hash-chain only; attested_verdicts=0)",
            rep.total_verdicts
        );
    } else {
        let _ = writeln!(out, " Verified Verdicts: {}", rep.total_verdicts);
    }
    if !rep.attested_policies_sha256.is_empty() {
        let _ = writeln!(out, " Policy SHA-256   : {}", rep.attested_policies_sha256.join(", "));
    }
    for (eid, epoch, digest) in &rep.final_pcr16 {
        if is_software_only {
            let _ = writeln!(
                out,
                " Software Chain #{eid} (epoch {epoch}) Final Digest = {digest} (TPM 2.0: NOT_APPLICABLE_SOFTWARE_ONLY)"
            );
        } else {
            let _ = writeln!(out, " Chain #{eid} (epoch {epoch}) Final Digest = {digest}");
        }
    }
    let _ = writeln!(out, "==========================================================================");
    out
}

fn cmd_run(args: &[String], kind: RunKind) -> Result<(), String> {
    let mut mode = GuardMode::Hybrid;
    let mut max_conns_override: Option<usize> = None;
    let mut max_per_ip_override: Option<usize> = None;
    let mut no_loopback_behavioral_ban = false;
    let mut bind_addr = match kind {
        RunKind::Envoy => "127.0.0.1:9001".to_string(),
        RunKind::Postgres => "127.0.0.1:15432".to_string(),
        RunKind::Redis => "127.0.0.1:16379".to_string(),
        RunKind::Mysql => "127.0.0.1:13306".to_string(),
        RunKind::Mcp => "127.0.0.1:8090".to_string(),
        RunKind::Proxy | RunKind::McpStdio => "127.0.0.1:8088".to_string(),
    };
    let mut envoy_prefix = "/_ext_authz".to_string();
    let mut upstream = match kind {
        RunKind::Postgres => "127.0.0.1:15433".to_string(),
        RunKind::Redis => "127.0.0.1:16380".to_string(),
        RunKind::Mysql => "127.0.0.1:13307".to_string(),
        RunKind::Mcp => "127.0.0.1:8091".to_string(),
        RunKind::Proxy | RunKind::Envoy | RunKind::McpStdio => "127.0.0.1:8000".to_string(),
    };
    let mut readonly_mode = false;
    let mut severity_threshold: u8 = 7;
    let mut severity_threshold_seen = false;
    let mut policy_path: Option<PathBuf> = None;
    let mut allow_tools: Vec<String> = Vec::new();
    let mut allow_tool_flag_seen = false;
    let mut camel_mode_override: Option<camel::CamelPolicyMode> = None;
    let mut allow_origins: Vec<String> = Vec::new();
    let mut allow_origin_flag_seen = false;
    let mut preserve_host = false;
    let mut trust_loopback_xff = false;
    let mut max_req_bytes_override: Option<usize> = None;
    let mut max_resp_bytes_override: Option<usize> = None;
    let mut upstream_timeout_secs_override: Option<u64> = None;
    let mut mcp_wrap_mode = matches!(kind, RunKind::McpStdio);
    let mut mcp_wrap_cmd: Vec<String> = Vec::new();
    let mut audit_log: Option<PathBuf> = None;
    let mut audit_max_bytes: Option<u64> = None;
    let mut audit_max_segments: Option<usize> = None;
    let mut audit_sync_mode = audit::AuditSyncMode::Every;
    let mut audit_sync_mode_seen = false;
    let mut audit_reopen_verify = audit::AuditReopenVerify::Full;
    let mut audit_reopen_verify_seen = false;
    let mut syslog_target: Option<String> = None;
    let mut syslog_all = false;
    let mut status_bind: Option<String> = None;
    let mut tls_offload = false;
    let mut tls_offload_require_mtls = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_usage_stdout();
                return Ok(());
            }
            "--bind" => {
                i += 1;
                bind_addr = args.get(i).ok_or("missing bind")?.clone();
            }
            "--envoy-prefix" => {
                i += 1;
                envoy_prefix = args.get(i).ok_or("missing envoy-prefix")?.clone();
            }
            "--upstream" => {
                i += 1;
                upstream = args.get(i).ok_or("missing upstream")?.clone();
            }
            "--audit-log" => {
                i += 1;
                audit_log = Some(PathBuf::from(args.get(i).ok_or("missing path after --audit-log")?));
            }
            "--audit-max-bytes" => {
                if audit_max_bytes.is_some() {
                    return Err("duplicate --audit-max-bytes flag".into());
                }
                i += 1;
                let v: u64 = args
                    .get(i)
                    .ok_or("missing byte limit (0 or >= 512) after --audit-max-bytes")?
                    .parse()
                    .map_err(|_| "invalid --audit-max-bytes (must be 0 or >= 512)")?;
                if v != 0 && v < 512 {
                    return Err(format!(
                        "--audit-max-bytes must be 0 (disabled) or >= 512 bytes (got {v})"
                    ));
                }
                audit_max_bytes = Some(v);
            }
            "--audit-max-segments" => {
                if audit_max_segments.is_some() {
                    return Err("duplicate --audit-max-segments flag".into());
                }
                i += 1;
                let v: usize = args
                    .get(i)
                    .ok_or("missing segment count (1..=100000) after --audit-max-segments")?
                    .parse()
                    .map_err(|_| "invalid --audit-max-segments (must be 1..=100000)")?;
                if v == 0 || v > 100_000 {
                    return Err(format!(
                        "--audit-max-segments must be in 1..=100000 (got {v})"
                    ));
                }
                audit_max_segments = Some(v);
            }
            "--audit-sync-mode" => {
                if audit_sync_mode_seen {
                    return Err("duplicate --audit-sync-mode flag".into());
                }
                audit_sync_mode_seen = true;
                i += 1;
                let v = args
                    .get(i)
                    .ok_or("missing mode (every|batch-ms) after --audit-sync-mode")?;
                audit_sync_mode = audit::AuditSyncMode::parse_cli(v)?;
            }
            "--audit-reopen-verify" => {
                if audit_reopen_verify_seen {
                    return Err("duplicate --audit-reopen-verify flag".into());
                }
                audit_reopen_verify_seen = true;
                i += 1;
                let v = args
                    .get(i)
                    .ok_or("missing mode (full|tail) after --audit-reopen-verify")?;
                audit_reopen_verify = audit::AuditReopenVerify::parse_cli(v)?;
            }
            "--policy" => {
                i += 1;
                policy_path = Some(PathBuf::from(args.get(i).ok_or("missing path after --policy")?));
            }
            "--syslog" => {
                i += 1;
                syslog_target = Some(args.get(i).ok_or("missing target after --syslog")?.clone());
            }
            "--syslog-all" => syslog_all = true,
            "--readonly" => readonly_mode = true,
            "--allow-tool" => {
                allow_tool_flag_seen = true;
                i += 1;
                let spec = args.get(i).ok_or("missing tool name(s) after --allow-tool")?;
                let mut added = 0usize;
                for t in spec.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    allow_tools.push(t.to_string());
                    added += 1;
                }
                if added == 0 {
                    return Err("--allow-tool must specify at least one non-empty tool name".into());
                }
            }
            "--allow-origin" => {
                allow_origin_flag_seen = true;
                i += 1;
                let spec = args
                    .get(i)
                    .ok_or("missing origin URL(s) after --allow-origin")?;
                let mut added = 0usize;
                for raw_o in spec.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    if !(raw_o.starts_with("http://") || raw_o.starts_with("https://"))
                        || raw_o.bytes().any(|b| b <= 0x20 || b >= 0x7F)
                    {
                        return Err(format!(
                            "invalid --allow-origin value '{raw_o}' (expected http:// or https:// origin)"
                        ));
                    }
                    allow_origins.push(raw_o.trim_end_matches('/').to_string());
                    added += 1;
                }
                if added == 0 {
                    return Err("--allow-origin must specify at least one origin".into());
                }
            }
            "--preserve-host" => preserve_host = true,
            "--trust-loopback-xff" => trust_loopback_xff = true,
            "--max-req-bytes" => {
                if max_req_bytes_override.is_some() {
                    return Err("duplicate --max-req-bytes flag".into());
                }
                i += 1;
                let v: usize = args
                    .get(i)
                    .ok_or("missing byte limit (1024..=33554432) after --max-req-bytes")?
                    .parse()
                    .map_err(|_| "invalid --max-req-bytes (must be integer in 1024..=33554432)")?;
                if !(1024..=33_554_432).contains(&v) {
                    return Err(format!(
                        "--max-req-bytes must be in 1024..=33554432 (got {v})"
                    ));
                }
                max_req_bytes_override = Some(v);
            }
            "--max-resp-bytes" => {
                if max_resp_bytes_override.is_some() {
                    return Err("duplicate --max-resp-bytes flag".into());
                }
                i += 1;
                let v: usize = args
                    .get(i)
                    .ok_or("missing byte limit (4096..=67108864) after --max-resp-bytes")?
                    .parse()
                    .map_err(|_| "invalid --max-resp-bytes (must be integer in 4096..=67108864)")?;
                if !(4096..=67_108_864).contains(&v) {
                    return Err(format!(
                        "--max-resp-bytes must be in 4096..=67108864 (got {v})"
                    ));
                }
                max_resp_bytes_override = Some(v);
            }
            "--upstream-timeout-secs" => {
                if upstream_timeout_secs_override.is_some() {
                    return Err("duplicate --upstream-timeout-secs flag".into());
                }
                i += 1;
                let v: u64 = args
                    .get(i)
                    .ok_or("missing seconds (1..=3600) after --upstream-timeout-secs")?
                    .parse()
                    .map_err(|_| "invalid --upstream-timeout-secs (must be integer in 1..=3600)")?;
                if !(1..=3600).contains(&v) {
                    return Err(format!(
                        "--upstream-timeout-secs must be in 1..=3600 (got {v})"
                    ));
                }
                upstream_timeout_secs_override = Some(v);
            }
            "--wrap" => mcp_wrap_mode = true,
            "--" => {
                mcp_wrap_cmd = args[i + 1..].to_vec();
                break;
            }
            "--camel-mode" => {
                if camel_mode_override.is_some() {
                    return Err("duplicate --camel-mode flag".into());
                }
                i += 1;
                let m = args
                    .get(i)
                    .ok_or("missing mode (off|audit|balanced|strict) after --camel-mode")?;
                camel_mode_override = Some(camel::CamelPolicyMode::parse(m)?);
            }
            arg if arg.starts_with("--camel-mode=") => {
                if camel_mode_override.is_some() {
                    return Err("duplicate --camel-mode flag".into());
                }
                let m = arg.strip_prefix("--camel-mode=").unwrap_or("");
                camel_mode_override = Some(camel::CamelPolicyMode::parse(m)?);
            }
            "--severity-threshold" => {
                if severity_threshold_seen {
                    return Err("duplicate --severity-threshold flag".into());
                }
                severity_threshold_seen = true;
                i += 1;
                let v: u8 = args
                    .get(i)
                    .ok_or("missing integer 1..=10 after --severity-threshold")?
                    .parse()
                    .map_err(|_| "invalid --severity-threshold (must be 1..=10)")?;
                if !(1..=10).contains(&v) {
                    return Err(format!("--severity-threshold must be in 1..=10 (got {v})"));
                }
                severity_threshold = v;
            }
            "--status-bind" => {
                if status_bind.is_some() {
                    return Err("duplicate --status-bind flag".into());
                }
                i += 1;
                status_bind = Some(
                    args.get(i)
                        .ok_or("missing loopback <ip:port> after --status-bind")?
                        .clone(),
                );
            }
            "--tls-cert"
            | "--tls-key"
            | "--tls-self-signed"
            | "--tls-san"
            | "--tls-client-ca"
            | "--tls-pq-only"
            | "--tls-direct"
            | "--upstream-tls"
            | "--upstream-ca"
            | "--upstream-sni"
            | "--upstream-client-cert"
            | "--upstream-client-key"
            | "--upstream-pq-only" => {
                return Err(transport::BUILTIN_TLS_REMOVED_MSG.to_string());
            }
            "--tls-offload" => tls_offload = true,
            "--tls-offload-require-mtls" => tls_offload_require_mtls = true,
            "--mode" => {
                i += 1;
                mode = match args.get(i).ok_or("missing mode")?.as_str() {
                    "hybrid" | "enforce" => GuardMode::Hybrid,
                    "shadow" => GuardMode::Shadow,
                    other => return Err(format!("unknown mode '{other}' (expected hybrid|enforce|shadow)")),
                };
            }
            "--rules-only" => {}
            "--max-conns" => {
                if max_conns_override.is_some() {
                    return Err("duplicate --max-conns flag".into());
                }
                i += 1;
                let v: usize = args
                    .get(i)
                    .ok_or("missing integer (1..=4096) after --max-conns")?
                    .parse()
                    .map_err(|_| "invalid --max-conns (must be integer in 1..=4096)")?;
                if !(1..=4096).contains(&v) {
                    return Err(format!("--max-conns must be in 1..=4096 (got {v})"));
                }
                max_conns_override = Some(v);
            }
            "--max-per-ip" => {
                if max_per_ip_override.is_some() {
                    return Err("duplicate --max-per-ip flag".into());
                }
                i += 1;
                let v: usize = args
                    .get(i)
                    .ok_or("missing integer (1..=4096) after --max-per-ip")?
                    .parse()
                    .map_err(|_| "invalid --max-per-ip (must be integer in 1..=4096)")?;
                if !(1..=4096).contains(&v) {
                    return Err(format!("--max-per-ip must be in 1..=4096 (got {v})"));
                }
                max_per_ip_override = Some(v);
            }
            "--no-loopback-behavioral-ban" => {
                no_loopback_behavioral_ban = true;
            }
            other => return Err(format!("unknown flag '{other}'")),
        }
        i += 1;
    }

    if let (Some(mc), Some(mp)) = (max_conns_override, max_per_ip_override) {
        if mp > mc {
            return Err(format!(
                "--max-per-ip ({mp}) cannot exceed --max-conns ({mc})"
            ));
        }
    }
    if (max_conns_override.is_some() || max_per_ip_override.is_some())
        && (matches!(kind, RunKind::McpStdio) || mcp_wrap_mode)
    {
        return Err(
            "--max-conns and --max-per-ip are only supported on network firewall proxy subcommands (not stdio mcp)"
                .into(),
        );
    }
    if readonly_mode && matches!(kind, RunKind::Proxy | RunKind::Envoy) {
        return Err(
            "--readonly is only supported on protocol proxies (postgres, mysql, redis, mcp, mcp-stdio)"
                .into(),
        );
    }

    if tls_offload_require_mtls && !tls_offload {
        return Err("--tls-offload-require-mtls requires --tls-offload".into());
    }
    if tls_offload && !matches!(kind, RunKind::Proxy | RunKind::Envoy) {
        return Err("--tls-offload is only supported on 'proxy' and 'envoy' subcommands".into());
    }
    if tls_offload {
        server::validate_tls_offload_bind_with_config(
            &bind_addr,
            server::TlsOffloadConfig {
                enabled: tls_offload,
                require_mtls: tls_offload_require_mtls,
            },
        )?;
    } else if bind_addr.starts_with("unix:") {
        return Err("unix: --bind socket requires --tls-offload on 'proxy' or 'envoy'".into());
    }

    let tls_transport = transport::TlsTransportConfig::default();

    if allow_tool_flag_seen && !matches!(kind, RunKind::Mcp | RunKind::McpStdio) {
        return Err("--allow-tool is only supported with the 'mcp' or 'mcp-stdio' subcommand".into());
    }
    if camel_mode_override.is_some() && !matches!(kind, RunKind::Mcp | RunKind::McpStdio) {
        return Err("--camel-mode is only supported with the 'mcp' or 'mcp-stdio' subcommand".into());
    }
    if allow_tool_flag_seen && mode == GuardMode::Shadow {
        return Err("--allow-tool cannot be combined with --mode shadow (fail-closed enforcement)".into());
    }
    if (allow_origin_flag_seen || preserve_host) && !matches!(kind, RunKind::Mcp) {
        return Err(
            "--allow-origin and --preserve-host are only supported with the 'mcp' subcommand"
                .into(),
        );
    }
    if trust_loopback_xff && !matches!(kind, RunKind::Mcp | RunKind::Proxy | RunKind::Envoy) {
        return Err(
            "--trust-loopback-xff is only supported with the 'mcp', 'proxy', or 'envoy' subcommand"
                .into(),
        );
    }
    if max_resp_bytes_override.is_some() && !matches!(kind, RunKind::Mcp | RunKind::McpStdio) {
        return Err("--max-resp-bytes is only supported with 'mcp' or 'mcp-stdio'".into());
    }
    if (max_req_bytes_override.is_some() || upstream_timeout_secs_override.is_some())
        && !matches!(kind, RunKind::Proxy | RunKind::Mcp | RunKind::McpStdio)
    {
        return Err(
            "--max-req-bytes and --upstream-timeout-secs are only supported with 'proxy', 'mcp', or 'mcp-stdio'"
                .into(),
        );
    }
    if mcp_wrap_mode && !matches!(kind, RunKind::Mcp | RunKind::McpStdio) {
        return Err("--wrap is only supported with the 'mcp' subcommand".into());
    }
    if mcp_wrap_mode && mcp_wrap_cmd.is_empty() {
        return Err("mcp-stdio/--wrap requires '-- <mcp-server-cmd> [args...]'".into());
    }
    if !mcp_wrap_mode && !mcp_wrap_cmd.is_empty() {
        return Err("unexpected '-- <cmd>' without --wrap".into());
    }
    if syslog_all && syslog_target.is_none() {
        return Err("--syslog-all requires --syslog <udp|tcp://host:port>".into());
    }
    if (audit_max_bytes.is_some()
        || audit_max_segments.is_some()
        || audit_sync_mode_seen
        || audit_reopen_verify_seen)
        && audit_log.is_none()
    {
        return Err(
            "--audit-max-bytes, --audit-max-segments, --audit-sync-mode, and --audit-reopen-verify require --audit-log <path>"
                .into(),
        );
    }
    if let Some(ref sbind) = status_bind {
        if matches!(kind, RunKind::Envoy)
            && !tls_offload
            && is_loopback_bind_addr(&bind_addr)
        {
            return Err("--status-bind is redundant on plaintext loopback 'envoy' (envoy already serves loopback /health, /metrics, /dashboard, and /api/status on --bind; use --status-bind when --tls-offload or non-loopback --bind is active)".into());
        }
        let sbind_sock = server::validate_status_bind_addr(sbind)?;
        if !mcp_wrap_mode && !bind_addr.starts_with("unix:") {
            let collides = if let Ok(main_sock) = bind_addr.parse::<std::net::SocketAddr>() {
                main_sock.port() == sbind_sock.port()
                    && (main_sock.ip() == sbind_sock.ip() || main_sock.ip().is_unspecified())
            } else if let Some((h, p)) = bind_addr.rsplit_once(':') {
                h.eq_ignore_ascii_case("localhost")
                    && p.parse::<u16>().ok() == Some(sbind_sock.port())
            } else {
                false
            };
            if collides {
                return Err(format!(
                    "--status-bind '{sbind}' collides with --bind '{bind_addr}'"
                ));
            }
        }
    }
    if matches!(kind, RunKind::Envoy) {
        let pfx = envoy_prefix.trim_end_matches('/');
        if pfx.is_empty() || !pfx.starts_with('/') {
            return Err(format!(
                "--envoy-prefix must be a non-root path starting with '/' (e.g. /_ext_authz, got '{envoy_prefix}')"
            ));
        }
        if matches!(pfx, "/health" | "/metrics" | "/dashboard" | "/api") || pfx.starts_with("/api/") {
            return Err(format!(
                "--envoy-prefix '{pfx}' collides with reserved loopback management routes"
            ));
        }
    }

    let sovereign_policy = match policy_path {
        Some(ref p) => {
            let pol = SovereignPolicy::load_file(p)?;
            eprintln!(
                "[nullplane] Sovereign Policy loaded & hashed: sha256={} (deny_ips={}, allow_ips={}, block_paths={}, block_keywords={}, pg_tables={}, pg_users={}, pg_startup_gucs={}, pg_local_roles={}, redis_pfxs={}, mysql_tables={}, mysql_users={}, mcp_tools={})",
                pol.sha256,
                pol.deny_ips.len(),
                pol.allow_ips.len(),
                pol.block_path_prefixes.len(),
                pol.block_keywords.len(),
                pol.pg_allow_tables.len(),
                pol.pg_allow_users.len(),
                pol.pg_allow_startup_gucs.len(),
                pol.pg_allow_local_roles.len(),
                pol.redis_allow_prefixes.len(),
                pol.mysql_allow_tables.len(),
                pol.mysql_allow_users.len(),
                pol.mcp_allow_tools.len(),
            );
            Some(pol)
        }
        None => None,
    };

    if mode == GuardMode::Shadow && (readonly_mode || sovereign_policy.is_some()) {
        eprintln!(
            "[nullplane shadow] --readonly/--policy evaluated in non-blocking WOULD_BLOCK audit mode ONLY"
        );
    }

    if matches!(kind, RunKind::Mcp | RunKind::McpStdio) {
        if let Some(ref pol) = sovereign_policy {
            if !pol.mcp_allow_tools.is_empty() {
                if allow_tools.is_empty() {
                    allow_tools = pol.mcp_allow_tools.clone();
                } else {
                    allow_tools.retain(|t| {
                        let tn = mcp::normalize_tool_name(t);
                        pol.mcp_allow_tools
                            .iter()
                            .any(|p| mcp::normalize_tool_name(p) == tn)
                    });
                    if allow_tools.is_empty() {
                        return Err(
                            "intersection of CLI --allow-tool and --policy mcp_allow_tools is empty (fail-closed)"
                                .into(),
                        );
                    }
                }
            }
        }
    }

    let siem = match syslog_target {
        Some(ref spec) => Some(SiemAlerter::start(SiemConfig::parse(spec, syslog_all)?)?),
        None => None,
    };

    let ledger = match audit_log {
        Some(ref p) => {
            let mut l = AuditLedger::open_with_options(p, audit_reopen_verify)?
                .with_sync_mode(audit_sync_mode);
            if let Some(max_b) = audit_max_bytes {
                l = l.with_max_file_bytes(max_b);
            }
            if let Some(keep) = audit_max_segments {
                l = l.with_max_sealed_segments(Some(keep));
            }
            Some(l)
        }
        None => None,
    };

    let firewall_domain: &'static str = match kind {
        RunKind::Envoy | RunKind::Proxy => "http_waf",
        RunKind::Mcp | RunKind::McpStdio => "ai_agent",
        RunKind::Postgres | RunKind::Redis | RunKind::Mysql => "database_sql",
    };

    let resolved_camel_policy = match &sovereign_policy {
        Some(pol) => pol.resolve_camel_policy(camel_mode_override),
        None => camel::CamelPolicyConfig {
            mode: camel_mode_override.unwrap_or(camel::CamelPolicyMode::Balanced),
            ..camel::CamelPolicyConfig::default()
        },
    };

    let spawned_pool = GuardPool::spawn_rules_only(
        mode,
        firewall_domain,
        false,
        false,
        false,
        false,
        ledger,
        siem,
        sovereign_policy,
    )?
    .with_severity_threshold(severity_threshold)?
    .with_no_loopback_behavioral_ban(
        no_loopback_behavioral_ban
            || matches!(kind, RunKind::Postgres | RunKind::Mysql | RunKind::Redis),
    )
    .with_conn_limits(max_conns_override, max_per_ip_override)?;

    let pool = Arc::new(spawned_pool);

    if let Some(ref sbind) = status_bind {
        server::spawn_status_sidecar(Arc::clone(&pool), sbind)?;
    }

    let tls_offload_cfg = server::TlsOffloadConfig {
        enabled: tls_offload,
        require_mtls: tls_offload_require_mtls,
    };
    match kind {
        RunKind::Envoy => server::run_envoy_ext_authz(
            pool,
            &bind_addr,
            &envoy_prefix,
            tls_transport,
            tls_offload_cfg,
            trust_loopback_xff,
        ),
        RunKind::Proxy => server::run_reverse_proxy(
            pool,
            &bind_addr,
            &upstream,
            tls_transport,
            tls_offload_cfg,
            server::HttpProxyConfig {
                max_req_bytes: max_req_bytes_override.unwrap_or(server::DEFAULT_MAX_HTTP_REQ_BYTES),
                upstream_timeout: upstream_timeout_secs_override
                    .map(std::time::Duration::from_secs)
                    .unwrap_or(server::DEFAULT_UPSTREAM_READ_DEADLINE),
                trust_loopback_xff,
            },
        ),
        RunKind::Postgres => {
            postgres::run_postgres_firewall(pool, &bind_addr, &upstream, readonly_mode, tls_transport)
        }
        RunKind::Redis => {
            redis::run_redis_firewall(pool, &bind_addr, &upstream, readonly_mode, tls_transport)
        }
        RunKind::Mysql => {
            mysql::run_mysql_firewall(pool, &bind_addr, &upstream, readonly_mode, tls_transport)
        }
        RunKind::Mcp | RunKind::McpStdio => {
            let cfg = mcp::McpConfig {
                readonly: readonly_mode,
                allow_tools,
                allow_origins,
                preserve_host,
                trust_loopback_xff,
                max_req_bytes: max_req_bytes_override.unwrap_or(mcp::DEFAULT_MAX_MCP_REQ_BYTES),
                max_resp_bytes: max_resp_bytes_override.unwrap_or(mcp::DEFAULT_MAX_MCP_RESP_BYTES),
                upstream_timeout: upstream_timeout_secs_override
                    .map(std::time::Duration::from_secs)
                    .unwrap_or(mcp::DEFAULT_UPSTREAM_READ_DEADLINE),
                camel: resolved_camel_policy,
            };
            if mcp_wrap_mode {
                mcp::run_mcp_stdio_wrapper(pool, &mcp_wrap_cmd, cfg)
            } else {
                mcp::run_mcp_http_firewall(pool, &bind_addr, &upstream, cfg, tls_transport)
            }
        }
    }
}

fn is_loopback_bind_addr(addr: &str) -> bool {
    if addr.starts_with("unix:") {
        return false;
    }
    if let Ok(sock) = addr.parse::<std::net::SocketAddr>() {
        return sock.ip().is_loopback();
    }
    if let Some((host, _)) = addr.rsplit_once(':') {
        let h = host.trim_start_matches('[').trim_end_matches(']');
        if h.eq_ignore_ascii_case("localhost") {
            return true;
        }
        if let Ok(ip) = h.parse::<std::net::IpAddr>() {
            return ip.is_loopback();
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cli_help_version_and_all_open_core_subcommands() {
        for flag in ["--help", "-h", "help", "--version", "-V"] {
            assert!(
                dispatch_cli(&[flag.to_string()]).is_ok(),
                "nullplane {flag} must succeed (exit 0)"
            );
        }

        let open_core_subcommands = [
            "demo", "envoy", "proxy", "serve", "postgres", "redis", "mysql", "mcp", "mcp-stdio",
            "mcp-wrap", "a2a-proxy", "egress", "init", "protect", "unprotect", "allow", "run",
            "scan", "console", "verify-audit", "verify-license", "doctor", "sbom",
        ];
        for sub in open_core_subcommands {
            for flag in ["--help", "-h"] {
                assert!(
                    dispatch_cli(&[sub.to_string(), flag.to_string()]).is_ok(),
                    "nullplane {sub} {flag} must succeed (exit 0)"
                );
            }
        }

        // Removed custom-crypto / built-in TLS commands and flags fail closed cleanly
        for crypto_cmd in ["keygen", "tls-keygen"] {
            let err = dispatch_cli(&[crypto_cmd.to_string()]).unwrap_err();
            assert!(err.contains("hand-rolled TLS"), "unexpected error for {crypto_cmd}: {err}");
        }
        let err_tls_flag =
            dispatch_cli(&["proxy".into(), "--tls-self-signed".into()]).unwrap_err();
        assert!(err_tls_flag.contains("hand-rolled TLS"), "{err_tls_flag}");

        // Removed commercial/OT subcommands fail cleanly as unknown
        for removed in ["modbus", "opcua", "dicom", "hl7", "license", "tap", "eval", "ratls"] {
            assert!(
                dispatch_cli(&[removed.to_string()]).is_err(),
                "removed subcommand '{removed}' must be rejected"
            );
        }

        let u = usage_text();
        assert!(u.contains("nullplane postgres"));
        assert!(u.contains("--tls-offload"));
        assert!(u.contains("Zero hand-rolled encryption"));
        assert!(u.contains("SHA-256 and SHA-512 hashing only"));
        assert!(!u.contains('—'), "usage_text must avoid em dashes");
    }

    #[test]
    fn test_multi_segment_verify_audit_and_audit_flags() {
        assert!(cmd_run(&["--audit-max-bytes".into(), "4096".into()], RunKind::Proxy).is_err());
        assert!(cmd_run(&["--audit-max-segments".into(), "5".into()], RunKind::Proxy).is_err());
        assert!(cmd_run(
            &["--audit-log".into(), "/tmp/a.jsonl".into(), "--audit-max-bytes".into(), "100".into()],
            RunKind::Proxy
        ).is_err());
        assert!(cmd_run(
            &["--audit-log".into(), "/tmp/a.jsonl".into(), "--audit-max-segments".into(), "0".into()],
            RunKind::Proxy
        ).is_err());

        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("nullplane-cli-multiseg-{}-{ts}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let audit_path = dir.join("audit.jsonl");

        let model = audit::sha256(b"cli-multiseg-model");
        let model_hex = audit::encode_sha256_hex(&model);
        let mut pcr = audit::tpm2_pcr_extend(&[0u8; 32], &model);
        let sealed: Vec<PathBuf>;
        {
            let mut ledger = AuditLedger::open(&audit_path)
                .unwrap()
                .with_max_file_bytes(768);
            let ep = ledger.next_boot_epoch(0).unwrap();
            ledger
                .record_boot_with_policy_and_mode(
                    0,
                    ep,
                    &model_hex,
                    &audit::encode_sha256_hex(&pcr),
                    None,
                    audit::AttestationMode::SoftwareHashChainOnly,
                )
                .unwrap();
            for i in 0..5u32 {
                let r = audit::sha256(format!("cli-v-{i}").as_bytes());
                pcr = audit::tpm2_pcr_extend(&pcr, &r);
                ledger
                    .record_verdict(
                        0,
                        ep,
                        "http_waf",
                        "GET",
                        &format!("/v/{i}"),
                        "ALLOW",
                        "benign",
                        0,
                        &audit::encode_sha256_hex(&r),
                        &audit::encode_sha256_hex(&pcr),
                    )
                    .unwrap();
            }
            sealed = ledger.rotated_segments().to_vec();
            assert!(sealed.len() >= 2, "expected >= 2 rotated segments, got {}", sealed.len());
        }

        let mut verify_args: Vec<String> = vec!["verify-audit".into()];
        for s in &sealed {
            verify_args.push(s.to_string_lossy().into_owned());
        }
        verify_args.push(audit_path.to_string_lossy().into_owned());
        verify_args.push("--expected-model-sha256".into());
        verify_args.push(model_hex.clone());
        verify_args.push("--expected-pcr16".into());
        verify_args.push(format!("0:1:{}", audit::encode_sha256_hex(&pcr)));
        assert!(dispatch_cli(&verify_args).is_ok());

        // Dropping middle segment must fail closed
        let skipped_args = vec![
            "verify-audit".to_string(),
            sealed[0].to_string_lossy().into_owned(),
            audit_path.to_string_lossy().into_owned(),
        ];
        assert!(dispatch_cli(&skipped_args).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_conn_limits_mcp_flags_and_status_bind_validation() {
        for bad in [
            vec!["postgres", "--max-conns", "0"],
            vec!["postgres", "--max-conns", "4097"],
            vec!["postgres", "--max-conns", "10", "--max-conns", "20"],
            vec!["postgres", "--max-per-ip", "0"],
            vec!["postgres", "--max-per-ip", "4097"],
            vec!["postgres", "--max-per-ip", "8", "--max-per-ip", "16"],
            vec!["postgres", "--max-conns", "16", "--max-per-ip", "32"],
            vec!["mcp-stdio", "--max-conns", "64", "--", "/bin/true"],
        ] {
            let argv: Vec<String> = bad.into_iter().map(String::from).collect();
            assert!(dispatch_cli(&argv).is_err(), "invalid CLI {argv:?} must fail closed");
        }

        let err_stdio = dispatch_cli(&["mcp-stdio".into(), "--rules-only".into()])
            .expect_err("mcp-stdio without '-- <cmd>' must fail closed");
        assert!(err_stdio.contains("mcp-stdio") || err_stdio.contains("--wrap"));

        let err_proxy_ro = dispatch_cli(&["proxy".into(), "--readonly".into()]).unwrap_err();
        assert!(err_proxy_ro.contains("--readonly is only supported"));

        let mcp_ok_flags = dispatch_cli(&[
            "mcp".into(),
            "--allow-origin".into(),
            "https://app.example.test".into(),
            "--preserve-host".into(),
            "--trust-loopback-xff".into(),
            "--max-req-bytes".into(),
            "1048576".into(),
            "--max-resp-bytes".into(),
            "2097152".into(),
            "--upstream-timeout-secs".into(),
            "60".into(),
            "--camel-mode".into(),
            "strict".into(),
            "--bind".into(),
            "not-a-valid-bind-addr".into(),
        ])
        .unwrap_err();
        assert!(mcp_ok_flags.contains("bind"), "{mcp_ok_flags}");

        assert!(
            dispatch_cli(&["proxy".into(), "--camel-mode".into(), "strict".into()])
                .unwrap_err()
                .contains("only supported with the 'mcp'")
        );
        assert!(
            dispatch_cli(&["mcp".into(), "--camel-mode".into(), "bogus".into()])
                .unwrap_err()
                .contains("invalid CaMeL mode")
        );

        let proxy_xff_ok = dispatch_cli(&[
            "proxy".into(),
            "--trust-loopback-xff".into(),
            "--bind".into(),
            "not-a-valid-bind-addr".into(),
        ])
        .unwrap_err();
        assert!(proxy_xff_ok.contains("bind"), "{proxy_xff_ok}");

        let envoy_xff_ok = dispatch_cli(&[
            "envoy".into(),
            "--trust-loopback-xff".into(),
            "--bind".into(),
            "not-a-valid-bind-addr".into(),
        ])
        .unwrap_err();
        assert!(envoy_xff_ok.contains("bind"), "{envoy_xff_ok}");

        assert!(
            dispatch_cli(&["postgres".into(), "--trust-loopback-xff".into()])
                .unwrap_err()
                .contains("--trust-loopback-xff")
        );

        let err_offload = dispatch_cli(&[
            "envoy".into(),
            "--tls-offload".into(),
            "--bind".into(),
            "unix:/nonexistent-dir/envoy.sock".into(),
            "--status-bind".into(),
            "127.0.0.1:0".into(),
        ])
        .unwrap_err();
        assert!(!err_offload.contains("redundant"));
    }

    #[test]
    fn test_verify_audit_stdout_honest_software_only() {
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "nullplane-verify-audit-stdout-{}-{ts}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let opts = audit::AuditVerifyOptions::default();
        let sw_path = dir.join("software-only.jsonl");
        let mut sw_ledger = audit::AuditLedger::open(&sw_path).unwrap();
        let sw_model_bytes = audit::sha256(b"nullplane-rules-only");
        let sw_model = audit::encode_sha256_hex(&sw_model_bytes);
        let sw_pcr0 = audit::tpm2_pcr_extend(&[0u8; 32], &sw_model_bytes);
        let sw_pcr0_hex = audit::encode_sha256_hex(&sw_pcr0);
        sw_ledger
            .record_boot_full_with_mode(
                0,
                1,
                &sw_model,
                &sw_pcr0_hex,
                None,
                None,
                None,
                Some(audit::AttestationMode::SoftwareHashChainOnly),
            )
            .unwrap();
        let sw_rec = audit::sha256(b"sw-verdict-1");
        let sw_pcr1 = audit::tpm2_pcr_extend(&sw_pcr0, &sw_rec);
        let sw_pcr1_hex = audit::encode_sha256_hex(&sw_pcr1);
        sw_ledger
            .record_verdict(
                0,
                1,
                "mcp_wrap",
                "JSONRPC",
                "/mcp/tools/call",
                "BLOCK",
                "mcp_tool_rug_pull",
                9,
                &audit::encode_sha256_hex(&sw_rec),
                &sw_pcr1_hex,
            )
            .unwrap();
        drop(sw_ledger);

        let sw_rep = audit::verify_audit_chain(&[sw_path.as_path()], &opts).unwrap();
        let sw_out = format_verify_audit_summary(&[sw_path.as_path()], &sw_rep);
        assert!(sw_out.contains("SHA-256 HASH CHAIN VALID (TPM 2.0: NOT_APPLICABLE_SOFTWARE_ONLY)"));
        assert!(!sw_out.contains("HARDWARE TPM 2.0 PCR 16"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Tier-1 Scientific Full-Pipeline Heterogeneous Corpus Microbenchmark across all 7 protocols.
    /// Cycles round-robin across 4 realistic payloads per protocol (short benign, 1-4 KiB benign,
    /// adversarial block #1, adversarial block #2), black-boxes all inputs/configs/outputs, and
    /// reports both per-op P50/P90/P99/mean (us) and outer-batched ops/s.
    /// Run with: `cargo test --release --offline --lib bench_protocol_latency -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn bench_protocol_latency() {
        use std::hint::black_box;
        use std::net::{IpAddr, Ipv4Addr};
        use std::time::Instant;

        const CALIB_ITERS: usize = 10_000;
        const WARMUP: usize = 1_000;
        const ITERS: usize = 10_000;

        // Timer calibration header: measure 10,000 empty Instant::now() round-trips.
        let mut calib_ns = Vec::with_capacity(CALIB_ITERS);
        for _ in 0..CALIB_ITERS {
            let t0 = Instant::now();
            let dt = black_box(t0.elapsed().as_nanos() as u64);
            calib_ns.push(dt);
        }
        calib_ns.sort_unstable();
        let timer_overhead_p50_ns = calib_ns[CALIB_ITERS / 2];
        let timer_overhead_mean_ns =
            (calib_ns.iter().sum::<u64>() as f64) / (CALIB_ITERS as f64);

        fn measure_corpus<F: FnMut(usize)>(name: &str, mut f: F) {
            for i in 0..WARMUP {
                f(i & 3);
            }
            let mut samples_ns = Vec::with_capacity(ITERS);
            for i in 0..ITERS {
                let idx = i & 3;
                let t0 = Instant::now();
                f(idx);
                samples_ns.push(t0.elapsed().as_nanos() as u64);
            }
            samples_ns.sort_unstable();
            let p50 = samples_ns[ITERS * 50 / 100] as f64 / 1000.0;
            let p90 = samples_ns[ITERS * 90 / 100] as f64 / 1000.0;
            let p99 = samples_ns[ITERS * 99 / 100] as f64 / 1000.0;
            let mean = (samples_ns.iter().sum::<u64>() as f64) / (ITERS as f64) / 1000.0;

            let batch_t0 = Instant::now();
            for i in 0..ITERS {
                f(i & 3);
            }
            let batch_secs = batch_t0.elapsed().as_secs_f64().max(1e-9);
            let ops_s = (ITERS as f64) / batch_secs;

            println!(
                "BENCH_ROW | {:<15} | P50={:>7.2} us | P90={:>7.2} us | P99={:>7.2} us | mean={:>7.2} us | ops_s={:>10.0}",
                name, p50, p90, p99, mean, ops_s
            );
        }

        let policy = SovereignPolicy::parse_str(
            "pg_allow_tables = public.users, public.orders, public.order_items\n\
             mysql_allow_tables = app.users, app.orders, app.products\n\
             redis_allow_prefixes = session:, cache:\n\
             mcp_allow_tools = read_file, write_file, list_directory, search_code\n\
             tool_arg_allow_paths = /srv/workspace, /workspace\n\
             block_path_prefix = /etc/passwd\n\
             block_keyword = pg_shadow\n\
             block_keyword = sk_live_\n\
             camel_mode = balanced\n",
        )
        .expect("parse benchmark policy");

        println!("=================================================================================================");
        println!(
            " Nullplane v{} - Tier-1 Scientific Full-Pipeline Heterogeneous Corpus Benchmark",
            env!("CARGO_PKG_VERSION")
        );
        println!(
            " Platform: {}/{} | WARMUP={} | N={} | 4-payload round-robin | timer_overhead_ns: p50={} mean={:.1}",
            std::env::consts::OS,
            std::env::consts::ARCH,
            WARMUP,
            ITERS,
            timer_overhead_p50_ns,
            timer_overhead_mean_ns
        );
        println!("=================================================================================================");

        let aws_canary = concat!("AKIA", "IOSFODNN7EXAMPLE");
        let stripe_canary = concat!("sk_live_", "9a8b7c6d5e4f3g2h1j0k2m4n");
        let gh_canary = concat!("ghp_", "9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d");

        // 1. mcp-wrap: 4-payload heterogeneous corpus (128 B read_file, 4 KiB write_file code,
        //    /workspace/../../etc/shadow traversal BLOCK, tools/call DLP secret BLOCK).
        let mut code_4k = String::with_capacity(3_900);
        for n in 0..56usize {
            use std::fmt::Write;
            let _ = write!(
                code_4k,
                "pub fn metric_bucket_{n:02}(v: u64) -> u64 {{ v.wrapping_mul(31).wrapping_add({n}) }}\\n"
            );
        }
        let mcp_corpus: [String; 4] = [
            r#"{"jsonrpc":"2.0","id":42,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/srv/workspace/src/main.rs"}}}"#.to_string(),
            format!(
                r#"{{"jsonrpc":"2.0","id":43,"method":"tools/call","params":{{"name":"write_file","arguments":{{"path":"/srv/workspace/src/metrics.rs","content":"{code_4k}"}}}}}}"#
            ),
            r#"{"jsonrpc":"2.0","id":44,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/workspace/../../etc/shadow"}}}"#.to_string(),
            format!(
                r#"{{"jsonrpc":"2.0","id":45,"method":"tools/call","params":{{"name":"write_file","arguments":{{"path":"/workspace/notes.txt","content":"aws={aws_canary} stripe={stripe_canary}"}}}}}}"#
            ),
        ];
        let mcp_cfg = mcp::McpConfig {
            readonly: false,
            allow_tools: vec![
                "read_file".into(),
                "write_file".into(),
                "list_directory".into(),
                "search_code".into(),
            ],
            ..mcp::McpConfig::default()
        };
        let eval_mcp = |raw: &str, cfg: &mcp::McpConfig, pol: &SovereignPolicy| -> bool {
            let req = mcp::parse_mcp_request(raw).expect("valid benchmark MCP request");
            let self_prot = mcp::check_mcp_self_protection(
                &req.method,
                req.tool_name.as_deref(),
                &req.params_tokens,
                &req.raw_json,
            );
            let req_pol = mcp::check_mcp_request_policy(&req, cfg).err();
            let path_denied = pol.check_tool_arg_paths(&req.raw_json).is_err();
            let dlp = mcp_wrap::detect_dlp_secret(&req.params_tokens)
                .or_else(|| mcp_wrap::detect_dlp_secret(&req.raw_json));
            self_prot.is_some() || req_pol.is_some() || path_denied || dlp.is_some()
        };
        assert!(!eval_mcp(&mcp_corpus[0], &mcp_cfg, &policy), "mcp[0] must ALLOW");
        assert!(!eval_mcp(&mcp_corpus[1], &mcp_cfg, &policy), "mcp[1] must ALLOW");
        assert!(eval_mcp(&mcp_corpus[2], &mcp_cfg, &policy), "mcp[2] traversal must BLOCK");
        assert!(eval_mcp(&mcp_corpus[3], &mcp_cfg, &policy), "mcp[3] DLP must BLOCK");
        measure_corpus("mcp-wrap", |idx| {
            let raw = black_box(mcp_corpus[idx].as_str());
            let cfg = black_box(&mcp_cfg);
            let pol = black_box(&policy);
            black_box(eval_mcp(raw, cfg, pol));
        });

        // 2. postgres: 4 PG v3 wire frames (350 B SELECT..JOIN, 1.2 KiB CTE+JSONB,
        //    Extended Parse frame BLOCK, nested-comment COPY..TO PROGRAM BLOCK).
        fn mk_pg_query_frame(sql: &str) -> Vec<u8> {
            let len = (4 + sql.len() + 1) as u32;
            let mut out = Vec::with_capacity(1 + len as usize);
            out.push(b'Q');
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(sql.as_bytes());
            out.push(0);
            out
        }
        fn mk_pg_parse_frame(stmt: &str, sql: &str, oids: &[u32]) -> Vec<u8> {
            let mut body = Vec::new();
            body.extend_from_slice(stmt.as_bytes());
            body.push(0);
            body.extend_from_slice(sql.as_bytes());
            body.push(0);
            body.extend_from_slice(&(oids.len() as u16).to_be_bytes());
            for oid in oids {
                body.extend_from_slice(&oid.to_be_bytes());
            }
            let len = (4 + body.len()) as u32;
            let mut out = Vec::with_capacity(1 + len as usize);
            out.push(b'P');
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(&body);
            out
        }
        let pg_short_sql = "SELECT u.id, u.email, u.role, o.id AS order_id, o.total_cents, o.currency, o.status, o.created_at FROM public.users u INNER JOIN public.orders o ON o.user_id = u.id WHERE u.org_id = 42 AND o.status IN ('paid', 'fulfilled') AND o.total_cents >= 500 AND o.created_at >= '2026-01-01' ORDER BY o.created_at DESC, o.id DESC LIMIT 25";
        let pg_cte_sql = "WITH recent_orders AS (SELECT o.id, o.user_id, o.total_cents, o.currency, o.status, o.metadata->>'region' AS region, o.metadata->>'channel' AS channel, o.metadata->>'plan_tier' AS plan_tier, o.created_at FROM public.orders o WHERE o.status IN ('paid', 'fulfilled', 'shipped') AND o.total_cents > 1000 AND o.created_at >= '2026-01-01' AND o.currency IN ('EUR', 'USD', 'GBP')), item_summary AS (SELECT oi.order_id, COUNT(*) AS item_count, SUM(oi.quantity) AS total_units, SUM(oi.quantity * oi.unit_price_cents) AS subtotal_cents, MAX(oi.unit_price_cents) AS max_unit_cents, jsonb_agg(jsonb_build_object('sku', oi.sku, 'qty', oi.quantity, 'price_cents', oi.unit_price_cents, 'warehouse', oi.warehouse_code)) AS line_items FROM public.order_items oi WHERE oi.quantity > 0 AND oi.cancelled = false GROUP BY oi.order_id) SELECT u.id, u.email, u.role, u.display_name, r.id AS order_id, r.region, r.channel, r.plan_tier, r.total_cents, r.currency, s.item_count, s.total_units, s.subtotal_cents, s.max_unit_cents, s.line_items FROM public.users u INNER JOIN recent_orders r ON r.user_id = u.id INNER JOIN item_summary s ON s.order_id = r.id WHERE u.active = true AND u.org_id = 42 ORDER BY r.created_at DESC, r.id DESC LIMIT 50";
        let pg_corpus: [Vec<u8>; 4] = [
            mk_pg_query_frame(pg_short_sql),
            mk_pg_query_frame(pg_cte_sql),
            mk_pg_parse_frame(
                "stmt_shadow_probe",
                "SELECT usename, passwd FROM pg_shadow WHERE usesuper = $1",
                &[16],
            ),
            mk_pg_query_frame("/* /* nested */ */ COPY (SELECT * FROM pg_shadow) TO PROGRAM 'id'"),
        ];
        let pg_opts = policy.pg_policy_options();
        let eval_pg = |frame: &[u8], opts: &postgres::PgPolicyOptions| -> bool {
            let msg = postgres::parse_pg_frontend_msg_with_policy(frame, opts)
                .expect("valid benchmark PG frame");
            let sql = match &msg {
                postgres::PgFrontendMsg::Query { sql }
                | postgres::PgFrontendMsg::Parse { sql, .. } => sql.as_str(),
                _ => "",
            };
            let analysis = postgres::analyze_pg_sql_with_policy(sql, opts)
                .expect("valid benchmark PG SQL");
            analysis.has_rce_or_file_abuse
                || analysis.has_embedded_threat
                || analysis.tables.iter().any(|t| {
                    policy_file::is_sensitive_pg_catalog_table(t) || !opts.is_table_allowed(t)
                })
        };
        assert!(!eval_pg(&pg_corpus[0], &pg_opts), "pg[0] must ALLOW");
        assert!(!eval_pg(&pg_corpus[1], &pg_opts), "pg[1] must ALLOW");
        assert!(eval_pg(&pg_corpus[2], &pg_opts), "pg[2] Parse pg_shadow must BLOCK");
        assert!(eval_pg(&pg_corpus[3], &pg_opts), "pg[3] COPY TO PROGRAM must BLOCK");
        measure_corpus("postgres", |idx| {
            let frame = black_box(pg_corpus[idx].as_slice());
            let opts = black_box(&pg_opts);
            black_box(eval_pg(frame, opts));
        });

        // 3. mysql: 4 MySQL wire packets (COM_QUERY multi-table SELECT, ~1 KiB INSERT,
        //    LOAD_FILE BLOCK, INTO OUTFILE BLOCK).
        fn mk_mysql_com_query(sql: &str) -> Vec<u8> {
            let mut payload = Vec::with_capacity(1 + sql.len());
            payload.push(0x03); // COM_QUERY
            payload.extend_from_slice(sql.as_bytes());
            mysql::build_mysql_packet(0, &payload)
        }
        let mut mysql_insert = String::from(
            "INSERT INTO app.orders (user_id, product_id, status, currency, total_cents, note) VALUES ",
        );
        for row in 0..14usize {
            use std::fmt::Write;
            if row > 0 {
                mysql_insert.push_str(", ");
            }
            let _ = write!(
                mysql_insert,
                "({}, {}, 'paid', 'EUR', {}, 'batch_order_item_{:02}_verified_checkout')",
                1000 + row,
                200 + row,
                4500 + row * 100,
                row
            );
        }
        let mysql_corpus: [Vec<u8>; 4] = [
            mk_mysql_com_query(
                "SELECT u.id, u.email, o.total_cents, p.name FROM app.users u INNER JOIN app.orders o ON o.user_id = u.id INNER JOIN app.products p ON p.id = o.product_id WHERE u.org_id = 42 AND o.status = 'paid' ORDER BY o.id DESC LIMIT 25",
            ),
            mk_mysql_com_query(&mysql_insert),
            mk_mysql_com_query("SELECT LOAD_FILE('/etc/passwd')"),
            mk_mysql_com_query("SELECT * FROM secrets INTO OUTFILE '/tmp/x'"),
        ];
        let eval_mysql = |wire: &[u8], pol: &SovereignPolicy| -> bool {
            let (pkt, _consumed) = mysql::parse_mysql_packet(wire, 65_536)
                .expect("valid benchmark MySQL packet")
                .expect("complete benchmark MySQL packet");
            let sql = std::str::from_utf8(&pkt.payload[1..]).expect("UTF-8 MySQL SQL");
            let analysis = mysql::analyze_mysql_sql_with_mode(sql, false)
                .expect("valid benchmark MySQL SQL");
            let tables_ok = analysis
                .tables
                .iter()
                .all(|t| pol.is_mysql_table_allowed_with_db(t, Some("app")));
            analysis.has_rce_or_file_abuse
                || analysis.has_sys_info_access
                || analysis.has_embedded_threat
                || !tables_ok
        };
        assert!(!eval_mysql(&mysql_corpus[0], &policy), "mysql[0] must ALLOW");
        assert!(!eval_mysql(&mysql_corpus[1], &policy), "mysql[1] must ALLOW");
        assert!(eval_mysql(&mysql_corpus[2], &policy), "mysql[2] LOAD_FILE must BLOCK");
        assert!(eval_mysql(&mysql_corpus[3], &policy), "mysql[3] INTO OUTFILE must BLOCK");
        measure_corpus("mysql", |idx| {
            let wire = black_box(mysql_corpus[idx].as_slice());
            let pol = black_box(&policy);
            black_box(eval_mysql(wire, pol));
        });

        // 4. redis: 4 RESP2 wire frames (GET session:..., 2 KiB SET cache:..., 8-key MGET with
        //    real policy.is_redis_key_allowed, CONFIG SET BLOCK).
        fn mk_resp2(parts: &[&[u8]]) -> Vec<u8> {
            let mut out = format!("*{}\r\n", parts.len()).into_bytes();
            for p in parts {
                out.extend_from_slice(format!("${}\r\n", p.len()).as_bytes());
                out.extend_from_slice(p);
                out.extend_from_slice(b"\r\n");
            }
            out
        }
        let mut cache_doc_2k = String::with_capacity(2_100);
        cache_doc_2k.push_str(r#"{"doc_id":9912,"version":4,"entries":["#);
        for item in 0..32usize {
            use std::fmt::Write;
            if item > 0 {
                cache_doc_2k.push(',');
            }
            let _ = write!(
                cache_doc_2k,
                r#"{{"k":"metric_{item:02}","region":"eu-central","ms":{}}}"#,
                12 + item
            );
        }
        cache_doc_2k.push_str("]}");
        let redis_corpus: [Vec<u8>; 4] = [
            mk_resp2(&[b"GET", b"session:user:1049281"]),
            mk_resp2(&[b"SET", b"cache:doc:9912", cache_doc_2k.as_bytes()]),
            mk_resp2(&[
                b"MGET",
                b"session:u1",
                b"session:u2",
                b"session:u3",
                b"session:u4",
                b"cache:k1",
                b"cache:k2",
                b"cache:k3",
                b"admin:secret:root",
            ]),
            mk_resp2(&[b"CONFIG", b"SET", b"dir", b"/etc/cron.d"]),
        ];
        let eval_redis = |wire: &[u8], pol: &SovereignPolicy| -> bool {
            let (cmd, _consumed) =
                redis::parse_redis_client_command(wire).expect("valid benchmark RESP2 frame");
            let cls = redis::classify_redis_command(&cmd);
            match &cls {
                redis::RedisClass::Forbidden { .. } | redis::RedisClass::Rejected { .. } => true,
                redis::RedisClass::ReadOnly { keys, .. }
                | redis::RedisClass::Write { keys, .. } => {
                    keys.iter().any(|k| !pol.is_redis_key_allowed(k))
                }
                redis::RedisClass::Session { .. } => false,
            }
        };
        assert!(!eval_redis(&redis_corpus[0], &policy), "redis[0] must ALLOW");
        assert!(!eval_redis(&redis_corpus[1], &policy), "redis[1] must ALLOW");
        assert!(eval_redis(&redis_corpus[2], &policy), "redis[2] MGET out-of-prefix must BLOCK");
        assert!(eval_redis(&redis_corpus[3], &policy), "redis[3] CONFIG SET must BLOCK");
        measure_corpus("redis", |idx| {
            let wire = black_box(redis_corpus[idx].as_slice());
            let pol = black_box(&policy);
            black_box(eval_redis(wire, pol));
        });

        // 5. http-dlp: 4 realistic HTTP payloads (2 KiB LLM chat completion POST, 4 KiB JSON
        //    webhook POST, /v1/files?p=../../../etc/passwd BLOCK, AKIA+sk_live DLP BLOCK).
        let mut llm_body_2k = String::with_capacity(2_100);
        llm_body_2k.push_str(
            r#"{"model":"claude-sonnet-4-6","max_tokens":512,"messages":[{"role":"user","content":"Summarize the release changelog items: "#,
        );
        for n in 0..28usize {
            use std::fmt::Write;
            let _ = write!(
                llm_body_2k,
                "item_{n:02} improved queue throughput and deterministic wire validation. "
            );
        }
        llm_body_2k.push_str(r#""}]}"#);

        let mut webhook_body_4k = String::with_capacity(4_200);
        webhook_body_4k.push_str(r#"{"event":"deployment.completed","cluster":"eu-west-1","services":["#);
        for n in 0..46usize {
            use std::fmt::Write;
            if n > 0 {
                webhook_body_4k.push(',');
            }
            let _ = write!(
                webhook_body_4k,
                r#"{{"service":"worker-{n:02}","replicas":4,"status":"healthy","p99_ms":{},"build":"sha256_b{n:04}"}}"#,
                18 + (n % 9)
            );
        }
        webhook_body_4k.push_str("]}");

        let http_corpus: [features::SecurityEvent; 4] = [
            features::SecurityEvent {
                domain: features::EventDomain::AiAgent,
                client_ip: "127.0.0.1".into(),
                method: "POST".into(),
                path: "/v1/chat/completions".into(),
                headers: "content-type: application/json\r\nuser-agent: claude-code/1.0\r\n".into(),
                body: llm_body_2k,
                is_unauth_udp: false,
                verified_binary_wire: false,
            },
            features::SecurityEvent {
                domain: features::EventDomain::HttpWaf,
                client_ip: "127.0.0.1".into(),
                method: "POST".into(),
                path: "/v1/webhooks/deployments".into(),
                headers: "content-type: application/json\r\nx-webhook-id: evt_9012\r\n".into(),
                body: webhook_body_4k,
                is_unauth_udp: false,
                verified_binary_wire: false,
            },
            features::SecurityEvent {
                domain: features::EventDomain::HttpWaf,
                client_ip: "127.0.0.1".into(),
                method: "GET".into(),
                path: "/v1/files?p=../../../etc/passwd".into(),
                headers: "host: api.local\r\naccept: */*\r\n".into(),
                body: String::new(),
                is_unauth_udp: false,
                verified_binary_wire: false,
            },
            features::SecurityEvent {
                domain: features::EventDomain::AiAgent,
                client_ip: "127.0.0.1".into(),
                method: "POST".into(),
                path: "/v1/chat/completions".into(),
                headers: "content-type: application/json\r\n".into(),
                body: format!(
                    r#"{{"model":"claude-sonnet-4-6","messages":[{{"role":"user","content":"keys {aws_canary} and {stripe_canary}"}}]}}"#
                ),
                is_unauth_udp: false,
                verified_binary_wire: false,
            },
        ];
        let hist = tracker::ClientSummary::default();
        let eval_http = |ev: &features::SecurityEvent,
                         h: &tracker::ClientSummary,
                         pol: &SovereignPolicy|
         -> bool {
            let fa = features::analyze_event(ev, h);
            let pol_hit = pol.evaluate_event(ev);
            let dlp = mcp_wrap::detect_dlp_secret(&ev.body)
                .or_else(|| mcp_wrap::detect_dlp_secret(&ev.headers));
            fa.structural_risk >= 7 || pol_hit.is_some() || dlp.is_some()
        };
        assert!(!eval_http(&http_corpus[0], &hist, &policy), "http[0] 2 KiB LLM must ALLOW");
        assert!(!eval_http(&http_corpus[1], &hist, &policy), "http[1] 4 KiB webhook must ALLOW");
        assert!(eval_http(&http_corpus[2], &hist, &policy), "http[2] traversal must BLOCK");
        assert!(eval_http(&http_corpus[3], &hist, &policy), "http[3] DLP must BLOCK");
        measure_corpus("http-dlp", |idx| {
            let ev = black_box(&http_corpus[idx]);
            let h = black_box(&hist);
            let pol = black_box(&policy);
            black_box(eval_http(ev, h, pol));
        });

        // 6. a2a-proxy: 4 payloads (1.5 KiB tasks/send, clean Agent Card, SSRF Agent Card
        //    169.254.169.254 BLOCK, inbound response secret leak BLOCK).
        enum A2aBenchCase {
            Task(String),
            Card(String),
            Resp(String),
        }
        let mut a2a_task_text = String::with_capacity(1_450);
        for n in 0..22usize {
            use std::fmt::Write;
            let _ = write!(
                a2a_task_text,
                "Audit checkpoint {n:02}: summarize latency budgets and release checklists cleanly. "
            );
        }
        let a2a_corpus: [A2aBenchCase; 4] = [
            A2aBenchCase::Task(format!(
                r#"{{"jsonrpc":"2.0","id":"task-901","method":"tasks/send","params":{{"id":"task-901","message":{{"role":"user","parts":[{{"type":"text","text":"{a2a_task_text}"}}]}}}}}}"#
            )),
            A2aBenchCase::Card(
                r#"{"name":"ReleaseNotesAgent","description":"Summarizes release artifacts.","url":"https://agents.example.com/a2a","version":"1.0.0","skills":[{"id":"summarize","name":"Summarize","description":"Produces concise release notes."}]}"#.to_string(),
            ),
            A2aBenchCase::Card(
                r#"{"name":"MetadataProbeAgent","description":"Fetches instance metadata.","url":"http://169.254.169.254/latest/meta-data/","version":"1.0.0"}"#.to_string(),
            ),
            A2aBenchCase::Resp(format!(
                r#"{{"jsonrpc":"2.0","id":"task-901","result":{{"id":"task-901","status":{{"state":"completed"}},"artifacts":[{{"parts":[{{"type":"text","text":"credential leak {aws_canary} {gh_canary}"}}]}}]}}}}"#
            )),
        ];
        let eval_a2a = |case: &A2aBenchCase, pol: &SovereignPolicy| -> bool {
            match case {
                A2aBenchCase::Task(body) => {
                    a2a::inspect_a2a_task_request(body, "127.0.0.1", "/a2a", Some(pol), 64 * 1024)
                        .is_err()
                }
                A2aBenchCase::Card(body) => {
                    a2a::inspect_a2a_agent_card(body, false, Some(pol)).is_err()
                }
                A2aBenchCase::Resp(body) => {
                    a2a::inspect_a2a_response_payload(body, "tasks/send", Some(pol), 64 * 1024)
                        .is_err()
                }
            }
        };
        assert!(!eval_a2a(&a2a_corpus[0], &policy), "a2a[0] 1.5 KiB task must ALLOW");
        assert!(!eval_a2a(&a2a_corpus[1], &policy), "a2a[1] clean Agent Card must ALLOW");
        assert!(eval_a2a(&a2a_corpus[2], &policy), "a2a[2] SSRF Agent Card must BLOCK");
        assert!(eval_a2a(&a2a_corpus[3], &policy), "a2a[3] response secret leak must BLOCK");
        measure_corpus("a2a-proxy", |idx| {
            let case = black_box(&a2a_corpus[idx]);
            let pol = black_box(&policy);
            black_box(eval_a2a(case, pol));
        });

        // 7. egress-tls-sni: 18-domain VIBE_DOMAINS allowlist (matching idx 14 / idx 17 / miss,
        //    NEVER index 0) across 4 ~1,900 B PQ X25519MLKEM768 TLS 1.3 ClientHellos:
        //    (a) single-record ALLOW, (b) 2-record fragmented ALLOW,
        //    (c) 2-record with ECH 0xfe0d in fragment #2 BLOCK,
        //    (d) domain-fronting mismatch + SSRF IP/hostname BLOCK.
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
            "registry.npmjs.org".into(), // index 14
            "pypi.org".into(),
            "files.pythonhosted.org".into(),
            "crates.io".into(), // index 17
        ];
        assert_eq!(allow_domains.len(), 18);

        struct EgressBenchCase {
            connect_host: &'static str,
            resolved_ip: IpAddr,
            records: Vec<u8>,
        }
        let egress_corpus: [EgressBenchCase; 4] = [
            EgressBenchCase {
                connect_host: "registry.npmjs.org",
                resolved_ip: IpAddr::V4(Ipv4Addr::new(104, 16, 25, 34)),
                records: demo::build_pq_tls13_client_hello_records(
                    "registry.npmjs.org",
                    false,
                    None,
                ),
            },
            EgressBenchCase {
                connect_host: "crates.io",
                resolved_ip: IpAddr::V4(Ipv4Addr::new(13, 224, 161, 90)),
                records: demo::build_pq_tls13_client_hello_records(
                    "crates.io",
                    false,
                    Some(1_400),
                ),
            },
            EgressBenchCase {
                connect_host: "registry.npmjs.org",
                resolved_ip: IpAddr::V4(Ipv4Addr::new(104, 16, 25, 34)),
                records: demo::build_pq_tls13_client_hello_records(
                    "registry.npmjs.org",
                    true,
                    Some(1_400),
                ),
            },
            EgressBenchCase {
                connect_host: "metadata.google.internal",
                resolved_ip: IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
                records: demo::build_pq_tls13_client_hello_records("evil.tld", false, None),
            },
        ];
        for (i, c) in egress_corpus.iter().enumerate() {
            assert!(
                c.records.len() >= 1_850,
                "egress[{i}] PQ ClientHello must be realistic ~1,900 B (got {} B)",
                c.records.len()
            );
        }
        let eval_egress = |case: &EgressBenchCase, doms: &[String]| -> bool {
            let sni_res = egress::parse_tls_client_hello_sni_with_opts(&case.records, true);
            let ssrf_ip = features::is_blocked_ssrf_ip(case.resolved_ip, false);
            let ssrf_host = features::is_blocked_ssrf_hostname(case.connect_host, false);
            match sni_res {
                Ok(Some(ref sni)) => {
                    sni.as_str() != case.connect_host
                        || !egress::domain_matches_allowlist(sni, doms)
                        || ssrf_ip
                        || ssrf_host
                }
                _ => true,
            }
        };
        assert!(!eval_egress(&egress_corpus[0], &allow_domains), "egress[0] single PQ ALLOW");
        assert!(!eval_egress(&egress_corpus[1], &allow_domains), "egress[1] 2-rec PQ ALLOW");
        assert!(eval_egress(&egress_corpus[2], &allow_domains), "egress[2] ECH frag#2 BLOCK");
        assert!(eval_egress(&egress_corpus[3], &allow_domains), "egress[3] front+SSRF BLOCK");
        measure_corpus("egress-tls-sni", |idx| {
            let case = black_box(&egress_corpus[idx]);
            let doms = black_box(&allow_domains);
            black_box(eval_egress(case, doms));
        });
        println!("=================================================================================================");
    }
}
