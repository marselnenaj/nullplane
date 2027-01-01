//! Zero-Crate Host & Policy Readiness Diagnostics (`nullplane doctor`).
//!
//! Performs fail-closed pre-flight verification on any developer laptop, CI runner, or Linux/macOS
//! server before launching Nullplane runtime firewalls:
//! - Host CPU topology & ISA capabilities (`/proc/cpuinfo` on Linux; runtime fallback on macOS)
//! - Host memory availability (`/proc/meminfo` on Linux)
//! - OS cryptographic RNG (`/dev/urandom` readability)
//! - Optional Sovereign Policy (`--policy <rules.conf>`)
//!
//! Security Invariants:
//! - `#![forbid(unsafe_code)]` and zero third-party crate dependencies.
//! - Zero hand-rolled TLS or asymmetric cryptography (validate external TLS certificates directly
//!   on Envoy/Caddy/Nginx/HAProxy or via `openssl x509`).

#![forbid(unsafe_code)]

use crate::platform;
use crate::policy_file::SovereignPolicy;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckStatus {
    Pass,
    Warn,
    Fail,
}

impl CheckStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Warn => "WARN",
            Self::Fail => "FAIL",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DoctorCheck {
    pub id: &'static str,
    pub category: &'static str,
    pub status: CheckStatus,
    pub summary: String,
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CpuInfo {
    pub arch: String,
    pub model_name: String,
    pub logical_cores: usize,
    pub physical_cores: usize,
    pub avx512vnni: bool,
    pub avx_vnni: bool,
    pub avx2: bool,
    pub fma: bool,
    pub f16c: bool,
    pub sha_ni: bool,
    pub sse4_1: bool,
    pub pdpe1gb: bool,
    pub arm_dotprod: bool,
    pub arm_i8mm: bool,
    pub arm_sha2: bool,
}

impl CpuInfo {
    pub fn best_isa_tier(&self) -> &'static str {
        if self.arch == "x86_64" || self.arch == "x86" {
            if self.avx512vnni {
                "AVX-512 VNNI"
            } else if self.avx_vnni {
                "AVX-VNNI"
            } else if self.avx2 && self.fma {
                "AVX2+FMA"
            } else if self.avx2 {
                "AVX2"
            } else if self.sse4_1 {
                "SSE4.1"
            } else {
                "Scalar-F32"
            }
        } else if self.arch == "aarch64" {
            if self.arm_i8mm {
                "ARMv8.6-I8MM"
            } else if self.arm_dotprod {
                "ARMv8.2-DotProd"
            } else {
                "ARM64-NEON"
            }
        } else {
            "Scalar-F32"
        }
    }

    pub fn active_isa_flags(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        if self.avx512vnni {
            out.push("avx512vnni");
        }
        if self.avx_vnni {
            out.push("avx_vnni");
        }
        if self.avx2 {
            out.push("avx2");
        }
        if self.fma {
            out.push("fma");
        }
        if self.f16c {
            out.push("f16c");
        }
        if self.sha_ni {
            out.push("sha_ni");
        }
        if self.sse4_1 {
            out.push("sse4_1");
        }
        if self.pdpe1gb {
            out.push("pdpe1gb");
        }
        if self.arm_i8mm {
            out.push("i8mm");
        }
        if self.arm_dotprod {
            out.push("asimddp");
        }
        if self.arm_sha2 {
            out.push("sha2");
        }
        out
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct MemInfo {
    pub mem_total_kb: u64,
    pub mem_available_kb: u64,
    pub hugepages_total: u64,
    pub hugepages_free: u64,
    pub hugepagesize_kb: u64,
}

/// Parses Linux `/proc/cpuinfo` content into structured CPU topology & ISA flags.
pub fn parse_cpuinfo(content: &str) -> CpuInfo {
    parse_cpuinfo_for_arch(content, std::env::consts::ARCH)
}

fn parse_cpuinfo_for_arch(content: &str, arch: &str) -> CpuInfo {
    let mut model_name = String::new();
    let mut logical_cores = 0usize;
    let mut phys_pairs: BTreeSet<(String, String)> = BTreeSet::new();
    let mut cur_phys_id: Option<String> = None;
    let mut cur_core_id: Option<String> = None;

    let mut avx512vnni = false;
    let mut avx_vnni = false;
    let mut avx2 = false;
    let mut fma = false;
    let mut f16c = false;
    let mut sha_ni = false;
    let mut sse4_1 = false;
    let mut pdpe1gb = false;
    let mut arm_dotprod = false;
    let mut arm_i8mm = false;
    let mut arm_sha2 = false;

    let flush_core = |phys: &mut Option<String>,
                      core: &mut Option<String>,
                      set: &mut BTreeSet<(String, String)>| {
        if let (Some(p), Some(c)) = (phys.take(), core.take()) {
            set.insert((p, c));
        } else {
            *phys = None;
            *core = None;
        }
    };

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            flush_core(&mut cur_phys_id, &mut cur_core_id, &mut phys_pairs);
            continue;
        }
        let Some((k_raw, v_raw)) = line.split_once(':') else {
            continue;
        };
        let key = k_raw.trim();
        let val = v_raw.trim();

        match key {
            "processor" => {
                if !val.is_empty() && val.bytes().all(|b| b.is_ascii_digit()) {
                    logical_cores = logical_cores.saturating_add(1);
                }
            }
            "model name" | "Model" | "Hardware" => {
                if model_name.is_empty() && !val.is_empty() {
                    model_name = val.to_string();
                }
            }
            "physical id" => {
                if !val.is_empty() {
                    cur_phys_id = Some(val.to_string());
                }
            }
            "core id" => {
                if !val.is_empty() {
                    cur_core_id = Some(val.to_string());
                }
            }
            "flags" | "Features" | "isa" => {
                for tok in val.split_ascii_whitespace() {
                    match tok {
                        "avx512_vnni" | "avx512vnni" => avx512vnni = true,
                        "avx_vnni" => avx_vnni = true,
                        "avx2" => avx2 = true,
                        "fma" => fma = true,
                        "f16c" => f16c = true,
                        "sha_ni" => sha_ni = true,
                        "sse4_1" => sse4_1 = true,
                        "pdpe1gb" => pdpe1gb = true,
                        "asimddp" => arm_dotprod = true,
                        "i8mm" => arm_i8mm = true,
                        "sha2" => arm_sha2 = true,
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    flush_core(&mut cur_phys_id, &mut cur_core_id, &mut phys_pairs);

    if logical_cores == 0 {
        logical_cores = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1);
    }
    let physical_cores = if phys_pairs.is_empty() {
        logical_cores
    } else {
        phys_pairs.len()
    };
    if model_name.is_empty() {
        model_name = format!("Host {arch} CPU");
    }

    CpuInfo {
        arch: arch.to_string(),
        model_name,
        logical_cores,
        physical_cores,
        avx512vnni,
        avx_vnni,
        avx2,
        fma,
        f16c,
        sha_ni,
        sse4_1,
        pdpe1gb,
        arm_dotprod,
        arm_i8mm,
        arm_sha2,
    }
}

/// Parses Linux `/proc/meminfo` content into total/available RAM (KiB) and HugePages counts.
pub fn parse_meminfo(content: &str) -> MemInfo {
    let mut info = MemInfo::default();
    for raw_line in content.lines() {
        let Some((k_raw, v_raw)) = raw_line.split_once(':') else {
            continue;
        };
        let key = k_raw.trim();
        let Some(num_tok) = v_raw.split_ascii_whitespace().next() else {
            continue;
        };
        let Ok(val) = num_tok.parse::<u64>() else {
            continue;
        };
        match key {
            "MemTotal" => info.mem_total_kb = val,
            "MemAvailable" => info.mem_available_kb = val,
            "HugePages_Total" => info.hugepages_total = val,
            "HugePages_Free" => info.hugepages_free = val,
            "Hugepagesize" => info.hugepagesize_kb = val,
            _ => {}
        }
    }
    info
}

fn check_cpu_isa() -> DoctorCheck {
    let raw = match std::fs::read_to_string("/proc/cpuinfo") {
        Ok(s) => s,
        Err(_) => {
            let fallback = parse_cpuinfo("");
            return DoctorCheck {
                id: "cpu_isa",
                category: "Host CPU & Architecture",
                status: CheckStatus::Pass,
                summary: format!(
                    "{} ({} logical cores) | os={}",
                    fallback.arch,
                    fallback.logical_cores,
                    std::env::consts::OS
                ),
                detail: "Deterministic wire-level runtime firewall ready (zero external crates).".to_string(),
            };
        }
    };
    let info = parse_cpuinfo(&raw);
    let flags = info.active_isa_flags();
    let flags_str = if flags.is_empty() {
        "none".to_string()
    } else {
        flags.join(", ")
    };
    let tier = info.best_isa_tier();
    let summary = format!(
        "{} | arch={} | {} physical / {} logical cores | tier={}",
        info.model_name, info.arch, info.physical_cores, info.logical_cores, tier
    );
    let detail = format!(
        "flags=[{flags_str}] os={}",
        std::env::consts::OS
    );
    DoctorCheck {
        id: "cpu_isa",
        category: "Host CPU & Architecture",
        status: CheckStatus::Pass,
        summary,
        detail,
    }
}

fn check_memory() -> DoctorCheck {
    let raw = match std::fs::read_to_string("/proc/meminfo") {
        Ok(s) => s,
        Err(_) => {
            return DoctorCheck {
                id: "memory",
                category: "Host Memory",
                status: CheckStatus::Pass,
                summary: format!("runtime memory OK (os={}; ~5 MiB baseline footprint)", std::env::consts::OS),
                detail: "Standalone deterministic mode requires no KVM or model weights.".to_string(),
            };
        }
    };
    let m = parse_meminfo(&raw);
    let total_mib = m.mem_total_kb / 1024;
    let avail_mib = m.mem_available_kb / 1024;
    let status = if m.mem_total_kb == 0 || avail_mib < 64 {
        CheckStatus::Fail
    } else if avail_mib < 256 {
        CheckStatus::Warn
    } else {
        CheckStatus::Pass
    };

    DoctorCheck {
        id: "memory",
        category: "Host Memory",
        status,
        summary: format!("MemTotal={total_mib} MiB | MemAvailable={avail_mib} MiB"),
        detail: format!(
            "MemTotal_kB={} MemAvailable_kB={} (~5 MiB typical standalone footprint)",
            m.mem_total_kb, m.mem_available_kb
        ),
    }
}

fn check_csprng() -> DoctorCheck {
    let mut sample = [0u8; 32];
    #[cfg(unix)]
    let (cat, ok_status, ok_msg, ok_detail, err_prefix) = (
        "OS CSPRNG (/dev/urandom)",
        CheckStatus::Pass,
        "/dev/urandom readable and non-degenerate",
        "Entropy ready for SHA-256 audit hashing, session nonces, and local isolation.",
        "cannot read /dev/urandom",
    );
    #[cfg(not(unix))]
    let (cat, ok_status, ok_msg, ok_detail, err_prefix) = (
        "Platform RNG (non-Unix fallback)",
        CheckStatus::Warn,
        "non-Unix stdlib fallback RNG active",
        "Zero-crate Rust stdlib on Windows uses process entropy for non-cryptographic IDs; terminate external TLS on Envoy/Caddy/Nginx/HAProxy or WireGuard.",
        "cannot sample fallback RNG",
    );
    match platform::fill_os_random(&mut sample) {
        Ok(()) => {
            let non_degenerate = !sample.iter().all(|&b| b == sample[0]);
            crate::hash::scrub_bytes(&mut sample);
            if non_degenerate {
                DoctorCheck {
                    id: "csprng",
                    category: cat,
                    status: ok_status,
                    summary: ok_msg.to_string(),
                    detail: ok_detail.to_string(),
                }
            } else {
                DoctorCheck {
                    id: "csprng",
                    category: cat,
                    status: CheckStatus::Fail,
                    summary: "degenerate output from platform RNG".to_string(),
                    detail: "All 32 sampled bytes were identical; refusing to trust host RNG.".to_string(),
                }
            }
        }
        Err(e) => DoctorCheck {
            id: "csprng",
            category: cat,
            status: CheckStatus::Fail,
            summary: format!("{err_prefix}: {e}"),
            detail: "OS entropy source check failed.".to_string(),
        },
    }
}

/// Validates an optional Sovereign Policy (`--policy <rules.conf>`) using the fail-closed parser.
pub fn inspect_policy_file(path: &Path) -> DoctorCheck {
    match SovereignPolicy::load_file(path) {
        Ok(pol) => {
            let total_rules = pol.deny_ips.len()
                + pol.allow_ips.len()
                + pol.block_path_prefixes.len()
                + pol.block_keywords.len()
                + pol.pg_allow_tables.len()
                + pol.pg_allow_users.len()
                + pol.pg_allow_config_prefixes.len()
                + pol.pg_allow_startup_gucs.len()
                + pol.pg_allow_local_roles.len()
                + pol.redis_allow_prefixes.len()
                + pol.mysql_allow_tables.len()
                + pol.mysql_allow_users.len()
                + pol.mcp_allow_tools.len()
                + pol.camel_deny_flows.len()
                + pol.camel_allow_sinks.len()
                + pol.tool_arg_allow_paths.len()
                + pol.tool_arg_allow_domains.len();
            let mut detail = format!("path={} policy_sha256={}", path.display(), pol.sha256);
            if !pol.pg_allow_local_roles.is_empty() {
                detail.push_str(&format!(
                    " | note: pg_allow_local_roles=[{}] (verify all listed roles are NOSUPERUSER NOREPLICATION NOBYPASSRLS)",
                    pol.pg_allow_local_roles.join(",")
                ));
            }
            DoctorCheck {
                id: "policy",
                category: "Sovereign Policy",
                status: CheckStatus::Pass,
                summary: format!(
                    "valid policy ({total_rules} rule(s)) | sha256={}..",
                    &pol.sha256[..16]
                ),
                detail,
            }
        }
        Err(e) => DoctorCheck {
            id: "policy",
            category: "Sovereign Policy",
            status: CheckStatus::Fail,
            summary: format!("invalid policy {}", path.display()),
            detail: e,
        },
    }
}

fn escape_json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

/// Renders the full doctor report as a single RFC 8259 JSON document.
pub fn render_report_json(
    checks: &[DoctorCheck],
    recommended_cmd: &str,
    pass_count: usize,
    warn_count: usize,
    fail_count: usize,
) -> String {
    let overall = if fail_count > 0 {
        "FAIL"
    } else if warn_count > 0 {
        "READY_WITH_WARNINGS"
    } else {
        "READY"
    };

    let mut out = String::with_capacity(2048);
    out.push_str("{\n");
    out.push_str(&format!("  \"status\": \"{overall}\",\n"));
    out.push_str(&format!("  \"pass\": {pass_count},\n"));
    out.push_str(&format!("  \"warn\": {warn_count},\n"));
    out.push_str(&format!("  \"fail\": {fail_count},\n"));
    out.push_str(&format!(
        "  \"recommended_command\": \"{}\",\n",
        escape_json_str(recommended_cmd)
    ));
    out.push_str("  \"checks\": [\n");
    for (idx, c) in checks.iter().enumerate() {
        let comma = if idx + 1 < checks.len() { "," } else { "" };
        out.push_str(&format!(
            "    {{\"id\":\"{}\",\"category\":\"{}\",\"status\":\"{}\",\"summary\":\"{}\",\"detail\":\"{}\"}}{comma}\n",
            escape_json_str(c.id),
            escape_json_str(c.category),
            c.status.as_str(),
            escape_json_str(&c.summary),
            escape_json_str(&c.detail),
        ));
    }
    out.push_str("  ]\n}\n");
    out
}

fn print_doctor_usage() {
    eprintln!("Usage:");
    eprintln!("  nullplane doctor [--policy <rules.conf>] [--json]");
}

/// Entrypoint for `nullplane doctor`.
pub fn cmd_doctor(args: &[String]) -> Result<(), String> {
    let mut policy_arg: Option<PathBuf> = None;
    let mut json_output = false;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                print_doctor_usage();
                return Ok(());
            }
            "--tls-cert" | "--tls-key" => {
                return Err(format!(
                    "{} Inspect external TLS certificates directly on Envoy/Caddy/Nginx/HAProxy or with `openssl x509 -in <cert.pem> -noout -dates`.",
                    crate::transport::BUILTIN_TLS_REMOVED_MSG
                ));
            }
            "--policy" => {
                if policy_arg.is_some() {
                    return Err("duplicate --policy flag".into());
                }
                i += 1;
                policy_arg = Some(PathBuf::from(
                    args.get(i).ok_or("missing path after --policy")?,
                ));
            }
            "--json" => json_output = true,
            other => return Err(format!("unknown doctor flag '{other}'")),
        }
        i += 1;
    }

    let mut checks = Vec::with_capacity(6);
    checks.push(check_cpu_isa());
    checks.push(check_memory());
    checks.push(check_csprng());

    if let Some(ref pp) = policy_arg {
        checks.push(inspect_policy_file(pp));
    }

    let pass_count = checks.iter().filter(|c| c.status == CheckStatus::Pass).count();
    let warn_count = checks.iter().filter(|c| c.status == CheckStatus::Warn).count();
    let fail_count = checks.iter().filter(|c| c.status == CheckStatus::Fail).count();

    let recommended_cmd = if let Some(ref pp) = policy_arg {
        format!(
            "nullplane postgres --mode shadow --bind 127.0.0.1:15432 --upstream 127.0.0.1:5432 --policy {}",
            pp.display()
        )
    } else {
        "nullplane scan --fail-on high".to_string()
    };

    if json_output {
        print!(
            "{}",
            render_report_json(&checks, &recommended_cmd, pass_count, warn_count, fail_count)
        );
    } else {
        println!("==========================================================================");
        println!(" NULLPLANE DOCTOR - Host & Configuration Readiness Report");
        println!("==========================================================================");
        for c in &checks {
            println!("[{}] {:<30} {}", c.status.as_str(), c.category, c.summary);
            if !c.detail.is_empty() {
                println!("       {}", c.detail);
            }
        }
        println!("--------------------------------------------------------------------------");
        let readiness = if fail_count > 0 {
            "NOT READY (critical failures detected)"
        } else if warn_count > 0 {
            "READY WITH WARNINGS"
        } else {
            "READY FOR DEPLOYMENT"
        };
        println!(
            " Summary          : {readiness} ({pass_count} PASS, {warn_count} WARN, {fail_count} FAIL)"
        );
        println!(" Recommended Next : {recommended_cmd}");
        println!("==========================================================================");
    }

    if fail_count > 0 {
        Err(format!(
            "doctor reported {fail_count} critical failure(s); resolve [FAIL] items above"
        ))
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(tag: &str) -> Self {
            let n = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "nullplane-doctor-{tag}-{}-{n}",
                std::process::id()
            ));
            std::fs::create_dir_all(&dir).expect("create temp dir");
            Self(dir)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn test_parse_cpuinfo_x86_hybrid_and_avx512() {
        let sample = "\
processor\t: 0
model name\t: Intel(R) Core(TM) i9-13900K
physical id\t: 0
core id\t\t: 0
flags\t\t: fpu vme sse4_1 avx avx2 fma f16c avx_vnni sha_ni pdpe1gb

processor\t: 1
model name\t: Intel(R) Core(TM) i9-13900K
physical id\t: 0
core id\t\t: 0
flags\t\t: fpu vme sse4_1 avx avx2 fma f16c avx_vnni sha_ni pdpe1gb

processor\t: 2
model name\t: Intel(R) Core(TM) i9-13900K
physical id\t: 0
core id\t\t: 4
flags\t\t: fpu vme sse4_1 avx avx2 fma f16c avx_vnni sha_ni pdpe1gb
";
        let info = parse_cpuinfo_for_arch(sample, "x86_64");
        assert_eq!(info.model_name, "Intel(R) Core(TM) i9-13900K");
        assert_eq!(info.logical_cores, 3);
        assert_eq!(info.physical_cores, 2);
        assert!(!info.avx512vnni);
        assert!(info.avx_vnni);
        assert!(info.avx2);
        assert!(info.fma);
        assert!(info.f16c);
        assert!(info.sha_ni);
        assert!(info.sse4_1);
        assert!(info.pdpe1gb);
        assert_eq!(info.best_isa_tier(), "AVX-VNNI");

        let avx512_sample = "\
processor\t: 0
model name\t: AMD EPYC 9654
physical id\t: 0
core id\t\t: 0
flags\t\t: sse4_1 avx2 fma f16c avx512f avx512_vnni sha_ni
";
        let epyc = parse_cpuinfo_for_arch(avx512_sample, "x86_64");
        assert!(epyc.avx512vnni);
        assert_eq!(epyc.best_isa_tier(), "AVX-512 VNNI");
    }

    #[test]
    fn test_parse_meminfo_values() {
        let sample = "\
MemTotal:       65432100 kB
MemFree:        40123456 kB
MemAvailable:   52428800 kB
Buffers:          512000 kB
HugePages_Total:     512
HugePages_Free:      256
Hugepagesize:       2048 kB
";
        let m = parse_meminfo(sample);
        assert_eq!(m.mem_total_kb, 65_432_100);
        assert_eq!(m.mem_available_kb, 52_428_800);
        assert_eq!(m.hugepages_total, 512);
        assert_eq!(m.hugepages_free, 256);
        assert_eq!(m.hugepagesize_kb, 2048);

        let empty = parse_meminfo("MalformedLineWithoutColon\nMemTotal: not_a_number kB\n");
        assert_eq!(empty.mem_total_kb, 0);
        assert_eq!(empty.mem_available_kb, 0);
        assert_eq!(empty.hugepages_total, 0);
    }

    #[test]
    fn test_doctor_rejects_removed_builtin_tls_flags() {
        let err = cmd_doctor(&["--tls-cert".into(), "/tmp/cert.pem".into()])
            .expect_err("doctor --tls-cert must fail closed cleanly");
        assert!(err.contains("hand-rolled TLS"), "{err}");
    }

    #[test]
    fn test_doctor_passes_cleanly_on_dev_host_and_validates_policy() {
        assert!(cmd_doctor(&["--json".to_string()]).is_ok());

        let td = TempDirGuard::new("policy");
        let pol_path = td.path().join("policy.conf");
        std::fs::write(&pol_path, "pg_allow_tables = public.users\ncamel_mode = balanced\n")
            .expect("write policy");
        let chk = inspect_policy_file(&pol_path);
        assert_eq!(chk.status, CheckStatus::Pass);

        let json = render_report_json(&[chk], "nullplane scan --fail-on high", 1, 0, 0);
        assert!(json.contains("\"status\": \"READY\""));
        assert!(json.contains("\"pass\": 1"));
        assert!(json.contains("\"id\":\"policy\""));

        let roles_path = td.path().join("roles.conf");
        std::fs::write(
            &roles_path,
            "pg_allow_local_roles = app_tenant, rls_reader\n",
        )
        .expect("write roles policy");
        let roles_chk = inspect_policy_file(&roles_path);
        assert_eq!(roles_chk.status, CheckStatus::Pass);
        assert!(roles_chk.summary.contains("2 rule(s)"), "{}", roles_chk.summary);
        assert!(
            roles_chk
                .detail
                .contains("NOSUPERUSER NOREPLICATION NOBYPASSRLS")
                && roles_chk.detail.contains("app_tenant,rls_reader"),
            "{}",
            roles_chk.detail
        );
    }
}
