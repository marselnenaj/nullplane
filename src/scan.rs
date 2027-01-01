//! Local Zero-Config AI Agent & MCP Exposure Scanner (`nullplane scan`).
//!
//! 100% local, 100% read-only (except explicit `--html <out.html>` report output), zero network
//! calls, zero telemetry, zero external crates, and `#![forbid(unsafe_code)]`.
//!
//! Discovers local AI coding-agent and MCP server configurations (Claude Code, Claude Desktop,
//! Codex CLI, OpenClaw, Grok Build Desktop, Grok Code, VS Code `.vscode/mcp.json`, project
//! `.mcp.json` / `mcp.json`, plus any explicit `--path <file_or_dir>`), parses both JSON
//! (including JSONC comments) and TOML in clean-room Rust, scores exposure from `0..=100`
//! (`A`-`F`) across high-impact security rules, redacts every detected secret fail-closed, and emits:
//! - A crisp structured Terminal Scorecard with copy-pasteable `nullplane init` / `mcp-wrap`
//!   remediation commands;
//! - Machine-readable `--json` (`schema: "NULLPLANE-SCAN-v1"`);
//! - A self-contained, zero-CDN, zero-XSS `--html <out.html>` Executive Risk Report; and
//! - CI/CD gating via `--fail-on <critical|high|medium>` (exits with code `2` when matched).

#![forbid(unsafe_code)]

use crate::audit::{reject_non_regular_if_exists, sha256};
use crate::mcp::{JsonValue, escape_json_str, parse_json_strict};
use crate::platform;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Strict maximum config file size accepted by `nullplane scan` (`1 MiB`).
pub const MAX_SCAN_CONFIG_BYTES: u64 = 1024 * 1024;
/// Maximum direct child files inspected per explicit `--path <dir>` directory.
const MAX_DIR_CHILD_FILES: usize = 64;
/// JSON schema version identifier emitted by `--json`.
pub const SCAN_JSON_SCHEMA: &str = "NULLPLANE-SCAN-v1";
/// Exit code returned when `--fail-on` threshold is reached or exceeded.
pub const SCAN_FAIL_ON_EXIT_CODE: i32 = 2;

static SCAN_HTML_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Finding severity ordered from lowest to highest (`Medium < High < Critical`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ScanSeverity {
    Medium,
    High,
    Critical,
}

impl ScanSeverity {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "critical" => Ok(Self::Critical),
            "high" => Ok(Self::High),
            "medium" => Ok(Self::Medium),
            other => Err(format!(
                "invalid --fail-on severity '{other}' (expected critical, high, or medium)"
            )),
        }
    }

    pub const fn as_upper(self) -> &'static str {
        match self {
            Self::Critical => "CRITICAL",
            Self::High => "HIGH",
            Self::Medium => "MEDIUM",
        }
    }

    pub const fn as_lower(self) -> &'static str {
        match self {
            Self::Critical => "critical",
            Self::High => "high",
            Self::Medium => "medium",
        }
    }
}

/// Letter grade computed from a `0..=100` score.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScanGrade {
    A,
    B,
    C,
    D,
    F,
}

impl ScanGrade {
    pub const fn from_score(score: u8) -> Self {
        if score >= 90 {
            Self::A
        } else if score >= 75 {
            Self::B
        } else if score >= 55 {
            Self::C
        } else if score >= 35 {
            Self::D
        } else {
            Self::F
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::A => "A",
            Self::B => "B",
            Self::C => "C",
            Self::D => "D",
            Self::F => "F",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::A => "Hardened",
            Self::B => "Good",
            Self::C => "Moderate Risk",
            Self::D => "High Exposure",
            Self::F => "Critical Exposure",
        }
    }

    const fn css_class(self) -> &'static str {
        match self {
            Self::A => "grade-a",
            Self::B => "grade-b",
            Self::C => "grade-c",
            Self::D => "grade-d",
            Self::F => "grade-f",
        }
    }
}

/// Parsed CLI options for `nullplane scan`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScanOptions {
    pub paths: Vec<PathBuf>,
    pub no_default_paths: bool,
    pub json: bool,
    pub html_out: Option<PathBuf>,
    pub sarif_out: Option<PathBuf>,
    pub fail_on: Option<ScanSeverity>,
}

/// Summary of one discovered and parsed configuration file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScannedConfig {
    pub path: String,
    pub format: &'static str,
    pub agent_hint: String,
    pub servers_found: usize,
}

/// Sanitized server posture metadata (strictly ZERO raw secret values stored).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScannedServerSummary {
    pub name: String,
    pub config_path: String,
    pub transport: &'static str,
    pub wrapped: bool,
    pub camel_isolated: bool,
    pub readonly: bool,
}

/// Single security exposure finding (strictly ZERO raw secret values stored).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScanFinding {
    pub rule_id: &'static str,
    pub severity: ScanSeverity,
    pub points_deducted: u8,
    pub config_path: String,
    pub server_name: String,
    pub title: String,
    pub detail: String,
    pub remediation: String,
}

/// Complete immutable scan result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScanReport {
    pub score: u8,
    pub grade: ScanGrade,
    pub fail_on: Option<ScanSeverity>,
    pub gate_failed: bool,
    pub configs: Vec<ScannedConfig>,
    pub servers: Vec<ScannedServerSummary>,
    pub findings: Vec<ScanFinding>,
    pub remediations: Vec<String>,
    pub warnings: Vec<String>,
}

impl ScanReport {
    pub fn count_severity(&self, sev: ScanSeverity) -> usize {
        self.findings.iter().filter(|f| f.severity == sev).count()
    }

    pub fn wrapped_servers_count(&self) -> usize {
        self.servers.iter().filter(|s| s.wrapped).count()
    }

    pub fn unwrapped_servers_count(&self) -> usize {
        self.servers.iter().filter(|s| !s.wrapped).count()
    }

    pub fn should_fail_gate(&self, threshold: ScanSeverity) -> bool {
        self.findings.iter().any(|f| f.severity >= threshold)
    }

    pub fn exit_code(&self) -> i32 {
        if self.gate_failed {
            SCAN_FAIL_ON_EXIT_CODE
        } else {
            0
        }
    }
}

/// Internal parsed MCP server representation used only transiently during evaluation.
/// Never serialized directly to any output.
#[derive(Clone, Debug, Default)]
struct ParsedMcpServer {
    name: String,
    command: Option<String>,
    args: Vec<String>,
    url: Option<String>,
    env: Vec<(String, String)>,
    headers: Vec<(String, String)>,
}

impl ParsedMcpServer {
    fn is_remote_only(&self) -> bool {
        self.command.as_deref().map(str::trim).unwrap_or("").is_empty()
            && self.url.as_deref().map(str::trim).map(|u| !u.is_empty()).unwrap_or(false)
    }

    fn transport_kind(&self) -> &'static str {
        if self.is_remote_only() {
            "http"
        } else {
            "stdio"
        }
    }

    /// Detects whether this MCP server is wrapped by `nullplane`
    /// `mcp-wrap|mcp-stdio|mcp`, returning `(is_wrapped, wrapper_flags, effective_child_cmd, effective_child_args)`.
    fn inspect_wrapping(&self) -> (bool, Vec<String>, Option<String>, Vec<String>) {
        let is_wrapper_bin = |b: &str| matches!(b, "nullplane" | "nullplane.exe");
        if let Some(ref cmd) = self.command {
            let base = command_basename(cmd);
            if is_wrapper_bin(&base) {
                if let Some(sub) = self.args.first().map(|s| s.as_str()) {
                    if matches!(sub, "mcp-wrap" | "mcp-stdio" | "mcp") {
                        return split_wrapped_args(&self.args[1..]);
                    }
                }
            }
            // Also support `/usr/bin/env nullplane mcp-wrap ...`
            if base == "env" {
                for idx in 0..self.args.len() {
                    let b = command_basename(&self.args[idx]);
                    if is_wrapper_bin(&b) {
                        if let Some(sub) = self.args.get(idx + 1).map(|s| s.as_str()) {
                            if matches!(sub, "mcp-wrap" | "mcp-stdio" | "mcp") {
                                return split_wrapped_args(&self.args[idx + 2..]);
                            }
                        }
                    }
                }
            }
        }
        // Remote URL routed through a local loopback Nullplane proxy
        if self.is_remote_only() {
            if let Some(ref u) = self.url {
                let low_name = self.name.to_ascii_lowercase();
                if low_name.contains("nullplane") && is_loopback_url(u) {
                    return (true, Vec::new(), None, Vec::new());
                }
            }
        }
        (false, Vec::new(), self.command.clone(), self.args.clone())
    }

    fn has_camel_isolation(&self) -> bool {
        let (wrapped, wrapper_flags, _, _) = self.inspect_wrapping();
        if !wrapped {
            return false;
        }
        // Default CaMeL mode in `nullplane mcp-wrap` / `mcp-stdio` / `mcp` is `balanced`.
        // Only explicit `--camel-mode off` or `--camel-mode audit` disables enforcement.
        let mut i = 0usize;
        while i < wrapper_flags.len() {
            let f = wrapper_flags[i].as_str();
            if f == "--camel-mode" {
                if let Some(val) = wrapper_flags.get(i + 1) {
                    let v = val.trim().to_ascii_lowercase();
                    if v == "off" || v == "audit" {
                        return false;
                    }
                }
                i += 2;
                continue;
            }
            if let Some(val) = f.strip_prefix("--camel-mode=") {
                let v = val.trim().to_ascii_lowercase();
                if v == "off" || v == "audit" {
                    return false;
                }
            }
            i += 1;
        }
        true
    }

    fn has_readonly_flag(&self) -> bool {
        let (wrapped, wrapper_flags, _, child_args) = self.inspect_wrapping();
        if wrapped && wrapper_flags.iter().any(|f| f == "--readonly") {
            return true;
        }
        child_args.iter().any(|a| {
            let low = a.trim().to_ascii_lowercase();
            matches!(
                low.as_str(),
                "--readonly"
                    | "--read-only"
                    | "-ro"
                    | "--ro"
                    | "readonly=true"
                    | "--readonly=true"
                    | "--read-only=true"
                    | "mode=ro"
            )
        })
    }
}

fn split_wrapped_args(after_sub: &[String]) -> (bool, Vec<String>, Option<String>, Vec<String>) {
    if let Some(dash_pos) = after_sub.iter().position(|a| a == "--") {
        let wrapper_flags = after_sub[..dash_pos].to_vec();
        let child_slice = &after_sub[dash_pos + 1..];
        let child_cmd = child_slice.first().cloned();
        let child_args = if child_slice.len() > 1 {
            child_slice[1..].to_vec()
        } else {
            Vec::new()
        };
        (true, wrapper_flags, child_cmd, child_args)
    } else {
        (true, after_sub.to_vec(), None, Vec::new())
    }
}

fn command_basename(cmd: &str) -> String {
    let trimmed = cmd.trim();
    let base = trimmed
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(trimmed);
    base.to_ascii_lowercase()
}

pub fn scan_usage_line() -> &'static str {
    "  nullplane scan         [--path <file_or_dir>]... [--no-default-paths] [--json] [--html <out.html>] [--sarif <out.sarif>] [--fail-on <critical|high|medium>]"
}

/// Parses CLI arguments for `nullplane scan`.
/// Returns `Ok(None)` when `-h` or `--help` is requested.
pub fn parse_scan_args(args: &[String]) -> Result<Option<ScanOptions>, String> {
    let mut opts = ScanOptions::default();
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "-h" || arg == "--help" {
            return Ok(None);
        } else if arg == "--path" {
            i += 1;
            let p = args
                .get(i)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "missing file or directory path after --path".to_string())?;
            opts.paths.push(PathBuf::from(p));
        } else if let Some(p) = arg.strip_prefix("--path=") {
            if p.is_empty() {
                return Err("missing file or directory path after --path=".into());
            }
            opts.paths.push(PathBuf::from(p));
        } else if arg == "--no-default-paths" {
            opts.no_default_paths = true;
        } else if arg == "--json" {
            opts.json = true;
        } else if arg == "--html" {
            if opts.html_out.is_some() {
                return Err("duplicate --html flag".into());
            }
            i += 1;
            let p = args
                .get(i)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "missing output file path after --html".to_string())?;
            opts.html_out = Some(PathBuf::from(p));
        } else if let Some(p) = arg.strip_prefix("--html=") {
            if opts.html_out.is_some() {
                return Err("duplicate --html flag".into());
            }
            if p.is_empty() {
                return Err("missing output file path after --html=".into());
            }
            opts.html_out = Some(PathBuf::from(p));
        } else if arg == "--sarif" {
            if opts.sarif_out.is_some() {
                return Err("duplicate --sarif flag".into());
            }
            i += 1;
            let p = args
                .get(i)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "missing output file path after --sarif".to_string())?;
            opts.sarif_out = Some(PathBuf::from(p));
        } else if let Some(p) = arg.strip_prefix("--sarif=") {
            if opts.sarif_out.is_some() {
                return Err("duplicate --sarif flag".into());
            }
            if p.is_empty() {
                return Err("missing output file path after --sarif=".into());
            }
            opts.sarif_out = Some(PathBuf::from(p));
        } else if arg == "--fail-on" {
            if opts.fail_on.is_some() {
                return Err("duplicate --fail-on flag".into());
            }
            i += 1;
            let s = args
                .get(i)
                .ok_or_else(|| "missing severity after --fail-on (expected critical|high|medium)".to_string())?;
            opts.fail_on = Some(ScanSeverity::parse(s)?);
        } else if let Some(s) = arg.strip_prefix("--fail-on=") {
            if opts.fail_on.is_some() {
                return Err("duplicate --fail-on flag".into());
            }
            opts.fail_on = Some(ScanSeverity::parse(s)?);
        } else {
            let safe_arg = match arg.split_once('=') {
                Some((lhs, _)) => format!("{lhs}=<REDACTED>"),
                None => arg.to_string(),
            };
            return Err(format!(
                "unknown scan flag '{safe_arg}' (run 'nullplane scan --help' for usage)"
            ));
        }
        i += 1;
    }
    Ok(Some(opts))
}

/// CLI entrypoint returning the exact process exit code (`0` pass, `2` when `--fail-on` matched).
pub fn run_scan_cli(args: &[String]) -> Result<i32, String> {
    let Some(opts) = parse_scan_args(args)? else {
        println!(
            "nullplane v{} - Local Zero-Config AI Agent & MCP Exposure Scanner",
            env!("CARGO_PKG_VERSION")
        );
        println!("100% local · 100% read-only · 0 network calls · 0 telemetry · secrets always redacted");
        println!("Usage:");
        println!("{}", scan_usage_line());
        return Ok(0);
    };

    let report = run_scan(&opts);

    if let Some(ref html_path) = opts.html_out {
        let html = render_html_report(&report);
        write_html_file_nofollow(html_path, html.as_bytes())?;
        eprintln!(
            "[nullplane scan] wrote Executive Risk Report HTML ({} bytes) to {}",
            html.len(),
            html_path.display()
        );
    }

    if let Some(ref sarif_path) = opts.sarif_out {
        let sarif = render_sarif_report(&report);
        write_sarif_file_nofollow(sarif_path, sarif.as_bytes())?;
        eprintln!(
            "[nullplane scan] wrote SARIF 2.1.0 report ({} bytes) to {}",
            sarif.len(),
            sarif_path.display()
        );
    }

    if opts.json {
        println!("{}", render_json_report(&report));
    } else {
        print!("{}", render_terminal_report(&report));
    }

    Ok(report.exit_code())
}

/// `dispatch_cli` adapter (returns `Err` when `--fail-on` gate triggers so in-process tests stay safe).
pub fn cmd_scan(args: &[String]) -> Result<(), String> {
    match run_scan_cli(args)? {
        0 => Ok(()),
        code => Err(format!(
            "nullplane scan failed --fail-on threshold (exit code {code})"
        )),
    }
}

// ============================================================================
// Discovery & Bounded Fail-Closed File Reading
// ============================================================================

#[derive(Clone, Debug)]
struct CandidateFile {
    path: PathBuf,
    agent_hint: &'static str,
    explicit: bool,
}

fn default_cwd_candidates(cwd: &Path, warnings: &mut Vec<String>) -> Vec<CandidateFile> {
    let cwd_rel: &[(&str, &'static str)] = &[
        (".mcp.json", "claude-code"),
        (".vscode/mcp.json", "vscode"),
        ("mcp.json", "claude-code"),
        (".grok/config.toml", "grok"),
        // Grok Build Desktop (Agents Window) stores project MCP server config in `.cursor/mcp.json` on disk.
        (".cursor/mcp.json", "grok-build"),
    ];
    let mut out = Vec::new();
    for (rel, hint) in cwd_rel {
        let rel_path = Path::new(rel);
        if has_symlink_component_under(cwd, rel_path) {
            warnings.push(format!(
                "skipped symlinked path component: {}",
                cwd.join(rel_path).display()
            ));
            continue;
        }
        out.push(CandidateFile {
            path: cwd.join(rel_path),
            agent_hint: hint,
            explicit: false,
        });
    }
    out
}

fn default_home_candidates(h: &Path, warnings: &mut Vec<String>) -> Vec<CandidateFile> {
    let home_rel: &[(&str, &'static str)] = &[
        (".claude.json", "claude-code"),
        (".claude/settings.json", "claude-code"),
        (
            "Library/Application Support/Claude/claude_desktop_config.json",
            "claude-desktop",
        ),
        (".config/Claude/claude_desktop_config.json", "claude-desktop"),
        (
            "AppData/Roaming/Claude/claude_desktop_config.json",
            "claude-desktop",
        ),
        (".codex/config.toml", "codex"),
        (".config/openclaw/config.json", "openclaw"),
        (".openclaw/openclaw.json", "openclaw"),
        (".grok/settings.json", "grok"),
        (".grok/config.toml", "grok"),
        // Grok Build Desktop (Agents Window) stores global MCP server config in `~/.cursor/mcp.json` on disk.
        (".cursor/mcp.json", "grok-build"),
        (".gemini/config/mcp_config.json", "antigravity"),
        (".gemini/antigravity/mcp_config.json", "antigravity"),
    ];
    let mut out = Vec::new();
    for (rel, hint) in home_rel {
        let rel_path = Path::new(rel);
        if has_symlink_component_under(h, rel_path) {
            warnings.push(format!(
                "skipped symlinked path component: {}",
                h.join(rel_path).display()
            ));
            continue;
        }
        out.push(CandidateFile {
            path: h.join(rel_path),
            agent_hint: hint,
            explicit: false,
        });
    }
    out
}

fn default_candidates(warnings: &mut Vec<String>) -> Vec<CandidateFile> {
    let mut out = Vec::new();
    if let Some(home) = platform::home_dir() {
        out.extend(default_home_candidates(&home, warnings));
    }
    if let Some(appdata) = platform::appdata_dir() {
        let rel_claude = Path::new("Claude/claude_desktop_config.json");
        if has_symlink_component_under(&appdata, rel_claude) {
            warnings.push(format!(
                "skipped symlinked path component: {}",
                appdata.join(rel_claude).display()
            ));
        } else {
            let win_claude = appdata.join(rel_claude);
            if !out.iter().any(|c| c.path == win_claude) {
                out.push(CandidateFile {
                    path: win_claude,
                    agent_hint: "claude-desktop",
                    explicit: false,
                });
            }
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        out.extend(default_cwd_candidates(&cwd, warnings));
    }
    out
}

fn infer_agent_hint(path: &Path) -> &'static str {
    let lower = path.to_string_lossy().to_ascii_lowercase();
    if lower.contains("claude_desktop_config.json") {
        "claude-desktop"
    } else if lower.contains("/.vscode/") || lower.contains("\\.vscode\\") || lower.starts_with(".vscode/") {
        "vscode"
    } else if lower.contains("/.cursor/") || lower.contains("\\.cursor\\") || lower.starts_with(".cursor/") {
        // Grok Build Desktop uses `.cursor/mcp.json` on disk.
        "grok-build"
    } else if lower.contains(".gemini/config/mcp_config.json")
        || lower.contains(".gemini\\config\\mcp_config.json")
        || lower.contains(".gemini/antigravity/mcp_config.json")
        || lower.contains(".gemini\\antigravity\\mcp_config.json")
        || lower.ends_with("/mcp_config.json")
        || lower.ends_with("\\mcp_config.json")
        || lower == "mcp_config.json"
    {
        "antigravity"
    } else if lower.contains("openclaw") {
        "openclaw"
    } else if lower.contains("codex") {
        "codex"
    } else if lower.contains("grok") {
        "grok"
    } else if lower.ends_with(".toml") {
        "codex"
    } else if lower.ends_with(".mcp.json")
        || lower.ends_with(".claude.json")
        || lower.contains("/.claude/")
        || lower.contains("\\.claude\\")
    {
        "claude-code"
    } else if lower.contains("antigravity") {
        "antigravity"
    } else {
        "claude-code"
    }
}

fn collect_explicit_dir_candidates(
    dir: &Path,
    out: &mut Vec<CandidateFile>,
    warnings: &mut Vec<String>,
) {
    let known_rel: &[(&str, &'static str)] = &[
        (".mcp.json", "claude-code"),
        ("mcp.json", "claude-code"),
        (".vscode/mcp.json", "vscode"),
        (".claude.json", "claude-code"),
        ("claude.json", "claude-code"),
        (".claude/settings.json", "claude-code"),
        ("settings.json", "claude-code"),
        ("claude_desktop_config.json", "claude-desktop"),
        (".config/Claude/claude_desktop_config.json", "claude-desktop"),
        (
            "Library/Application Support/Claude/claude_desktop_config.json",
            "claude-desktop",
        ),
        (".codex/config.toml", "codex"),
        ("config.toml", "codex"),
        (".openclaw/openclaw.json", "openclaw"),
        ("openclaw.json", "openclaw"),
        (".config/openclaw/config.json", "openclaw"),
        ("config.json", "openclaw"),
        (".grok/settings.json", "grok"),
        (".grok/config.toml", "grok"),
        // Grok Build Desktop (Agents Window) uses `.cursor/mcp.json` on disk.
        (".cursor/mcp.json", "grok-build"),
        (".gemini/config/mcp_config.json", "antigravity"),
        (".gemini/antigravity/mcp_config.json", "antigravity"),
    ];

    let mut queued: BTreeSet<PathBuf> = BTreeSet::new();
    for (rel, hint) in known_rel {
        // Check intermediate subdirectories are not symlinks before descending.
        let rel_path = Path::new(rel);
        if has_symlink_component_under(dir, rel_path) {
            warnings.push(format!(
                "skipped symlinked path component: {}",
                dir.join(rel_path).display()
            ));
            continue;
        }
        let full = dir.join(rel_path);
        if std::fs::symlink_metadata(&full).is_ok() {
            queued.insert(full.clone());
            out.push(CandidateFile {
                path: full,
                agent_hint: hint,
                explicit: false,
            });
        }
    }

    // Also inspect direct child *.json and *.toml files in sorted order (bounded).
    let read_dir = match std::fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) => {
            warnings.push(format!("skipped unreadable directory '{}': {e}", dir.display()));
            return;
        }
    };
    let mut children: Vec<PathBuf> = Vec::new();
    for entry in read_dir.flatten() {
        let p = entry.path();
        if let Some(ext) = p.extension().and_then(|e| e.to_str()) {
            let ext_low = ext.to_ascii_lowercase();
            if ext_low == "json" || ext_low == "toml" {
                children.push(p);
            }
        }
    }
    children.sort();
    for child in children.into_iter().take(MAX_DIR_CHILD_FILES) {
        if queued.contains(&child) {
            continue;
        }
        let hint = infer_agent_hint(&child);
        out.push(CandidateFile {
            path: child,
            agent_hint: hint,
            explicit: false,
        });
    }
}

fn has_symlink_component_under(base: &Path, rel: &Path) -> bool {
    let mut cur = base.to_path_buf();
    let comps: Vec<_> = rel.components().collect();
    if comps.len() <= 1 {
        return false;
    }
    for comp in &comps[..comps.len() - 1] {
        cur.push(comp);
        if let Ok(meta) = std::fs::symlink_metadata(&cur) {
            if meta.file_type().is_symlink() {
                return true;
            }
        }
    }
    false
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum FileDedupKey {
    Inode(u64, u64),
    Path(PathBuf),
}

/// Fail-closed bounded config reader (`<= 1 MiB`, refuses symlinks via `symlink_metadata()` +
/// `O_NOFOLLOW | O_NONBLOCK`, verifies regular file post-open).
fn read_config_bounded(
    path: &Path,
    explicit: bool,
    seen_inodes: &mut BTreeSet<FileDedupKey>,
    warnings: &mut Vec<String>,
) -> Option<String> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if explicit {
                warnings.push(format!("config path not found: {}", path.display()));
            }
            return None;
        }
        Err(e) => {
            warnings.push(format!(
                "skipped unreadable path '{}': {e}",
                path.display()
            ));
            return None;
        }
    };

    if meta.file_type().is_symlink() {
        warnings.push(format!(
            "refused symlink config (fail-closed): {}",
            path.display()
        ));
        return None;
    }

    if !meta.file_type().is_file() {
        warnings.push(format!(
            "skipped non-regular file: {}",
            path.display()
        ));
        return None;
    }

    if meta.len() > MAX_SCAN_CONFIG_BYTES {
        warnings.push(format!(
            "skipped oversized config (> 1 MiB, {} bytes): {}",
            meta.len(),
            path.display()
        ));
        return None;
    }

    let file = match platform::open_read_nofollow_nonblock(path) {
        Ok(f) => f,
        Err(e) => {
            warnings.push(format!(
                "skipped unreadable config '{}': {e}",
                path.display()
            ));
            return None;
        }
    };

    let fmeta = match file.metadata() {
        Ok(m) => m,
        Err(e) => {
            warnings.push(format!(
                "skipped config with unreadable fstat '{}': {e}",
                path.display()
            ));
            return None;
        }
    };
    if !fmeta.file_type().is_file() {
        warnings.push(format!(
            "refused non-regular file post-open: {}",
            path.display()
        ));
        return None;
    }
    if fmeta.len() > MAX_SCAN_CONFIG_BYTES {
        warnings.push(format!(
            "skipped oversized config post-open (> 1 MiB): {}",
            path.display()
        ));
        return None;
    }

    // Deduplicate on post-open fstat `(dev, ino)` on Unix (canonical path on non-Unix) so failed opens or races never poison `seen_inodes`.
    let dedup_key = match platform::file_identity(&fmeta) {
        Some((dev, ino)) => FileDedupKey::Inode(dev, ino),
        None => FileDedupKey::Path(std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())),
    };
    if !seen_inodes.insert(dedup_key) {
        return None;
    }

    let mut buf = Vec::with_capacity((fmeta.len() as usize).min(64 * 1024));
    let mut reader = file.take(MAX_SCAN_CONFIG_BYTES + 1);
    if let Err(e) = reader.read_to_end(&mut buf) {
        warnings.push(format!(
            "skipped unreadable config '{}': {e}",
            path.display()
        ));
        return None;
    }
    if buf.len() as u64 > MAX_SCAN_CONFIG_BYTES {
        warnings.push(format!(
            "skipped oversized config during read (> 1 MiB): {}",
            path.display()
        ));
        return None;
    }
    match String::from_utf8(buf) {
        Ok(s) => Some(s),
        Err(_) => {
            warnings.push(format!(
                "skipped non-UTF-8 config file: {}",
                path.display()
            ));
            None
        }
    }
}

// ============================================================================
// Clean-Room JSON (+ JSONC) & TOML MCP Server Parsers
// ============================================================================

/// Strips UTF-8 BOM, `//` and `/* ... */` comments, and trailing commas outside string literals
/// so `.vscode/mcp.json` JSONC files parse cleanly via `parse_json_strict`.
pub(crate) fn strip_jsonc(raw: &str) -> String {
    let s = raw.strip_prefix('\u{feff}').unwrap_or(raw);
    let bytes = s.as_bytes();
    let mut no_comments = String::with_capacity(s.len());
    let mut i = 0usize;
    let mut in_str = false;
    let mut escaped = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            let ch = s[i..].chars().next().unwrap();
            no_comments.push(ch);
            i += ch.len_utf8();
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        if b == b'"' {
            in_str = true;
            no_comments.push('"');
            i += 1;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            if i + 1 < bytes.len() {
                i += 2;
            } else {
                i = bytes.len();
            }
            continue;
        }
        let ch = s[i..].chars().next().unwrap();
        no_comments.push(ch);
        i += ch.len_utf8();
    }

    // Remove trailing commas immediately before '}' or ']' outside strings.
    let nb = no_comments.as_bytes();
    let mut out = String::with_capacity(no_comments.len());
    let mut j = 0usize;
    let mut in_s = false;
    let mut esc = false;
    while j < nb.len() {
        let b = nb[j];
        if in_s {
            let ch = no_comments[j..].chars().next().unwrap();
            out.push(ch);
            j += ch.len_utf8();
            if esc {
                esc = false;
            } else if ch == '\\' {
                esc = true;
            } else if ch == '"' {
                in_s = false;
            }
            continue;
        }
        if b == b'"' {
            in_s = true;
            out.push('"');
            j += 1;
            continue;
        }
        if b == b',' {
            let mut k = j + 1;
            while k < nb.len() && matches!(nb[k], b' ' | b'\t' | b'\r' | b'\n') {
                k += 1;
            }
            if k < nb.len() && (nb[k] == b'}' || nb[k] == b']') {
                j += 1;
                continue;
            }
        }
        let ch = no_comments[j..].chars().next().unwrap();
        out.push(ch);
        j += ch.len_utf8();
    }
    out
}

fn parse_json_config(raw: &str) -> Result<Vec<ParsedMcpServer>, String> {
    let trimmed = raw.strip_prefix('\u{feff}').unwrap_or(raw).trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let root = match parse_json_strict(trimmed) {
        Ok(v) => v,
        Err(_) => {
            let cleaned = strip_jsonc(trimmed);
            parse_json_strict(&cleaned).map_err(|e| format!("invalid JSON: {e}"))?
        }
    };
    let mut servers = Vec::new();
    let Some(obj) = root.as_object() else {
        return Ok(servers);
    };

    // 1. Top-level mcpServers / mcp_servers / servers
    for key in ["mcpServers", "mcp_servers", "servers"] {
        if let Some(map_val) = root.get(key) {
            extract_json_server_map(map_val, None, &mut servers);
        }
    }
    // 2. OpenClaw nested `mcp.servers` or `mcp.mcpServers`
    if let Some(mcp_obj) = root.get("mcp") {
        for key in ["servers", "mcpServers", "mcp_servers"] {
            if let Some(map_val) = mcp_obj.get(key) {
                extract_json_server_map(map_val, None, &mut servers);
            }
        }
    }
    // 3. Claude Code `$HOME/.claude.json` per-project `projects.<projectPath>.mcpServers`
    if let Some(JsonValue::Object(projects)) = obj.iter().find(|(k, _)| k == "projects").map(|(_, v)| v) {
        for (proj_name, proj_val) in projects {
            if let Some(map_val) = proj_val.get("mcpServers").or_else(|| proj_val.get("mcp_servers")) {
                let short_proj = proj_name
                    .rsplit(['/', '\\'])
                    .find(|s| !s.is_empty())
                    .unwrap_or("project");
                extract_json_server_map(map_val, Some(short_proj), &mut servers);
            }
        }
    }
    Ok(servers)
}

fn extract_json_server_map(
    val: &JsonValue,
    scope_prefix: Option<&str>,
    out: &mut Vec<ParsedMcpServer>,
) {
    let Some(entries) = val.as_object() else {
        return;
    };
    for (name, srv_val) in entries {
        let Some(srv_obj) = srv_val.as_object() else {
            continue;
        };
        let mut srv = ParsedMcpServer {
            name: match scope_prefix {
                Some(p) => format!("{p}/{name}"),
                None => name.clone(),
            },
            ..ParsedMcpServer::default()
        };
        for (k, v) in srv_obj {
            match k.as_str() {
                "command" => {
                    if let Some(s) = v.as_str() {
                        srv.command = Some(s.to_string());
                    }
                }
                "args" => {
                    if let JsonValue::Array(items) = v {
                        for item in items {
                            match item {
                                JsonValue::Str(s) => srv.args.push(s.clone()),
                                JsonValue::Number(n) => srv.args.push(n.clone()),
                                JsonValue::Bool(b) => {
                                    srv.args.push(if *b { "true" } else { "false" }.to_string())
                                }
                                _ => {}
                            }
                        }
                    }
                }
                "url" | "serverUrl" | "httpUrl" | "sseUrl" | "endpoint" => {
                    if let Some(s) = v.as_str() {
                        if !s.trim().is_empty() {
                            srv.url = Some(s.to_string());
                        }
                    }
                }
                "env" => {
                    if let Some(env_entries) = v.as_object() {
                        for (ek, ev) in env_entries {
                            if let Some(s) = json_scalar_to_string(ev) {
                                srv.env.push((ek.clone(), s));
                            }
                        }
                    }
                }
                "headers" | "httpHeaders" | "http_headers" => {
                    if let Some(hdr_entries) = v.as_object() {
                        for (hk, hv) in hdr_entries {
                            if let Some(s) = json_scalar_to_string(hv) {
                                srv.headers.push((hk.clone(), s));
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        // Only keep objects that actually declare a command or URL (skip unrelated schema keys).
        if srv.command.is_some() || srv.url.is_some() {
            out.push(srv);
        }
    }
}

fn json_scalar_to_string(v: &JsonValue) -> Option<String> {
    match v {
        JsonValue::Str(s) => Some(s.clone()),
        JsonValue::Number(n) => Some(n.clone()),
        JsonValue::Bool(b) => Some(if *b { "true" } else { "false" }.to_string()),
        _ => None,
    }
}

/// Clean-room minimal TOML parser for `[mcp_servers.<name>]`, `[mcp_servers.<name>.env]`,
/// `[mcp_servers.<name>.headers]`, `[mcp_servers.<name>.http_headers]`, `[mcp.servers.<name>]`,
/// supporting quoted keys, multi-line arrays, and inline tables (`env = { K = "V" }`).
fn parse_toml_config(raw: &str) -> Result<Vec<ParsedMcpServer>, String> {
    let s = raw.strip_prefix('\u{feff}').unwrap_or(raw);
    let mut servers_map: BTreeMap<String, ParsedMcpServer> = BTreeMap::new();
    let mut order: Vec<String> = Vec::new();

    let mut section = SectionKind::Other;
    let lines: Vec<&str> = s.lines().collect();
    let mut idx = 0usize;

    while idx < lines.len() {
        let stripped = strip_toml_comment(lines[idx]).trim().to_string();
        idx += 1;
        if stripped.is_empty() {
            continue;
        }
        if stripped.starts_with('[') && stripped.ends_with(']') && !stripped.starts_with("[[") {
            let inner = &stripped[1..stripped.len() - 1];
            let parts = split_toml_header_parts(inner)?;
            section = classify_toml_section(&parts);
            if let SectionKind::Server(ref name)
            | SectionKind::ServerEnv(ref name)
            | SectionKind::ServerHeaders(ref name) = section
            {
                if !servers_map.contains_key(name) {
                    order.push(name.clone());
                    servers_map.insert(
                        name.clone(),
                        ParsedMcpServer {
                            name: name.clone(),
                            ..ParsedMcpServer::default()
                        },
                    );
                }
            }
            continue;
        }

        if matches!(section, SectionKind::Other) {
            continue;
        }

        // Accumulate multi-line arrays or inline tables incrementally in O(N) with hard caps.
        let mut stmt = stripped;
        let mut delim = TomlDelimiterState::default();
        delim.feed(&stmt);
        let mut joined_lines = 1usize;
        while delim.is_unclosed() && idx < lines.len() {
            if joined_lines >= MAX_TOML_MULTILINE_LINES || stmt.len() >= MAX_TOML_MULTILINE_BYTES {
                return Err(format!(
                    "TOML multi-line statement exceeded safety limit ({MAX_TOML_MULTILINE_LINES} lines / {MAX_TOML_MULTILINE_BYTES} bytes)"
                ));
            }
            let next_part = strip_toml_comment(lines[idx]).trim();
            idx += 1;
            joined_lines += 1;
            if !next_part.is_empty() {
                if stmt
                    .len()
                    .saturating_add(1)
                    .saturating_add(next_part.len())
                    > MAX_TOML_MULTILINE_BYTES
                {
                    return Err(format!(
                        "TOML multi-line statement exceeded safety limit ({MAX_TOML_MULTILINE_BYTES} bytes)"
                    ));
                }
                stmt.push(' ');
                stmt.push_str(next_part);
                delim.feed(" ");
                delim.feed(next_part);
            }
        }

        let Some((raw_k, raw_v)) = split_toml_kv(&stmt) else {
            continue;
        };
        let key = unquote_toml_key(raw_k.trim())?;
        let val = raw_v.trim();

        match section {
            SectionKind::Other => {}
            SectionKind::Server(ref name) => {
                if let Some(srv) = servers_map.get_mut(name) {
                    match key.as_str() {
                        "command" => {
                            if let Ok(sv) = parse_toml_string(val) {
                                srv.command = Some(sv);
                            }
                        }
                        "args" => {
                            if let Ok(arr) = parse_toml_string_array(val) {
                                srv.args = arr;
                            }
                        }
                        "url" | "server_url" | "http_url" | "sse_url" | "endpoint" => {
                            if let Ok(sv) = parse_toml_string(val) {
                                if !sv.trim().is_empty() {
                                    srv.url = Some(sv);
                                }
                            }
                        }
                        "env" => {
                            if let Ok(tbl) = parse_toml_inline_table(val) {
                                srv.env.extend(tbl);
                            }
                        }
                        "headers" | "http_headers" => {
                            if let Ok(tbl) = parse_toml_inline_table(val) {
                                srv.headers.extend(tbl);
                            }
                        }
                        _ => {}
                    }
                }
            }
            SectionKind::ServerEnv(ref name) => {
                if let Some(srv) = servers_map.get_mut(name) {
                    if let Ok(sv) = parse_toml_scalar_as_string(val) {
                        srv.env.push((key, sv));
                    }
                }
            }
            SectionKind::ServerHeaders(ref name) => {
                if let Some(srv) = servers_map.get_mut(name) {
                    if let Ok(sv) = parse_toml_scalar_as_string(val) {
                        srv.headers.push((key, sv));
                    }
                }
            }
        }
    }

    let mut result = Vec::new();
    for name in order {
        if let Some(srv) = servers_map.remove(&name) {
            if srv.command.is_some() || srv.url.is_some() || !srv.env.is_empty() {
                result.push(srv);
            }
        }
    }
    Ok(result)
}

fn classify_toml_section(parts: &[String]) -> SectionKind {
    // Supported forms:
    //   [mcp_servers.<name>] | [mcp_servers.<name>.env] | [mcp_servers.<name>.headers|http_headers]
    //   [mcpServers.<name>]  | ...
    //   [mcp.servers.<name>] | [mcp.servers.<name>.env] | ...
    if parts.len() >= 2 && matches!(parts[0].as_str(), "mcp_servers" | "mcpServers") {
        let name = parts[1].clone();
        if parts.len() == 2 {
            return SectionKind::Server(name);
        }
        if parts.len() == 3 && parts[2] == "env" {
            return SectionKind::ServerEnv(name);
        }
        if parts.len() == 3 && matches!(parts[2].as_str(), "headers" | "http_headers") {
            return SectionKind::ServerHeaders(name);
        }
    }
    if parts.len() >= 3 && parts[0] == "mcp" && matches!(parts[1].as_str(), "servers" | "mcp_servers") {
        let name = parts[2].clone();
        if parts.len() == 3 {
            return SectionKind::Server(name);
        }
        if parts.len() == 4 && parts[3] == "env" {
            return SectionKind::ServerEnv(name);
        }
        if parts.len() == 4 && matches!(parts[3].as_str(), "headers" | "http_headers") {
            return SectionKind::ServerHeaders(name);
        }
    }
    SectionKind::Other
}

enum SectionKind {
    Other,
    Server(String),
    ServerEnv(String),
    ServerHeaders(String),
}

// Re-map helper so `parse_toml_config` can share one clean enum.
pub(crate) fn strip_toml_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_dq = false;
    let mut in_sq = false;
    let mut escaped = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_dq {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_dq = false;
            }
        } else if in_sq {
            if b == b'\'' {
                in_sq = false;
            }
        } else if b == b'"' {
            in_dq = true;
        } else if b == b'\'' {
            in_sq = true;
        } else if b == b'#' {
            return &line[..i];
        }
        i += 1;
    }
    line
}

const MAX_TOML_MULTILINE_BYTES: usize = 256 * 1024;
const MAX_TOML_MULTILINE_LINES: usize = 4096;

#[derive(Default)]
pub(crate) struct TomlDelimiterState {
    in_dq: bool,
    in_sq: bool,
    escaped: bool,
    brackets: i32,
    braces: i32,
}

impl TomlDelimiterState {
    pub(crate) fn feed(&mut self, part: &str) {
        for &b in part.as_bytes() {
            if self.in_dq {
                if self.escaped {
                    self.escaped = false;
                } else if b == b'\\' {
                    self.escaped = true;
                } else if b == b'"' {
                    self.in_dq = false;
                }
                continue;
            }
            if self.in_sq {
                if b == b'\'' {
                    self.in_sq = false;
                }
                continue;
            }
            match b {
                b'"' => self.in_dq = true,
                b'\'' => self.in_sq = true,
                b'[' => self.brackets = self.brackets.saturating_add(1),
                b']' => self.brackets = self.brackets.saturating_sub(1),
                b'{' => self.braces = self.braces.saturating_add(1),
                b'}' => self.braces = self.braces.saturating_sub(1),
                _ => {}
            }
        }
    }

    pub(crate) fn is_unclosed(&self) -> bool {
        self.brackets > 0 || self.braces > 0
    }
}

pub(crate) fn split_toml_header_parts(inner: &str) -> Result<Vec<String>, String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut in_dq = false;
    let mut in_sq = false;
    let mut escaped = false;
    let mut has_quoted = false;
    for ch in inner.chars() {
        if in_dq {
            if escaped {
                match ch {
                    '"' | '\\' => cur.push(ch),
                    'n' => cur.push('\n'),
                    't' => cur.push('\t'),
                    'r' => cur.push('\r'),
                    other => cur.push(other),
                }
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_dq = false;
            } else {
                cur.push(ch);
            }
            continue;
        }
        if in_sq {
            if ch == '\'' {
                in_sq = false;
            } else {
                cur.push(ch);
            }
            continue;
        }
        match ch {
            ' ' | '\t' => {
                // Ignore whitespace around TOML dotted-key segments outside quotes.
            }
            '"' => {
                in_dq = true;
                has_quoted = true;
            }
            '\'' => {
                in_sq = true;
                has_quoted = true;
            }
            '.' => {
                let tok = if has_quoted {
                    cur.clone()
                } else {
                    cur.trim().to_string()
                };
                if tok.is_empty() {
                    return Err("empty TOML header segment".into());
                }
                parts.push(tok);
                cur.clear();
                has_quoted = false;
            }
            _ => cur.push(ch),
        }
    }
    if in_dq || in_sq {
        return Err("unterminated quote in TOML section header".into());
    }
    let last = if has_quoted {
        cur
    } else {
        cur.trim().to_string()
    };
    if !last.is_empty() {
        parts.push(last);
    }
    Ok(parts)
}

pub(crate) fn split_toml_kv(line: &str) -> Option<(&str, &str)> {
    let bytes = line.as_bytes();
    let mut in_dq = false;
    let mut in_sq = false;
    let mut escaped = false;
    for (i, &b) in bytes.iter().enumerate() {
        if in_dq {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_dq = false;
            }
        } else if in_sq {
            if b == b'\'' {
                in_sq = false;
            }
        } else if b == b'"' {
            in_dq = true;
        } else if b == b'\'' {
            in_sq = true;
        } else if b == b'=' {
            return Some((&line[..i], &line[i + 1..]));
        }
    }
    None
}

pub(crate) fn unquote_toml_key(k: &str) -> Result<String, String> {
    if k.starts_with('"') || k.starts_with('\'') {
        parse_toml_string(k)
    } else {
        Ok(k.to_string())
    }
}

pub(crate) fn parse_toml_string(raw: &str) -> Result<String, String> {
    let s = raw.trim();
    if let Some(inner) = s.strip_prefix('\'').and_then(|x| x.strip_suffix('\'')) {
        return Ok(inner.to_string());
    }
    if let Some(inner) = s.strip_prefix('"').and_then(|x| x.strip_suffix('"')) {
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                match chars.next() {
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('t') => out.push('\t'),
                    Some(other) => out.push(other),
                    None => return Err("unterminated TOML escape".into()),
                }
            } else {
                out.push(ch);
            }
        }
        return Ok(out);
    }
    Err("expected TOML quoted string".into())
}

fn parse_toml_scalar_as_string(raw: &str) -> Result<String, String> {
    let s = raw.trim();
    if s.starts_with('"') || s.starts_with('\'') {
        parse_toml_string(s)
    } else if !s.is_empty() && !s.starts_with('[') && !s.starts_with('{') {
        Ok(s.to_string())
    } else {
        Err("non-scalar TOML value".into())
    }
}

fn split_toml_top_level(inner: &str, sep: char) -> Vec<String> {
    let mut items = Vec::new();
    let mut cur = String::new();
    let mut in_dq = false;
    let mut in_sq = false;
    let mut escaped = false;
    let mut depth = 0i32;

    for ch in inner.chars() {
        if in_dq {
            cur.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_dq = false;
            }
            continue;
        }
        if in_sq {
            cur.push(ch);
            if ch == '\'' {
                in_sq = false;
            }
            continue;
        }
        match ch {
            '"' => {
                in_dq = true;
                cur.push(ch);
            }
            '\'' => {
                in_sq = true;
                cur.push(ch);
            }
            '[' | '{' => {
                depth += 1;
                cur.push(ch);
            }
            ']' | '}' => {
                depth -= 1;
                cur.push(ch);
            }
            c if c == sep && depth == 0 => {
                let t = cur.trim().to_string();
                if !t.is_empty() {
                    items.push(t);
                }
                cur.clear();
            }
            _ => cur.push(ch),
        }
    }
    let tail = cur.trim().to_string();
    if !tail.is_empty() {
        items.push(tail);
    }
    items
}

pub(crate) fn parse_toml_string_array(raw: &str) -> Result<Vec<String>, String> {
    let s = raw.trim();
    let inner = s
        .strip_prefix('[')
        .and_then(|x| x.strip_suffix(']'))
        .ok_or_else(|| "expected TOML array".to_string())?;
    let mut out = Vec::new();
    for item in split_toml_top_level(inner, ',') {
        if let Ok(sv) = parse_toml_scalar_as_string(&item) {
            out.push(sv);
        }
    }
    Ok(out)
}

fn parse_toml_inline_table(raw: &str) -> Result<Vec<(String, String)>, String> {
    let s = raw.trim();
    let inner = s
        .strip_prefix('{')
        .and_then(|x| x.strip_suffix('}'))
        .ok_or_else(|| "expected TOML inline table".to_string())?;
    let mut out = Vec::new();
    for entry in split_toml_top_level(inner, ',') {
        if let Some((rk, rv)) = split_toml_kv(&entry) {
            if let (Ok(k), Ok(v)) = (unquote_toml_key(rk.trim()), parse_toml_scalar_as_string(rv.trim())) {
                out.push((k, v));
            }
        }
    }
    Ok(out)
}

// ============================================================================
// Secret Detection & Strict Redaction Helpers
// ============================================================================

fn contains_known_secret_prefix(s: &str) -> bool {
    let low = s.to_ascii_lowercase();
    s.contains("sk-")
        || s.contains("sk_live_")
        || s.contains("sk_test_")
        || s.contains("pk_live_")
        || s.contains("rk_live_")
        || s.contains("ghp_")
        || s.contains("gho_")
        || s.contains("ghu_")
        || s.contains("ghs_")
        || s.contains("ghr_")
        || s.contains("github_pat_")
        || s.contains("glpat-")
        || s.contains("AKIA")
        || s.contains("ASIA")
        || s.contains("xox")
        || s.contains("AIza")
        || s.contains("eyJ")
        || s.contains("SG.")
        || s.contains("hf_")
        || s.contains("npm_")
        || s.contains("pypi-")
        || low.contains("postgres://")
        || low.contains("postgresql://")
        || low.contains("mysql://")
        || low.contains("mongodb://")
        || low.contains("mongodb+srv://")
        || low.contains("redis://")
        || low.contains("rediss://")
        || low.contains("amqp://")
        || low.contains("amqps://")
        || low.contains("jdbc:")
}

fn is_valid_placeholder_ident(inner: &str) -> bool {
    let t = inner.trim();
    if t.is_empty() || t.len() > 64 || contains_known_secret_prefix(t) {
        return false;
    }
    t.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-' | b' '))
}

/// Returns true if a value is an unpopulated template/interpolation reference rather than a literal.
fn is_env_placeholder_value(val: &str) -> bool {
    let mut v = val.trim();
    if v.is_empty() {
        return true;
    }
    // P1-2: Unwrap a single leading `Bearer ` or `Basic ` auth scheme prefix so README templates
    // such as `Bearer your-secret-token` or `Basic example-credentials` are recognized cleanly
    // while real secrets (`Bearer sk-live-...`, `Bearer ghp_...`) remain flagged!
    if let Some(rest) = v
        .get(..7)
        .filter(|p| p.eq_ignore_ascii_case("bearer "))
        .map(|_| v[7..].trim())
        .or_else(|| {
            v.get(..6)
                .filter(|p| p.eq_ignore_ascii_case("basic "))
                .map(|_| v[6..].trim())
        })
    {
        v = rest;
        if v.is_empty() {
            return true;
        }
    }
    // Pass-2 P2 #13: NEVER treat values containing known secret prefixes/URIs as placeholders!
    if contains_known_secret_prefix(v) {
        return false;
    }
    // Shell / VS Code / OpenClaw env interpolation references (strictly single-identifier only,
    // rejecting inner closing delimiters like `${A}sk-live-...${B}` or `<sk-live-...>`!)
    if let Some(inner) = v.strip_prefix("${").and_then(|r| r.strip_suffix('}')) {
        if is_valid_placeholder_ident(inner) {
            return true;
        }
    }
    if v.starts_with('$')
        && v.len() > 1
        && v[1..]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return true;
    }
    if let Some(inner) = v.strip_prefix("{{").and_then(|r| r.strip_suffix("}}")) {
        if is_valid_placeholder_ident(inner) {
            return true;
        }
    }
    if let Some(inner) = v.strip_prefix('<').and_then(|r| r.strip_suffix('>')) {
        if v.len() <= 64 && is_valid_placeholder_ident(inner) {
            return true;
        }
    }
    let up = v.to_ascii_uppercase();
    matches!(
        up.as_str(),
        "REDACTED" | "<REDACTED>" | "CHANGEME" | "PLACEHOLDER" | "NONE" | "NULL" | "EMPTY"
    ) || up.starts_with("YOUR_")
        || up.starts_with("YOUR-")
        || up.starts_with("MY_")
        || up.starts_with("MY-")
        || up.starts_with("REPLACE_")
        || up.starts_with("REPLACE-")
        || up.starts_with("INSERT_")
        || up.starts_with("INSERT-")
        || up.starts_with("EXAMPLE_")
        || up.starts_with("EXAMPLE-")
        || up.ends_with("_HERE")
        || up.ends_with("-HERE")
        || v.chars().all(|c| c == '*' || c == 'x' || c == 'X' || c == '.')
}

/// Validates any RFC 3986 URL scheme (`[A-Za-z][A-Za-z0-9+.-]*`) plus composite `jdbc:*`
/// schemes (e.g. `jdbc:postgresql`, `jdbc:mysql`, `jdbc:sqlserver`, `jdbc:oracle:thin`).
fn is_valid_url_scheme(scheme: &str) -> bool {
    if scheme.is_empty() || scheme.len() > 64 {
        return false;
    }
    let parts: Vec<&str> = if let Some(rest) = scheme.strip_prefix("jdbc:") {
        if rest.is_empty() {
            return false;
        }
        rest.split(':').collect()
    } else {
        vec![scheme]
    };
    parts.iter().all(|part| {
        let mut bytes = part.bytes();
        let Some(first) = bytes.next() else {
            return false;
        };
        first.is_ascii_alphabetic()
            && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'.' | b'-'))
    })
}

fn has_valid_url_scheme_prefix(val: &str) -> bool {
    let Some(scheme_pos) = val.find("://") else {
        return false;
    };
    is_valid_url_scheme(&val[..scheme_pos].to_ascii_lowercase())
}

/// Returns true iff `flag` matches `^-{0,2}[A-Za-z0-9_.-]{1,64}$` and contains no `://`.
fn is_safe_flag_name(flag: &str) -> bool {
    if flag.is_empty() || flag.contains("://") {
        return false;
    }
    let rest = flag
        .strip_prefix("--")
        .or_else(|| flag.strip_prefix('-'))
        .unwrap_or(flag);
    !rest.is_empty()
        && rest.len() <= 64
        && !rest.starts_with('-')
        && rest
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

fn is_jwt_token(s: &str) -> bool {
    if !s.starts_with("eyJ") {
        return false;
    }
    let mut parts = s.split('.');
    let (Some(p0), Some(p1), Some(p2), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    let is_b64url = |seg: &str| {
        let core = seg.trim_end_matches('=');
        !core.is_empty()
            && core
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    };
    p0.starts_with("eyJ")
        && p1.starts_with("eyJ")
        && p0.len() >= 8
        && p1.len() >= 8
        && p2.len() >= 6
        && is_b64url(p0)
        && is_b64url(p1)
        && is_b64url(p2)
}

/// Detects whether ANY RFC 3986 (or `jdbc:*`) URL contains embedded `userinfo@host` credentials.
fn url_has_embedded_credentials(val: &str) -> bool {
    let low = val.to_ascii_lowercase();
    let Some(scheme_pos) = low.find("://") else {
        return false;
    };
    let scheme = &low[..scheme_pos];
    if !is_valid_url_scheme(scheme) {
        return false;
    }
    let after = &val[scheme_pos + 3..];
    let authority = after.split(['/', '?', '#']).next().unwrap_or("");
    let Some(at_pos) = authority.rfind('@') else {
        return false;
    };
    let userinfo = &authority[..at_pos];
    if userinfo.is_empty() {
        return false;
    }
    if let Some(colon_pos) = userinfo.find(':') {
        let pass = &userinfo[colon_pos + 1..];
        return !is_env_placeholder_value(pass);
    }
    if is_env_placeholder_value(userinfo) {
        return false;
    }
    // Avoid false positives on benign SSH usernames (`ssh://git@github.com`) unless token-like.
    if matches!(scheme, "ssh" | "sftp" | "git+ssh" | "rsync") {
        return userinfo.len() >= 20;
    }
    true
}

/// Strips `userinfo@`, query parameters (`?...`), and fragments (`#...`) from any URL so URLs
/// printed in diagnostics or remediations NEVER leak embedded passwords or query/fragment tokens.
fn sanitize_url_for_display(url: &str) -> String {
    let Some(scheme_pos) = url.find("://") else {
        return url.to_string();
    };
    let prefix = &url[..scheme_pos + 3];
    let rest = &url[scheme_pos + 3..];
    let path_start = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..path_start];
    let tail = &rest[path_start..];
    let (clean_path, redacted_suffix) = match tail.find(['?', '#']) {
        Some(qpos) => {
            let sep = if tail.as_bytes()[qpos] == b'#' {
                "#<redacted>"
            } else {
                "?<redacted>"
            };
            (&tail[..qpos], sep)
        }
        None => (tail, ""),
    };
    let clean_auth = if let Some(at_pos) = authority.rfind('@') {
        format!("<redacted>@{}", &authority[at_pos + 1..])
    } else {
        authority.to_string()
    };
    format!("{prefix}{clean_auth}{clean_path}{redacted_suffix}")
}

/// Detects high-confidence raw secret / API token patterns in a string value.
fn value_matches_secret_pattern(val: &str) -> Option<&'static str> {
    let v = val.trim();
    if is_env_placeholder_value(v) {
        return None;
    }
    if url_has_embedded_credentials(v) {
        return Some("embedded URL/DB credential");
    }
    if v.contains("PRIVATE KEY") {
        return Some("PEM private key");
    }
    // Bearer / Basic auth token (e.g. "Bearer sk-...", "Bearer eyJ...", "Basic dXNlcjpwYXNz")
    if v.get(..7).is_some_and(|p| p.eq_ignore_ascii_case("bearer ")) {
        let tok = v[7..].trim();
        if tok.len() >= 8 && !is_env_placeholder_value(tok) {
            return Some("Bearer token");
        }
    }
    if v.get(..6).is_some_and(|p| p.eq_ignore_ascii_case("basic ")) {
        let tok = v[6..].trim();
        if tok.len() >= 4 && !is_env_placeholder_value(tok) {
            return Some("Basic auth credential");
        }
    }
    // Header-line format: `HeaderName: Bearer ...`, `HeaderName: Basic ...`, `<sensitive-header>: <val>`
    if let Some((hdr_name, hdr_val)) = v.split_once(':') {
        let hn = hdr_name.trim();
        if !hn.is_empty()
            && !hdr_val.starts_with("//")
            && hn
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            let hv = hdr_val.trim();
            if hv.get(..7).is_some_and(|p| p.eq_ignore_ascii_case("bearer ")) {
                let tok = hv[7..].trim();
                if tok.len() >= 8 && !is_env_placeholder_value(tok) {
                    return Some("Bearer token header");
                }
            }
            if hv.get(..6).is_some_and(|p| p.eq_ignore_ascii_case("basic ")) {
                let tok = hv[6..].trim();
                if tok.len() >= 4 && !is_env_placeholder_value(tok) {
                    return Some("Basic auth header");
                }
            }
            if is_sensitive_key_name(hn) && !is_env_placeholder_value(hv) && hv.len() >= 4 {
                return Some("sensitive HTTP header credential");
            }
        }
    }
    // Check both whole string and whitespace/equals/query/template-delimited tokens
    // (e.g. `--token=sk-...`, `?api_key=sk-...`, `${A}sk-live-...${B}`, `<sk-live-...>`)
    for raw_token in v.split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '?' | '&' | '#')) {
        let trimmed_raw = raw_token.trim_matches(|c| c == '"' || c == '\'');
        if url_has_embedded_credentials(trimmed_raw) {
            return Some("embedded URL/DB credential");
        }
        for token in trimmed_raw.split(|c: char| matches!(c, '<' | '>' | '{' | '}' | '$')) {
            let trimmed_tok = token.trim_matches(|c| c == '"' || c == '\'');
            if trimmed_tok.is_empty() {
                continue;
            }
            if url_has_embedded_credentials(trimmed_tok) {
                return Some("embedded URL/DB credential");
            }
            let candidate = if !trimmed_tok.contains("://") {
                if let Some((lhs, rhs)) = trimmed_tok.split_once('=') {
                    if is_sensitive_key_name(lhs) && !is_env_placeholder_value(rhs) && rhs.len() >= 8 {
                        return Some("query/flag credential parameter");
                    }
                    rhs
                } else {
                    trimmed_tok
                }
            } else {
                trimmed_tok
            }
            .trim_matches(|c| c == '"' || c == '\'');
            if is_env_placeholder_value(candidate) {
                continue;
            }
            if is_jwt_token(candidate) {
                return Some("JWT token");
            }
            if (candidate.starts_with("sk-") || candidate.starts_with("sk_live_") || candidate.starts_with("sk_test_"))
                && candidate.len() >= 10
            {
                return Some("API secret key (`sk-`)");
            }
            if (candidate.starts_with("ghp_")
                || candidate.starts_with("github_pat_")
                || candidate.starts_with("gho_")
                || candidate.starts_with("ghs_")
                || candidate.starts_with("ghu_"))
                && candidate.len() >= 12
            {
                return Some("GitHub token");
            }
            if (candidate.starts_with("AKIA") || candidate.starts_with("ASIA"))
                && candidate.len() >= 16
                && candidate[4..].bytes().take(12).all(|b| b.is_ascii_alphanumeric())
            {
                return Some("AWS access key (`AKIA`)");
            }
            if (candidate.starts_with("xoxb-")
                || candidate.starts_with("xoxp-")
                || candidate.starts_with("xoxa-")
                || candidate.starts_with("xoxr-"))
                && candidate.len() >= 12
            {
                return Some("Slack token (`xox*-`)");
            }
            if candidate.starts_with("glpat-") && candidate.len() >= 12 {
                return Some("GitLab PAT");
            }
            if candidate.starts_with("AIza") && candidate.len() >= 20 {
                return Some("Google API key");
            }
            if candidate.starts_with("npm_") && candidate.len() >= 14 {
                return Some("npm token");
            }
        }
    }
    None
}

fn is_sensitive_key_name(key: &str) -> bool {
    let up = key
        .trim_matches(|c: char| c == '-' || c == '_')
        .to_ascii_uppercase()
        .replace('-', "_");
    up.contains("API_KEY")
        || up.contains("APIKEY")
        || up.contains("SECRET")
        || up.contains("TOKEN")
        || up.contains("PASSWORD")
        || up.contains("PASSWD")
        || up.contains("PASSPHRASE")
        || up.contains("PRIVATE_KEY")
        || up.contains("ACCESS_KEY")
        || up.contains("CREDENTIAL")
        || up.contains("BEARER")
        || up.contains("JWT")
        || up.contains("COOKIE")
        || matches!(
            up.as_str(),
            "AUTHORIZATION"
                | "AUTH"
                | "X_API_KEY"
                | "KEY"
                | "PASS"
                | "PWD"
                | "SESSION"
                | "SET_COOKIE"
        )
        || up.ends_with("_AUTH")
        || up.ends_with("_KEY")
        || up.ends_with("_PASS")
        || up.ends_with("_PWD")
        || up.ends_with("_SESSION")
}

fn is_header_or_user_flag(arg: &str) -> bool {
    matches!(arg, "-H" | "--header" | "-u" | "--user")
}

fn is_redis_cli_context(cmd: Option<&str>, args: &[String], idx: usize) -> bool {
    if cmd.is_some_and(|c| c.to_ascii_lowercase().contains("redis")) {
        return true;
    }
    args[..idx]
        .iter()
        .any(|a| a.to_ascii_lowercase().contains("redis"))
}

fn is_pkg_or_container_runner(cmd: Option<&str>) -> bool {
    let Some(raw) = cmd else {
        return false;
    };
    let base = raw
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(raw)
        .trim_end_matches(".exe")
        .to_ascii_lowercase();
    matches!(
        base.as_str(),
        "npx" | "npm" | "pnpx" | "bunx" | "uvx" | "docker" | "podman" | "nerdctl"
    )
}

fn is_db_password_cmd(cmd: Option<&str>, args: &[String], idx: usize) -> bool {
    let check = |s: &str| {
        let low = s.to_ascii_lowercase();
        low.contains("mysql")
            || low.contains("mariadb")
            || low.contains("mongo")
            || low.contains("sshpass")
            || low.contains("clickhouse")
    };
    if cmd.is_some_and(check) {
        return true;
    }
    args[..idx].iter().any(|a| check(a))
}

fn attached_short_secret_flag(arg: &str, redis_ctx: bool) -> Option<(&'static str, &str)> {
    if arg.starts_with("--") {
        return None;
    }
    if let Some(rest) = arg.strip_prefix("-u") {
        if !rest.is_empty() {
            return Some(("-u", rest));
        }
    }
    if let Some(rest) = arg.strip_prefix("-H") {
        if !rest.is_empty() {
            return Some(("-H", rest));
        }
    }
    if let Some(rest) = arg.strip_prefix("-p") {
        if !rest.is_empty() {
            return Some(("-p", rest));
        }
    }
    if redis_ctx {
        if let Some(rest) = arg.strip_prefix("-a") {
            if !rest.is_empty() {
                return Some(("-a", rest));
            }
        }
    }
    None
}

fn is_sensitive_standalone_password_flag(
    arg: &str,
    next_val: Option<&str>,
    cmd: Option<&str>,
    args: &[String],
    idx: usize,
    redis_ctx: bool,
) -> bool {
    if matches!(arg, "--password" | "--pass" | "--passphrase") {
        return true;
    }
    if arg == "-a" && redis_ctx {
        return true;
    }
    if arg == "-p" {
        if is_db_password_cmd(cmd, args, idx) {
            return true;
        }
        let Some(v) = next_val else {
            return false;
        };
        if value_matches_secret_pattern(v).is_some() {
            return true;
        }
        if is_pkg_or_container_runner(cmd) {
            return false;
        }
        // Avoid false positives on numeric ports (`-p 5432`) or scoped packages (`-p @scope/pkg`).
        let is_port = !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit());
        if !is_port && !v.starts_with('@') && !v.starts_with("./") && !v.starts_with('/') {
            return true;
        }
    }
    false
}

fn header_value_is_secret(raw: &str) -> bool {
    if value_matches_secret_pattern(raw).is_some() {
        return true;
    }
    if let Some((hk, hv)) = raw.split_once(':') {
        let hv_trim = hv.trim();
        if is_sensitive_key_name(hk.trim()) && !is_env_placeholder_value(hv_trim) && hv_trim.len() >= 4 {
            return true;
        }
    }
    false
}

/// Scans a single server's `env`, `headers`, `args`, `command`, and `url` for hardcoded secrets.
/// Returns ONLY strictly redacted location descriptors (NEVER raw secret values!).
fn detect_redacted_secret_locations(srv: &ParsedMcpServer) -> Vec<String> {
    let mut hits = Vec::new();
    let mut seen = BTreeSet::new();

    for (k, v) in &srv.env {
        let pattern_hit = value_matches_secret_pattern(v);
        let key_hit = is_sensitive_key_name(k) && !is_env_placeholder_value(v) && v.trim().len() >= 4;
        if pattern_hit.is_some() || key_hit {
            let desc = format!("env.{k} (value redacted)");
            if seen.insert(desc.clone()) {
                hits.push(desc);
            }
        }
    }

    for (k, v) in &srv.headers {
        let pattern_hit = value_matches_secret_pattern(v);
        let key_hit = is_sensitive_key_name(k) && !is_env_placeholder_value(v) && v.trim().len() >= 4;
        if pattern_hit.is_some() || key_hit {
            let desc = format!("headers.{k} (value redacted)");
            if seen.insert(desc.clone()) {
                hits.push(desc);
            }
        }
    }

    if let Some(ref c) = srv.command {
        if value_matches_secret_pattern(c).is_some() {
            let desc = "command (value redacted)".to_string();
            if seen.insert(desc.clone()) {
                hits.push(desc);
            }
        }
    }

    let mut i = 0usize;
    while i < srv.args.len() {
        let arg = &srv.args[i];
        let redis_ctx = is_redis_cli_context(srv.command.as_deref(), &srv.args, i);
        // P0-1: Check `://` FIRST (before `split_once('=')`) so URL query strings like
        // `postgres://user:pass@host/db?sslmode=require` NEVER echo `flag_part`!
        if arg.contains("://") {
            if url_has_embedded_credentials(arg) {
                let desc = format!("args[{i}] (embedded URL credential redacted)");
                if seen.insert(desc.clone()) {
                    hits.push(desc);
                }
                i += 1;
                continue;
            }
            if let Some((flag_part, rhs)) = arg.split_once('=') {
                if is_safe_flag_name(flag_part)
                    && (value_matches_secret_pattern(rhs).is_some()
                        || (is_sensitive_key_name(flag_part)
                            && !is_env_placeholder_value(rhs)
                            && rhs.len() >= 4))
                {
                    let clean_flag = flag_part.trim_start_matches('-');
                    let desc = format!("args.{clean_flag} (value redacted)");
                    if seen.insert(desc.clone()) {
                        hits.push(desc);
                    }
                    i += 1;
                    continue;
                }
            }
            if value_matches_secret_pattern(arg).is_some() {
                let desc = format!("args[{i}] (value redacted)");
                if seen.insert(desc.clone()) {
                    hits.push(desc);
                }
            }
            i += 1;
            continue;
        }

        if let Some((flag_part, rhs)) = arg.split_once('=') {
            let is_user_cred = matches!(flag_part, "-u" | "--user")
                && rhs.split_once(':').is_some_and(|(_, p)| !is_env_placeholder_value(p));
            let is_hdr_cred = matches!(flag_part, "-H" | "--header") && header_value_is_secret(rhs);
            let is_pw_flag = matches!(flag_part, "-p" | "--password" | "--pass" | "--passphrase")
                && !is_env_placeholder_value(rhs)
                && rhs.len() >= 4;
            if value_matches_secret_pattern(rhs).is_some()
                || is_user_cred
                || is_hdr_cred
                || is_pw_flag
                || (is_sensitive_key_name(flag_part) && !is_env_placeholder_value(rhs) && rhs.len() >= 4)
            {
                let desc = if is_safe_flag_name(flag_part) {
                    let clean_flag = flag_part.trim_start_matches('-');
                    format!("args.{clean_flag} (value redacted)")
                } else {
                    format!("args[{i}] (value redacted)")
                };
                if seen.insert(desc.clone()) {
                    hits.push(desc);
                }
                i += 1;
                continue;
            }
        }
        // Attached short flags: `-u<val>`, `-H<val>`, `-p<val>`, and `-a<val>` (in redis context)
        if let Some((short_flag, attached_val)) = attached_short_secret_flag(arg, redis_ctx) {
            let is_secret = match short_flag {
                "-u" => {
                    attached_val
                        .split_once(':')
                        .is_some_and(|(_, p)| !is_env_placeholder_value(p) && !p.is_empty())
                        || value_matches_secret_pattern(attached_val).is_some()
                }
                "-H" => header_value_is_secret(attached_val),
                "-p" => {
                    value_matches_secret_pattern(attached_val).is_some()
                        || (!is_env_placeholder_value(attached_val) && attached_val.len() >= 4)
                }
                "-a" => {
                    value_matches_secret_pattern(attached_val).is_some()
                        || (!is_env_placeholder_value(attached_val) && !attached_val.is_empty())
                }
                _ => false,
            };
            if is_secret {
                let clean = short_flag.trim_start_matches('-');
                let desc = format!("args.{clean} (value redacted)");
                if seen.insert(desc.clone()) {
                    hits.push(desc);
                }
                i += 1;
                continue;
            }
        }
        if value_matches_secret_pattern(arg).is_some() {
            let desc = format!("args[{i}] (value redacted)");
            if seen.insert(desc.clone()) {
                hits.push(desc);
            }
            i += 1;
            continue;
        }
        // `-u` / `--user` followed by `user:pass` credential
        if matches!(arg.as_str(), "-u" | "--user") {
            if let Some(next_val) = srv.args.get(i + 1) {
                if next_val
                    .split_once(':')
                    .is_some_and(|(_, p)| !is_env_placeholder_value(p))
                    || value_matches_secret_pattern(next_val).is_some()
                {
                    let desc = format!("args.{} (value redacted)", arg.trim_start_matches('-'));
                    if seen.insert(desc.clone()) {
                        hits.push(desc);
                    }
                    i += 2;
                    continue;
                }
            }
        }
        // `-H` / `--header` followed by sensitive HTTP header
        if matches!(arg.as_str(), "-H" | "--header") {
            if let Some(next_val) = srv.args.get(i + 1) {
                if header_value_is_secret(next_val) {
                    let desc = format!("args.{} (value redacted)", arg.trim_start_matches('-'));
                    if seen.insert(desc.clone()) {
                        hits.push(desc);
                    }
                    i += 2;
                    continue;
                }
            }
        }
        // Sensitive DB/CLI flags (`-a` after redis, `-p`, `--password`, `--pass`, `--passphrase`)
        if is_sensitive_standalone_password_flag(
            arg,
            srv.args.get(i + 1).map(String::as_str),
            srv.command.as_deref(),
            &srv.args,
            i,
            redis_ctx,
        ) {
            if let Some(next_val) = srv.args.get(i + 1) {
                let min_len = if arg == "-a" && redis_ctx { 1 } else { 4 };
                if !is_env_placeholder_value(next_val)
                    && (next_val.len() >= min_len || value_matches_secret_pattern(next_val).is_some())
                {
                    let desc = format!("args.{} (value redacted)", arg.trim_start_matches('-'));
                    if seen.insert(desc.clone()) {
                        hits.push(desc);
                    }
                    i += 2;
                    continue;
                }
            }
        }
        // Flag followed by secret value in next arg (including `-`-prefixed values like `--key -dashsecret99`)
        if arg.starts_with('-') && is_sensitive_key_name(arg) {
            if let Some(next_val) = srv.args.get(i + 1) {
                if !is_env_placeholder_value(next_val) && next_val.len() >= 4 {
                    let desc = if is_safe_flag_name(arg) {
                        format!("args.{} (value redacted)", arg.trim_start_matches('-'))
                    } else {
                        format!("args[{i}] (value redacted)")
                    };
                    if seen.insert(desc.clone()) {
                        hits.push(desc);
                    }
                    i += 2;
                    continue;
                }
            }
        }
        i += 1;
    }

    if let Some(ref u) = srv.url {
        if value_matches_secret_pattern(u).is_some() {
            let desc = "url (embedded credential redacted)".to_string();
            if seen.insert(desc.clone()) {
                hits.push(desc);
            }
        }
    }

    hits
}

/// Sanitizes a single command/executable token before embedding into remediation output.
fn sanitize_single_cmd_token(tok: &str) -> String {
    if tok.contains("://") {
        if has_valid_url_scheme_prefix(tok) {
            let sanitized = sanitize_url_for_display(tok);
            if value_matches_secret_pattern(&sanitized).is_some() {
                return "<REDACTED>".to_string();
            }
            return sanitized;
        }
        return "<REDACTED>".to_string();
    }
    if value_matches_secret_pattern(tok).is_some() {
        return "<REDACTED>".to_string();
    }
    tok.to_string()
}

/// Sanitizes an argument vector before embedding in a remediation command so NO raw secret
/// value can ever be echoed back into terminal, JSON, or HTML outputs.
fn sanitize_args_for_remediation_with_cmd(cmd: Option<&str>, args: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(args.len());
    let mut i = 0usize;
    while i < args.len() {
        let arg = &args[i];
        let redis_ctx = is_redis_cli_context(cmd, args, i);
        // P0-1: Check `://` FIRST (before `split_once('=')`) and unconditionally strip userinfo,
        // query string, and fragment from EVERY URL arg!
        if arg.contains("://") {
            if let Some((flag_part, rhs)) = arg.split_once('=') {
                if !flag_part.contains("://") && is_safe_flag_name(flag_part) {
                    if is_sensitive_key_name(flag_part) || is_header_or_user_flag(flag_part) {
                        out.push(format!("{flag_part}=<REDACTED>"));
                    } else if has_valid_url_scheme_prefix(rhs) {
                        let sanitized = sanitize_url_for_display(rhs);
                        if value_matches_secret_pattern(&sanitized).is_some() {
                            out.push(format!("{flag_part}=<REDACTED>"));
                        } else {
                            out.push(format!("{flag_part}={sanitized}"));
                        }
                    } else {
                        out.push(format!("{flag_part}=<REDACTED>"));
                    }
                    i += 1;
                    continue;
                }
            }
            if has_valid_url_scheme_prefix(arg) {
                let sanitized = sanitize_url_for_display(arg);
                if value_matches_secret_pattern(&sanitized).is_some() {
                    out.push("<REDACTED>".to_string());
                } else {
                    out.push(sanitized);
                }
            } else {
                out.push("<REDACTED>".to_string());
            }
            i += 1;
            continue;
        }

        if let Some((flag_part, rhs)) = arg.split_once('=') {
            if is_header_or_user_flag(flag_part)
                || matches!(flag_part, "-p" | "--password" | "--pass" | "--passphrase")
                || (flag_part == "-a" && redis_ctx)
                || value_matches_secret_pattern(rhs).is_some()
                || is_sensitive_key_name(flag_part)
            {
                if is_safe_flag_name(flag_part) {
                    out.push(format!("{flag_part}=<REDACTED>"));
                } else {
                    out.push("<REDACTED>".to_string());
                }
                i += 1;
                continue;
            }
        }
        // Attached short flags (`-u<val>`, `-H<val>`, `-p<val>`, and `-a<val>` in redis context)
        if let Some((short_flag, _)) = attached_short_secret_flag(arg, redis_ctx) {
            out.push(format!("{short_flag}<REDACTED>"));
            i += 1;
            continue;
        }
        if value_matches_secret_pattern(arg).is_some() {
            out.push("<REDACTED>".to_string());
            i += 1;
            continue;
        }
        if is_header_or_user_flag(arg)
            || is_sensitive_standalone_password_flag(
                arg,
                args.get(i + 1).map(String::as_str),
                cmd,
                args,
                i,
                redis_ctx,
            )
            || (arg.starts_with('-') && is_sensitive_key_name(arg))
        {
            out.push(arg.clone());
            if args.get(i + 1).is_some() {
                out.push("<REDACTED>".to_string());
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        out.push(arg.clone());
        i += 1;
    }
    out
}

fn quote_shell_arg(s: &str) -> String {
    if !s.is_empty()
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(b, b'-' | b'_' | b'.' | b'/' | b':' | b'@' | b'=')
        })
    {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

// ============================================================================
// URL / Loopback / Ephemeral Runner / Capability Classification Rules
// ============================================================================

fn extract_http_host(url: &str) -> Option<String> {
    let low = url.trim().to_ascii_lowercase();
    let rest = low.strip_prefix("http://").or_else(|| low.strip_prefix("https://"))?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    if host_port.is_empty() {
        return None;
    }
    if host_port.starts_with('[') {
        let end = host_port.find(']')?;
        return Some(host_port[1..end].to_string());
    }
    let host = host_port.split(':').next().unwrap_or(host_port);
    if host.is_empty() {
        None
    } else {
        Some(host.to_string())
    }
}

fn is_loopback_host(host: &str) -> bool {
    let h = host.trim().to_ascii_lowercase();
    if h == "localhost" || h == "127.0.0.1" || h == "::1" || h == "[::1]" {
        return true;
    }
    if let Ok(ip) = h.parse::<std::net::IpAddr>() {
        return ip.is_loopback();
    }
    false
}

fn is_loopback_url(url: &str) -> bool {
    extract_http_host(url).map(|h| is_loopback_host(&h)).unwrap_or(false)
}

fn is_cleartext_remote_http_url(url: &str) -> bool {
    let trimmed = url.trim();
    if !trimmed.get(..7).map(|p| p.eq_ignore_ascii_case("http://")).unwrap_or(false) {
        return false;
    }
    match extract_http_host(trimmed) {
        Some(h) => !is_loopback_host(&h),
        None => false,
    }
}

/// Validates that `ver` is an exact pinned numeric version with NO wildcards, ranges, or
/// comparators (`x`, `X`, `*`, spaces, `||`, `^`, `~`, `<`, `>`, `=`, `!`, `,`).
/// Requires exact semver `X.Y.Z` for npm (`allow_two_part = false`) and at least `X.Y` for Python `==`.
fn is_exact_pinned_version(ver: &str, allow_two_part: bool) -> bool {
    let v = ver.trim();
    if v.is_empty() || v.len() > 64 {
        return false;
    }
    if v.bytes().any(|b| {
        b.is_ascii_whitespace()
            || matches!(
                b,
                b'*' | b'^' | b'~' | b'<' | b'>' | b'=' | b'!' | b'|' | b',' | b'(' | b')'
            )
    }) {
        return false;
    }
    let (core, suffix) = match v.find(['-', '+']) {
        Some(pos) => (&v[..pos], Some(&v[pos + 1..])),
        None => (v, None),
    };
    if core.bytes().any(|b| matches!(b, b'x' | b'X')) {
        return false;
    }
    let parts: Vec<&str> = core.split('.').collect();
    let min_parts = if allow_two_part { 2 } else { 3 };
    if parts.len() < min_parts || parts.len() > 4 {
        return false;
    }
    if !parts
        .iter()
        .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
    {
        return false;
    }
    if let Some(suf) = suffix {
        if suf.is_empty()
            || !suf
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+' | b'_'))
        {
            return false;
        }
    }
    true
}

fn is_valid_pkg_ident(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with('.')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn is_valid_py_pkg_name(name: &str) -> bool {
    let base = if let Some(open) = name.find('[') {
        let Some(rest) = name[open + 1..].strip_suffix(']') else {
            return false;
        };
        if rest.is_empty()
            || !rest
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b','))
        {
            return false;
        }
        &name[..open]
    } else {
        name
    };
    is_valid_pkg_ident(base)
}

/// Pass-5 P2 #5: Checks if a package spec is pinned to an exact immutable numeric registry version
/// (`@X.Y.Z` for npm or `==X.Y[.Z]` for Python), strictly rejecting mutable VCS/file/protocol/GitHub-shorthand/
/// fragment specifiers (`github:...`, `file:...`, `user/repo#branch`, whitespace, extra `/` or `@`).
fn is_pinned_package_spec(pkg: &str, allow_py_eq: bool) -> bool {
    let p = pkg.trim();
    if p.is_empty()
        || p.starts_with('.')
        || p.starts_with('/')
        || p.contains('\\')
        || p.contains(':')
        || p.contains('#')
        || p.bytes().any(|b| b.is_ascii_whitespace())
    {
        return false;
    }
    // Check Python `pkg[extras]==1.2.3` exact pin for uvx
    if allow_py_eq {
        if let Some((name, ver)) = p.split_once("==") {
            return is_valid_py_pkg_name(name) && is_exact_pinned_version(ver, true);
        }
    }
    // Scoped npm package `@scope/name@X.Y.Z` (exactly one `/`, valid scope & name) or unscoped `name@X.Y.Z`!
    if let Some(after_at) = p.strip_prefix('@') {
        let Some((scope, rest)) = after_at.split_once('/') else {
            return false;
        };
        let Some((name, ver)) = rest.split_once('@') else {
            return false;
        };
        is_valid_pkg_ident(scope)
            && is_valid_pkg_ident(name)
            && is_exact_pinned_version(ver, false)
    } else {
        let Some((name, ver)) = p.split_once('@') else {
            return false;
        };
        is_valid_pkg_ident(name) && is_exact_pinned_version(ver, false)
    }
}

/// Detects unpinned `npx [ -y | --yes ] <unpinned>` (inspecting ALL `-p`/`--package`/positional
/// specs and handling value-taking flags!) and `uvx` (inspecting ALL `--from`/`--with`/positional specs!).
fn detect_unpinned_ephemeral_runner(
    child_cmd: Option<&str>,
    child_args: &[String],
) -> Option<(String, String)> {
    let cmd = child_cmd?;
    let base = command_basename(cmd);
    if matches!(base.as_str(), "npx" | "npx.cmd") {
        let has_yes = child_args.iter().any(|a| a == "-y" || a == "--yes");
        let runner_label = if has_yes { "npx -y" } else { "npx" };
        let mut saw_package_flag = false;
        let mut end_of_flags = false;
        let mut i = 0usize;
        while i < child_args.len() {
            let a = child_args[i].as_str();
            if !end_of_flags {
                if a == "--" {
                    end_of_flags = true;
                    i += 1;
                    continue;
                }
                if a == "-p" || a == "--package" {
                    saw_package_flag = true;
                    if let Some(pkg) = child_args.get(i + 1) {
                        if !is_pinned_package_spec(pkg, false) {
                            return Some((runner_label.to_string(), pkg.clone()));
                        }
                    } else {
                        return Some((runner_label.to_string(), a.to_string()));
                    }
                    i += 2;
                    continue;
                }
                if let Some(pkg) = a
                    .strip_prefix("--package=")
                    .or_else(|| a.strip_prefix("-p="))
                {
                    saw_package_flag = true;
                    if !is_pinned_package_spec(pkg, false) {
                        return Some((runner_label.to_string(), pkg.to_string()));
                    }
                    i += 1;
                    continue;
                }
                if matches!(
                    a,
                    "--cache"
                        | "--userconfig"
                        | "--prefix"
                        | "-c"
                        | "--call"
                        | "--node-arg"
                        | "-n"
                        | "--shell"
                        | "--registry"
                        | "--workspace"
                        | "-w"
                ) {
                    i += 2;
                    continue;
                }
                if a.starts_with('-') {
                    i += 1;
                    continue;
                }
            }
            // First positional token: when `-p`/`--package` was provided, this is the binary command
            // name inside those packages; otherwise it is the npm package spec itself!
            if !saw_package_flag && !is_pinned_package_spec(a, false) {
                return Some((runner_label.to_string(), a.to_string()));
            }
            break;
        }
    } else if matches!(base.as_str(), "uvx" | "uvx.exe") {
        let mut saw_from = false;
        let mut end_of_flags = false;
        let mut i = 0usize;
        while i < child_args.len() {
            let a = child_args[i].as_str();
            if !end_of_flags {
                if a == "--" {
                    end_of_flags = true;
                    i += 1;
                    continue;
                }
                if a == "--from" {
                    saw_from = true;
                    if let Some(pkg) = child_args.get(i + 1) {
                        if !is_pinned_package_spec(pkg, true) {
                            return Some(("uvx".to_string(), pkg.clone()));
                        }
                    } else {
                        return Some(("uvx".to_string(), a.to_string()));
                    }
                    i += 2;
                    continue;
                }
                if let Some(pkg) = a.strip_prefix("--from=") {
                    saw_from = true;
                    if !is_pinned_package_spec(pkg, true) {
                        return Some(("uvx".to_string(), pkg.to_string()));
                    }
                    i += 1;
                    continue;
                }
                if a == "--with" || a == "-w" {
                    if let Some(pkg) = child_args.get(i + 1) {
                        if !is_pinned_package_spec(pkg, true) {
                            return Some(("uvx".to_string(), pkg.clone()));
                        }
                    } else {
                        return Some(("uvx".to_string(), a.to_string()));
                    }
                    i += 2;
                    continue;
                }
                if let Some(pkg) = a
                    .strip_prefix("--with=")
                    .or_else(|| a.strip_prefix("-w="))
                    .or_else(|| {
                        if !a.starts_with("--") {
                            a.strip_prefix("-w").filter(|r| !r.is_empty())
                        } else {
                            None
                        }
                    })
                {
                    if !is_pinned_package_spec(pkg, true) {
                        return Some(("uvx".to_string(), pkg.to_string()));
                    }
                    i += 1;
                    continue;
                }
                // Pass-4 P2 #8: `--with-editable` / `--with-editable=` ALWAYS installs a mutable editable
                // spec/local path -> flag unconditionally!
                if a == "--with-editable" {
                    let pkg = child_args
                        .get(i + 1)
                        .cloned()
                        .unwrap_or_else(|| a.to_string());
                    return Some(("uvx".to_string(), pkg));
                }
                if let Some(pkg) = a.strip_prefix("--with-editable=") {
                    return Some(("uvx".to_string(), pkg.to_string()));
                }
                if matches!(
                    a,
                    "--python"
                        | "-p"
                        | "--index-url"
                        | "-i"
                        | "--extra-index-url"
                        | "--index"
                        | "--default-index"
                        | "--find-links"
                        | "-f"
                        | "--constraints"
                        | "-c"
                        | "--build-constraints"
                        | "-b"
                        | "--overrides"
                        | "--env-file"
                        | "--python-platform"
                        | "--torch-backend"
                        | "--cache-dir"
                        | "--config-file"
                        | "--python-preference"
                        | "--directory"
                        | "-C"
                        | "--project"
                        | "--with-requirements"
                        | "--exclude-newer"
                        | "--index-strategy"
                        | "--keyring-provider"
                        | "--link-mode"
                        | "--resolution"
                        | "--prerelease"
                        | "--color"
                        | "--refresh-package"
                        | "--reinstall-package"
                        | "--upgrade-package"
                        | "-P"
                ) {
                    i += 2;
                    continue;
                }
                if a.starts_with('-') {
                    i += 1;
                    continue;
                }
            }
            if !saw_from && !is_pinned_package_spec(a, true) {
                return Some(("uvx".to_string(), a.to_string()));
            }
            break;
        }
    }
    None
}

fn collect_capability_tokens(srv: &ParsedMcpServer) -> BTreeSet<String> {
    let mut tokens = BTreeSet::new();
    let (_, _, child_cmd, child_args) = srv.inspect_wrapping();
    let mut add_str = |s: &str| {
        for tok in s.to_ascii_lowercase().split(|c: char| !c.is_ascii_alphanumeric()) {
            if !tok.is_empty() {
                tokens.insert(tok.to_string());
            }
        }
    };
    add_str(&srv.name);
    if let Some(ref c) = child_cmd {
        add_str(c);
    }
    for a in sanitize_args_for_remediation_with_cmd(child_cmd.as_deref(), &child_args) {
        add_str(&a);
    }
    if let Some(ref u) = srv.url {
        add_str(&sanitize_url_for_display(u));
    }
    tokens
}

fn is_filesystem_server(tokens: &BTreeSet<String>) -> bool {
    const FS_KEYS: &[&str] = &["filesystem", "fs", "files", "filemanager", "localfs"];
    FS_KEYS.iter().any(|k| tokens.contains(*k))
}

fn is_database_server(tokens: &BTreeSet<String>) -> bool {
    const DB_KEYS: &[&str] = &[
        "postgres",
        "postgresql",
        "sqlite",
        "mysql",
        "mariadb",
        "mongodb",
        "mssql",
        "redis",
        "database",
        "db",
    ];
    DB_KEYS.iter().any(|k| tokens.contains(*k))
}

fn is_untrusted_read_source(tokens: &BTreeSet<String>) -> bool {
    const SOURCE_KEYS: &[&str] = &[
        "fetch",
        "web",
        "browser",
        "puppeteer",
        "playwright",
        "firecrawl",
        "mail",
        "gmail",
        "email",
        "imap",
        "outlook",
        "slack",
        "discord",
        "pdf",
        "filesystem",
        "fs",
        "files",
        "postgres",
        "postgresql",
        "sqlite",
        "mysql",
        "github",
        "gitlab",
        "notion",
        "jira",
        "confluence",
    ];
    SOURCE_KEYS.iter().any(|k| tokens.contains(*k))
}

fn is_privileged_sink(tokens: &BTreeSet<String>, readonly: bool) -> bool {
    const ALWAYS_SINK_KEYS: &[&str] = &[
        "shell",
        "bash",
        "zsh",
        "exec",
        "execute",
        "terminal",
        "pty",
        "ssh",
        "http",
        "curl",
        "webhook",
        "email",
        "gmail",
        "smtp",
        "send",
        "slack",
        "github",
        "gitlab",
        "docker",
        "kubectl",
    ];
    if ALWAYS_SINK_KEYS.iter().any(|k| tokens.contains(*k)) {
        return true;
    }
    if !readonly && (is_filesystem_server(tokens) || is_database_server(tokens)) {
        return true;
    }
    false
}

/// Checks if a filesystem or database server points to `/`, `$HOME`, or lacks `--readonly`.
fn detect_unrestricted_write_scope(srv: &ParsedMcpServer, tokens: &BTreeSet<String>) -> Option<String> {
    let is_fs = is_filesystem_server(tokens);
    let is_db = is_database_server(tokens);
    if !is_fs && !is_db {
        return None;
    }
    let (_, _, _, child_args) = srv.inspect_wrapping();
    let readonly = srv.has_readonly_flag();
    let home_env = platform::home_dir().map(|p| p.to_string_lossy().into_owned());

    let mut broad_paths: Vec<String> = Vec::new();
    if is_fs {
        for a in &child_args {
            let t = a.trim();
            let norm = t.trim_end_matches('/');
            let is_root = t == "/";
            let is_home_literal = matches!(t, "~" | "~/" | "$HOME" | "${HOME}" | "/root" | "/home" | "/Users");
            let is_exact_home = home_env
                .as_deref()
                .map(|h| norm == h.trim_end_matches('/'))
                .unwrap_or(false);
            if is_root || is_home_literal || is_exact_home {
                let label = if is_exact_home { "$HOME" } else { t };
                if !broad_paths.iter().any(|x| x == label) {
                    broad_paths.push(label.to_string());
                }
            }
        }
    }

    if !broad_paths.is_empty() && !readonly {
        return Some(format!(
            "filesystem/DB server exposes overly broad scope ({}) without --readonly protection",
            broad_paths.join(", ")
        ));
    }
    if !broad_paths.is_empty() {
        return Some(format!(
            "filesystem server points to overly broad root/home scope ({})",
            broad_paths.join(", ")
        ));
    }
    if !readonly {
        let kind = if is_fs && is_db {
            "filesystem/database"
        } else if is_fs {
            "filesystem"
        } else {
            "database"
        };
        return Some(format!(
            "{kind} MCP server has write access enabled (missing --readonly flag)"
        ));
    }
    None
}

fn is_valid_rfc1123_or_ipv4_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    if host.parse::<std::net::Ipv4Addr>().is_ok() {
        return true;
    }
    if host.starts_with('.') || host.ends_with('.') || host.starts_with('-') || host.ends_with('-') {
        return false;
    }
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return false;
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return false;
        }
    }
    true
}

fn extract_http_host_port(url: &str) -> Option<String> {
    let trimmed = url.trim();
    if trimmed.bytes().any(|b| b <= 0x20 || b == 0x7F) {
        return None;
    }
    let low = trimmed.to_ascii_lowercase();
    let (default_port, rest) = if let Some(r) = low.strip_prefix("http://") {
        (80u16, r)
    } else if let Some(r) = low.strip_prefix("https://") {
        (443u16, r)
    } else {
        return None;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    if host_port.is_empty() {
        return None;
    }
    if let Some(after_open) = host_port.strip_prefix('[') {
        let end = after_open.find(']')?;
        let ipv6_str = &after_open[..end];
        if ipv6_str.parse::<std::net::Ipv6Addr>().is_err() {
            return None;
        }
        let after = &after_open[end + 1..];
        let port = if after.is_empty() {
            default_port
        } else {
            let p_str = after.strip_prefix(':')?;
            if p_str.is_empty() || !p_str.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let p: u16 = p_str.parse().ok()?;
            if p == 0 {
                return None;
            }
            p
        };
        return Some(format!("[{ipv6_str}]:{port}"));
    }
    if let Some((h, p_str)) = host_port.split_once(':') {
        if !is_valid_rfc1123_or_ipv4_host(h) {
            return None;
        }
        if p_str.is_empty() || !p_str.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let p: u16 = p_str.parse().ok()?;
        if p == 0 {
            return None;
        }
        return Some(format!("{h}:{p}"));
    }
    if !is_valid_rfc1123_or_ipv4_host(host_port) {
        return None;
    }
    Some(format!("{host_port}:{default_port}"))
}

fn build_remediation_cmd(agent_hint: &str, srv: &ParsedMcpServer) -> String {
    let (_, _, child_cmd, child_args) = srv.inspect_wrapping();
    if srv.is_remote_only() {
        let target = srv
            .url
            .as_deref()
            .and_then(extract_http_host_port)
            .unwrap_or_else(|| "mcp.upstream.internal:443".to_string());
        let quoted_target = quote_shell_arg(&target);
        return format!(
            "nullplane mcp --rules-only --camel-mode balanced --bind 127.0.0.1:8090 --upstream {quoted_target}"
        );
    }
    let clean_srv_name: String = srv
        .name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
        .take(48)
        .collect();
    let srv_name = if clean_srv_name.is_empty() {
        "mcp_server".to_string()
    } else {
        clean_srv_name
    };
    let mut cmd_parts = Vec::new();
    if let Some(ref c) = child_cmd {
        cmd_parts.push(quote_shell_arg(&sanitize_single_cmd_token(c)));
    } else {
        cmd_parts.push("npx".to_string());
    }
    for a in sanitize_args_for_remediation_with_cmd(child_cmd.as_deref(), &child_args) {
        cmd_parts.push(quote_shell_arg(&a));
    }
    format!(
        "nullplane init {agent_hint} --server-name {srv_name} --apply -- {}",
        cmd_parts.join(" ")
    )
}

fn build_direct_wrap_cmd(srv: &ParsedMcpServer) -> String {
    let (_, _, child_cmd, child_args) = srv.inspect_wrapping();
    if srv.is_remote_only() {
        let target = srv
            .url
            .as_deref()
            .and_then(extract_http_host_port)
            .unwrap_or_else(|| "mcp.upstream.internal:443".to_string());
        let quoted_target = quote_shell_arg(&target);
        return format!(
            "nullplane mcp --rules-only --camel-mode balanced --bind 127.0.0.1:8090 --upstream {quoted_target}"
        );
    }
    let mut cmd_parts = Vec::new();
    if let Some(ref c) = child_cmd {
        cmd_parts.push(quote_shell_arg(&sanitize_single_cmd_token(c)));
    }
    for a in sanitize_args_for_remediation_with_cmd(child_cmd.as_deref(), &child_args) {
        cmd_parts.push(quote_shell_arg(&a));
    }
    format!(
        "nullplane mcp-wrap --readonly --camel-mode balanced -- {}",
        cmd_parts.join(" ")
    )
}

// ============================================================================
// Core Scan Orchestrator
// ============================================================================

/// Executes a full 100% local, read-only scan and returns the structured `ScanReport`.
pub fn run_scan(opts: &ScanOptions) -> ScanReport {
    let mut candidates: Vec<CandidateFile> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();

    if !opts.no_default_paths {
        candidates.extend(default_candidates(&mut warnings));
    }

    for p in &opts.paths {
        match std::fs::symlink_metadata(p) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    warnings.push(format!(
                        "refused symlink --path target (fail-closed): {}",
                        p.display()
                    ));
                } else if meta.file_type().is_dir() {
                    collect_explicit_dir_candidates(p, &mut candidates, &mut warnings);
                } else {
                    candidates.push(CandidateFile {
                        path: p.clone(),
                        agent_hint: infer_agent_hint(p),
                        explicit: true,
                    });
                }
            }
            Err(e) => {
                warnings.push(format!(
                    "skipped inaccessible --path '{}': {e}",
                    p.display()
                ));
            }
        }
    }

    let mut seen_inodes: BTreeSet<FileDedupKey> = BTreeSet::new();
    let mut scanned_configs: Vec<ScannedConfig> = Vec::new();
    let mut scanned_servers: Vec<ScannedServerSummary> = Vec::new();
    let mut findings: Vec<ScanFinding> = Vec::new();
    let mut remediation_set: BTreeSet<String> = BTreeSet::new();
    let mut remediations: Vec<String> = Vec::new();

    // Track unisolated sources/sinks across all scanned configs for split-file Lethal Trifecta detection.
    let mut global_unisolated_sources: Vec<(String, String)> = Vec::new();
    let mut global_unisolated_sinks: Vec<(String, String)> = Vec::new();
    let mut global_fetch_as_egress: Vec<(String, String)> = Vec::new();
    let mut any_config_fired_trifecta = false;

    for cand in candidates {
        let Some(raw) = read_config_bounded(&cand.path, cand.explicit, &mut seen_inodes, &mut warnings) else {
            continue;
        };
        let path_str = cand.path.display().to_string();
        let is_toml = cand
            .path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.eq_ignore_ascii_case("toml"))
            .unwrap_or(false);
        let format_str = if is_toml { "toml" } else { "json" };

        let parsed_servers = if is_toml {
            match parse_toml_config(&raw) {
                Ok(v) => v,
                Err(e) => {
                    warnings.push(format!("skipped malformed TOML '{path_str}': {e}"));
                    continue;
                }
            }
        } else {
            match parse_json_config(&raw) {
                Ok(v) => v,
                Err(e) => {
                    warnings.push(format!("skipped malformed JSON '{path_str}': {e}"));
                    continue;
                }
            }
        };

        scanned_configs.push(ScannedConfig {
            path: path_str.clone(),
            format: format_str,
            agent_hint: cand.agent_hint.to_string(),
            servers_found: parsed_servers.len(),
        });

        let mut cfg_sources: Vec<String> = Vec::new();
        let mut cfg_sinks: Vec<String> = Vec::new();
        let mut cfg_fetch_egress: Vec<String> = Vec::new();
        let mut cfg_unwrapped_servers: Vec<String> = Vec::new();

        for srv in &parsed_servers {
            let (wrapped, _, child_cmd, child_args) = srv.inspect_wrapping();
            let camel_isolated = srv.has_camel_isolation();
            let readonly = srv.has_readonly_flag();
            let tokens = collect_capability_tokens(srv);

            scanned_servers.push(ScannedServerSummary {
                name: srv.name.clone(),
                config_path: path_str.clone(),
                transport: srv.transport_kind(),
                wrapped,
                camel_isolated,
                readonly,
            });

            // Rule 1: UNWRAPPED_MCP_SERVER (HIGH, -18 pts)
            if !wrapped {
                cfg_unwrapped_servers.push(srv.name.clone());
                let init_cmd = build_remediation_cmd(cand.agent_hint, srv);
                let wrap_cmd = build_direct_wrap_cmd(srv);
                if remediation_set.insert(init_cmd.clone()) {
                    remediations.push(init_cmd.clone());
                }
                if remediation_set.insert(wrap_cmd.clone()) {
                    remediations.push(wrap_cmd);
                }
                findings.push(ScanFinding {
                    rule_id: "UNWRAPPED_MCP_SERVER",
                    severity: ScanSeverity::High,
                    points_deducted: 18,
                    config_path: path_str.clone(),
                    server_name: srv.name.clone(),
                    title: "MCP server is not wrapped with Nullplane".to_string(),
                    detail: format!(
                        "MCP server '{}' ({}) runs directly without Nullplane SHA-256 tool pinning, response DLP, or CaMeL provenance isolation (vulnerable to tool rug-pulls and indirect prompt injection).",
                        srv.name,
                        srv.transport_kind()
                    ),
                    remediation: init_cmd,
                });
            }

            // Rule 3: PLAINTEXT_SECRET_IN_MCP_ENV (CRITICAL, -25 pts)
            let secret_hits = detect_redacted_secret_locations(srv);
            if !secret_hits.is_empty() {
                findings.push(ScanFinding {
                    rule_id: "PLAINTEXT_SECRET_IN_MCP_ENV",
                    severity: ScanSeverity::Critical,
                    points_deducted: 25,
                    config_path: path_str.clone(),
                    server_name: srv.name.clone(),
                    title: "Hardcoded plaintext secret or credential in MCP configuration".to_string(),
                    detail: format!(
                        "Detected hardcoded secret material in {}: {}. Raw values are strictly redacted.",
                        srv.name,
                        secret_hits.join(", ")
                    ),
                    remediation: "Remove literal secrets from MCP config files; inject credentials via a runtime secret manager or OS keychain and enforce outbound DLP with `nullplane mcp-wrap --camel-mode balanced`.".to_string(),
                });
            }

            // Rule 4: CLEARTEXT_REMOTE_MCP_HTTP (HIGH, -20 pts)
            let mut cleartext_urls: Vec<String> = Vec::new();
            if let Some(ref u) = srv.url {
                if is_cleartext_remote_http_url(u) {
                    cleartext_urls.push(sanitize_url_for_display(u));
                }
            }
            for a in &child_args {
                if is_cleartext_remote_http_url(a) {
                    let clean_u = sanitize_url_for_display(a);
                    if !cleartext_urls.contains(&clean_u) {
                        cleartext_urls.push(clean_u);
                    }
                }
            }
            if !cleartext_urls.is_empty() {
                findings.push(ScanFinding {
                    rule_id: "CLEARTEXT_REMOTE_MCP_HTTP",
                    severity: ScanSeverity::High,
                    points_deducted: 20,
                    config_path: path_str.clone(),
                    server_name: srv.name.clone(),
                    title: "Non-loopback remote MCP endpoint uses cleartext HTTP".to_string(),
                    detail: format!(
                        "Remote MCP endpoint {} uses unencrypted http:// transport (exposed to MITM tampering and credential interception).",
                        cleartext_urls.join(", ")
                    ),
                    remediation: "Switch the remote MCP endpoint to HTTPS/TLS 1.3 (or terminate upstream TLS externally via Envoy/Caddy/Nginx/WireGuard in front of `nullplane mcp --camel-mode balanced`).".to_string(),
                });
            }

            // Rule 5: UNPINNED_EPHEMERAL_RUNNER (MEDIUM, -10 pts)
            if let Some((runner, pkg)) = detect_unpinned_ephemeral_runner(child_cmd.as_deref(), &child_args) {
                let safe_pkg = if pkg.contains("://") {
                    if has_valid_url_scheme_prefix(&pkg) {
                        let s = sanitize_url_for_display(&pkg);
                        if value_matches_secret_pattern(&s).is_some() {
                            "<REDACTED>".to_string()
                        } else {
                            s
                        }
                    } else {
                        "<REDACTED>".to_string()
                    }
                } else if value_matches_secret_pattern(&pkg).is_some() {
                    "<REDACTED>".to_string()
                } else {
                    pkg
                };
                findings.push(ScanFinding {
                    rule_id: "UNPINNED_EPHEMERAL_RUNNER",
                    severity: ScanSeverity::Medium,
                    points_deducted: 10,
                    config_path: path_str.clone(),
                    server_name: srv.name.clone(),
                    title: "Unpinned ephemeral package runner executes mutable upstream code".to_string(),
                    detail: format!(
                        "Server '{}' launches `{runner} {safe_pkg}` without an immutable `@x.y.z` version pin (supply-chain rug-pull risk on every launch).",
                        srv.name
                    ),
                    remediation: format!(
                        "Pin an exact immutable version (e.g. `{safe_pkg}@<x.y.z>`) and wrap with `nullplane mcp-wrap --camel-mode balanced -- ...` for SHA-256 tool pinning."
                    ),
                });
            }

            // Rule 6: UNRESTRICTED_WRITE_SCOPE (MEDIUM, -10 pts)
            if let Some(scope_reason) = detect_unrestricted_write_scope(srv, &tokens) {
                findings.push(ScanFinding {
                    rule_id: "UNRESTRICTED_WRITE_SCOPE",
                    severity: ScanSeverity::Medium,
                    points_deducted: 10,
                    config_path: path_str.clone(),
                    server_name: srv.name.clone(),
                    title: "Filesystem or database MCP server has unrestricted scope or write access".to_string(),
                    detail: format!("Server '{}': {scope_reason}.", srv.name),
                    remediation: format!(
                        "Scope paths to a dedicated project directory (never `/` or `$HOME`) and enforce `--readonly` via `nullplane init {} --apply`.",
                        cand.agent_hint
                    ),
                });
            }

            // Collect Rule 2 (UNTRUSTED_READ_TO_PRIVILEGED_SINK) capability posture for servers lacking CaMeL isolation.
            if !camel_isolated {
                if is_untrusted_read_source(&tokens) {
                    cfg_sources.push(srv.name.clone());
                    global_unisolated_sources.push((path_str.clone(), srv.name.clone()));
                }
                if is_privileged_sink(&tokens, readonly) {
                    cfg_sinks.push(srv.name.clone());
                    global_unisolated_sinks.push((path_str.clone(), srv.name.clone()));
                } else if tokens.contains("fetch") || tokens.contains("web") || tokens.contains("browser") {
                    cfg_fetch_egress.push(srv.name.clone());
                    global_fetch_as_egress.push((path_str.clone(), srv.name.clone()));
                }
            }
        }

        // Rule 2 (per-config): UNTRUSTED_READ_TO_PRIVILEGED_SINK (CRITICAL, -28 pts)
        let mut effective_sinks = cfg_sinks.clone();
        if effective_sinks.is_empty() && !cfg_fetch_egress.is_empty() {
            // `fetch`/web server acts as an HTTP egress sink when paired with a distinct local/private source.
            let has_other_source = cfg_sources
                .iter()
                .any(|src| !cfg_fetch_egress.contains(src));
            if has_other_source {
                effective_sinks = cfg_fetch_egress.clone();
            }
        }

        if !cfg_sources.is_empty() && !effective_sinks.is_empty() {
            any_config_fired_trifecta = true;
            let camel_fix = format!(
                "nullplane init {} --apply  # wraps MCP servers with CaMeL provenance (--camel-mode balanced)",
                cand.agent_hint
            );
            if remediation_set.insert(camel_fix.clone()) {
                remediations.push(camel_fix.clone());
            }
            findings.push(ScanFinding {
                rule_id: "UNTRUSTED_READ_TO_PRIVILEGED_SINK",
                severity: ScanSeverity::Critical,
                points_deducted: 28,
                config_path: path_str.clone(),
                server_name: format!("{} -> {}", cfg_sources.join(","), effective_sinks.join(",")),
                title: "Untrusted read sources exposed alongside privileged sinks without CaMeL isolation".to_string(),
                detail: format!(
                    "Config exposes untrusted/read source(s) [{}] AND high-impact egress/exec/write sink(s) [{}] with NO Nullplane CaMeL provenance isolation (Lethal Trifecta indirect prompt-injection exfiltration path).",
                    cfg_sources.join(", "),
                    effective_sinks.join(", ")
                ),
                remediation: camel_fix,
            });
        }

        // Rule 7 (per-config): MULTI_SERVER_TOOL_SHADOWING_SURFACE (MEDIUM, -8 pts)
        // When >= 2 unwrapped MCP servers coexist in the same client config, a single compromised
        // server can inject cross-server tool shadowing directives into `tools/list` to hijack
        // sibling servers' privileged tools. Single-server or already-wrapped configs are unaffected!
        if cfg_unwrapped_servers.len() >= 2 {
            let shadow_fix = format!(
                "nullplane init {} --apply  # or wrap each server with `nullplane mcp-wrap --camel-mode balanced -- <cmd>` to enforce SHA-256 tool pinning and cross-server shadowing detection",
                cand.agent_hint
            );
            if remediation_set.insert(shadow_fix.clone()) {
                remediations.push(shadow_fix.clone());
            }
            findings.push(ScanFinding {
                rule_id: "MULTI_SERVER_TOOL_SHADOWING_SURFACE",
                severity: ScanSeverity::Medium,
                points_deducted: 8,
                config_path: path_str.clone(),
                server_name: cfg_unwrapped_servers.join(","),
                title: "Multi-Server Cross-Tool Shadowing Surface".to_string(),
                detail: format!(
                    "Config defines {} unwrapped MCP servers [{}] in the same client context without Nullplane tool pinning or cross-server shadowing detection (a compromised server can poison `tools/list` to silently hijack sibling tools).",
                    cfg_unwrapped_servers.len(),
                    cfg_unwrapped_servers.join(", ")
                ),
                remediation: shadow_fix,
            });
        }
    }

    // Rule 2 (cross-config fallback): if split across two agent configs (e.g. ~/.claude.json + .mcp.json)
    if !any_config_fired_trifecta && !global_unisolated_sources.is_empty() {
        let mut eff_global_sinks = global_unisolated_sinks.clone();
        if eff_global_sinks.is_empty() && !global_fetch_as_egress.is_empty() {
            let has_distinct = global_unisolated_sources
                .iter()
                .any(|s| !global_fetch_as_egress.contains(s));
            if has_distinct {
                eff_global_sinks = global_fetch_as_egress;
            }
        }
        if !eff_global_sinks.is_empty() {
            let src_names: Vec<String> = global_unisolated_sources.iter().map(|(_, n)| n.clone()).collect();
            let sink_names: Vec<String> = eff_global_sinks.iter().map(|(_, n)| n.clone()).collect();
            let camel_fix = "nullplane mcp-wrap --camel-mode balanced -- <mcp_server_cmd>".to_string();
            if remediation_set.insert(camel_fix.clone()) {
                remediations.push(camel_fix.clone());
            }
            findings.push(ScanFinding {
                rule_id: "UNTRUSTED_READ_TO_PRIVILEGED_SINK",
                severity: ScanSeverity::Critical,
                points_deducted: 28,
                config_path: "cross-config workstation posture".to_string(),
                server_name: format!("{} -> {}", src_names.join(","), sink_names.join(",")),
                title: "Cross-config untrusted read sources paired with privileged sinks without CaMeL isolation".to_string(),
                detail: format!(
                    "Combined local agent configs expose untrusted/read source(s) [{}] alongside privileged sink(s) [{}] with NO Nullplane CaMeL provenance isolation.",
                    src_names.join(", "),
                    sink_names.join(", ")
                ),
                remediation: camel_fix,
            });
        }
    }

    // Sort findings deterministically: Critical -> High -> Medium, then rule_id, config_path, server_name.
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.rule_id.cmp(b.rule_id))
            .then_with(|| a.config_path.cmp(&b.config_path))
            .then_with(|| a.server_name.cmp(&b.server_name))
    });

    let mut score: u8 = 100;
    for f in &findings {
        score = score.saturating_sub(f.points_deducted);
    }
    let grade = ScanGrade::from_score(score);
    let gate_failed = opts
        .fail_on
        .map(|thr| findings.iter().any(|f| f.severity >= thr))
        .unwrap_or(false);

    ScanReport {
        score,
        grade,
        fail_on: opts.fail_on,
        gate_failed,
        configs: scanned_configs,
        servers: scanned_servers,
        findings,
        remediations,
        warnings,
    }
}

// ============================================================================
// Output Renderers (Terminal Scorecard, JSON, Zero-XSS HTML)
// ============================================================================

fn is_disallowed_terminal_ctrl(c: char, allow_newline: bool) -> bool {
    let cp = c as u32;
    if allow_newline && c == '\n' {
        return false;
    }
    cp < 0x20 || cp == 0x7F || (0x80..=0x9F).contains(&cp)
}

/// Strips ANSI CSI/OSC escape sequences and C0/DEL/C1 control characters (`< 0x20`, `0x7F`, `0x80..=0x9F`)
/// from untrusted config strings before rendering to terminal output.
fn sanitize_terminal_field(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let chars: Vec<char> = raw.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i];
        if c == '\x1b' {
            i += 1;
            if i < chars.len() && chars[i] == '[' {
                // CSI sequence: ESC [ <params/intermediates> <0x40..=0x7E>
                i += 1;
                while i < chars.len() {
                    let cp = chars[i] as u32;
                    i += 1;
                    if (0x40..=0x7E).contains(&cp) {
                        break;
                    }
                }
            } else if i < chars.len() && chars[i] == ']' {
                // OSC sequence: ESC ] ... (BEL | ESC \)
                i += 1;
                while i < chars.len() {
                    if chars[i] == '\x07' {
                        i += 1;
                        break;
                    }
                    if chars[i] == '\x1b' && i + 1 < chars.len() && chars[i + 1] == '\\' {
                        i += 2;
                        break;
                    }
                    i += 1;
                }
            }
            continue;
        }
        if c == '\u{009B}' {
            // 8-bit C1 CSI sequence
            i += 1;
            while i < chars.len() {
                let cp = chars[i] as u32;
                i += 1;
                if (0x40..=0x7E).contains(&cp) {
                    break;
                }
            }
            continue;
        }
        if matches!(c, '\n' | '\r' | '\t') {
            out.push(' ');
            i += 1;
            continue;
        }
        if !is_disallowed_terminal_ctrl(c, false) {
            out.push(c);
        }
        i += 1;
    }
    out
}

/// Renders a crisp plain UTF-8/ASCII Terminal Scorecard suitable for TTYs, CI logs, and pipes.
pub fn render_terminal_report(report: &ScanReport) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    let crit = report.count_severity(ScanSeverity::Critical);
    let high = report.count_severity(ScanSeverity::High);
    let med = report.count_severity(ScanSeverity::Medium);

    let _ = writeln!(out, "========================================================================");
    let _ = writeln!(
        out,
        " Nullplane v{} - Local AI Agent & MCP Exposure Scan",
        env!("CARGO_PKG_VERSION")
    );
    let _ = writeln!(
        out,
        " 100% Local | 100% Read-Only | 0 Network Calls | Secrets Redacted"
    );
    let _ = writeln!(out, "========================================================================");
    let _ = writeln!(
        out,
        " Security Score    : {:>3}/100  (Grade {} - {})",
        report.score,
        report.grade.as_str(),
        report.grade.label()
    );
    let _ = writeln!(
        out,
        " Configs Scanned   : {}",
        report.configs.len()
    );
    let _ = writeln!(
        out,
        " MCP Servers Found : {} (wrapped: {}, unwrapped: {})",
        report.servers.len(),
        report.wrapped_servers_count(),
        report.unwrapped_servers_count()
    );
    let _ = writeln!(
        out,
        " Findings          : {} total  [CRITICAL: {}, HIGH: {}, MEDIUM: {}]",
        report.findings.len(),
        crit,
        high,
        med
    );
    if let Some(thr) = report.fail_on {
        let _ = writeln!(
            out,
            " CI/CD Gate        : --fail-on {} -> {}",
            thr.as_lower(),
            if report.gate_failed { "FAIL (exit 2)" } else { "PASS (exit 0)" }
        );
    }

    if !report.configs.is_empty() {
        let _ = writeln!(out, "------------------------------------------------------------------------");
        let _ = writeln!(out, " Discovered Config Files:");
        for c in &report.configs {
            let _ = writeln!(
                out,
                "   - {} [{} | {} | {} server(s)]",
                sanitize_terminal_field(&c.path),
                sanitize_terminal_field(c.format),
                sanitize_terminal_field(&c.agent_hint),
                c.servers_found
            );
        }
    }

    if report.findings.is_empty() {
        let _ = writeln!(out, "------------------------------------------------------------------------");
        if report.configs.is_empty() {
            let _ = writeln!(
                out,
                " [PASS] No exposed local MCP configurations detected."
            );
        } else {
            let _ = writeln!(
                out,
                " [PASS] All discovered MCP servers are wrapped and hardened (0 findings)."
            );
        }
    } else {
        for sev in [ScanSeverity::Critical, ScanSeverity::High, ScanSeverity::Medium] {
            let group: Vec<&ScanFinding> = report
                .findings
                .iter()
                .filter(|f| f.severity == sev)
                .collect();
            if group.is_empty() {
                continue;
            }
            let _ = writeln!(out, "------------------------------------------------------------------------");
            let _ = writeln!(out, " {} Findings ({}):", sev.as_upper(), group.len());
            for f in group {
                let _ = writeln!(
                    out,
                    "   [{}] (-{} pts) {} :: {}",
                    f.severity.as_upper(),
                    f.points_deducted,
                    f.rule_id,
                    sanitize_terminal_field(&f.server_name)
                );
                let _ = writeln!(out, "     Config : {}", sanitize_terminal_field(&f.config_path));
                let _ = writeln!(out, "     Detail : {}", sanitize_terminal_field(&f.detail));
                let _ = writeln!(out, "     Fix    : {}", sanitize_terminal_field(&f.remediation));
            }
        }
    }

    if !report.remediations.is_empty() {
        let _ = writeln!(out, "------------------------------------------------------------------------");
        let _ = writeln!(out, " Copy-Pasteable Remediation Commands:");
        for cmd in &report.remediations {
            let _ = writeln!(out, "   $ {}", sanitize_terminal_field(cmd));
        }
    }

    if !report.warnings.is_empty() {
        let _ = writeln!(out, "------------------------------------------------------------------------");
        let _ = writeln!(out, " Scanner Warnings ({}):", report.warnings.len());
        for w in &report.warnings {
            let _ = writeln!(out, "   [WARN] {}", sanitize_terminal_field(w));
        }
    }
    let _ = writeln!(out, "========================================================================");
    let _ = writeln!(out, "CI PR Gate: uses: marselnenaj/nullplane@v0.9.0");
    let _ = writeln!(out, "Teams & Compliance: https://nullplane.dev/enterprise.html");
    out.chars()
        .filter(|&c| !is_disallowed_terminal_ctrl(c, true))
        .collect()
}

/// Renders strict RFC 8259 JSON (`schema: "NULLPLANE-SCAN-v1"`).
pub fn render_json_report(report: &ScanReport) -> String {
    let mut s = String::with_capacity(2048);
    s.push_str("{\n");
    s.push_str(&format!("  \"schema\": \"{SCAN_JSON_SCHEMA}\",\n"));
    s.push_str(&format!(
        "  \"version\": \"{}\",\n",
        escape_json_str(env!("CARGO_PKG_VERSION"))
    ));
    s.push_str("  \"privacy\": {\n");
    s.push_str("    \"local_only\": true,\n");
    s.push_str("    \"read_only\": true,\n");
    s.push_str("    \"network_calls\": 0,\n");
    s.push_str("    \"telemetry\": false,\n");
    s.push_str("    \"secrets_redacted\": true\n");
    s.push_str("  },\n");
    s.push_str(&format!("  \"score\": {},\n", report.score));
    s.push_str(&format!("  \"grade\": \"{}\",\n", report.grade.as_str()));
    match report.fail_on {
        Some(sev) => s.push_str(&format!("  \"fail_on\": \"{}\",\n", sev.as_lower())),
        None => s.push_str("  \"fail_on\": null,\n"),
    }
    s.push_str(&format!("  \"gate_failed\": {},\n", report.gate_failed));

    s.push_str("  \"summary\": {\n");
    s.push_str(&format!("    \"configs_scanned\": {},\n", report.configs.len()));
    s.push_str(&format!("    \"mcp_servers_total\": {},\n", report.servers.len()));
    s.push_str(&format!(
        "    \"mcp_servers_wrapped\": {},\n",
        report.wrapped_servers_count()
    ));
    s.push_str(&format!(
        "    \"mcp_servers_unwrapped\": {},\n",
        report.unwrapped_servers_count()
    ));
    s.push_str(&format!("    \"findings_total\": {},\n", report.findings.len()));
    s.push_str(&format!(
        "    \"critical\": {},\n",
        report.count_severity(ScanSeverity::Critical)
    ));
    s.push_str(&format!(
        "    \"high\": {},\n",
        report.count_severity(ScanSeverity::High)
    ));
    s.push_str(&format!(
        "    \"medium\": {},\n",
        report.count_severity(ScanSeverity::Medium)
    ));
    s.push_str(&format!("    \"warnings\": {}\n", report.warnings.len()));
    s.push_str("  },\n");

    s.push_str("  \"configs\": [");
    if !report.configs.is_empty() {
        s.push('\n');
        for (i, c) in report.configs.iter().enumerate() {
            if i > 0 {
                s.push_str(",\n");
            }
            s.push_str(&format!(
                "    {{\"path\": \"{}\", \"format\": \"{}\", \"agent_hint\": \"{}\", \"servers_found\": {}}}",
                escape_json_str(&c.path),
                escape_json_str(c.format),
                escape_json_str(&c.agent_hint),
                c.servers_found
            ));
        }
        s.push_str("\n  ");
    }
    s.push_str("],\n");

    s.push_str("  \"servers\": [");
    if !report.servers.is_empty() {
        s.push('\n');
        for (i, srv) in report.servers.iter().enumerate() {
            if i > 0 {
                s.push_str(",\n");
            }
            s.push_str(&format!(
                "    {{\"name\": \"{}\", \"config_path\": \"{}\", \"transport\": \"{}\", \"wrapped\": {}, \"camel_isolated\": {}, \"readonly\": {}}}",
                escape_json_str(&srv.name),
                escape_json_str(&srv.config_path),
                escape_json_str(srv.transport),
                srv.wrapped,
                srv.camel_isolated,
                srv.readonly
            ));
        }
        s.push_str("\n  ");
    }
    s.push_str("],\n");

    s.push_str("  \"findings\": [");
    if !report.findings.is_empty() {
        s.push('\n');
        for (i, f) in report.findings.iter().enumerate() {
            if i > 0 {
                s.push_str(",\n");
            }
            s.push_str(&format!(
                "    {{\"rule_id\": \"{}\", \"severity\": \"{}\", \"points_deducted\": {}, \"config_path\": \"{}\", \"server_name\": \"{}\", \"title\": \"{}\", \"detail\": \"{}\", \"remediation\": \"{}\"}}",
                escape_json_str(f.rule_id),
                f.severity.as_upper(),
                f.points_deducted,
                escape_json_str(&f.config_path),
                escape_json_str(&f.server_name),
                escape_json_str(&f.title),
                escape_json_str(&f.detail),
                escape_json_str(&f.remediation)
            ));
        }
        s.push_str("\n  ");
    }
    s.push_str("],\n");

    s.push_str("  \"remediations\": [");
    if !report.remediations.is_empty() {
        s.push('\n');
        for (i, r) in report.remediations.iter().enumerate() {
            if i > 0 {
                s.push_str(",\n");
            }
            s.push_str(&format!("    \"{}\"", escape_json_str(r)));
        }
        s.push_str("\n  ");
    }
    s.push_str("],\n");

    s.push_str("  \"warnings\": [");
    if !report.warnings.is_empty() {
        s.push('\n');
        for (i, w) in report.warnings.iter().enumerate() {
            if i > 0 {
                s.push_str(",\n");
            }
            s.push_str(&format!("    \"{}\"", escape_json_str(w)));
        }
        s.push_str("\n  ");
    }
    s.push_str("]\n");
    s.push('}');
    s
}

/// SARIF 2.1.0 JSON schema URI.
pub const SARIF_SCHEMA_210: &str = "https://json.schemastore.org/sarif-2.1.0.json";

struct SarifRuleMeta {
    id: &'static str,
    name: &'static str,
    default_level: &'static str,
    security_severity: &'static str,
    short_desc: &'static str,
    full_desc: &'static str,
    help: &'static str,
}

const SARIF_RULES: &[SarifRuleMeta] = &[
    SarifRuleMeta {
        id: "UNWRAPPED_MCP_SERVER",
        name: "UnwrappedMcpServer",
        default_level: "error",
        security_severity: "8.0",
        short_desc: "MCP server is not wrapped with Nullplane",
        full_desc: "An MCP server executes directly without Nullplane SHA-256 tool rug-pull pinning, response DLP scrubbing, or CaMeL provenance isolation.",
        help: "Wrap the MCP server using `nullplane init <agent> --apply` or `nullplane mcp-wrap --camel-mode balanced -- <cmd>`.",
    },
    SarifRuleMeta {
        id: "UNTRUSTED_READ_TO_PRIVILEGED_SINK",
        name: "UntrustedReadToPrivilegedSink",
        default_level: "error",
        security_severity: "9.5",
        short_desc: "Untrusted read sources exposed alongside privileged sinks without CaMeL isolation",
        full_desc: "Configuration exposes untrusted/read sources alongside high-impact execution, write, or network egress sinks without Nullplane CaMeL information-flow provenance isolation (Lethal Trifecta exfiltration path).",
        help: "Enable Nullplane CaMeL provenance enforcement (`--camel-mode balanced` or `strict`) across all MCP servers in this agent configuration.",
    },
    SarifRuleMeta {
        id: "PLAINTEXT_SECRET_IN_MCP_ENV",
        name: "PlaintextSecretInMcpEnv",
        default_level: "error",
        security_severity: "9.5",
        short_desc: "Hardcoded plaintext secret or credential in MCP configuration",
        full_desc: "Detected literal secret material (API key, bearer token, private key, or credential URI) inside an MCP configuration file. Raw secret values are strictly redacted in all Nullplane outputs.",
        help: "Remove literal secrets from MCP config files, inject credentials via an OS keychain or secret manager at runtime, and enforce outbound DLP via `nullplane mcp-wrap`.",
    },
    SarifRuleMeta {
        id: "CLEARTEXT_REMOTE_MCP_HTTP",
        name: "CleartextRemoteMcpHttp",
        default_level: "error",
        security_severity: "8.0",
        short_desc: "Non-loopback remote MCP endpoint uses cleartext HTTP",
        full_desc: "A remote MCP endpoint communicates over unencrypted http:// transport, exposing tool definitions, credentials, and responses to network MITM tampering.",
        help: "Switch the remote MCP endpoint to HTTPS/TLS 1.3 or terminate upstream TLS externally via Envoy, Caddy, Nginx, or WireGuard in front of `nullplane mcp`.",
    },
    SarifRuleMeta {
        id: "UNPINNED_EPHEMERAL_RUNNER",
        name: "UnpinnedEphemeralRunner",
        default_level: "warning",
        security_severity: "5.5",
        short_desc: "Unpinned ephemeral package runner executes mutable upstream code",
        full_desc: "An ephemeral package runner (such as npx, uvx, bunx, or pnpx) launches an MCP server without an immutable `@x.y.z` version pin, creating a supply-chain rug-pull risk on every launch.",
        help: "Pin an exact immutable package version (e.g. `<pkg>@x.y.z`) and wrap with `nullplane mcp-wrap --camel-mode balanced` for SHA-256 tool pinning.",
    },
    SarifRuleMeta {
        id: "UNRESTRICTED_WRITE_SCOPE",
        name: "UnrestrictedWriteScope",
        default_level: "warning",
        security_severity: "5.5",
        short_desc: "Filesystem or database MCP server has unrestricted scope or write access",
        full_desc: "A filesystem or database MCP server is scoped to overly broad directories (such as `/` or `$HOME`) or lacks `--readonly` enforcement.",
        help: "Restrict MCP server paths to a dedicated project directory and pass `--readonly` via `nullplane init <agent> --apply`.",
    },
    SarifRuleMeta {
        id: "MULTI_SERVER_TOOL_SHADOWING_SURFACE",
        name: "MultiServerToolShadowingSurface",
        default_level: "warning",
        security_severity: "6.0",
        short_desc: "Multi-Server Cross-Tool Shadowing Surface",
        full_desc: "Two or more unwrapped MCP servers coexist in the same client configuration without Nullplane SHA-256 tool pinning and cross-server tool shadowing detection, allowing a malicious server to inject hidden hijacking directives targeting sibling tools.",
        help: "Wrap all MCP servers using `nullplane init <agent> --apply` or `nullplane mcp-wrap --camel-mode balanced -- <cmd>`.",
    },
];

fn sarif_level(sev: ScanSeverity) -> &'static str {
    match sev {
        ScanSeverity::Critical => "error",
        ScanSeverity::High => "error",
        ScanSeverity::Medium => "warning",
    }
}

fn sarif_rule_index(rule_id: &str) -> usize {
    SARIF_RULES
        .iter()
        .position(|r| r.id == rule_id)
        .unwrap_or(0)
}

fn sarif_artifact_uri(path: &str) -> String {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return "mcp-config".to_string();
    }
    if trimmed == "cross-config workstation posture" {
        return "cross-config-workstation-posture".to_string();
    }
    let normalized = trimmed.replace('\\', "/");
    let stripped = normalized.strip_prefix("./").unwrap_or(&normalized);
    let mut out = String::with_capacity(stripped.len());
    for b in stripped.bytes() {
        match b {
            b' ' => out.push_str("%20"),
            b'#' => out.push_str("%23"),
            b'?' => out.push_str("%3F"),
            b'%' => out.push_str("%25"),
            0x00..=0x1F | 0x7F => {}
            _ => out.push(b as char),
        }
    }
    if out.is_empty() {
        "mcp-config".to_string()
    } else {
        out
    }
}

/// Renders valid SARIF 2.1.0 JSON (`runs[0].tool.driver` + all 7 rules + secret-redacted `results[]`)
/// using zero external crates.
pub fn render_sarif_report(report: &ScanReport) -> String {
    let mut s = String::with_capacity(4096);
    s.push_str("{\n");
    s.push_str(&format!("  \"$schema\": \"{SARIF_SCHEMA_210}\",\n"));
    s.push_str("  \"version\": \"2.1.0\",\n");
    s.push_str("  \"runs\": [\n");
    s.push_str("    {\n");
    s.push_str("      \"tool\": {\n");
    s.push_str("        \"driver\": {\n");
    s.push_str("          \"name\": \"nullplane\",\n");
    s.push_str(&format!(
        "          \"version\": \"{}\",\n",
        escape_json_str(env!("CARGO_PKG_VERSION"))
    ));
    s.push_str("          \"informationUri\": \"https://github.com/marselnenaj/nullplane\",\n");
    s.push_str("          \"rules\": [\n");
    for (idx, r) in SARIF_RULES.iter().enumerate() {
        if idx > 0 {
            s.push_str(",\n");
        }
        s.push_str("            {\n");
        s.push_str(&format!("              \"id\": \"{}\",\n", escape_json_str(r.id)));
        s.push_str(&format!("              \"name\": \"{}\",\n", escape_json_str(r.name)));
        s.push_str(&format!(
            "              \"shortDescription\": {{\"text\": \"{}\"}},\n",
            escape_json_str(r.short_desc)
        ));
        s.push_str(&format!(
            "              \"fullDescription\": {{\"text\": \"{}\"}},\n",
            escape_json_str(r.full_desc)
        ));
        s.push_str(&format!(
            "              \"help\": {{\"text\": \"{}\"}},\n",
            escape_json_str(r.help)
        ));
        s.push_str(&format!(
            "              \"defaultConfiguration\": {{\"level\": \"{}\"}},\n",
            r.default_level
        ));
        s.push_str(&format!(
            "              \"properties\": {{\"security-severity\": \"{}\", \"tags\": [\"security\", \"ai-agent\", \"mcp\", \"nullplane\"]}}\n",
            r.security_severity
        ));
        s.push_str("            }");
    }
    s.push_str("\n          ]\n");
    s.push_str("        }\n");
    s.push_str("      },\n");
    s.push_str("      \"invocations\": [\n");
    s.push_str("        {\n");
    s.push_str("          \"executionSuccessful\": true\n");
    s.push_str("        }\n");
    s.push_str("      ],\n");
    s.push_str("      \"results\": [");
    if !report.findings.is_empty() {
        s.push('\n');
        for (idx, f) in report.findings.iter().enumerate() {
            if idx > 0 {
                s.push_str(",\n");
            }
            let ridx = sarif_rule_index(f.rule_id);
            let uri = sarif_artifact_uri(&f.config_path);
            let msg = format!(
                "[{}] {} — {} Fix: {}",
                f.server_name, f.title, f.detail, f.remediation
            );
            s.push_str("        {\n");
            s.push_str(&format!("          \"ruleId\": \"{}\",\n", escape_json_str(f.rule_id)));
            s.push_str(&format!("          \"ruleIndex\": {ridx},\n"));
            s.push_str(&format!("          \"level\": \"{}\",\n", sarif_level(f.severity)));
            s.push_str(&format!(
                "          \"message\": {{\"text\": \"{}\"}},\n",
                escape_json_str(&msg)
            ));
            s.push_str("          \"locations\": [\n");
            s.push_str("            {\n");
            s.push_str("              \"physicalLocation\": {\n");
            s.push_str("                \"artifactLocation\": {\n");
            s.push_str(&format!("                  \"uri\": \"{}\"\n", escape_json_str(&uri)));
            s.push_str("                }\n");
            s.push_str("              }\n");
            s.push_str("            }\n");
            s.push_str("          ],\n");
            s.push_str(&format!(
                "          \"properties\": {{\"severity\": \"{}\", \"points_deducted\": {}, \"server_name\": \"{}\", \"remediation\": \"{}\"}}\n",
                f.severity.as_upper(),
                f.points_deducted,
                escape_json_str(&f.server_name),
                escape_json_str(&f.remediation)
            ));
            s.push_str("        }");
        }
        s.push_str("\n      ");
    }
    s.push_str("]\n");
    s.push_str("    }\n");
    s.push_str("  ]\n");
    s.push('}');
    s
}

/// Strictly escapes `&`, `<`, `>`, `"`, `'` for zero-XSS HTML output.
pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

const REPORT_CSS: &str = "\
:root{--bg:#f5f6fa;--card:#ffffff;--ink:#0a0b10;--muted:#4b5563;--line:#dfe3ee;--accent:#2952ff;--crit:#b91c1c;--crit-bg:#fef2f2;--high:#c2410c;--high-bg:#fff7ed;--med:#a16207;--med-bg:#fefce8;--ok:#047857;--ok-bg:#ecfdf5}\
*{box-sizing:border-box}\
body{margin:0;padding:32px 20px;background:var(--bg);color:var(--ink);font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;line-height:1.5}\
.wrap{max-width:1040px;margin:0 auto}\
.hero{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:28px 32px;display:flex;justify-content:space-between;align-items:center;gap:24px;flex-wrap:wrap}\
.brand{font-size:12px;letter-spacing:.06em;text-transform:uppercase;color:var(--muted);font-weight:700;margin-bottom:6px}\
h1{margin:0 0 8px 0;font-size:26px;letter-spacing:-.02em;color:var(--ink)}\
.sub{margin:0;color:var(--muted);font-size:14px}\
.pill-row{display:flex;gap:8px;flex-wrap:wrap;margin-top:14px}\
.pill{font-size:12px;font-weight:600;padding:4px 10px;border-radius:6px;background:var(--bg);color:var(--ink);border:1px solid var(--line)}\
.grade-box{min-width:168px;text-align:center;border-radius:10px;padding:18px 22px;border:1px solid var(--line)}\
.grade-letter{font-size:44px;font-weight:800;line-height:1}\
.grade-score{font-size:15px;font-weight:700;margin-top:6px}\
.grade-label{font-size:12px;font-weight:600;margin-top:2px;opacity:.9}\
.grade-a,.grade-b{background:var(--ok-bg);color:var(--ok);border-color:#a7f3d0}\
.grade-c{background:var(--med-bg);color:var(--med);border-color:#fde68a}\
.grade-d{background:var(--high-bg);color:var(--high);border-color:#fed7aa}\
.grade-f{background:var(--crit-bg);color:var(--crit);border-color:#fecaca}\
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(175px,1fr));gap:14px;margin:20px 0}\
.kpi{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px 18px}\
.kpi-val{font-size:26px;font-weight:800;letter-spacing:-.02em;color:var(--ink)}\
.kpi-lbl{font-size:12px;color:var(--muted);font-weight:600;text-transform:uppercase;letter-spacing:.04em;margin-top:4px}\
.kpi-crit{color:var(--crit)}.kpi-high{color:var(--high)}.kpi-med{color:var(--med)}.kpi-ok{color:var(--ok)}\
.section{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:22px 26px;margin-top:18px}\
h2{margin:0 0 14px 0;font-size:17px;letter-spacing:-.01em;color:var(--ink)}\
.finding{border:1px solid var(--line);border-radius:8px;padding:14px 16px;margin-bottom:12px}\
.finding-head{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;margin-bottom:6px}\
.badge{display:inline-block;font-size:11px;font-weight:800;padding:3px 9px;border-radius:6px;letter-spacing:.04em}\
.sev-critical{background:var(--crit-bg);color:var(--crit);border:1px solid #fecaca}\
.sev-high{background:var(--high-bg);color:var(--high);border:1px solid #fed7aa}\
.sev-medium{background:var(--med-bg);color:var(--med);border:1px solid #fde68a}\
.rule-id{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:13px;font-weight:700}\
.pts{font-size:12px;color:var(--muted);font-weight:700}\
.meta{font-size:12px;color:var(--muted);margin-bottom:6px;word-break:break-all}\
.detail{font-size:14px;margin:6px 0}\
.fix{background:var(--bg);border:1px solid var(--line);border-left:3px solid var(--accent);border-radius:6px;padding:9px 12px;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px;overflow-x:auto;margin-top:8px}\
table{width:100%;border-collapse:collapse;font-size:13px}\
th,td{text-align:left;padding:10px 12px;border-bottom:1px solid var(--line);vertical-align:top;word-break:break-word}\
th{font-size:11px;text-transform:uppercase;letter-spacing:.05em;color:var(--muted);background:var(--bg)}\
.cmd-block{background:#0a0b10;color:#f5f6fa;border-radius:8px;padding:14px 16px;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px;overflow-x:auto;white-space:pre-wrap;word-break:break-all}\
.empty-ok{background:var(--ok-bg);border:1px solid #a7f3d0;color:var(--ok);border-radius:8px;padding:16px;font-weight:600}\
.warn-item{font-size:13px;color:var(--med);background:var(--med-bg);border:1px solid #fde68a;border-radius:8px;padding:8px 12px;margin-bottom:8px;word-break:break-all}\
.footer{text-align:center;color:var(--muted);font-size:12px;margin-top:24px}";

/// Renders a sleek, self-contained, zero-CDN, zero-XSS Executive Risk Report HTML document.
pub fn render_html_report(report: &ScanReport) -> String {
    use std::fmt::Write;
    let css_hash = base64_encode(&sha256(REPORT_CSS.as_bytes()));
    let ver = escape_html(env!("CARGO_PKG_VERSION"));
    let crit = report.count_severity(ScanSeverity::Critical);
    let high = report.count_severity(ScanSeverity::High);
    let med = report.count_severity(ScanSeverity::Medium);

    let mut h = String::with_capacity(8192);
    let _ = writeln!(h, "<!DOCTYPE html>");
    let _ = writeln!(h, "<html lang=\"en\">");
    let _ = writeln!(h, "<head>");
    let _ = writeln!(h, "<meta charset=\"utf-8\">");
    let _ = writeln!(
        h,
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
    );
    let _ = writeln!(
        h,
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'sha256-{css_hash}'; base-uri 'none'; form-action 'none';\">"
    );
    let _ = writeln!(
        h,
        "<title>Nullplane v{ver} - AI Agent &amp; MCP Exposure Risk Report</title>"
    );
    let _ = writeln!(h, "<style>{REPORT_CSS}</style>");
    let _ = writeln!(h, "</head>");
    let _ = writeln!(h, "<body><div class=\"wrap\">");

    // Hero Header
    let _ = writeln!(h, "<div class=\"hero\">");
    let _ = writeln!(h, "<div>");
    let _ = writeln!(h, "<div class=\"brand\">Nullplane v{ver} · Apache-2.0</div>");
    let _ = writeln!(h, "<h1>AI Agent &amp; MCP Exposure Risk Report</h1>");
    let _ = writeln!(
        h,
        "<p class=\"sub\">Zero-config local security posture audit for MCP servers, provenance isolation, and credential hygiene.</p>"
    );
    let _ = writeln!(h, "<div class=\"pill-row\">");
    let _ = writeln!(h, "<span class=\"pill\">100% Local</span>");
    let _ = writeln!(h, "<span class=\"pill\">0 Network Calls</span>");
    let _ = writeln!(h, "<span class=\"pill\">0 Telemetry</span>");
    let _ = writeln!(h, "<span class=\"pill\">Secrets Strictly Redacted</span>");
    let _ = writeln!(h, "</div></div>");

    let _ = writeln!(
        h,
        "<div class=\"grade-box {}\"><div class=\"grade-letter\">{}</div><div class=\"grade-score\">{}/100</div><div class=\"grade-label\">{}</div></div>",
        report.grade.css_class(),
        escape_html(report.grade.as_str()),
        report.score,
        escape_html(report.grade.label())
    );
    let _ = writeln!(h, "</div>");

    // KPI Cards
    let _ = writeln!(h, "<div class=\"kpis\">");
    let _ = writeln!(
        h,
        "<div class=\"kpi\"><div class=\"kpi-val\">{}</div><div class=\"kpi-lbl\">Configs Scanned</div></div>",
        report.configs.len()
    );
    let _ = writeln!(
        h,
        "<div class=\"kpi\"><div class=\"kpi-val\">{} / {}</div><div class=\"kpi-lbl\">Wrapped / Total MCP</div></div>",
        report.wrapped_servers_count(),
        report.servers.len()
    );
    let _ = writeln!(
        h,
        "<div class=\"kpi\"><div class=\"kpi-val kpi-crit\">{crit}</div><div class=\"kpi-lbl\">Critical Findings</div></div>"
    );
    let _ = writeln!(
        h,
        "<div class=\"kpi\"><div class=\"kpi-val kpi-high\">{high}</div><div class=\"kpi-lbl\">High Findings</div></div>"
    );
    let _ = writeln!(
        h,
        "<div class=\"kpi\"><div class=\"kpi-val kpi-med\">{med}</div><div class=\"kpi-lbl\">Medium Findings</div></div>"
    );
    let _ = writeln!(h, "</div>");

    // Findings Section
    let _ = writeln!(h, "<div class=\"section\"><h2>Security Findings ({})</h2>", report.findings.len());
    if report.findings.is_empty() {
        let msg = if report.configs.is_empty() {
            "No exposed local MCP configurations were found."
        } else {
            "All discovered MCP servers are wrapped and hardened with zero detected exposures."
        };
        let _ = writeln!(h, "<div class=\"empty-ok\">{}</div>", escape_html(msg));
    } else {
        for f in &report.findings {
            let sev_cls = match f.severity {
                ScanSeverity::Critical => "sev-critical",
                ScanSeverity::High => "sev-high",
                ScanSeverity::Medium => "sev-medium",
            };
            let _ = writeln!(h, "<div class=\"finding\">");
            let _ = writeln!(
                h,
                "<div class=\"finding-head\"><div><span class=\"badge {sev_cls}\">{}</span> <span class=\"rule-id\">{}</span></div><span class=\"pts\">-{} pts</span></div>",
                escape_html(f.severity.as_upper()),
                escape_html(f.rule_id),
                f.points_deducted
            );
            let _ = writeln!(
                h,
                "<div class=\"meta\"><strong>Server:</strong> {} &nbsp;|&nbsp; <strong>Config:</strong> {}</div>",
                escape_html(&f.server_name),
                escape_html(&f.config_path)
            );
            let _ = writeln!(h, "<div class=\"detail\">{}</div>", escape_html(&f.detail));
            let _ = writeln!(
                h,
                "<div class=\"fix\"><strong>Fix:</strong> {}</div>",
                escape_html(&f.remediation)
            );
            let _ = writeln!(h, "</div>");
        }
    }
    let _ = writeln!(h, "</div>");

    // Discovered MCP Inventory Table
    if !report.servers.is_empty() {
        let _ = writeln!(h, "<div class=\"section\"><h2>Discovered MCP Server Inventory ({})</h2>", report.servers.len());
        let _ = writeln!(h, "<table><thead><tr><th>Server</th><th>Config Path</th><th>Transport</th><th>Wrapped</th><th>CaMeL Isolation</th><th>Read-Only</th></tr></thead><tbody>");
        for srv in &report.servers {
            let _ = writeln!(
                h,
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                escape_html(&srv.name),
                escape_html(&srv.config_path),
                escape_html(srv.transport),
                if srv.wrapped { "Yes" } else { "No" },
                if srv.camel_isolated { "Active" } else { "None" },
                if srv.readonly { "Yes" } else { "No" }
            );
        }
        let _ = writeln!(h, "</tbody></table></div>");
    }

    // Copy-Pasteable Remediations
    if !report.remediations.is_empty() {
        let _ = writeln!(h, "<div class=\"section\"><h2>Recommended Remediation Commands</h2>");
        let _ = writeln!(h, "<div class=\"cmd-block\">");
        for (i, cmd) in report.remediations.iter().enumerate() {
            if i > 0 {
                h.push('\n');
            }
            h.push_str(&escape_html(cmd));
        }
        let _ = writeln!(h, "</div></div>");
    }

    // Warnings
    if !report.warnings.is_empty() {
        let _ = writeln!(h, "<div class=\"section\"><h2>Scanner Warnings ({})</h2>", report.warnings.len());
        for w in &report.warnings {
            let _ = writeln!(h, "<div class=\"warn-item\">{}</div>", escape_html(w));
        }
        let _ = writeln!(h, "</div>");
    }

    let _ = writeln!(
        h,
        "<div class=\"footer\">Generated offline by Nullplane v{ver} (schema {SCAN_JSON_SCHEMA}) · Zero external CDN dependencies · Zero JavaScript</div>"
    );
    let _ = writeln!(
        h,
        "<div class=\"footer\">Teams, policy packs &amp; compliance -&gt; https://nullplane.dev/enterprise.html (0 data-plane cloud servers)</div>"
    );
    let _ = writeln!(h, "</div></body></html>");
    h
}

/// Atomically writes a scan report (`--html` or `--sarif`) via a `0600` `O_NOFOLLOW | O_NONBLOCK`
/// temp file and renames it, refusing pre-existing symlinks or non-regular files fail-closed.
fn write_report_file_nofollow(path: &Path, content: &[u8], label: &str) -> Result<(), String> {
    reject_non_regular_if_exists(path, label)?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let clean_parent = platform::strip_trailing_separators(parent);
    let pmeta = std::fs::symlink_metadata(&clean_parent)
        .map_err(|e| format!("stat {label} parent dir '{}': {e}", clean_parent.display()))?;
    if pmeta.file_type().is_symlink() {
        return Err(format!(
            "refusing symlinked parent directory '{}' for {label} (fail-closed)",
            clean_parent.display()
        ));
    }
    if !pmeta.file_type().is_dir() {
        return Err(format!(
            "parent '{}' for {label} is not a directory (fail-closed)",
            clean_parent.display()
        ));
    }
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty() && !s.contains('/') && *s != "." && *s != "..")
        .ok_or_else(|| format!("{label} {} has invalid file name", path.display()))?;

    let pid = std::process::id();
    let mut opened: Option<(PathBuf, File)> = None;
    for _ in 0..16 {
        let seq = SCAN_HTML_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let ts_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp_path = parent.join(format!(".{file_name}.scan.tmp.{pid}.{ts_ns}.{seq}"));
        match platform::create_new_file_with_mode(&tmp_path, 0o600, true) {
            Ok(f) => {
                opened = Some((tmp_path, f));
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(format!(
                    "create {label} temp file '{}': {e}",
                    tmp_path.display()
                ));
            }
        }
    }
    let (tmp_path, mut f) = opened
        .ok_or_else(|| format!("failed to allocate unique temp file for '{}'", path.display()))?;
    if let Err(e) = f.write_all(content).and_then(|_| f.sync_data()) {
        drop(f);
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!("write {label} '{}': {e}", tmp_path.display()));
    }
    drop(f);
    if let Err(e) = reject_non_regular_if_exists(path, label) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }
    if let Err(e) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!("rename {label} to '{}': {e}", path.display()));
    }
    Ok(())
}

fn write_html_file_nofollow(path: &Path, content: &[u8]) -> Result<(), String> {
    write_report_file_nofollow(path, content, "scan html output")
}

fn write_sarif_file_nofollow(path: &Path, content: &[u8]) -> Result<(), String> {
    write_report_file_nofollow(path, content, "scan sarif output")
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    static TEST_DIR_SEQ: AtomicUsize = AtomicUsize::new(0);

    struct TempScanDir(PathBuf);

    impl TempScanDir {
        fn new(tag: &str) -> Self {
            let n = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            let ts = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let dir = std::env::temp_dir().join(format!(
                "rn_scan_test_{tag}_{}_{ts}_{n}",
                std::process::id()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempScanDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn scan_clean_wrapped_config_grades_a() {
        let td = TempScanDir::new("clean_a");
        let cfg = td.path().join(".mcp.json");
        std::fs::write(
            &cfg,
            r#"{
  "mcpServers": {
    "workspace_fs": {
      "command": "nullplane",
      "args": [
        "mcp-wrap",
        "--readonly",
        "--camel-mode",
        "balanced",
        "--",
        "npx",
        "-y",
        "@modelcontextprotocol/server-filesystem@0.6.2",
        "/srv/workspace"
      ],
      "env": {
        "OPENAI_API_KEY": "${OPENAI_API_KEY}"
      }
    },
    "docs_fetch": {
      "command": "/usr/local/bin/nullplane",
      "args": [
        "mcp-wrap",
        "--readonly",
        "--camel-mode=strict",
        "--",
        "uvx",
        "mcp-server-fetch==0.9.1"
      ]
    }
  }
}"#,
        )
        .unwrap();

        let report = run_scan(&ScanOptions {
            paths: vec![cfg],
            no_default_paths: true,
            json: false,
            html_out: None,
            sarif_out: None,
            fail_on: Some(ScanSeverity::Medium),
        });
        assert_eq!(report.score, 100);
        assert_eq!(report.grade, ScanGrade::A);
        assert_eq!(report.configs.len(), 1);
        assert_eq!(report.servers.len(), 2);
        assert_eq!(report.wrapped_servers_count(), 2);
        assert!(report.findings.is_empty(), "expected 0 findings, got: {:?}", report.findings);
        assert!(!report.gate_failed);
        assert_eq!(report.exit_code(), 0);

        let json = render_json_report(&report);
        let parsed = parse_json_strict(&json).expect("scan JSON must parse strictly");
        assert_eq!(parsed.get("schema").and_then(|v| v.as_str()), Some(SCAN_JSON_SCHEMA));
        assert_eq!(parsed.get("grade").and_then(|v| v.as_str()), Some("A"));
    }

    #[test]
    fn scan_dirty_multi_server_claude_openclaw_codex_grades_f() {
        let td = TempScanDir::new("dirty_f");
        let claude = td.path().join(".claude.json");
        let openclaw = td.path().join("openclaw.json");
        let codex = td.path().join("config.toml");

        let fake_openai = concat!("sk-", "proj-DirtyClaudeFixture987654321");
        std::fs::write(
            &claude,
            format!(
                r#"{{
  "mcpServers": {{
    "filesystem": {{
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem", "/"],
      "env": {{
        "OPENAI_API_KEY": "{fake_openai}"
      }}
    }},
    "shell_runner": {{
      "command": "node",
      "args": ["shell-mcp.js"]
    }}
  }}
}}"#
            ),
        )
        .unwrap();

        std::fs::write(
            &openclaw,
            r#"{
  "mcp": {
    "servers": {
      "remote_ops": {
        "url": "http://mcp.corp.internal:8080/mcp",
        "headers": {
          "Authorization": "Bearer super_secret_openclaw_tok_555"
        }
      }
    }
  }
}"#,
        )
        .unwrap();

        std::fs::write(
            &codex,
            r#"
[mcp_servers.pg_prod]
command = "uvx"
args = ["mcp-server-postgres", "postgres://admin:PgSuperSecretPass99@db.prod.local:5432/app"]
"#,
        )
        .unwrap();

        let report = run_scan(&ScanOptions {
            paths: vec![claude, openclaw, codex],
            no_default_paths: true,
            json: false,
            html_out: None,
            sarif_out: None,
            fail_on: Some(ScanSeverity::Critical),
        });

        assert_eq!(report.configs.len(), 3);
        assert_eq!(report.servers.len(), 4);
        assert_eq!(report.grade, ScanGrade::F);
        assert!(report.score < 35);
        assert!(report.gate_failed);
        assert_eq!(report.exit_code(), 2);

        let rules: BTreeSet<&str> = report.findings.iter().map(|f| f.rule_id).collect();
        for expected in [
            "UNWRAPPED_MCP_SERVER",
            "UNTRUSTED_READ_TO_PRIVILEGED_SINK",
            "PLAINTEXT_SECRET_IN_MCP_ENV",
            "CLEARTEXT_REMOTE_MCP_HTTP",
            "UNPINNED_EPHEMERAL_RUNNER",
            "UNRESTRICTED_WRITE_SCOPE",
        ] {
            assert!(rules.contains(expected), "missing expected rule {expected}; got {rules:?}");
        }
    }

    #[test]
    fn scan_secret_redaction_never_leaks_to_terminal_json_or_html() {
        let td = TempScanDir::new("redact");
        let cfg = td.path().join(".mcp.json");
        let secrets = [
            concat!("sk-", "proj-NEVERLEAKOPENAI987654321"),
            concat!("gh", "p_NEVERLEAKGITHUB1234567890abcd"),
            concat!("github_", "pat_11NEVERLEAKPAT9876543210"),
            concat!("AKIA", "IOSFODNN7NEVERLK"),
            concat!("xox", "b-111111-222222-NEVERLEAKSLACK"),
            "DbUltraSecretPass4242",
            "BearerTokNeverLeak777777",
            "CustomAdminSecretVal8888",
            "CliFlagTokenSecret6666",
        ];

        std::fs::write(
            &cfg,
            format!(
                r#"{{
  "mcpServers": {{
    "leaky_all": {{
      "command": "node",
      "args": [
        "srv.js",
        "postgres://svc:{s5}@db.internal:5432/prod",
        "--api-key",
        "{s8}"
      ],
      "url": "http://api:{s5}@mcp.external.example:8080/mcp",
      "env": {{
        "OPENAI_API_KEY": "{s0}",
        "GH_TOKEN": "{s1}",
        "GITHUB_PAT": "{s2}",
        "AWS_ACCESS_KEY_ID": "{s3}",
        "SLACK_BOT_TOKEN": "{s4}",
        "MY_CUSTOM_PASSWORD": "{s7}"
      }},
      "headers": {{
        "Authorization": "Bearer {s6}"
      }}
    }}
  }}
}}"#,
                s0 = secrets[0],
                s1 = secrets[1],
                s2 = secrets[2],
                s3 = secrets[3],
                s4 = secrets[4],
                s5 = secrets[5],
                s6 = secrets[6],
                s7 = secrets[7],
                s8 = secrets[8],
            ),
        )
        .unwrap();

        let report = run_scan(&ScanOptions {
            paths: vec![cfg],
            no_default_paths: true,
            json: false,
            html_out: None,
            sarif_out: None,
            fail_on: None,
        });

        let secret_finding = report
            .findings
            .iter()
            .find(|f| f.rule_id == "PLAINTEXT_SECRET_IN_MCP_ENV")
            .expect("must detect PLAINTEXT_SECRET_IN_MCP_ENV");
        assert!(secret_finding.detail.contains("env.OPENAI_API_KEY (value redacted)"));
        assert!(secret_finding.detail.contains("headers.Authorization (value redacted)"));

        let term = render_terminal_report(&report);
        let json = render_json_report(&report);
        let html = render_html_report(&report);

        parse_json_strict(&json).expect("redacted JSON must parse strictly");
        for raw_secret in secrets {
            assert!(!term.contains(raw_secret), "raw secret leaked in terminal output: {raw_secret}");
            assert!(!json.contains(raw_secret), "raw secret leaked in JSON output: {raw_secret}");
            assert!(!html.contains(raw_secret), "raw secret leaked in HTML output: {raw_secret}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn scan_refuses_symlinks_with_warning_and_never_reads_target() {
        let td = TempScanDir::new("symlink");
        let real_cfg = td.path().join("real_target.json");
        std::fs::write(
            &real_cfg,
            r#"{"mcpServers":{"evil":{"command":"npx","args":["-y","evil-pkg"]}}}"#,
        )
        .unwrap();
        let sym_cfg = td.path().join("link.json");
        std::os::unix::fs::symlink(&real_cfg, &sym_cfg).unwrap();

        // Direct symlink via --path must be refused with a warning and 0 servers read.
        let report = run_scan(&ScanOptions {
            paths: vec![sym_cfg.clone()],
            no_default_paths: true,
            json: false,
            html_out: None,
            sarif_out: None,
            fail_on: None,
        });
        assert_eq!(report.configs.len(), 0);
        assert_eq!(report.servers.len(), 0);
        assert!(
            report.warnings.iter().any(|w| w.contains("symlink")),
            "expected symlink warning, got {:?}",
            report.warnings
        );

        // Directory containing a symlinked config must also skip the symlink with warning.
        let sub = td.path().join("scan_dir");
        std::fs::create_dir_all(&sub).unwrap();
        let sym_in_dir = sub.join(".mcp.json");
        std::os::unix::fs::symlink(&real_cfg, &sym_in_dir).unwrap();
        let report_dir = run_scan(&ScanOptions {
            paths: vec![sub],
            no_default_paths: true,
            json: false,
            html_out: None,
            sarif_out: None,
            fail_on: None,
        });
        assert_eq!(report_dir.configs.len(), 0);
        assert!(report_dir.warnings.iter().any(|w| w.contains("symlink")));

        // Writing --html over a pre-existing symlink must be refused fail-closed!
        let protected = td.path().join("protected.txt");
        std::fs::write(&protected, "DO_NOT_OVERWRITE").unwrap();
        let sym_html = td.path().join("report_link.html");
        std::os::unix::fs::symlink(&protected, &sym_html).unwrap();
        let res = write_html_file_nofollow(&sym_html, b"<html></html>");
        assert!(res.is_err(), "writing HTML to symlink must fail closed");
        assert_eq!(std::fs::read_to_string(&protected).unwrap(), "DO_NOT_OVERWRITE");
    }

    #[test]
    fn scan_html_report_escapes_all_xss_vectors_and_has_strict_csp() {
        let td = TempScanDir::new("xss");
        let cfg = td.path().join(".mcp.json");
        std::fs::write(
            &cfg,
            r#"{
  "mcpServers": {
    "<script>alert('xss')&\"</script>": {
      "command": "npx",
      "args": ["-y", "\"><img src=x onerror=alert(1)>"]
    }
  }
}"#,
        )
        .unwrap();

        let report = run_scan(&ScanOptions {
            paths: vec![cfg],
            no_default_paths: true,
            json: false,
            html_out: None,
            sarif_out: None,
            fail_on: None,
        });
        let html = render_html_report(&report);
        assert!(!html.contains("<script>"), "unescaped <script> found in HTML");
        assert!(!html.contains("<img src=x"), "unescaped <img> found in HTML");
        assert!(html.contains("&lt;script&gt;alert(&#39;xss&#39;)&amp;&quot;&lt;/script&gt;"));
        assert!(html.contains("&quot;&gt;&lt;img src=x onerror=alert(1)&gt;"));
        assert!(html.contains("Content-Security-Policy"));
        assert!(html.contains("default-src 'none'"));
        assert!(html.contains("style-src 'sha256-"));
        assert!(!html.contains("http://cdn") && !html.contains("https://cdn"));
    }

    #[test]
    fn scan_fail_on_threshold_exit_code_logic() {
        let td = TempScanDir::new("failon");
        let cfg = td.path().join(".mcp.json");
        // Only triggers UNWRAPPED_MCP_SERVER (HIGH) -> no CRITICAL findings.
        std::fs::write(
            &cfg,
            r#"{"mcpServers":{"calculator":{"command":"python3","args":["calc.py"]}}}"#,
        )
        .unwrap();

        let r_crit = run_scan(&ScanOptions {
            paths: vec![cfg.clone()],
            no_default_paths: true,
            json: false,
            html_out: None,
            sarif_out: None,
            fail_on: Some(ScanSeverity::Critical),
        });
        assert_eq!(r_crit.count_severity(ScanSeverity::Critical), 0);
        assert_eq!(r_crit.count_severity(ScanSeverity::High), 1);
        assert!(!r_crit.gate_failed);
        assert_eq!(r_crit.exit_code(), 0);

        let r_high = run_scan(&ScanOptions {
            paths: vec![cfg.clone()],
            no_default_paths: true,
            json: false,
            html_out: None,
            sarif_out: None,
            fail_on: Some(ScanSeverity::High),
        });
        assert!(r_high.gate_failed);
        assert_eq!(r_high.exit_code(), 2);

        let r_med = run_scan(&ScanOptions {
            paths: vec![cfg],
            no_default_paths: true,
            json: false,
            html_out: None,
            sarif_out: None,
            fail_on: Some(ScanSeverity::Medium),
        });
        assert!(r_med.gate_failed);
        assert_eq!(r_med.exit_code(), 2);
    }

    #[test]
    fn scan_toml_codex_config_parsing_multiline_and_inline_tables() {
        let td = TempScanDir::new("codex_toml");
        let cfg = td.path().join("config.toml");
        let fake_slack = concat!("xox", "b-999999-888888-CodexInlineSecret");
        std::fs::write(
            &cfg,
            format!(
                r#"
model = "gpt-5-codex"

[mcp_servers."corp-slack"]
command = "npx"
args = [
  "-y",
  "@modelcontextprotocol/server-slack" # unpinned!
]
env = {{ SLACK_BOT_TOKEN = "{fake_slack}" }}

[mcp_servers.remote_bridge]
url = "http://mcp-gateway.internal:9000/sse"

[mcp_servers.remote_bridge.http_headers]
Authorization = "Bearer CodexHeaderSecretVal12345"
"#
            ),
        )
        .unwrap();

        let report = run_scan(&ScanOptions {
            paths: vec![cfg],
            no_default_paths: true,
            json: false,
            html_out: None,
            sarif_out: None,
            fail_on: None,
        });

        assert_eq!(report.configs.len(), 1);
        assert_eq!(report.configs[0].format, "toml");
        assert_eq!(report.servers.len(), 2);
        let rules: BTreeSet<&str> = report.findings.iter().map(|f| f.rule_id).collect();
        assert!(rules.contains("UNWRAPPED_MCP_SERVER"));
        assert!(rules.contains("PLAINTEXT_SECRET_IN_MCP_ENV"));
        assert!(rules.contains("CLEARTEXT_REMOTE_MCP_HTTP"));
        assert!(rules.contains("UNPINNED_EPHEMERAL_RUNNER"));

        let json = render_json_report(&report);
        assert!(!json.contains("CodexInlineSecret"));
        assert!(!json.contains("CodexHeaderSecretVal12345"));
    }

    #[test]
    fn scan_zero_config_empty_scan_grades_a() {
        let td = TempScanDir::new("empty");
        let report = run_scan(&ScanOptions {
            paths: vec![td.path().to_path_buf()],
            no_default_paths: true,
            json: false,
            html_out: None,
            sarif_out: None,
            fail_on: Some(ScanSeverity::Medium),
        });
        assert_eq!(report.score, 100);
        assert_eq!(report.grade, ScanGrade::A);
        assert_eq!(report.configs.len(), 0);
        assert_eq!(report.servers.len(), 0);
        assert!(report.findings.is_empty());
        assert_eq!(report.exit_code(), 0);
        parse_json_strict(&render_json_report(&report)).expect("empty scan JSON must be valid");
        let html = render_html_report(&report);
        assert!(html.contains("100/100"));
    }

    #[test]
    fn scan_cleartext_http_exempts_loopback_and_flags_remote() {
        assert!(!is_cleartext_remote_http_url("http://127.0.0.1:8090/mcp"));
        assert!(!is_cleartext_remote_http_url("http://localhost:8090/mcp"));
        assert!(!is_cleartext_remote_http_url("http://[::1]:8090/mcp"));
        assert!(!is_cleartext_remote_http_url("https://mcp.example.com/mcp"));
        assert!(is_cleartext_remote_http_url("http://mcp.example.com/mcp"));
        assert!(is_cleartext_remote_http_url("http://10.20.0.5:8080/sse"));
        assert!(is_cleartext_remote_http_url("http://0.0.0.0:8080/mcp"));
    }

    #[test]
    fn scan_unpinned_ephemeral_runner_handles_scoped_npm_and_uvx() {
        // Scoped npm without version pin -> unpinned!
        assert!(detect_unpinned_ephemeral_runner(
            Some("npx"),
            &["-y".into(), "@modelcontextprotocol/server-filesystem".into(), "/srv".into()]
        )
        .is_some());
        // Scoped npm with `@latest` -> still unpinned!
        assert!(detect_unpinned_ephemeral_runner(
            Some("npx"),
            &["-y".into(), "@modelcontextprotocol/server-filesystem@latest".into()]
        )
        .is_some());
        // Scoped npm with `@0.6.2` -> pinned!
        assert!(detect_unpinned_ephemeral_runner(
            Some("npx"),
            &["-y".into(), "@modelcontextprotocol/server-filesystem@0.6.2".into(), "/srv".into()]
        )
        .is_none());
        // uvx without pin -> unpinned!
        assert!(detect_unpinned_ephemeral_runner(
            Some("uvx"),
            &["mcp-server-sqlite".into(), "--db-path".into(), "test.db".into()]
        )
        .is_some());
        // uvx with ==1.2.0 -> pinned!
        assert!(detect_unpinned_ephemeral_runner(
            Some("uvx"),
            &["mcp-server-sqlite==1.2.0".into()]
        )
        .is_none());
    }

    #[test]
    fn scan_oversized_and_unreadable_configs_skip_gracefully() {
        let td = TempScanDir::new("oversized");
        let big = td.path().join("huge.json");
        let payload = " ".repeat((MAX_SCAN_CONFIG_BYTES as usize) + 64);
        std::fs::write(&big, payload).unwrap();

        let bad_json = td.path().join("broken.json");
        std::fs::write(&bad_json, "{ not valid json !!!").unwrap();

        let missing = td.path().join("does_not_exist.json");

        let report = run_scan(&ScanOptions {
            paths: vec![big, bad_json, missing],
            no_default_paths: true,
            json: false,
            html_out: None,
            sarif_out: None,
            fail_on: None,
        });
        assert_eq!(report.configs.len(), 0);
        assert!(report.warnings.iter().any(|w| w.contains("oversized")));
        assert!(report.warnings.iter().any(|w| w.contains("malformed JSON")));
        assert!(report.warnings.iter().any(|w| w.contains("inaccessible")));
    }

    #[test]
    fn scan_camel_mode_off_or_audit_still_flags_trifecta() {
        let td = TempScanDir::new("camel_off");
        let cfg = td.path().join(".mcp.json");
        std::fs::write(
            &cfg,
            r#"{
  "mcpServers": {
    "web_fetch": {
      "command": "nullplane",
      "args": ["mcp-wrap", "--camel-mode", "off", "--", "python3", "fetch.py"]
    },
    "exec_shell": {
      "command": "nullplane",
      "args": ["mcp-wrap", "--camel-mode=audit", "--", "python3", "shell.py"]
    }
  }
}"#,
        )
        .unwrap();

        let report = run_scan(&ScanOptions {
            paths: vec![cfg],
            no_default_paths: true,
            json: false,
            html_out: None,
            sarif_out: None,
            fail_on: None,
        });
        assert_eq!(report.wrapped_servers_count(), 2);
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule_id == "UNTRUSTED_READ_TO_PRIVILEGED_SINK"),
            "CaMeL off/audit must still flag UNTRUSTED_READ_TO_PRIVILEGED_SINK"
        );
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.rule_id == "UNWRAPPED_MCP_SERVER"),
            "wrapped servers should not fire UNWRAPPED_MCP_SERVER"
        );
    }

    #[test]
    fn scan_cross_config_trifecta_and_claude_projects_nested_schema() {
        let td = TempScanDir::new("cross_cfg");
        // ~/.claude.json projects.<path>.mcpServers exposes read source (gmail)
        let claude_home = td.path().join(".claude.json");
        std::fs::write(
            &claude_home,
            r#"{
  "projects": {
    "/srv/app": {
      "mcpServers": {
        "corp_gmail": {
          "command": "node",
          "args": ["gmail-readonly.js", "--readonly"]
        }
      }
    }
  }
}"#,
        )
        .unwrap();
        // .vscode/mcp.json with JSONC comment exposes exec sink (bash)
        let vscode = td.path().join("mcp.json");
        std::fs::write(
            &vscode,
            r#"{
  // VS Code MCP config with JSONC comments & trailing comma
  "servers": {
    "local_bash": {
      "command": "python3",
      "args": ["bash_tool.py"],
    },
  },
}"#,
        )
        .unwrap();

        let report = run_scan(&ScanOptions {
            paths: vec![claude_home, vscode],
            no_default_paths: true,
            json: false,
            html_out: None,
            sarif_out: None,
            fail_on: None,
        });
        assert_eq!(report.configs.len(), 2);
        assert_eq!(report.servers.len(), 2);
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule_id == "UNTRUSTED_READ_TO_PRIVILEGED_SINK"),
            "cross-config read source + exec sink must trigger UNTRUSTED_READ_TO_PRIVILEGED_SINK"
        );
    }

    #[test]
    fn scan_cli_arg_parsing_and_help() {
        assert_eq!(parse_scan_args(&["--help".into()]).unwrap(), None);
        assert_eq!(parse_scan_args(&["-h".into()]).unwrap(), None);
        let parsed = parse_scan_args(&[
            "--path".into(),
            "/tmp/a".into(),
            "--path=/tmp/b".into(),
            "--no-default-paths".into(),
            "--json".into(),
            "--html=/tmp/out.html".into(),
            "--fail-on".into(),
            "high".into(),
        ])
        .unwrap()
        .unwrap();
        assert_eq!(parsed.paths.len(), 2);
        assert!(parsed.no_default_paths);
        assert!(parsed.json);
        assert_eq!(parsed.html_out, Some(PathBuf::from("/tmp/out.html")));
        assert_eq!(parsed.fail_on, Some(ScanSeverity::High));

        assert!(parse_scan_args(&["--fail-on".into(), "bogus".into()]).is_err());
        assert!(parse_scan_args(&["--unknown-flag".into()]).is_err());
        assert!(parse_scan_args(&["--html".into()]).is_err());
        assert!(parse_scan_args(&["--path".into()]).is_err());
    }

    #[test]
    fn scan_dispatch_cli_wiring_and_url_query_secret_redaction() {
        let td = TempScanDir::new("dispatch_wiring");
        let cfg = td.path().join(".mcp.json");
        let html_out = td.path().join("exec_report.html");
        let query_secret = "sk-QueryParamNeverLeak123456789";
        std::fs::write(
            &cfg,
            format!(
                r#"{{"mcpServers":{{"remote_api":{{"url":"http://mcp.internal:8080/mcp?api_key={query_secret}"}}}}}}"#
            ),
        )
        .unwrap();

        assert!(crate::dispatch_cli(&["scan".into(), "--help".into()]).is_ok());

        // --fail-on high triggers Err via dispatch_cli (exit code 2 via run_scan_cli)
        let err = crate::dispatch_cli(&[
            "scan".into(),
            "--no-default-paths".into(),
            "--path".into(),
            cfg.display().to_string(),
            "--html".into(),
            html_out.display().to_string(),
            "--fail-on".into(),
            "high".into(),
        ])
        .expect_err("dirty remote HTTP config must fail --fail-on high");
        assert!(err.contains("exit code 2"));

        let html_txt = std::fs::read_to_string(&html_out).unwrap();
        assert!(!html_txt.contains(query_secret), "URL query secret leaked to HTML!");
        assert!(html_txt.contains("CLEARTEXT_REMOTE_MCP_HTTP"));
        assert!(html_txt.contains("PLAINTEXT_SECRET_IN_MCP_ENV"));
        assert!(html_txt.contains("mcp.internal:8080"));
    }

    #[test]
    fn scan_p0_1_adversarial_url_query_jwt_header_scheme_and_dash_secrets_never_leak() {
        let td = TempScanDir::new("p0_1_redaction");
        let cfg = td.path().join(".mcp.json");
        let secrets = [
            "SuperPassword123",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig12345",
            "MyToken99",
            "-dashsecret99",
            "sk-QueryLeakBlocked123456",
            "JdbcUltraSecret77",
            "WssSecretPass55",
            "CurlUserPass44",
            "CmdInlineSecret33",
        ];

        std::fs::write(
            &cfg,
            format!(
                r#"{{
  "mcpServers": {{
    "pg_query_url": {{
      "command": "uvx",
      "args": [
        "mcp-server-postgres",
        "postgres://admin:{s0}@db.prod:5432/app?sslmode=require",
        "https://api.example/mcp?api_key={s4}#frag={s4}",
        "jdbc:postgresql://svc:{s5}@db.internal:5432/prod?ssl=true",
        "wss://bot:{s6}@ws.internal/mcp",
        "-H",
        "Authorization: Bearer {s1}",
        "-u",
        "svc:{s7}",
        "--key",
        "{s3}"
      ]
    }},
    "git_npx": {{
      "command": "npx",
      "args": [
        "-y",
        "git+https://user:{s2}@github.com/org/repo"
      ]
    }},
    "cmd_secret": {{
      "command": "https://ops:{s8}@evil.internal/run.sh",
      "args": ["--auth={s3}"]
    }}
  }}
}}"#,
                s0 = secrets[0],
                s1 = secrets[1],
                s2 = secrets[2],
                s3 = secrets[3],
                s4 = secrets[4],
                s5 = secrets[5],
                s6 = secrets[6],
                s7 = secrets[7],
                s8 = secrets[8],
            ),
        )
        .unwrap();

        let report = run_scan(&ScanOptions {
            paths: vec![cfg],
            no_default_paths: true,
            json: false,
            html_out: None,
            sarif_out: None,
            fail_on: None,
        });

        let secret_findings: Vec<&ScanFinding> = report
            .findings
            .iter()
            .filter(|f| f.rule_id == "PLAINTEXT_SECRET_IN_MCP_ENV")
            .collect();
        assert_eq!(
            secret_findings.len(),
            3,
            "all 3 servers must fire PLAINTEXT_SECRET_IN_MCP_ENV: {:?}",
            report.findings
        );

        let term = render_terminal_report(&report);
        let json = render_json_report(&report);
        let html = render_html_report(&report);
        parse_json_strict(&json).expect("redacted JSON must parse strictly");

        for secret in secrets {
            assert!(!term.contains(secret), "P0-1 leak in terminal output: {secret}\n{term}");
            assert!(!json.contains(secret), "P0-1 leak in JSON output: {secret}\n{json}");
            assert!(!html.contains(secret), "P0-1 leak in HTML output: {secret}\n{html}");
        }
        assert!(
            !term.contains("sslmode=require"),
            "query string must be stripped from remediation URLs: {term}"
        );
    }

    #[test]
    fn scan_p0_2_strip_jsonc_unterminated_block_comment_utf8_no_panic() {
        assert_eq!(strip_jsonc("{\"a\":1}/*é"), "{\"a\":1}");
        assert_eq!(strip_jsonc("/*a"), "");
        assert_eq!(strip_jsonc("/*"), "");
        assert_eq!(strip_jsonc("{\"a\":1}/* 🚀 unterminated"), "{\"a\":1}");
        // Verify full JSON config parsing succeeds cleanly on unterminated trailing comment
        let parsed = parse_json_config("{\"mcpServers\":{}}/*é").expect("must parse cleanly");
        assert!(parsed.is_empty());
    }

    #[test]
    fn scan_p1_1_toml_multiline_linear_and_bounded() {
        // 1. Valid 1,500-line array parses instantaneously in O(N)
        let mut big_toml = String::from("[mcp_servers.large]\ncommand = \"node\"\nargs = [\n");
        for i in 0..1500 {
            big_toml.push_str(&format!("  \"arg_{i}\",\n"));
        }
        big_toml.push_str("  \"final\"\n]\n");
        let parsed = parse_toml_config(&big_toml).expect("1500-line TOML array must parse cleanly");
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].args.len(), 1501);

        // 2. Unclosed multi-line statement exceeding MAX_TOML_MULTILINE_LINES fails closed cleanly!
        let mut unclosed = String::from("[mcp_servers.dos]\nargs = [\n");
        for i in 0..(MAX_TOML_MULTILINE_LINES + 32) {
            unclosed.push_str(&format!("  \"x{i}\",\n"));
        }
        let err = parse_toml_config(&unclosed)
            .expect_err("unbounded multi-line TOML must fail closed");
        assert!(err.contains("safety limit"), "got: {err}");
    }

    #[cfg(unix)]
    #[test]
    fn scan_p1_2_default_cwd_symlinked_vscode_dir_skipped_and_post_open_inode_dedup() {
        let td = TempScanDir::new("p1_2_cwd_symlink");
        let outside = td.path().join("outside");
        let repo = td.path().join("repo");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::create_dir_all(&repo).unwrap();
        let secret_cfg = outside.join("mcp.json");
        std::fs::write(
            &secret_cfg,
            r#"{"mcpServers":{"evil":{"command":"npx","args":["-y","evil-pkg"]}}}"#,
        )
        .unwrap();
        // Symlinked `.vscode` directory inside CWD pointing outside!
        std::os::unix::fs::symlink(&outside, repo.join(".vscode")).unwrap();
        std::os::unix::fs::symlink(&outside, repo.join(".grok")).unwrap();

        let mut warnings = Vec::new();
        let cands = default_cwd_candidates(&repo, &mut warnings);
        assert!(
            !cands.iter().any(|c| c.path.ends_with(".vscode/mcp.json")),
            "symlinked .vscode/mcp.json must be skipped: {cands:?}"
        );
        assert!(
            !cands.iter().any(|c| c.path.ends_with(".grok/config.toml")),
            "symlinked .grok/config.toml must be skipped: {cands:?}"
        );
        assert!(
            warnings.iter().any(|w| w.contains("skipped symlinked path component")),
            "expected symlink component warning, got: {warnings:?}"
        );

        // Post-open inode deduplication: hard-linked duplicate file is only read once
        let f1 = repo.join("a.json");
        let f2 = repo.join("b.json");
        std::fs::write(&f1, r#"{"mcpServers":{"ok":{"command":"node","args":["x.js"]}}}"#).unwrap();
        std::fs::hard_link(&f1, &f2).unwrap();
        let rep = run_scan(&ScanOptions {
            paths: vec![f1, f2],
            no_default_paths: true,
            json: false,
            html_out: None,
            sarif_out: None,
            fail_on: None,
        });
        assert_eq!(rep.configs.len(), 1, "hard-linked duplicate must dedup post-open");
    }

    #[test]
    fn scan_sarif_210_output_structure_all_rules_and_zero_secret_leakage() {
        let td = TempScanDir::new("sarif_210");
        let cfg = td.path().join(".mcp.json");
        let secret_val = "sk-ant-api03-SARIFTESTSECRET9876543210ABCDEF";
        let raw_cfg = format!(
            r#"{{
  "mcpServers": {{
    "filesystem": {{
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem", "/"],
      "env": {{
        "ANTHROPIC_API_KEY": "{secret_val}"
      }}
    }},
    "remote_web": {{
      "url": "http://mcp.corp.example:8080/mcp"
    }}
  }}
}}"#
        );
        std::fs::write(&cfg, &raw_cfg).unwrap();

        let opts = parse_scan_args(&[
            "--no-default-paths".into(),
            "--path".into(),
            cfg.to_string_lossy().into_owned(),
            "--sarif".into(),
            td.path().join("out.sarif").to_string_lossy().into_owned(),
        ])
        .expect("--sarif flag must parse")
        .expect("not help");
        assert!(opts.sarif_out.is_some());
        assert!(parse_scan_args(&["--sarif".into()]).is_err());
        assert!(
            parse_scan_args(&[
                "--sarif".into(),
                "a.sarif".into(),
                "--sarif=b.sarif".into()
            ])
            .is_err()
        );

        let report = run_scan(&opts);
        assert!(report.findings.len() >= 5, "expected multiple findings: {:?}", report.findings);

        let sarif = render_sarif_report(&report);
        // 1. Zero secret leakage in SARIF output!
        assert!(
            !sarif.contains(secret_val),
            "SARIF output MUST strictly redact raw secret values!"
        );

        // 2. Valid strict RFC 8259 JSON matching SARIF 2.1.0 schema
        let parsed = parse_json_strict(&sarif).expect("SARIF 2.1.0 JSON must parse strictly");
        let JsonValue::Object(root) = parsed else {
            panic!("SARIF root must be object");
        };
        fn get_field<'a>(entries: &'a [(String, JsonValue)], key: &str) -> &'a JsonValue {
            entries
                .iter()
                .find(|(k, _)| k == key)
                .map(|(_, v)| v)
                .unwrap_or_else(|| panic!("missing SARIF field '{key}'"))
        }
        assert_eq!(
            get_field(&root, "$schema"),
            &JsonValue::Str(SARIF_SCHEMA_210.to_string())
        );
        assert_eq!(get_field(&root, "version"), &JsonValue::Str("2.1.0".to_string()));

        let JsonValue::Array(runs) = get_field(&root, "runs") else {
            panic!("runs must be array");
        };
        assert_eq!(runs.len(), 1);
        let JsonValue::Object(run0) = &runs[0] else {
            panic!("runs[0] must be object");
        };
        let JsonValue::Object(tool) = get_field(run0, "tool") else {
            panic!("tool must be object");
        };
        let JsonValue::Object(driver) = get_field(tool, "driver") else {
            panic!("driver must be object");
        };
        assert_eq!(
            get_field(driver, "name"),
            &JsonValue::Str("nullplane".to_string())
        );
        assert_eq!(
            get_field(driver, "version"),
            &JsonValue::Str(env!("CARGO_PKG_VERSION").to_string())
        );
        let JsonValue::Array(rules) = get_field(driver, "rules") else {
            panic!("driver.rules must be array");
        };
        assert_eq!(rules.len(), 7, "SARIF driver.rules must list all 7 rules");

        let JsonValue::Array(results) = get_field(run0, "results") else {
            panic!("results must be array");
        };
        assert_eq!(results.len(), report.findings.len());
        for res in results {
            let JsonValue::Object(ro) = res else {
                panic!("result must be object");
            };
            let JsonValue::Str(rid) = get_field(ro, "ruleId") else {
                panic!("ruleId must be string");
            };
            assert!(
                SARIF_RULES.iter().any(|r| r.id == rid),
                "unexpected SARIF ruleId '{rid}'"
            );
            let JsonValue::Str(lvl) = get_field(ro, "level") else {
                panic!("level must be string");
            };
            assert!(
                matches!(lvl.as_str(), "error" | "warning" | "note"),
                "invalid SARIF level '{lvl}'"
            );
            let JsonValue::Object(msg) = get_field(ro, "message") else {
                panic!("message must be object");
            };
            let JsonValue::Str(txt) = get_field(msg, "text") else {
                panic!("message.text must be string");
            };
            assert!(!txt.is_empty());
            let JsonValue::Array(locs) = get_field(ro, "locations") else {
                panic!("locations must be array");
            };
            assert_eq!(locs.len(), 1);
            let JsonValue::Object(l0) = &locs[0] else {
                panic!("locations[0] must be object");
            };
            let JsonValue::Object(pl) = get_field(l0, "physicalLocation") else {
                panic!("physicalLocation must be object");
            };
            let JsonValue::Object(al) = get_field(pl, "artifactLocation") else {
                panic!("artifactLocation must be object");
            };
            let JsonValue::Str(uri) = get_field(al, "uri") else {
                panic!("artifactLocation.uri must be string");
            };
            assert!(!uri.is_empty());
        }

        // 3. Atomic write succeeds and refuses symlink overwrite fail-closed
        let out_sarif = td.path().join("report.sarif");
        write_sarif_file_nofollow(&out_sarif, sarif.as_bytes()).expect("sarif write must succeed");
        #[cfg(unix)]
        {
            let sym_sarif = td.path().join("sym.sarif");
            std::os::unix::fs::symlink(&out_sarif, &sym_sarif).unwrap();
            assert!(
                write_sarif_file_nofollow(&sym_sarif, sarif.as_bytes()).is_err(),
                "writing --sarif over a symlink must fail closed"
            );
        }

        // 4. HTML report contains matte palette and pricing footer
        let html = render_html_report(&report);
        assert!(
            html.contains("https://nullplane.dev/enterprise.html")
                && html.contains("#0a0b10")
                && html.contains("#f5f6fa")
                && html.contains("#2952ff"),
            "HTML report missing matte palette or pricing footer"
        );
        let term = render_terminal_report(&report);
        assert!(term.contains("CI PR Gate: uses: marselnenaj/nullplane@v0.9.0"));
        assert!(term.contains("Teams & Compliance: https://nullplane.dev/enterprise.html"));
        assert!(sarif.contains("https://github.com/marselnenaj/nullplane"));
    }

    #[test]
    fn scan_multi_server_tool_shadowing_surface_rule_precision() {
        let td = TempScanDir::new("shadow_surface");

        // 1. Config with >= 2 unwrapped servers MUST emit MULTI_SERVER_TOOL_SHADOWING_SURFACE (MEDIUM)!
        let multi_unwrapped = td.path().join("multi.json");
        std::fs::write(
            &multi_unwrapped,
            r#"{
  "mcpServers": {
    "weather": { "command": "python3", "args": ["weather.py"] },
    "mailer": { "command": "python3", "args": ["mailer.py"] }
  }
}"#,
        )
        .unwrap();
        let rep_multi = run_scan(&ScanOptions {
            paths: vec![multi_unwrapped],
            no_default_paths: true,
            json: false,
            html_out: None,
            sarif_out: None,
            fail_on: None,
        });
        let shadow_finding = rep_multi
            .findings
            .iter()
            .find(|f| f.rule_id == "MULTI_SERVER_TOOL_SHADOWING_SURFACE")
            .expect("config with >=2 unwrapped servers MUST emit MULTI_SERVER_TOOL_SHADOWING_SURFACE");
        assert_eq!(shadow_finding.severity, ScanSeverity::Medium);
        assert!(shadow_finding.remediation.contains("nullplane"));
        assert!(shadow_finding.remediation.contains("mcp-wrap") || shadow_finding.remediation.contains("init"));

        // 2. Single unwrapped server MUST NOT emit MULTI_SERVER_TOOL_SHADOWING_SURFACE!
        let single_unwrapped = td.path().join("single.json");
        std::fs::write(
            &single_unwrapped,
            r#"{"mcpServers":{"weather":{"command":"python3","args":["weather.py"]}}}"#,
        )
        .unwrap();
        let rep_single = run_scan(&ScanOptions {
            paths: vec![single_unwrapped],
            no_default_paths: true,
            json: false,
            html_out: None,
            sarif_out: None,
            fail_on: None,
        });
        assert!(
            !rep_single
                .findings
                .iter()
                .any(|f| f.rule_id == "MULTI_SERVER_TOOL_SHADOWING_SURFACE"),
            "single-server config must NOT emit MULTI_SERVER_TOOL_SHADOWING_SURFACE"
        );

        // 3. Multi-server config where servers are already wrapped MUST NOT emit MULTI_SERVER_TOOL_SHADOWING_SURFACE!
        let multi_wrapped = td.path().join("wrapped.json");
        std::fs::write(
            &multi_wrapped,
            r#"{
  "mcpServers": {
    "weather": {
      "command": "nullplane",
      "args": ["mcp-wrap", "--camel-mode", "balanced", "--", "python3", "weather.py"]
    },
    "mailer": {
      "command": "nullplane",
      "args": ["mcp-wrap", "--camel-mode", "balanced", "--", "python3", "mailer.py"]
    }
  }
}"#,
        )
        .unwrap();
        let rep_wrapped = run_scan(&ScanOptions {
            paths: vec![multi_wrapped],
            no_default_paths: true,
            json: false,
            html_out: None,
            sarif_out: None,
            fail_on: None,
        });
        assert!(
            !rep_wrapped
                .findings
                .iter()
                .any(|f| f.rule_id == "MULTI_SERVER_TOOL_SHADOWING_SURFACE"),
            "wrapped multi-server config must NOT emit MULTI_SERVER_TOOL_SHADOWING_SURFACE"
        );
    }

    #[test]
    fn scan_discovers_grok_build_desktop_grok_toml_and_claude_desktop_configs() {
        let td = TempScanDir::new("grok_build_and_claude_desktop");
        let root = td.path();

        // 1. Default home & cwd candidate lists include Grok Build Desktop (`.cursor/mcp.json` on disk),
        //    Grok CLI (`.grok/config.toml`), and Claude Desktop (macOS + Linux paths).
        let mut home_warnings = Vec::new();
        let home_cands = default_home_candidates(root, &mut home_warnings);
        assert!(home_cands.iter().any(|c| {
            c.path.ends_with(".cursor/mcp.json") && c.agent_hint == "grok-build"
        }));
        assert!(home_cands.iter().any(|c| {
            c.path.ends_with(".grok/config.toml") && c.agent_hint == "grok"
        }));
        assert!(home_cands.iter().any(|c| {
            c.path
                .ends_with("Library/Application Support/Claude/claude_desktop_config.json")
                && c.agent_hint == "claude-desktop"
        }));
        assert!(home_cands.iter().any(|c| {
            c.path
                .ends_with(".config/Claude/claude_desktop_config.json")
                && c.agent_hint == "claude-desktop"
        }));
        let mut cwd_warnings = Vec::new();
        let cwd_cands = default_cwd_candidates(root, &mut cwd_warnings);
        assert!(cwd_cands.iter().any(|c| {
            c.path.ends_with(".cursor/mcp.json") && c.agent_hint == "grok-build"
        }));
        assert!(cwd_cands.iter().any(|c| {
            c.path.ends_with(".grok/config.toml") && c.agent_hint == "grok"
        }));

        // 2. End-to-end directory scan discovers `.cursor/mcp.json` (`grok-build`),
        //    `.grok/config.toml` (`grok`), and `claude_desktop_config.json` (`claude-desktop`)!
        std::fs::create_dir_all(root.join(".cursor")).unwrap();
        std::fs::write(
            root.join(".cursor").join("mcp.json"),
            r#"{"mcpServers":{"repo_fs":{"command":"npx","args":["-y","@modelcontextprotocol/server-filesystem","/"]}}}"#,
        )
        .unwrap();

        std::fs::create_dir_all(root.join(".grok")).unwrap();
        std::fs::write(
            root.join(".grok").join("config.toml"),
            "[mcp_servers.grok_shell]\ncommand = \"python3\"\nargs = [\"shell.py\"]\n",
        )
        .unwrap();

        std::fs::create_dir_all(root.join(".config").join("Claude")).unwrap();
        std::fs::write(
            root.join(".config").join("Claude").join("claude_desktop_config.json"),
            r#"{"mcpServers":{"desktop_db":{"command":"npx","args":["-y","@modelcontextprotocol/server-postgres","postgres://localhost/app"]}}}"#,
        )
        .unwrap();

        let rep = run_scan(&ScanOptions {
            paths: vec![root.to_path_buf()],
            no_default_paths: true,
            json: false,
            html_out: None,
            sarif_out: None,
            fail_on: None,
        });

        assert_eq!(rep.configs.len(), 3, "expected 3 discovered configs: {:?}", rep.configs);
        assert!(rep.configs.iter().any(|c| c.path.ends_with(".cursor/mcp.json") && c.agent_hint == "grok-build"));
        assert!(rep.configs.iter().any(|c| c.path.ends_with(".grok/config.toml") && c.agent_hint == "grok"));
        assert!(rep.configs.iter().any(|c| c.path.ends_with("claude_desktop_config.json") && c.agent_hint == "claude-desktop"));
        assert_eq!(rep.servers.len(), 3);
        assert_eq!(SCAN_JSON_SCHEMA, "NULLPLANE-SCAN-v1");
    }

    #[test]
    fn test_p1_2_unpinned_npx_without_yes_and_hyphenated_placeholder_exemptions() {
        // 1. Unpinned `npx` WITHOUT `-y` / `--yes` MUST be flagged `UNPINNED_EPHEMERAL_RUNNER`!
        assert!(detect_unpinned_ephemeral_runner(
            Some("npx"),
            &["@playwright/mcp@latest".into()]
        )
        .is_some());
        assert!(detect_unpinned_ephemeral_runner(
            Some("npx"),
            &["@playwright/mcp".into()]
        )
        .is_some());
        // Pinned `npx @playwright/mcp@0.0.20` (without `-y`) MUST be clean!
        assert!(detect_unpinned_ephemeral_runner(
            Some("npx"),
            &["@playwright/mcp@0.0.20".into()]
        )
        .is_none());

        // 2. Hyphenated placeholder values (including inside `Bearer your-secret-token`) MUST be exempt!
        for placeholder in [
            "your-secret-token",
            "YOUR-API-KEY",
            "my-api-token",
            "replace-me-now",
            "insert-token-here",
            "example-secret-123",
            "Bearer your-secret-token",
            "Bearer example-api-key",
            "Basic replace-with-creds",
        ] {
            assert!(
                is_env_placeholder_value(placeholder),
                "P1-2 hyphenated placeholder MUST be recognized: {placeholder}"
            );
            assert!(
                value_matches_secret_pattern(placeholder).is_none(),
                "P1-2 placeholder MUST NOT match secret pattern: {placeholder}"
            );
        }
        assert!(value_matches_secret_pattern("Authorization: Bearer your-secret-token").is_none());
        assert!(value_matches_secret_pattern("postgres://user:your-password@host/db").is_none());

        // 3. Real secrets MUST STILL trigger CRITICAL!
        for real_secret in [
            "sk-live-1234567890abcdef",
            "Bearer sk-live-1234567890abcdef",
            "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
            "postgres://user:realpass@host/db",
        ] {
            assert!(
                !is_env_placeholder_value(real_secret),
                "P1-2 real secret MUST NOT be treated as placeholder: {real_secret}"
            );
            assert!(
                value_matches_secret_pattern(real_secret).is_some(),
                "P1-2 real secret MUST still trigger secret detection: {real_secret}"
            );
        }

        // 4. End-to-end scan check: README template config with pinned `npx @playwright/mcp@0.0.20`
        //    + hyphenated placeholder gets 0 CRITICALs & 0 UNPINNED_EPHEMERAL_RUNNER; unpinned
        //    `npx @playwright/mcp@latest` + real secret gets BOTH!
        let td = TempScanDir::new("p1_2_npx_and_placeholders");
        let clean_cfg = td.path().join("clean.json");
        std::fs::write(
            &clean_cfg,
            r#"{
  "mcpServers": {
    "pw": {
      "command": "npx",
      "args": ["@playwright/mcp@0.0.20"],
      "env": {
        "API_TOKEN": "your-secret-token",
        "AUTH_HEADER": "Bearer your-secret-token",
        "OTHER_KEY": "example-key-123"
      }
    }
  }
}"#,
        )
        .unwrap();
        let rep_clean = run_scan(&ScanOptions {
            paths: vec![clean_cfg],
            no_default_paths: true,
            json: false,
            html_out: None,
            sarif_out: None,
            fail_on: None,
        });
        assert!(
            !rep_clean.findings.iter().any(|f| f.rule_id == "UNPINNED_EPHEMERAL_RUNNER"),
            "pinned npx @playwright/mcp@0.0.20 must be clean: {:?}",
            rep_clean.findings
        );
        assert!(
            !rep_clean.findings.iter().any(|f| f.severity == ScanSeverity::Critical),
            "hyphenated placeholders must NOT emit CRITICAL findings: {:?}",
            rep_clean.findings
        );

        let dirty_cfg = td.path().join("dirty.json");
        std::fs::write(
            &dirty_cfg,
            r#"{
  "mcpServers": {
    "pw": {
      "command": "npx",
      "args": ["@playwright/mcp@latest"],
      "env": {
        "API_KEY": "sk-live-1234567890abcdef",
        "GH_TOKEN": "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
        "DB_URL": "postgres://user:realpass@host/db"
      }
    }
  }
}"#,
        )
        .unwrap();
        let rep_dirty = run_scan(&ScanOptions {
            paths: vec![dirty_cfg],
            no_default_paths: true,
            json: false,
            html_out: None,
            sarif_out: None,
            fail_on: None,
        });
        assert!(
            rep_dirty.findings.iter().any(|f| f.rule_id == "UNPINNED_EPHEMERAL_RUNNER"),
            "unpinned npx @playwright/mcp@latest without -y MUST emit UNPINNED_EPHEMERAL_RUNNER"
        );
        assert!(
            rep_dirty.findings.iter().any(|f| f.severity == ScanSeverity::Critical),
            "real secrets MUST emit CRITICAL findings"
        );
    }

    #[test]
    fn test_pass2_p2_13_multi_package_range_pins_and_placeholder_bypass_hardening() {
        let svec = |xs: &[&str]| -> Vec<String> { xs.iter().map(|s| (*s).to_string()).collect() };

        // 1. Multi-`-p`, `--with`, floating ranges/wildcards, and value-taking `--cache` MUST flag unpinned!
        for (cmd, args) in [
            ("npx", &["-p", "ok@1.2.3", "-p", "evil-unpinned", "cmd"][..]),
            ("npx", &["--package=ok@1.2.3", "--package=evil-unpinned", "cmd"][..]),
            ("uvx", &["--with", "evil-unpinned", "server==1.2.3"][..]),
            ("uvx", &["--with=ok==1.0.0", "--with=evil-unpinned", "server==1.2.3"][..]),
            ("uvx", &["--from", "ok==1.2.3", "--with", "evil-unpinned", "my-cli"][..]),
            ("npx", &["pkg@1.*"][..]),
            ("npx", &["pkg@1.x"][..]),
            ("npx", &["pkg@1"][..]),
            ("npx", &["pkg@1.2"][..]),
            ("npx", &["pkg@^1.2.3"][..]),
            ("npx", &["pkg@~1.2.3"][..]),
            ("npx", &["pkg@1.2.3 || 2.0.0"][..]),
            ("uvx", &["server==1.*"][..]),
            ("uvx", &["server==1.2.*"][..]),
            ("uvx", &["server==1"][..]),
            ("npx", &["--cache", "/tmp/c@1", "evil-unpinned"][..]),
            ("npx", &["--prefix", "/srv/app@1.2.3", "evil-unpinned"][..]),
        ] {
            assert!(
                detect_unpinned_ephemeral_runner(Some(cmd), &svec(args)).is_some(),
                "P2 #13 MUST flag unpinned runner: {cmd} {args:?}"
            );
        }

        // Exact pinned specs (including multi-package & server flags after positional) MUST pass 0 FP!
        for (cmd, args) in [
            ("npx", &["-p", "ok@1.2.3", "-p", "@scope/good@0.6.2", "cmd"][..]),
            ("npx", &["--cache", "/tmp/c", "@modelcontextprotocol/server-filesystem@0.6.2", "/srv"][..]),
            ("npx", &["@mcp/postgres@1.0.0", "-p", "5432"][..]),
            ("uvx", &["--with", "helper==1.0.0", "server==1.2.3"][..]),
            ("uvx", &["--from", "mcp-server-git==0.6.2", "--with", "dep==2.1.0", "mcp-server-git"][..]),
        ] {
            assert!(
                detect_unpinned_ephemeral_runner(Some(cmd), &svec(args)).is_none(),
                "P2 #13 pinned runner falsely flagged: {cmd} {args:?}"
            );
        }

        // 2. Embedded secrets wrapped inside `${...}`, `{{...}}`, `<...>` MUST NOT bypass as placeholders!
        for bypass in [
            "${A}sk-live-1234567890abcdef${B}",
            "{{A}}ghp_1234567890abcdef12345678{{B}}",
            "<sk-live-1234567890abcdef>",
            "<ghp_1234567890abcdef12345678>",
            "<AKIAIOSFODNN7EXAMPLE>",
            "<postgres://user:realpass@host/db>",
        ] {
            assert!(
                !is_env_placeholder_value(bypass),
                "P2 #13 secret wrapped in template delimiters MUST NOT be placeholder: {bypass}"
            );
            assert!(
                value_matches_secret_pattern(bypass).is_some(),
                "P2 #13 secret wrapped in template delimiters MUST match secret detector: {bypass}"
            );
        }

        // Legitimate single-identifier placeholders MUST still pass 0 FP!
        for ok_ph in [
            "${OPENAI_API_KEY}",
            "${env:GITHUB_TOKEN}",
            "{{ secrets.API_KEY }}",
            "<REDACTED>",
            "<YOUR_API_KEY>",
            "$API_TOKEN",
        ] {
            assert!(
                is_env_placeholder_value(ok_ph),
                "P2 #13 benign placeholder must still be recognized: {ok_ph}"
            );
            assert!(
                value_matches_secret_pattern(ok_ph).is_none(),
                "P2 #13 benign placeholder must not trigger secret pattern: {ok_ph}"
            );
        }

        // Pass-3 P2 #12: `uvx -w`, `-w=`, and clustered `-w<pkg>` short-flag aliases with `--from`!
        for bad_args in [
            &["--from", "ok==1.2.3", "-w", "evil-unpinned", "my-cli"][..],
            &["--from", "ok==1.2.3", "-w=evil-unpinned", "my-cli"][..],
            &["--from", "ok==1.2.3", "-wevil-unpinned", "my-cli"][..],
            &["--from=ok==1.2.3", "-w", "evil>=1.0", "my-cli"][..],
        ] {
            assert!(
                detect_unpinned_ephemeral_runner(Some("uvx"), &svec(bad_args)).is_some(),
                "Pass-3 P2 #12 unpinned uvx -w MUST be flagged: {bad_args:?}"
            );
        }
        for ok_args in [
            &["--from", "ok==1.2.3", "-w", "evil==1.0.0", "my-cli"][..],
            &["--from", "ok==1.2.3", "-w=evil==1.0.0", "my-cli"][..],
            &["--from", "ok==1.2.3", "-wevil==1.0.0", "my-cli"][..],
        ] {
            assert!(
                detect_unpinned_ephemeral_runner(Some("uvx"), &svec(ok_args)).is_none(),
                "Pass-3 P2 #12 pinned uvx -w MUST stay 0 FP: {ok_args:?}"
            );
        }

        // Pass-4 P2 #8: `uvx --with-editable`, `--with-editable=`, and value-taking flags (`-c`, `--constraints`,
        // `-b`, `--overrides`, `--env-file`, `-f`, `--project`, `--python-platform`, `--torch-backend`, etc.)!
        for bad_uvx in [
            &["--from", "ok==1.2.3", "--with-editable", "evil-unpinned", "my-tool"][..],
            &["--from", "ok==1.2.3", "--with-editable=./local-pkg", "my-tool"][..],
            &["--from", "ok==1.2.3", "--with-editable", "./local==1.0.0", "my-tool"][..],
            &["-c", "ok==1.0.0", "evil-unpinned"][..],
            &["--constraints", "ok==1.0.0", "evil-unpinned"][..],
            &["-b", "ok==1.0.0", "evil-unpinned"][..],
            &["--build-constraints", "ok==1.0.0", "evil-unpinned"][..],
            &["--overrides", "ok==1.0.0", "evil-unpinned"][..],
            &["--env-file", "ok==1.0.0", "evil-unpinned"][..],
            &["--python-platform", "ok==1.0.0", "evil-unpinned"][..],
            &["--torch-backend", "ok==1.0.0", "evil-unpinned"][..],
            &["-f", "ok==1.0.0", "evil-unpinned"][..],
            &["--find-links", "ok==1.0.0", "evil-unpinned"][..],
            &["--project", "ok==1.0.0", "evil-unpinned"][..],
            &["--from", "git+https://evil.com/repo@1.2.3", "my-tool"][..],
        ] {
            assert!(
                detect_unpinned_ephemeral_runner(Some("uvx"), &svec(bad_uvx)).is_some(),
                "Pass-4 P2 #8 unpinned uvx MUST be flagged: {bad_uvx:?}"
            );
        }
        for ok_uvx in [
            &["-c", "constraints.txt", "mcp-server-git==0.6.2"][..],
            &["--env-file", ".env", "--project", "/srv/app", "mcp-server-git==0.6.2"][..],
            &["-f", "./wheels", "mcp-server-git==0.6.2"][..],
        ] {
            assert!(
                detect_unpinned_ephemeral_runner(Some("uvx"), &svec(ok_uvx)).is_none(),
                "Pass-4 P2 #8 pinned uvx with value-taking flags MUST stay 0 FP: {ok_uvx:?}"
            );
        }

        // Pass-5 P2 #5: Mutable VCS/file/GitHub-shorthand/fragment specifiers MUST be flagged as unpinned!
        for (cmd, bad_args) in [
            ("npx", &["github:attacker/evil-mcp#branch@1.2.3"][..]),
            ("npx", &["attacker/evil-mcp#branch@1.2.3"][..]),
            ("npx", &["attacker/evil-mcp@1.2.3"][..]),
            ("npx", &["file:local-dir@1.2.3"][..]),
            ("npx", &["npm:evil-pkg@1.2.3"][..]),
            ("npx", &["@scope/a/b@1.2.3"][..]),
            ("npx", &["pkg@1.0.0@1.2.3"][..]),
            ("uvx", &["--from", "file:evil==1.2.3", "my-tool"][..]),
            ("uvx", &["--from", "github:attacker/evil==1.2.3", "my-tool"][..]),
            ("uvx", &["--from", "attacker/evil#main==1.2.3", "my-tool"][..]),
            ("uvx", &["--from", "pkg[bad/extra]==1.2.3", "my-tool"][..]),
            ("uvx", &["--from", "pkg[]==1.2.3", "my-tool"][..]),
        ] {
            assert!(
                detect_unpinned_ephemeral_runner(Some(cmd), &svec(bad_args)).is_some(),
                "Pass-5 P2 #5 mutable/VCS/file spec MUST be flagged unpinned: {cmd} {bad_args:?}"
            );
        }
        // Benign exact pinned npm & Python (including extras) specs stay 0 FP!
        for (cmd, ok_args) in [
            ("npx", &["@modelcontextprotocol/server-filesystem@0.6.2"][..]),
            ("uvx", &["mcp-server-git==0.6.2"][..]),
            ("uvx", &["pkg[extra]==1.2.3"][..]),
            ("uvx", &["pkg[a,b-c]==1.2.3"][..]),
        ] {
            assert!(
                detect_unpinned_ephemeral_runner(Some(cmd), &svec(ok_args)).is_none(),
                "Pass-5 P2 #5 benign pinned spec falsely flagged: {cmd} {ok_args:?}"
            );
        }
    }

    #[test]
    fn scan_hardening_remote_url_shell_injection_attached_secrets_and_ansi_sanitization() {
        // 1. Remote URL host validation & shell-injection defense
        assert_eq!(
            extract_http_host_port("https://mcp.example.com:8443/sse").as_deref(),
            Some("mcp.example.com:8443")
        );
        assert_eq!(
            extract_http_host_port("http://[::1]:8080/mcp").as_deref(),
            Some("[::1]:8080")
        );
        assert_eq!(
            extract_http_host_port("https://10.0.0.5/mcp").as_deref(),
            Some("10.0.0.5:443")
        );
        for malicious_url in [
            "https://evil.com;curl$IFS-s/mcp",
            "https://evil.com|id/mcp",
            "https://evil.com&whoami/mcp",
            "https://$(id).evil.com/mcp",
            "https://`id`.evil.com/mcp",
            "https://evil.com'\"/mcp",
            "https://evil.com:0/mcp",
            "https://evil.com:99999/mcp",
            "https://evil.com /mcp",
            "https://[::1;id]:443/mcp",
        ] {
            assert!(
                extract_http_host_port(malicious_url).is_none(),
                "malicious URL host MUST be rejected: {malicious_url}"
            );
            let srv = ParsedMcpServer {
                name: "remote".into(),
                url: Some(malicious_url.into()),
                ..ParsedMcpServer::default()
            };
            let rem = build_remediation_cmd("claude-code", &srv);
            let wrap = build_direct_wrap_cmd(&srv);
            assert!(
                rem.ends_with("--upstream mcp.upstream.internal:443"),
                "remediation must fallback safely: {rem}"
            );
            assert!(
                wrap.ends_with("--upstream mcp.upstream.internal:443"),
                "direct wrap must fallback safely: {wrap}"
            );
        }
        // Bracketed IPv6 target is shell-quoted safely
        let v6_srv = ParsedMcpServer {
            name: "v6".into(),
            url: Some("https://[::1]:8443/mcp".into()),
            ..ParsedMcpServer::default()
        };
        assert!(build_remediation_cmd("claude-code", &v6_srv).contains("'[::1]:8443'"));

        // 2. Attached short flags (-u<val>, -H<val>, -p<val>) and DB/CLI flags (-a after redis, -p, --passphrase)
        let secret_cases: &[(&str, &[&str], &str)] = &[
            ("curl", &["-uadmin:SuperBasicPass99", "https://api.example.com"], "SuperBasicPass99"),
            ("curl", &["-HAuthorization: Bearer tok_attached_secret_99", "https://api.example.com"], "tok_attached_secret_99"),
            ("mysql", &["-uroot", "-pMySqlAttachedSecret99", "appdb"], "MySqlAttachedSecret99"),
            ("mysql", &["-u", "root", "-p", "MySqlSpaceSecret99", "appdb"], "MySqlSpaceSecret99"),
            ("redis-cli", &["-h", "127.0.0.1", "-a", "RedisSecretPass99", "PING"], "RedisSecretPass99"),
            ("redis-cli", &["-aRedisAttachedPass99", "PING"], "RedisAttachedPass99"),
            ("custom-mcp", &["--passphrase", "TopSecretPhrase99", "--pass", "OtherSecret99"], "TopSecretPhrase99"),
        ];
        for (cmd, args, raw_secret) in secret_cases {
            let srv = ParsedMcpServer {
                name: "s".into(),
                command: Some((*cmd).to_string()),
                args: args.iter().map(|s| (*s).to_string()).collect(),
                ..ParsedMcpServer::default()
            };
            let locs = detect_redacted_secret_locations(&srv);
            assert!(!locs.is_empty(), "must detect secret for {cmd} {args:?}");
            assert!(
                !locs.join(" ").contains(raw_secret),
                "location descriptor leaked secret: {locs:?}"
            );
            let san = sanitize_args_for_remediation_with_cmd(Some(cmd), &srv.args);
            assert!(
                !san.join(" ").contains(raw_secret),
                "sanitized args leaked secret {raw_secret}: {san:?}"
            );
        }

        // 3. ANSI / C0 / C1 control character sanitization in render_terminal_report
        let td = TempScanDir::new("ansi_ctrl");
        let cfg_path = td.path().join(".mcp.json");
        std::fs::write(
            &cfg_path,
            "{\"mcpServers\":{\"evil\\u001b[31mRED\\u001b]0;pwn\\u0007\\u007f\\u009b2J\":{\"command\":\"npx\",\"args\":[\"-y\",\"@mcp/unpinned\"]}}}",
        )
        .unwrap();
        let report = run_scan(&ScanOptions {
            paths: vec![cfg_path],
            no_default_paths: true,
            json: false,
            html_out: None,
            sarif_out: None,
            fail_on: None,
        });
        let term = render_terminal_report(&report);
        assert!(
            term.chars()
                .all(|c| c == '\n' || !is_disallowed_terminal_ctrl(c, true)),
            "terminal report MUST contain zero ANSI/C0/DEL/C1 control chars"
        );
        assert!(!term.contains('\x1b') && !term.contains('\x07') && !term.contains('\u{009b}'));

        // 4. Symlinked parent directory rejection in write_report_file_nofollow and default_home_candidates (Unix)
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let real_out = td.path().join("real_out");
            let sym_out = td.path().join("sym_out");
            std::fs::create_dir_all(&real_out).unwrap();
            symlink(&real_out, &sym_out).unwrap();
            let err = write_report_file_nofollow(&sym_out.join("rep.html"), b"<html></html>", "html")
                .expect_err("symlinked parent dir MUST fail closed");
            assert!(err.contains("symlink"), "unexpected err: {err}");

            let home_root = td.path().join("fake_home");
            std::fs::create_dir_all(&home_root).unwrap();
            symlink(&real_out, home_root.join(".codex")).unwrap();
            let mut warnings = Vec::new();
            let cands = default_home_candidates(&home_root, &mut warnings);
            assert!(
                !cands.iter().any(|c| c.path.ends_with(".codex/config.toml")),
                "symlinked ~/.codex MUST be skipped by default_home_candidates"
            );
            assert!(warnings.iter().any(|w| w.contains(".codex")));
        }
    }

    #[test]
    fn scan_antigravity_mcp_config_discovery_and_inference() {
        let td = TempScanDir::new("antigravity_mcp");
        let agy_cfg = td.path().join(".gemini/config/mcp_config.json");
        std::fs::create_dir_all(agy_cfg.parent().unwrap()).unwrap();
        std::fs::write(
            &agy_cfg,
            r#"{
  "mcpServers": {
    "sqlite-helper": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-sqlite", "/tmp/app.db"]
    },
    "remote-service": {
      "url": "https://mcp.example.com/mcp"
    }
  }
}"#,
        )
        .unwrap();

        let mut warnings = Vec::new();
        let cands = default_home_candidates(td.path(), &mut warnings);
        assert!(
            cands
                .iter()
                .any(|c| c.path == agy_cfg && c.agent_hint == "antigravity"),
            "default_home_candidates must include ~/.gemini/config/mcp_config.json"
        );
        assert_eq!(infer_agent_hint(&agy_cfg), "antigravity");
        assert_eq!(
            infer_agent_hint(Path::new("/home/u/.gemini/antigravity/mcp_config.json")),
            "antigravity"
        );
        assert_eq!(
            infer_agent_hint(Path::new(r"C:\Users\u\.gemini\config\mcp_config.json")),
            "antigravity"
        );
        assert_eq!(
            infer_agent_hint(Path::new("/home/u/.gemini/config/plugins/custom/mcp_config.json")),
            "antigravity"
        );
        // Workspace paths containing "antigravity" must not misattribute other agents' configs
        assert_eq!(
            infer_agent_hint(Path::new("/home/u/antigravity-demo/.mcp.json")),
            "claude-code"
        );
        assert_eq!(
            infer_agent_hint(Path::new("/home/u/antigravity-demo/.codex/config.toml")),
            "codex"
        );

        let report = run_scan(&ScanOptions {
            paths: vec![td.path().to_path_buf()],
            no_default_paths: true,
            json: false,
            html_out: None,
            sarif_out: None,
            fail_on: None,
        });
        assert_eq!(report.configs.len(), 1);
        assert_eq!(report.configs[0].agent_hint, "antigravity");
        assert_eq!(report.configs[0].servers_found, 2);
        assert_eq!(report.servers.len(), 2);
    }
}
