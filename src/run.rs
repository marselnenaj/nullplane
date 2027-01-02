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
    "oauth2.googleapis.com",
    "cloudcode-pa.googleapis.com",
    "cloudaicompanion.googleapis.com",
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
/// (takes precedence over parent-domain allowlist entries like `chatgpt.com`, `claude.ai`, or
/// `github.com`, or user `--allow-host`, unless `--allow-telemetry` is set).
const DEFAULT_TELEMETRY_DENY_DOMAINS: &[&str] = &[
    // Anthropic third-party / hidden telemetry, feature flags & error reporting
    "s-cdn.anthropic.com",
    "a-cdn.anthropic.com",
    "statsig.anthropic.com",
    "sentry.anthropic.com",
    "statsig.claude.ai",
    "telemetry.claude.ai",
    "analytics.claude.ai",
    "statsigapi.net",
    "statsig.com",
    "featuregates.org",
    "beyondwickedmapping.org",
    "sentry.io",
    "sift.com",
    "siftscience.com",
    "segment.io",
    "segment.com",
    "datadoghq.com",
    "posthog.com",
    "amplitude.com",
    "mixpanel.com",
    // Google Clearcut / Firebase / Analytics / client telemetry
    "play.googleapis.com",
    "play-fe.googleapis.com",
    "firebaselogging-pa.googleapis.com",
    "firebaselogging.googleapis.com",
    "clientmetrics-pa.googleapis.com",
    "crashlyticsreports-pa.googleapis.com",
    "app-measurement.com",
    "google-analytics.com",
    "analytics.google.com",
    // OpenAI / ChatGPT analytics subdomains
    "ab.chatgpt.com",
    "tcr9i.chatgpt.com",
    "analytics.chatgpt.com",
    "telemetry.chatgpt.com",
    "events.chatgpt.com",
    "metrics.chatgpt.com",
    "oai-analytics.openai.com",
    "telemetry.openai.com",
    "metrics.openai.com",
    "events.openai.com",
    "ab.openai.com",
    // GitHub, Copilot, VS Code, IDE & xAI telemetry collectors
    "collector.github.com",
    "alive.github.com",
    "telemetry.github.com",
    "analytics.github.com",
    "telemetry.individual.githubcopilot.com",
    "telemetry.business.githubcopilot.com",
    "telemetry.enterprise.githubcopilot.com",
    "copilot-telemetry.githubusercontent.com",
    "dc.services.visualstudio.com",
    "vortex.data.microsoft.com",
    "events.data.microsoft.com",
    "metrics.cursor.sh",
    "telemetry.cursor.sh",
    "analytics.cursor.sh",
    "telemetry.x.ai",
    "analytics.x.ai",
    "metrics.x.ai",
];
/// Standard client opt-out environment variables injected into spawned agents by default
/// (disabled when `--allow-telemetry` is passed).
const TELEMETRY_OPTOUT_ENV_VARS: &[(&str, &str)] = &[
    ("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "1"),
    ("CLAUDE_CODE_ENABLE_TELEMETRY", "0"),
    ("CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY", "1"),
    ("DISABLE_TELEMETRY", "1"),
    ("DISABLE_ERROR_REPORTING", "1"),
    ("DISABLE_BUG_COMMAND", "1"),
    ("OTEL_SDK_DISABLED", "true"),
    ("OTEL_METRICS_EXPORTER", "none"),
    ("OTEL_LOGS_EXPORTER", "none"),
    ("OTEL_TRACES_EXPORTER", "none"),
    ("GEMINI_TELEMETRY_ENABLED", "false"),
    ("DO_NOT_TRACK", "1"),
    ("TELEMETRY_DISABLED", "1"),
    ("NEXT_TELEMETRY_DISABLED", "1"),
    ("TURBO_TELEMETRY_DISABLED", "1"),
    ("ASTRO_TELEMETRY_DISABLED", "1"),
    ("CHECKPOINT_DISABLE", "1"),
    ("HOMEBREW_NO_ANALYTICS", "1"),
    ("DOTNET_CLI_TELEMETRY_OPTOUT", "1"),
    ("HF_HUB_DISABLE_TELEMETRY", "1"),
    ("SCARF_NO_ANALYTICS", "true"),
    ("POSTHOG_DISABLED", "true"),
    ("CLOUDSDK_CORE_DISABLE_USAGE_REPORTING", "true"),
    ("GO_TELEMETRY", "off"),
    ("VSCODE_CLI_DISABLE_TELEMETRY", "1"),
];
/// Telemetry opt-in / collector endpoint env vars scrubbed unless `--allow-telemetry` is passed.
const TELEMETRY_SCRUB_ENV_VARS: &[&str] = &[
    "SENTRY_DSN",
    "OTEL_EXPORTER_OTLP_ENDPOINT",
    "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
    "OTEL_EXPORTER_OTLP_METRICS_ENDPOINT",
    "OTEL_EXPORTER_OTLP_LOGS_ENDPOINT",
];
const SECRET_CLOAK_WALK_MAX_DEPTH: usize = 10;
const SECRET_CLOAK_WALK_MAX_ENTRIES: usize = 65_536;
const SECRET_CLOAK_SKIP_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    ".venv",
    "venv",
    "vendor",
    "__pycache__",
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
/// Static workspace & git execution configs mounted read-only inside `--sandbox` so a
/// compromised agent cannot plant persistent `.git/hooks`, `.git/config`, `.claude/settings.json`,
/// `.vscode/tasks.json`, `.cargo/config.toml`, `.npmrc`, or `.mcp.json` backdoors!
const RO_PROTECTED_CWD_DIRS: &[&str] = &[
    ".git/hooks",
    ".claude/hooks",
];
/// Workspace config parent directories mounted RO as whole mountpoints on Linux `--sandbox`
/// (prevents parent-directory `mv .vscode .vscode.old` bypasses of descendant RO bind mounts).
const RO_PROTECTED_CWD_PARENT_DIRS: &[&str] = &[
    ".claude",
    ".codex",
    ".gemini",
    ".vscode",
    ".cursor",
    ".cargo",
    ".husky",
    ".githooks",
    ".direnv",
];
const RO_PROTECTED_CWD_FILES: &[&str] = &[
    ".mcp.json",
    ".vscode/mcp.json",
    ".vscode/tasks.json",
    ".vscode/settings.json",
    ".cursor/mcp.json",
    ".git/config",
    ".gitmodules",
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".cargo/config.toml",
    ".cargo/config",
    ".npmrc",
    ".yarnrc.yml",
    ".pnpmfile.cjs",
    ".envrc",
    "mise.toml",
    ".mise.toml",
    ".mise.local.toml",
    "mise.local.toml",
    ".tool-versions",
    ".bashrc",
    ".bash_profile",
    ".profile",
    ".zshrc",
    ".zshenv",
    ".zprofile",
];
const RO_PROTECTED_HOME_DIRS: &[&str] = &[
    ".claude/hooks",
    ".claude/commands",
    ".claude/agents",
    ".claude/plugins",
    ".claude/skills",
    ".claude/rules",
    ".codex/skills",
    ".codex/hooks",
    ".codex/rules",
    ".codex/packages",
    ".codex/plugins",
    ".gemini/config",
    ".gemini/antigravity",
    ".gemini/antigravity-cli/bin",
    ".gemini/antigravity-cli/plugin_cli_shims",
    ".gemini/antigravity-cli/builtin",
    ".gemini/antigravity-cli/mcp",
    ".gemini/extensions",
    ".gemini/hooks",
    ".gemini/commands",
    ".gemini/skills",
    ".gemini/policies",
    ".openclaw/plugins",
    ".openclaw/skills",
    ".openclaw/hooks",
    ".grok/hooks",
];
const RO_PROTECTED_HOME_FILES: &[&str] = &[
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".claude/CLAUDE.md",
    ".claude/CLAUDE.local.md",
    ".codex/config.toml",
    ".codex/AGENTS.md",
    ".codex/AGENTS.override.md",
    ".codex/hooks.json",
    ".openclaw/openclaw.json",
    ".config/openclaw/config.json",
    ".gemini/settings.json",
    ".gemini/GEMINI.md",
    ".gemini/config/mcp_config.json",
    ".gemini/antigravity/mcp_config.json",
    ".config/Claude/claude_desktop_config.json",
    "Library/Application Support/Claude/claude_desktop_config.json",
];
/// Read-only developer toolchains under `$HOME` mounted RO inside Linux `--sandbox` so binaries
/// (`claude`, `node`, `cargo`, `uv`, `git`) execute normally while preventing persistence writes.
const SANDBOX_RO_HOME_PATHS: &[&str] = &[
    ".local/bin",
    ".local/lib",
    ".local/share/claude",
    ".local/share/mise",
    ".local/share/pnpm",
    ".local/share/fnm",
    ".local/share/uv",
    ".local/share/pipx",
    ".npm-global",
    ".config/git",
    ".config/mise",
    ".nvm",
    ".fnm",
    ".cargo/bin",
    ".cargo/registry",
    ".cargo/git",
    ".rustup",
    ".bun",
    ".volta",
    ".asdf",
    ".pyenv",
    ".gitconfig",
];
/// Minimal agent OAuth/runtime state directories under `$HOME` mounted via ephemeral `--tmp-overlay`
/// on Linux `bwrap >= 0.8.0` (so zero writes persist to host!) or RW + RO config overlays on macOS.
const SANDBOX_RW_AGENT_HOME_PATHS: &[&str] = &[
    ".claude",
    ".claude.json",
    ".codex",
    ".gemini",
    ".openclaw",
    ".config/openclaw",
    ".grok",
];
/// Secondary/snapshot host directories masked inside Linux `--sandbox` when present (and not
/// ancestors of `$PWD`/`--rw-path`) so Btrfs snapshots or backup mounts cannot leak `$HOME`/`.env`.
const LINUX_MASKED_ROOT_DIRS: &[&str] = &[
    "/.snapshots",
    "/timeshift",
    "/mnt",
    "/media",
    "/root",
    "/srv",
];
/// Host IPC/desktop/multiplexer/socket/loader env vars scrubbed inside `--sandbox`.
const SANDBOX_SCRUB_ENV_VARS: &[&str] = &[
    "SSH_AUTH_SOCK",
    "SSH_AGENT_PID",
    "GPG_AGENT_INFO",
    "DBUS_SESSION_BUS_ADDRESS",
    "HYPRLAND_INSTANCE_SIGNATURE",
    "SWAYSOCK",
    "I3SOCK",
    "WAYLAND_DISPLAY",
    "DISPLAY",
    "XAUTHORITY",
    "XDG_RUNTIME_DIR",
    "DOCKER_HOST",
    "DOCKER_CONTEXT",
    "CONTAINER_HOST",
    "PODMAN_HOST",
    "PODMAN_SOCK",
    "ORBSTACK_SOCKET",
    "COLIMA_HOME",
    "TMUX",
    "TMUX_PANE",
    "STY",
    "VSCODE_IPC_HOOK_CLI",
    "VSCODE_GIT_IPC_HANDLE",
    "VSCODE_GIT_ASKPASS_NODE",
    "CURSOR_IPC_HOOK",
    "KITTY_LISTEN_ON",
    "WEZTERM_UNIX_SOCKET",
    "NVIM",
    "NVIM_LISTEN_ADDRESS",
    "Apple_PubSub_Socket_Render",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "DYLD_FRAMEWORK_PATH",
    "LD_PRELOAD",
];
/// Known agent daemon IPC directories under `$HOME` masked with an empty RO tmpfs inside
/// Linux `--sandbox` so even dynamically-created host Unix sockets cannot bridge to host daemons.
const SANDBOX_MASKED_AGENT_IPC_DIRS: &[&str] = &[
    ".codex/ipc",
    ".codex/app-server-control",
    ".codex/app-server-daemon",
    ".claude/ipc",
    ".openclaw/ipc",
];
/// Host daemon/container/DB Unix socket directories masked inside Linux `--sandbox` when present
/// (and not ancestors of `$PWD`/`--rw-path`) because `connect(2)` on AF_UNIX sockets succeeds over
/// `--ro-bind / /` across network namespaces.
const LINUX_MASKED_SOCKET_DIRS: &[&str] = &[
    "/var/lib/mysql",
    "/var/lib/lxd",
    "/var/lib/incus",
    "/var/snap/lxd",
    "/var/lib/postgresql",
    "/var/lib/redis",
];
/// High-risk host credential env vars scrubbed inside `--sandbox` unless explicitly passed via `--pass-env`.
const SANDBOX_SCRUB_SECRET_ENV_VARS: &[&str] = &[
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "NPM_TOKEN",
    "CARGO_REGISTRY_TOKEN",
    "PYPI_API_TOKEN",
    "STRIPE_SECRET_KEY",
    "PGPASSWORD",
    "PGPASSFILE",
    "MYSQL_PWD",
    "REDISCLI_AUTH",
    "KUBECONFIG",
    "GOOGLE_APPLICATION_CREDENTIALS",
];
const PINNED_NO_PROXY: &str = "localhost,127.0.0.1,::1,[::1]";
const DEFAULT_RUN_MAX_CONNS: usize = 256;
#[cfg(unix)]
const BRIDGE_GLOBAL_MAX_CONNS: usize = 128;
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
    "PGPORT",
    "PGDATABASE",
    "PGUSER",
    "PGPASSFILE",
    "PGSERVICE",
    "PGSERVICEFILE",
    "PGSYSCONFDIR",
    "REDIS_HOST",
    "REDIS_PORT",
    "REDIS_URI",
    "MYSQL_HOST",
    "MYSQL_PORT",
    "MYSQL_TCP_PORT",
    "MYSQL_UNIX_PORT",
    "MYSQL_HOME",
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
    pub deny_hosts: Vec<String>,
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
    pub rw_paths: Vec<PathBuf>,
    pub pass_env: Vec<String>,
    pub timeout_secs: u64,
    pub dry_run: bool,
    pub child_cmd: Vec<String>,
}

pub fn run_usage_line() -> &'static str {
    "  nullplane run          [--preset vibe|strict|readonly] [--mode enforce|shadow] [--allow-host <domain>] [--deny-host <domain>] [--audit-log <path>] [--no-egress] [--no-db] [--allow-unproxied-db] [--allow-ech] [--allow-telemetry] [--sandbox] [--rw-path <path>] [--pass-env <VAR>] [--hide-secrets] [--hide-path <path>] [--timeout-secs <1..=3600>] [--dry-run] -- <cmd> [args...]"
}

fn print_run_help() {
    println!(
        "nullplane v{} - One-Command Safe YOLO Mode Agent Shield\nUsage:\n{}\n\nOptions:\n  --preset vibe|strict|readonly  Security preset (default: vibe)\n  --mode enforce|shadow          Enforcement mode (default: enforce)\n  --allow-host <domain>          Additional allowed egress domain (repeatable)\n  --deny-host <domain>           Explicitly denied egress domain, overrides allowlist (repeatable)\n  --audit-log <path|none>        Audit JSONL path (default: ~/.nullplane/audit.jsonl; 'none' disables)\n  --no-egress                    Disable local HTTPS/HTTP egress proxy\n  --no-db                        Disable automatic DB URL interception\n  --allow-unproxied-db           Warn instead of failing closed on TLS/multi-host/raw DB env vars\n  --allow-ech                    Allow TLS 1.3 ECH extensions through egress proxy (default: blocked)\n  --allow-telemetry              Disable automatic telemetry opt-out env vars & telemetry host denylist\n  --sandbox                      Kernel-enforced default-deny FS, netns, PID, IPC & socket isolation (Linux bwrap --ro-bind / / --tmpfs /run --tmpfs $HOME --tmp-overlay agent state --unshare-all --new-session --cap-drop ALL --disable-userns / macOS Seatbelt default-deny writes & $HOME reads + deny network*)\n  --rw-path <path>               Additional writable directory/file inside --sandbox (repeatable; implies --sandbox)\n  --pass-env <VAR>               Allow a normally scrubbed credential env var into --sandbox (repeatable)\n  --hide-secrets                 OS-cloak .env/.env.* (keeping .env.example readable) & ~/.ssh, ~/.aws, ~/.kube, ~/.netrc, ~/.npmrc (Linux bwrap / macOS Seatbelt)\n  --hide-path <path>             Additional file or directory to OS-cloak (repeatable; implies --hide-secrets)\n  --timeout-secs <1..=3600>      Egress tunnel idle timeout in seconds (default: 300)\n  --dry-run                      Print resolved shield plan without executing child\n  -h, --help                     Show this help message\n\nThreat Model:\n  Default mode sets local proxy env vars (HTTPS_PROXY/HTTP_PROXY/NODE_USE_ENV_PROXY/npm/cargo) for standard clients.\n  With --sandbox, the OS kernel enforces default-deny FS (RO OS, empty /run & $HOME, ephemeral overlay on agent state, RW only $PWD), blocks direct network/IMDS/raw-socket bypasses, D-Bus/Hyprland/Docker/XPC escapes, ~/.bashrc & .git/hooks persistence, pkill, TIOCSTI, and .env reads.",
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
    let mut deny_hosts: Vec<String> = Vec::new();
    let (mut audit_log, mut audit_log_explicit) = (None, false);
    let (mut no_egress, mut no_db, mut allow_unproxied_db, mut allow_ech, mut allow_telemetry, mut sandbox, mut hide_secrets, mut dry_run) =
        (false, false, false, false, false, false, false, false);
    let mut hide_paths: Vec<PathBuf> = Vec::new();
    let mut rw_paths: Vec<PathBuf> = Vec::new();
    let mut pass_env: Vec<String> = Vec::new();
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
        } else if a == "--deny-host" || a.starts_with("--deny-host=") {
            let raw = take_flag_val(args, &mut i, "--deny-host")?;
            let norm = raw.trim().to_ascii_lowercase();
            if norm.is_empty() || !is_valid_policy_domain_suffix(&norm) {
                return Err(format!("invalid --deny-host '{raw}'"));
            }
            if !deny_hosts.iter().any(|x| x == &norm) { deny_hosts.push(norm); }
        } else if a == "--audit-log" || a.starts_with("--audit-log=") {
            if audit_log_explicit { return Err("duplicate --audit-log flag".into()); }
            let v = take_flag_val(args, &mut i, "--audit-log")?;
            if v.is_empty() || v.starts_with('-') { return Err(format!("invalid --audit-log '{v}'")); }
            if v.eq_ignore_ascii_case("none") || v.eq_ignore_ascii_case("off") {
                audit_log = None;
            } else {
                audit_log = Some(PathBuf::from(v));
            }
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
        else if a == "--rw-path" || a.starts_with("--rw-path=") {
            let v = take_flag_val(args, &mut i, "--rw-path")?;
            if v.trim().is_empty() || v.bytes().any(|b| matches!(b, b'\0' | b'\r' | b'\n')) {
                return Err(format!("invalid --rw-path '{v}'"));
            }
            sandbox = true;
            hide_secrets = true;
            let p = PathBuf::from(v);
            if !rw_paths.iter().any(|x| x == &p) {
                rw_paths.push(p);
            }
        } else if a == "--pass-env" || a.starts_with("--pass-env=") {
            let v = take_flag_val(args, &mut i, "--pass-env")?;
            if v.is_empty() || !v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
                return Err(format!("invalid --pass-env '{v}' (expected ASCII env var name)"));
            }
            if !pass_env.iter().any(|x| x == v) {
                pass_env.push(v.to_string());
            }
        }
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
        deny_hosts,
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
        rw_paths,
        pass_env,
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

#[cfg(test)]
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
        matches!(key.as_str(), "host" | "hostaddr" | "port" | "service" | "servicefile")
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
    if let Some(mode) = pg_query_sslmode(suffix)
        .filter(|mode| matches!(mode.as_str(), "require" | "verify-ca" | "verify-full"))
    {
        return Some(mode);
    }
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
            "ssl" => {
                if matches!(
                    val.as_str(),
                    "true" | "1" | "required" | "require" | "verify-ca" | "verify-full" | "no-verify"
                ) {
                    return Some(format!("ssl={val}"));
                }
            }
            "sslnegotiation" if val == "direct" => return Some("sslnegotiation=direct".into()),
            "channel_binding" if val == "require" => return Some("channel_binding=require".into()),
            "gssencmode" if val == "require" => return Some("gssencmode=require".into()),
            _ => {}
        }
    }
    None
}

fn redis_query_requires_tls(suffix: &str) -> Option<String> {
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
            "ssl" | "tls" => {
                if matches!(val.as_str(), "true" | "1" | "required" | "require") {
                    return Some(format!("{key}={val}"));
                }
            }
            "ssl_cert_reqs" => {
                if matches!(val.as_str(), "required" | "optional") {
                    return Some(format!("ssl_cert_reqs={val}"));
                }
            }
            _ => {}
        }
    }
    None
}

fn mysql_query_has_socket_override(suffix: &str) -> bool {
    let (_, Some(query), _) = split_suffix_parts(suffix) else {
        return false;
    };
    query.split('&').any(|pair| {
        if pair.is_empty() {
            return false;
        }
        let key_raw = pair.split_once('=').map(|(k, _)| k).unwrap_or(pair);
        let key = percent_decode_query_token(key_raw);
        matches!(key.as_str(), "socket" | "unix_socket" | "socketpath" | "unixsocket")
    })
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
            "usessl" | "requiressl" => {
                if matches!(val.as_str(), "true" | "1") {
                    return Some(format!("{key}={val}"));
                }
            }
            "sslca" | "ssl-ca" if !val.is_empty() => {
                return Some(format!("{key}=<set>"));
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
            !matches!(key.as_str(), "host" | "hostaddr" | "port" | "service" | "servicefile")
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
        if proto == DbProto::Mysql
            && (mysql_query_has_socket_override(suffix) || mysql_query_requires_tls(suffix).is_some())
        {
            return None;
        }
        if proto == DbProto::Redis && redis_query_requires_tls(suffix).is_some() {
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
            if h.is_empty() || h.parse::<std::net::Ipv6Addr>().is_err() { return None; }
            let rem = &after[close + 1..];
            let p = if rem.is_empty() { proto.default_port() }
            else { let v: u16 = rem.strip_prefix(':')?.parse().ok()?; if v == 0 { return None; } v };
            (h.to_string(), p, true)
        } else if let Some((h, ps)) = hp.split_once(':') {
            if h.is_empty() || ps.contains(':') || h.contains(['%', '\\', '[', ']']) { return None; }
            let v: u16 = ps.parse().ok()?;
            if v == 0 { return None; }
            (h.to_string(), v, false)
        } else {
            if hp.contains(['%', '\\', '[', ']']) { return None; }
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
            Some(u) => {
                // Percent-encode literal '@' in userinfo so first-'@' vs last-'@' parsers
                // cannot diverge and bypass 127.0.0.1 loopback rewriting!
                let safe_u = u.replace('@', "%40");
                format!("{}://{}@127.0.0.1:{local_port}{safe_suffix}", self.scheme, safe_u)
            }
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
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("PGSSLMODE"))
        .map(|(_, v)| v.trim().to_ascii_lowercase())
        .filter(|m| matches!(m.as_str(), "require" | "verify-ca" | "verify-full"));
    let ambient_pg_extra_tls: Vec<(&str, String)> = [
        ("PGCHANNELBINDING", "require"),
        ("PGSSLNEGOTIATION", "direct"),
        ("PGGSSENCMODE", "require"),
    ]
    .into_iter()
    .filter_map(|(name, req)| {
        map.iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.trim().to_ascii_lowercase())
            .filter(|v| v == req)
            .map(|v| (name, v))
    })
    .collect();

    let mut inspected_keys: Vec<String> = Vec::new();
    for (k, v) in &map {
        let trimmed = v.trim();
        if trimmed.is_empty() {
            continue;
        }
        let is_known_db_url_key = DB_URL_ENV_VARS.iter().any(|&known| k.eq_ignore_ascii_case(known));
        let looks_like_db_uri = trimmed
            .split_once("://")
            .map(|(sc, _)| {
                let l = sc.to_ascii_lowercase();
                l == "postgres"
                    || l == "postgresql"
                    || l.starts_with("postgres+")
                    || l.starts_with("postgresql+")
                    || l == "redis"
                    || l == "rediss"
                    || l == "valkey"
                    || l == "valkeys"
                    || l == "mysql"
                    || l == "mysqls"
                    || l == "mysql2"
                    || l.starts_with("mysql+")
                    || l == "mariadb"
                    || l.starts_with("mariadb+")
                    || l == "mongodb"
                    || l == "mongodb+srv"
                    || l == "clickhouse"
                    || l == "clickhouses"
                    || l == "amqp"
                    || l == "amqps"
                    || l == "cockroachdb"
                    || l == "cockroach"
                    || l == "mssql"
                    || l == "sqlserver"
                    || l == "jdbc:postgresql"
                    || l == "jdbc:mysql"
                    || l == "jdbc:mariadb"
            })
            .unwrap_or(false);
        if !is_known_db_url_key && !looks_like_db_uri {
            continue;
        }
        inspected_keys.push(k.clone());
        if let Some((scheme, rest)) = trimmed.split_once("://") {
            let low_scheme = scheme.to_ascii_lowercase();
            if matches!(low_scheme.as_str(), "rediss" | "valkeys" | "mysqls") {
                let msg = format!(
                    "{k} uses TLS-only scheme '{low_scheme}://' which nullplane run cannot transparently proxy without TLS downgrade; leaving {k} unproxied (pass --no-db or --allow-unproxied-db, or bridge upstream TLS via an external terminator like Envoy/stunnel/WireGuard in front of nullplane)."
                );
                record_unproxied_db_issue(&mut res, msg, fail_closed_unproxied);
                continue;
            }
            if low_scheme.starts_with("postgres+")
                || low_scheme.starts_with("postgresql+")
                || low_scheme.starts_with("mysql+")
                || low_scheme.starts_with("mariadb")
                || low_scheme == "mysql2"
                || low_scheme == "valkey"
                || low_scheme.starts_with("jdbc:")
            {
                let msg = format!(
                    "{k} uses driver-specific DB scheme '{low_scheme}://' which nullplane run cannot safely rewrite generically; leaving {k} unproxied (point it at a standalone nullplane proxy or pass --no-db / --allow-unproxied-db)."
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
                        "{k} contains libpq ?host=/?hostaddr=/?port=/?service=/?servicefile= query parameter which can bypass 127.0.0.1 loopback proxy rewriting; remove it from {k} or pass --no-db."
                    );
                    res.warnings.push(msg.clone());
                    res.blocking_errors.push(msg);
                    continue;
                }
                if hp.is_empty() {
                    let msg = format!(
                        "{k} uses an empty-host Unix-socket libpq URI which nullplane run cannot transparently proxy; specify host:port or pass --no-db / --allow-unproxied-db."
                    );
                    record_unproxied_db_issue(&mut res, msg, fail_closed_unproxied);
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
                let (auth, suffix) = (&rest[..end], &rest[end..]);
                let hp = match auth.rsplit_once('@') {
                    Some((_, h)) => h,
                    None => auth,
                };
                if mysql_query_has_socket_override(suffix) {
                    let msg = format!(
                        "{k} contains MySQL ?socket=/?unix_socket= parameter which can bypass 127.0.0.1 loopback proxy rewriting; remove it from {k} or pass --no-db."
                    );
                    res.warnings.push(msg.clone());
                    res.blocking_errors.push(msg);
                    continue;
                }
                if hp.is_empty() {
                    let msg = format!(
                        "{k} uses an empty-host mysql URI which nullplane run cannot transparently proxy; specify host:port or pass --no-db / --allow-unproxied-db."
                    );
                    record_unproxied_db_issue(&mut res, msg, fail_closed_unproxied);
                    continue;
                }
                if hp.contains(',') {
                    let msg = format!(
                        "{k} uses a multi-host mysql URL which nullplane run cannot transparently proxy; use a single-host URL or pass --no-db / --allow-unproxied-db."
                    );
                    record_unproxied_db_issue(&mut res, msg, fail_closed_unproxied);
                    continue;
                }
                if let Some(tls_opt) = mysql_query_requires_tls(suffix) {
                    let msg = format!(
                        "{k} requires upstream TLS ({tls_opt}) which nullplane run cannot transparently proxy without TLS downgrade; leaving {k} unproxied (pass --no-db or --allow-unproxied-db, or bridge upstream TLS via Envoy/stunnel/WireGuard in front of standalone nullplane mysql)."
                    );
                    record_unproxied_db_issue(&mut res, msg, fail_closed_unproxied);
                    continue;
                }
            }
            if low_scheme == "redis" {
                let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
                let (auth, suffix) = (&rest[..end], &rest[end..]);
                let hp = match auth.rsplit_once('@') {
                    Some((_, h)) => h,
                    None => auth,
                };
                if hp.is_empty() {
                    let msg = format!(
                        "{k} uses an empty-host redis URI which nullplane run cannot transparently proxy; specify host:port or pass --no-db / --allow-unproxied-db."
                    );
                    record_unproxied_db_issue(&mut res, msg, fail_closed_unproxied);
                    continue;
                }
                if let Some(tls_opt) = redis_query_requires_tls(suffix) {
                    let msg = format!(
                        "{k} requires upstream TLS ({tls_opt}) which nullplane run cannot transparently proxy without TLS downgrade; leaving {k} unproxied (pass --no-db or --allow-unproxied-db)."
                    );
                    record_unproxied_db_issue(&mut res, msg, fail_closed_unproxied);
                    continue;
                }
            }
        }
        if let Some(parsed) = ParsedDbUrl::parse(trimmed) {
            res.targets.push(DiscoveredDbVar { env_var: k.clone(), parsed });
        } else {
            let low = trimmed.to_ascii_lowercase();
            let is_local_sqlite = low.starts_with("sqlite:") || low.starts_with("file:");
            if !is_local_sqlite {
                let msg = format!(
                    "{k} contains an unrewritable DB connection string (e.g. libpq conninfo, Unix socket, unsupported DB scheme, or whitespace) which nullplane run cannot transparently proxy; use a standard single-host URL or pass --no-db / --allow-unproxied-db."
                );
                record_unproxied_db_issue(&mut res, msg, fail_closed_unproxied);
            }
        }
    }
    if let Some(ref amb) = ambient_pg_tls_mode {
        let msg = format!(
            "ambient PGSSLMODE={amb} is set; libpq clients require upstream TLS which nullplane run cannot transparently proxy (unset PGSSLMODE, bridge upstream TLS externally in front of standalone nullplane postgres, or pass --no-db / --allow-unproxied-db)."
        );
        record_unproxied_db_issue(&mut res, msg, fail_closed_unproxied);
    }
    for (name, val) in ambient_pg_extra_tls {
        let msg = format!(
            "ambient {name}={val} is set; libpq clients require upstream TLS/GSS encryption which nullplane run cannot transparently proxy (unset {name} or pass --no-db / --allow-unproxied-db)."
        );
        record_unproxied_db_issue(&mut res, msg, fail_closed_unproxied);
    }
    for (k, v) in &map {
        if RAW_DB_HOST_ENV_VARS.iter().any(|&raw| k.eq_ignore_ascii_case(raw))
            && !v.trim().is_empty()
            && !inspected_keys.iter().any(|ik| ik == k)
        {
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

fn resolve_deny_domains_with_policies(
    cfg: &RunConfig,
    policies: &[SovereignPolicy],
) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    if !cfg.allow_telemetry {
        for &d in DEFAULT_TELEMETRY_DENY_DOMAINS {
            out.push(d.to_string());
        }
    }
    for pol in policies {
        for d in &pol.egress_deny_domains {
            if !out.iter().any(|existing| existing == d) {
                out.push(d.clone());
            }
        }
    }
    for h in &cfg.deny_hosts {
        if !out.iter().any(|existing| existing == h) {
            out.push(h.clone());
        }
    }
    out
}

fn start_shield_egress_with_domains(
    cfg: &RunConfig,
    allow_domains: Vec<String>,
    deny_domains: Vec<String>,
    audit: Option<Arc<Mutex<AuditLedger>>>,
) -> Result<(u16, Arc<EgressRuntimeState>), String> {
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| format!("bind egress: {e}"))?;
    let port = listener.local_addr().map_err(|e| format!("egress local_addr: {e}"))?.port();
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
    let deny = resolve_deny_domains_with_policies(cfg, &[]);
    start_shield_egress_with_domains(cfg, resolve_allow_domains(cfg), deny, audit)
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

/// Returns `true` for `.env`, `.env.*`, `.envrc`, `*.env` (e.g. `prod.env`), and `.dev.vars`
/// secret files while keeping safe example/template files (`.env.example`, `.env.sample`,
/// `.env.template`, `.env.dist`, `.env.schema`, `.env.defaults`, `example.env`, etc.) readable.
pub fn is_cloaked_env_filename(name: &str) -> bool {
    let low = name.to_ascii_lowercase();
    if low == ".env" || low == ".envrc" || low == ".dev.vars" {
        return true;
    }
    if low.starts_with(".env.") {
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
        return true;
    }
    if let Some(stem) = low.strip_suffix(".env") {
        if stem.is_empty() {
            return true;
        }
        for safe_marker in ["example", "sample", "template", "dist", "schema", "defaults"] {
            if stem == safe_marker || stem.ends_with(&format!(".{safe_marker}")) || stem.ends_with(&format!("-{safe_marker}")) || stem.ends_with(&format!("_{safe_marker}")) {
                return false;
            }
        }
        return true;
    }
    false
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
    truncated: &mut bool,
    files: &mut Vec<PathBuf>,
) {
    if depth > SECRET_CLOAK_WALK_MAX_DEPTH || *visited >= SECRET_CLOAK_WALK_MAX_ENTRIES {
        *truncated = true;
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<std::fs::DirEntry> = rd.filter_map(Result::ok).collect();
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        if *visited >= SECRET_CLOAK_WALK_MAX_ENTRIES {
            *truncated = true;
            break;
        }
        *visited += 1;
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        let fname = entry.file_name();
        let name_lossy = fname.to_string_lossy();
        let ft = meta.file_type();
        if ft.is_dir() {
            if SECRET_CLOAK_SKIP_DIRS.iter().any(|&skip| skip == name_lossy.as_ref()) {
                continue;
            }
            walk_workspace_secret_env_files(&path, depth + 1, visited, truncated, files);
        } else if (ft.is_file() || ft.is_symlink()) && is_cloaked_env_filename(&name_lossy) {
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

/// Discovers workspace `.env` files (in `$PWD` and any `--rw-path`), home credential dirs/files,
/// and explicit `--hide-path` targets for OS-level cloaking.
pub fn discover_secret_cloak_targets(
    cwd: Option<&Path>,
    home: Option<&Path>,
    extra_paths: &[PathBuf],
) -> Result<SecretCloakTargets, String> {
    discover_secret_cloak_targets_with_rw(cwd, home, &[], extra_paths)
}

pub fn discover_secret_cloak_targets_with_rw(
    cwd: Option<&Path>,
    home: Option<&Path>,
    extra_rw_roots: &[PathBuf],
    extra_paths: &[PathBuf],
) -> Result<SecretCloakTargets, String> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    let mut files: Vec<PathBuf> = Vec::new();

    for root in cwd.into_iter().chain(extra_rw_roots.iter().map(PathBuf::as_path)) {
        if std::fs::metadata(root).is_ok_and(|m| m.is_dir()) {
            let mut visited = 0usize;
            let mut truncated = false;
            walk_workspace_secret_env_files(root, 0, &mut visited, &mut truncated, &mut files);
            if truncated {
                eprintln!(
                    "[nullplane run] WARNING: workspace secret scan in '{}' hit bound (depth>{SECRET_CLOAK_WALK_MAX_DEPTH} or entries>{SECRET_CLOAK_WALK_MAX_ENTRIES}); pass --hide-path for any deeper secret files.",
                    root.display()
                );
            }
        }
    }

    if let Some(h) = home {
        for &rel in HOME_SECRET_DIRS {
            let p = h.join(rel);
            if let Ok(meta) = std::fs::metadata(&p) {
                if meta.is_dir() {
                    let resolved = std::fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
                    push_unique_path(&mut dirs, resolved);
                    push_unique_path(&mut dirs, p);
                }
            }
        }
        for &rel in HOME_SECRET_FILES {
            let p = h.join(rel);
            if let Ok(meta) = std::fs::metadata(&p) {
                if meta.is_file() {
                    let resolved = std::fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
                    push_unique_path(&mut files, resolved);
                    push_unique_path(&mut files, p);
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

/// Discovers `~/.nullplane`, workspace execution/git configs (`.git` worktree file, `.git/hooks`,
/// `.git/config`, `.claude`, `.vscode`, `.cursor`, `.cargo`, `.mcp.json`, `.npmrc`, `.envrc`),
/// and existing static agent configs across `$PWD`, `--rw-path`, and `$HOME`.
pub fn discover_ro_protected_paths(
    cwd: Option<&Path>,
    home: Option<&Path>,
    cloak_targets: &SecretCloakTargets,
) -> Result<SecretCloakTargets, String> {
    discover_ro_protected_paths_with_rw(cwd, home, &[], cloak_targets)
}

pub fn discover_ro_protected_paths_with_rw(
    cwd: Option<&Path>,
    home: Option<&Path>,
    extra_rw_roots: &[PathBuf],
    cloak_targets: &SecretCloakTargets,
) -> Result<SecretCloakTargets, String> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    let mut files: Vec<PathBuf> = Vec::new();

    if let Some(h) = home {
        let np_dir = h.join(".nullplane");
        if std::fs::metadata(&np_dir).is_ok_and(|m| m.is_dir()) {
            let resolved = std::fs::canonicalize(&np_dir).unwrap_or_else(|_| np_dir.clone());
            push_unique_path(&mut dirs, resolved);
            push_unique_path(&mut dirs, np_dir);
        }
        for &rel in RO_PROTECTED_HOME_DIRS {
            let p = h.join(rel);
            if std::fs::metadata(&p).is_ok_and(|m| m.is_dir()) {
                let resolved = std::fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
                push_unique_path(&mut dirs, resolved);
                push_unique_path(&mut dirs, p);
            }
        }
        for &rel in RO_PROTECTED_HOME_FILES {
            let p = h.join(rel);
            if std::fs::metadata(&p).is_ok_and(|m| m.is_file()) {
                let resolved = std::fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
                push_unique_path(&mut files, resolved);
                push_unique_path(&mut files, p);
            }
        }
    }
    for root in cwd.into_iter().chain(extra_rw_roots.iter().map(PathBuf::as_path)) {
        // Protect existing workspace config parent dirs as whole RO mountpoints (defeats `mv .vscode .vscode.old`!)
        for &rel in RO_PROTECTED_CWD_PARENT_DIRS {
            let p = root.join(rel);
            if std::fs::metadata(&p).is_ok_and(|m| m.is_dir()) {
                let resolved = std::fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
                push_unique_path(&mut dirs, resolved);
                push_unique_path(&mut dirs, p);
            }
        }
        // Protect git worktree/submodule `.git` regular file AND its `gitdir:` target's hooks/config!
        let dot_git = root.join(".git");
        if std::fs::metadata(&dot_git).is_ok_and(|m| m.is_file()) {
            let resolved = std::fs::canonicalize(&dot_git).unwrap_or_else(|_| dot_git.clone());
            push_unique_path(&mut files, resolved);
            push_unique_path(&mut files, dot_git.clone());
            if let Ok(text) = std::fs::read_to_string(&dot_git) {
                if let Some(raw_gd) = text.lines().next().and_then(|l| l.trim().strip_prefix("gitdir:")) {
                    let gd_raw = PathBuf::from(raw_gd.trim());
                    let gd_abs = if gd_raw.is_absolute() { gd_raw } else { root.join(gd_raw) };
                    if let Ok(gd_canon) = std::fs::canonicalize(&gd_abs) {
                        let gd_hooks = gd_canon.join("hooks");
                        let gd_cfg = gd_canon.join("config");
                        if std::fs::metadata(&gd_hooks).is_ok_and(|m| m.is_dir()) {
                            push_unique_path(&mut dirs, gd_hooks);
                        }
                        if std::fs::metadata(&gd_cfg).is_ok_and(|m| m.is_file()) {
                            push_unique_path(&mut files, gd_cfg);
                        }
                    }
                }
            }
        }
        // Protect custom git `core.hooksPath` directory if configured inside workspace root!
        let git_cfg = root.join(".git/config");
        if let Ok(cfg_txt) = std::fs::read_to_string(&git_cfg) {
            for line in cfg_txt.lines() {
                let t = line.trim();
                if let Some((k, v)) = t.split_once('=') {
                    if k.trim().eq_ignore_ascii_case("hookspath") {
                        let raw_hp = v.trim().trim_matches('"').trim_matches('\'');
                        if !raw_hp.is_empty() {
                            let hp_path = PathBuf::from(raw_hp);
                            let hp_abs = if hp_path.is_absolute() { hp_path } else { root.join(hp_path) };
                            if let Ok(hp_canon) = std::fs::canonicalize(&hp_abs) {
                                if std::fs::metadata(&hp_canon).is_ok_and(|m| m.is_dir()) {
                                    push_unique_path(&mut dirs, hp_canon);
                                }
                            }
                        }
                    }
                }
            }
        }
        for &rel in RO_PROTECTED_CWD_DIRS {
            let p = root.join(rel);
            if std::fs::metadata(&p).is_ok_and(|m| m.is_dir()) {
                let resolved = std::fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
                push_unique_path(&mut dirs, resolved);
                push_unique_path(&mut dirs, p);
            }
        }
        for &rel in RO_PROTECTED_CWD_FILES {
            let p = root.join(rel);
            if std::fs::metadata(&p).is_ok_and(|m| m.is_file()) {
                let resolved = std::fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
                push_unique_path(&mut files, resolved);
                push_unique_path(&mut files, p);
            }
        }
    }

    for p in dirs.iter().chain(files.iter()) {
        validate_cloak_path_str(p)?;
    }

    dirs.sort_by(|a, b| a.components().count().cmp(&b.components().count()).then_with(|| a.cmp(b)));
    let mut pruned_dirs: Vec<PathBuf> = Vec::with_capacity(dirs.len());
    for d in dirs {
        if !cloak_targets.dirs.iter().any(|c| d.starts_with(c))
            && !pruned_dirs.iter().any(|parent| d.starts_with(parent))
        {
            pruned_dirs.push(d);
        }
    }

    files.sort();
    files.dedup();
    files.retain(|f| {
        !cloak_targets.dirs.iter().any(|c| f.starts_with(c))
            && !cloak_targets.files.iter().any(|c| c == f)
            && !pruned_dirs.iter().any(|d| f.starts_with(d))
    });

    Ok(SecretCloakTargets { dirs: pruned_dirs, files })
}

/// Capabilities probed from the local `bwrap` binary (Linux).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BwrapCaps {
    pub tmp_overlay: bool,
    pub disable_userns: bool,
}

#[cfg(target_os = "linux")]
fn probe_bwrap_caps(bwrap: &Path) -> BwrapCaps {
    let Ok(out) = Command::new(bwrap).arg("--help").output() else {
        return BwrapCaps::default();
    };
    let help = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    BwrapCaps {
        tmp_overlay: help.contains("--tmp-overlay") && help.contains("--overlay-src"),
        disable_userns: help.contains("--disable-userns"),
    }
}

/// Resolved host paths for default-deny kernel `--sandbox` v2.1.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SandboxFsLayout {
    pub cwd: PathBuf,
    pub home: Option<PathBuf>,
    /// Pairs of `(resolved_host_src, logical_sandbox_dest)` mounted strictly read-only.
    pub ro_toolchains: Vec<(PathBuf, PathBuf)>,
    /// Pairs of `(resolved_host_src, logical_sandbox_dest)` for agent OAuth/runtime directories
    /// (mounted via ephemeral `--tmp-overlay` on Linux `bwrap >= 0.8.0` so zero writes persist!).
    pub rw_agent_dirs: Vec<(PathBuf, PathBuf)>,
    /// Pairs of `(resolved_host_src, logical_sandbox_dest)` for single-file agent configs
    /// (e.g., `~/.claude.json`; staged as an ephemeral copy in Linux `--sandbox` so host is untouched!).
    pub rw_agent_files: Vec<(PathBuf, PathBuf)>,
    pub extra_rw_paths: Vec<PathBuf>,
    /// Always bind-mounted RO when present so child can execute `_netns-bridge` without modifying it.
    pub self_exe_ro: Option<PathBuf>,
    pub bridge_dir: Option<PathBuf>,
    /// Optional ephemeral staging copies `(staged_copy_path, logical_sandbox_dest)` for single-file agent state.
    pub ephemeral_file_copies: Vec<(PathBuf, PathBuf)>,
    /// Optional explicit `--audit-log` path if it resides inside an RW-mounted subtree.
    pub audit_log_ro: Option<PathBuf>,
    /// Existing `.git` directories inside `$PWD` and `--rw-path` (mounted via ephemeral
    /// `--tmp-overlay` or `--ro-bind` on Linux so `mv .git .git.old` returns `EBUSY` and
    /// zero `.git/hooks` / `.git/config` writes can ever persist to the host!).
    pub rw_git_dirs: Vec<PathBuf>,
    /// Missing `.git/hooks` dirs inside `$PWD`/`--rw-path` (mounted empty RO tmpfs when `caps.tmp_overlay`).
    pub cloak_missing_git_hooks: Vec<PathBuf>,
    /// Host Unix domain sockets discovered inside mounted agent dirs (e.g. `~/.codex/ipc/ipc.sock`)
    /// that MUST be cloaked with `--ro-bind /dev/null` on Linux so `connect(2)` cannot reach host daemons!
    pub host_unix_sockets: Vec<PathBuf>,
}

fn strip_trailing_sep(p: PathBuf) -> PathBuf {
    let s = p.to_string_lossy();
    let trimmed = s.trim_end_matches(['/', '\\']);
    if trimmed.is_empty() {
        p
    } else if trimmed.len() != s.len() {
        PathBuf::from(trimmed)
    } else {
        p
    }
}

#[cfg(unix)]
fn is_bulk_non_ipc_dir_name(name: &std::ffi::OsStr) -> bool {
    matches!(
        name.to_str(),
        Some(
            "node_modules"
                | ".git"
                | "brain"
                | "file-history"
                | "sessions"
                | "projects"
                | "conversations"
                | "cache"
                | "Cache"
                | "caches"
                | "logs"
                | "store"
                | ".pnpm-store"
                | "toolchains"
                | "downloads"
                | "registry"
                | "tmp"
        )
    )
}

#[cfg(unix)]
fn walk_host_unix_sockets_bfs(
    src_root: &Path,
    dest_root: &Path,
    max_depth: usize,
    out: &mut Vec<PathBuf>,
) -> bool {
    use std::collections::VecDeque;
    use std::os::unix::fs::FileTypeExt;
    const MAX_ENTRIES_PER_ROOT: usize = 65_536;
    let mut visited = 0usize;
    let mut truncated = false;
    let mut queue: VecDeque<(PathBuf, PathBuf, usize)> = VecDeque::new();
    queue.push_back((src_root.to_path_buf(), dest_root.to_path_buf(), 0));
    while let Some((cur_src, cur_dest, depth)) = queue.pop_front() {
        if depth > max_depth {
            continue;
        }
        let Ok(rd) = std::fs::read_dir(&cur_src) else {
            continue;
        };
        for ent in rd.flatten() {
            visited += 1;
            if visited > MAX_ENTRIES_PER_ROOT {
                truncated = true;
                return truncated;
            }
            let Ok(ft) = ent.file_type() else {
                continue;
            };
            let name = ent.file_name();
            let next_src = cur_src.join(&name);
            let next_dest = cur_dest.join(&name);
            if ft.is_socket() {
                push_unique_path(out, next_dest);
            } else if ft.is_symlink() {
                if std::fs::metadata(&next_src).is_ok_and(|m| m.file_type().is_socket()) {
                    if let Ok(canon) = std::fs::canonicalize(&next_src) {
                        push_unique_path(out, canon);
                    }
                }
            } else if ft.is_dir() && depth < max_depth && !is_bulk_non_ipc_dir_name(&name) {
                queue.push_back((next_src, next_dest, depth + 1));
            }
        }
    }
    truncated
}

fn is_forbidden_sandbox_rw_root(cand: &Path, home: Option<&Path>) -> bool {
    if cand.parent().is_none() {
        return true;
    }
    const SYSTEM_ROOTS: &[&str] = &[
        "/", "/home", "/Users", "/tmp", "/private/tmp", "/run", "/var/run", "/private/var",
        "/dev", "/proc", "/sys", "/etc", "/usr", "/var", "/boot", "/root", "/opt",
    ];
    if SYSTEM_ROOTS.iter().any(|&sys| Path::new(sys).starts_with(cand) || cand == Path::new(sys)) {
        return true;
    }
    if let Some(h) = home {
        // Reject $HOME itself AND any ancestor of $HOME (e.g. /home or /Users)
        if h.starts_with(cand) {
            return true;
        }
        // Reject macOS ~/Library or ~/Library/Application Support
        let lib = h.join("Library");
        let app_sup = lib.join("Application Support");
        if cand == lib || cand == app_sup {
            return true;
        }
    }
    false
}

/// Validates CWD and `--rw-path` against ancestor/system-root bypasses, resolves valid symlinks
/// (skipping dangling symlinks cleanly), and builds the minimal default-deny sandbox layout.
pub fn discover_sandbox_fs_layout(
    cwd: Option<&Path>,
    home: Option<&Path>,
    extra_rw: &[PathBuf],
    self_exe: Option<&Path>,
    bridge_dir: Option<&Path>,
    audit_log: Option<&Path>,
) -> Result<SandboxFsLayout, String> {
    let cwd_raw = cwd.ok_or_else(|| "--sandbox requires a valid current working directory".to_string())?;
    let cwd_canon = strip_trailing_sep(
        std::fs::canonicalize(cwd_raw).unwrap_or_else(|_| cwd_raw.to_path_buf()),
    );
    validate_cloak_path_str(&cwd_canon)?;

    let home_canon = match home {
        Some(h) => {
            let hc = strip_trailing_sep(std::fs::canonicalize(h).unwrap_or_else(|_| h.to_path_buf()));
            validate_cloak_path_str(&hc)?;
            Some(hc)
        }
        None => None,
    };

    if is_forbidden_sandbox_rw_root(&cwd_canon, home_canon.as_deref()) {
        return Err(format!(
            "refusing to run --sandbox with overly broad CWD '{}' (run from a specific project directory; fail-closed)",
            cwd_canon.display()
        ));
    }

    let mut ro_toolchains: Vec<(PathBuf, PathBuf)> = Vec::new();
    let mut rw_agent_dirs: Vec<(PathBuf, PathBuf)> = Vec::new();
    let mut rw_agent_files: Vec<(PathBuf, PathBuf)> = Vec::new();
    if let Some(ref h) = home_canon {
        for &rel in SANDBOX_RO_HOME_PATHS {
            let dest = h.join(rel);
            // Use metadata() to follow valid symlinks and skip dangling symlinks cleanly!
            if std::fs::metadata(&dest).is_ok() {
                let src = std::fs::canonicalize(&dest).unwrap_or_else(|_| dest.clone());
                validate_cloak_path_str(&src)?;
                validate_cloak_path_str(&dest)?;
                if !ro_toolchains.iter().any(|(_, d)| d == &dest) {
                    ro_toolchains.push((src, dest));
                }
            }
        }
        for &rel in SANDBOX_RW_AGENT_HOME_PATHS {
            let dest = h.join(rel);
            if let Ok(meta) = std::fs::metadata(&dest) {
                let src = std::fs::canonicalize(&dest).unwrap_or_else(|_| dest.clone());
                validate_cloak_path_str(&src)?;
                validate_cloak_path_str(&dest)?;
                if meta.is_dir() {
                    if !rw_agent_dirs.iter().any(|(_, d)| d == &dest) {
                        rw_agent_dirs.push((src, dest));
                    }
                } else if meta.is_file() && !rw_agent_files.iter().any(|(_, d)| d == &dest) {
                    rw_agent_files.push((src, dest));
                }
            }
        }
    }

    let mut extra_rw_paths = Vec::new();
    for raw in extra_rw {
        let expanded = expand_user_hide_path(raw, Some(&cwd_canon), home_canon.as_deref())?;
        if std::fs::metadata(&expanded).is_err() {
            return Err(format!(
                "--rw-path '{}' does not exist or is unreadable (fail-closed)",
                expanded.display()
            ));
        }
        let resolved = std::fs::canonicalize(&expanded).unwrap_or(expanded);
        validate_cloak_path_str(&resolved)?;
        if is_forbidden_sandbox_rw_root(&resolved, home_canon.as_deref()) {
            return Err(format!(
                "refusing overly broad --rw-path '{}' (fail-closed)",
                resolved.display()
            ));
        }
        push_unique_path(&mut extra_rw_paths, resolved);
    }

    // Always bind-mount self_exe RO when under $PWD, $HOME, /tmp, or /run so the child can
    // execute `_netns-bridge` while being unable to unlink/replace the host binary!
    let self_exe_ro = match self_exe {
        Some(exe) => {
            let resolved = std::fs::canonicalize(exe).unwrap_or_else(|_| exe.to_path_buf());
            validate_cloak_path_str(&resolved)?;
            let needs_explicit_ro = resolved.starts_with(&cwd_canon)
                || extra_rw_paths.iter().any(|r| resolved.starts_with(r))
                || home_canon.as_ref().is_some_and(|h| resolved.starts_with(h))
                || resolved.starts_with("/tmp")
                || resolved.starts_with("/private/tmp")
                || resolved.starts_with("/var/tmp")
                || resolved.starts_with("/private/var")
                || resolved.starts_with("/run")
                || LINUX_MASKED_ROOT_DIRS.iter().any(|&m| resolved.starts_with(m));
            if needs_explicit_ro {
                Some(resolved)
            } else {
                None
            }
        }
        None => None,
    };

    let bridge_dir_canon = match bridge_dir {
        Some(bd) => {
            let resolved = std::fs::canonicalize(bd).unwrap_or_else(|_| bd.to_path_buf());
            validate_cloak_path_str(&resolved)?;
            Some(resolved)
        }
        None => None,
    };

    let audit_log_ro = match audit_log {
        Some(al) if std::fs::metadata(al).is_ok_and(|m| m.is_file()) => {
            let resolved = std::fs::canonicalize(al).unwrap_or_else(|_| al.to_path_buf());
            validate_cloak_path_str(&resolved)?;
            if resolved.starts_with(&cwd_canon) || extra_rw_paths.iter().any(|r| resolved.starts_with(r)) {
                Some(resolved)
            } else {
                None
            }
        }
        _ => None,
    };

    let mut rw_git_dirs: Vec<PathBuf> = Vec::new();
    let mut cloak_missing_git_hooks: Vec<PathBuf> = Vec::new();
    for root in std::iter::once(&cwd_canon).chain(extra_rw_paths.iter()) {
        let git_dir = root.join(".git");
        if std::fs::symlink_metadata(&git_dir).is_ok_and(|m| m.file_type().is_dir()) {
            validate_cloak_path_str(&git_dir)?;
            push_unique_path(&mut rw_git_dirs, git_dir.clone());
            let hooks_dir = git_dir.join("hooks");
            if std::fs::symlink_metadata(&hooks_dir).is_err() {
                validate_cloak_path_str(&hooks_dir)?;
                push_unique_path(&mut cloak_missing_git_hooks, hooks_dir);
            }
        }
    }

    let host_unix_sockets: Vec<PathBuf> = {
        #[cfg(unix)]
        {
            let mut found: Vec<PathBuf> = Vec::new();
            for (src, dest) in &rw_agent_dirs {
                if std::fs::metadata(src).is_ok_and(|m| m.is_dir()) {
                    if walk_host_unix_sockets_bfs(src, dest, 4, &mut found) {
                        eprintln!(
                            "[nullplane run] WARNING: Unix socket scan in '{}' hit entry bound (65536); shallow IPC sockets were prioritized via BFS.",
                            dest.display()
                        );
                    }
                }
            }
            for (src, dest) in &ro_toolchains {
                if std::fs::metadata(src).is_ok_and(|m| m.is_dir()) {
                    let _ = walk_host_unix_sockets_bfs(src, dest, 1, &mut found);
                }
            }
            for sock in &found {
                validate_cloak_path_str(sock)?;
            }
            found
        }
        #[cfg(not(unix))]
        {
            Vec::new()
        }
    };

    Ok(SandboxFsLayout {
        cwd: cwd_canon,
        home: home_canon,
        ro_toolchains,
        rw_agent_dirs,
        rw_agent_files,
        extra_rw_paths,
        self_exe_ro,
        bridge_dir: bridge_dir_canon,
        ephemeral_file_copies: Vec::new(),
        audit_log_ro,
        rw_git_dirs,
        cloak_missing_git_hooks,
        host_unix_sockets,
    })
}

/// Builds deterministic `bwrap` arguments for `--hide-secrets` (FS cloaking + PID/session isolation
/// so `/proc/<ppid>/root` and `TIOCSTI` cannot bypass cloaking).
pub fn build_bwrap_args(
    targets: &SecretCloakTargets,
    child_cmd: &[String],
) -> Result<Vec<String>, String> {
    if child_cmd.is_empty() || child_cmd[0].is_empty() {
        return Err("missing child command for bwrap secret cloaking".into());
    }
    let mut args = vec![
        "--dev-bind".to_string(),
        "/".to_string(),
        "/".to_string(),
        "--unshare-user-try".to_string(),
        "--unshare-pid".to_string(),
        "--proc".to_string(),
        "/proc".to_string(),
        "--new-session".to_string(),
        "--die-with-parent".to_string(),
    ];
    for dir in &targets.dirs {
        let s = validate_cloak_path_str(dir)?;
        args.push("--size".to_string());
        args.push("16777216".to_string());
        args.push("--tmpfs".to_string());
        args.push(s.clone());
        args.push("--remount-ro".to_string());
        args.push(s);
    }
    for file in &targets.files {
        let s = validate_cloak_path_str(file)?;
        args.push("--ro-bind".to_string());
        args.push("/dev/null".to_string());
        args.push(s);
    }
    args.push("--".to_string());
    args.extend(child_cmd.iter().cloned());
    Ok(args)
}

/// Builds deterministic `bwrap` v2.1 arguments for full kernel `--sandbox`:
/// - `--ro-bind / /` + `--dev /dev` + `--proc /proc`
/// - `--size`-capped `--tmpfs /tmp` (1 GiB), `--tmpfs /run` (64 MiB), `--tmpfs /var/tmp` (256 MiB)
/// - Masks Btrfs snapshots & secondary mounts (`/.snapshots`, `/timeshift`, `/mnt`, `/media`,
///   `/root`, `/srv`, and non-symlink `/var/run`) when present and not ancestors of `$PWD`
/// - `--size`-capped `--tmpfs $HOME` (512 MiB) (default-deny hides ALL private `$HOME` files!)
/// - All RW mounts FIRST: `$PWD`, `--rw-path`, ephemeral `--overlay-src/--tmp-overlay` on agent
///   dirs (zero persistence to host!), and staged ephemeral copy for `~/.claude.json`
/// - All RO mounts STRICTLY AFTER RW mounts: `--ro-bind` bridge dir (connectable AF_UNIX, cannot
///   exhaust host `/tmp` or unlink sockets!), RO toolchains & `~/.gitconfig`, `self_exe_ro`,
///   `/etc/resolv.conf` target, and RO overlays on `.git/hooks`, `.git/config`, static MCP configs,
///   and any in-workspace `--audit-log` (NEVER re-exposing hidden `~/.nullplane`!)
/// - Secret cloaks LAST (`--ro-bind /dev/null` on mounted `.env`/`.env.*`/`.envrc`/`*.env`)
/// - `--unshare-all --new-session --cap-drop ALL --die-with-parent` + `--disable-userns`
pub fn build_bwrap_sandbox_v2_args(
    layout: &SandboxFsLayout,
    cloak_targets: &SecretCloakTargets,
    ro_targets: &SecretCloakTargets,
    caps: BwrapCaps,
    child_cmd: &[String],
) -> Result<Vec<String>, String> {
    if child_cmd.is_empty() || child_cmd[0].is_empty() {
        return Err("missing child command for bwrap sandbox".into());
    }
    let cwd_str = validate_cloak_path_str(&layout.cwd)?;
    let mut args = vec![
        "--ro-bind".to_string(),
        "/".to_string(),
        "/".to_string(),
        "--dev".to_string(),
        "/dev".to_string(),
        "--size".to_string(),
        "67108864".to_string(),
        "--tmpfs".to_string(),
        "/dev/shm".to_string(),
        "--proc".to_string(),
        "/proc".to_string(),
        "--size".to_string(),
        "1073741824".to_string(),
        "--tmpfs".to_string(),
        "/tmp".to_string(),
        "--size".to_string(),
        "67108864".to_string(),
        "--tmpfs".to_string(),
        "/run".to_string(),
        "--size".to_string(),
        "268435456".to_string(),
        "--tmpfs".to_string(),
        "/var/tmp".to_string(),
        "--unshare-all".to_string(),
        "--new-session".to_string(),
        "--cap-drop".to_string(),
        "ALL".to_string(),
        "--die-with-parent".to_string(),
    ];
    if caps.disable_userns {
        args.push("--unshare-user".to_string());
        args.push("--disable-userns".to_string());
    }

    // Mask non-symlink /var/run (e.g. older distros where /var/run/docker.sock isn't under /run)
    if let Ok(meta) = std::fs::symlink_metadata("/var/run") {
        if meta.file_type().is_dir() {
            args.push("--size".to_string());
            args.push("16777216".to_string());
            args.push("--tmpfs".to_string());
            args.push("/var/run".to_string());
        }
    }

    // Mask Btrfs snapshots & secondary backup mounts unless they are an ancestor of $PWD or --rw-path.
    // Defer `--remount-ro` if `self_exe_ro` resides inside a masked dir so Phase 2c can create its mountpoint!
    let mut actually_masked_dirs: Vec<PathBuf> = Vec::new();
    let mut deferred_remount_ro: Vec<String> = Vec::new();
    for &mask_dir in LINUX_MASKED_ROOT_DIRS.iter().chain(LINUX_MASKED_SOCKET_DIRS.iter()) {
        let mp = Path::new(mask_dir);
        let needed_for_rw = layout.cwd.starts_with(mp)
            || layout.extra_rw_paths.iter().any(|r| r.starts_with(mp))
            || layout.home.as_ref().is_some_and(|h| h.starts_with(mp));
        if !needed_for_rw && std::fs::symlink_metadata(mp).is_ok_and(|m| m.file_type().is_dir()) {
            let sz = if LINUX_MASKED_SOCKET_DIRS.contains(&mask_dir) { "4194304" } else { "16777216" };
            args.push("--size".to_string());
            args.push(sz.to_string());
            args.push("--tmpfs".to_string());
            args.push(mask_dir.to_string());
            let holds_self_exe = layout.self_exe_ro.as_ref().is_some_and(|e| e.starts_with(mp));
            if holds_self_exe {
                deferred_remount_ro.push(mask_dir.to_string());
            } else {
                args.push("--remount-ro".to_string());
                args.push(mask_dir.to_string());
            }
            actually_masked_dirs.push(mp.to_path_buf());
        }
    }

    // Keep /etc/resolv.conf readable when systemd-resolved symlinks it into /run
    if let Ok(resolved_resolv) = std::fs::canonicalize("/etc/resolv.conf") {
        if resolved_resolv.starts_with("/run/") {
            if let Ok(s) = validate_cloak_path_str(&resolved_resolv) {
                args.push("--ro-bind-try".to_string());
                args.push(s.clone());
                args.push(s);
            }
        }
    }

    // Hide the entire host $HOME behind a fresh size-capped empty tmpfs (default-deny!)
    if let Some(ref h) = layout.home {
        let hs = validate_cloak_path_str(h)?;
        args.push("--size".to_string());
        args.push("536870912".to_string());
        args.push("--tmpfs".to_string());
        args.push(hs);
    }

    // === PHASE 1: ALL RW MOUNTS FIRST ===
    // 1a. Mount agent OAuth/runtime dirs with ephemeral --tmp-overlay when supported (zero host persistence!).
    //     When bwrap < 0.8.0 lacks --tmp-overlay, fail safe by mounting them READ-ONLY (never direct host RW!).
    for (src, dest) in &layout.rw_agent_dirs {
        let s_src = validate_cloak_path_str(src)?;
        let s_dest = validate_cloak_path_str(dest)?;
        if caps.tmp_overlay {
            args.push("--overlay-src".to_string());
            args.push(s_src);
            args.push("--tmp-overlay".to_string());
            args.push(s_dest);
        } else {
            args.push("--ro-bind".to_string());
            args.push(s_src);
            args.push(s_dest);
        }
    }
    // 1b. Single-file agent state (e.g. ~/.claude.json): mount staged copy READ-ONLY inside the
    //     bridge/stage dir (copied into sandbox's own size-capped $HOME tmpfs by `_netns-bridge` so
    //     the sandbox NEVER gets a writable mount onto host `/tmp`!), or fall back to RO bind.
    if !layout.ephemeral_file_copies.is_empty() {
        for (staged, _dest) in &layout.ephemeral_file_copies {
            let s_staged = validate_cloak_path_str(staged)?;
            args.push("--ro-bind".to_string());
            args.push(s_staged.clone());
            args.push(s_staged);
        }
    } else {
        for (src, dest) in &layout.rw_agent_files {
            let s_src = validate_cloak_path_str(src)?;
            let s_dest = validate_cloak_path_str(dest)?;
            args.push("--ro-bind".to_string());
            args.push(s_src);
            args.push(s_dest);
        }
    }
    // 1c. Project workspace ($PWD) + explicit --rw-path (works even if $PWD is inside ~/Desktop!)
    args.push("--bind".to_string());
    args.push(cwd_str.clone());
    args.push(cwd_str.clone());
    for rw in &layout.extra_rw_paths {
        let s = validate_cloak_path_str(rw)?;
        args.push("--bind".to_string());
        args.push(s.clone());
        args.push(s);
    }
    // 1d. Mount existing `.git` directories via ephemeral --tmp-overlay (or --ro-bind fallback)
    //     so `mv .git .git.old` returns EBUSY and ZERO `.git/hooks` or `.git/config` writes can persist!
    for git_dir in &layout.rw_git_dirs {
        let s = validate_cloak_path_str(git_dir)?;
        if caps.tmp_overlay {
            args.push("--overlay-src".to_string());
            args.push(s.clone());
            args.push("--tmp-overlay".to_string());
            args.push(s);
        } else {
            args.push("--ro-bind".to_string());
            args.push(s.clone());
            args.push(s);
        }
    }

    // === PHASE 2: ALL RO MOUNTS STRICTLY AFTER RW MOUNTS (NEVER SHADOWED BY RW!) ===
    // 2a. Mount Nullplane's private 0700 Unix-socket bridge directory READ-ONLY (`connect(2)` works
    //     over RO bind mounts on Linux while blocking file creation, unlinking, and host /tmp DoS!)
    if let Some(ref bd) = layout.bridge_dir {
        let s = validate_cloak_path_str(bd)?;
        args.push("--ro-bind".to_string());
        args.push(s.clone());
        args.push(s);
    }
    // 2b. Mount read-only user toolchains & ~/.gitconfig (at logical dest so symlinks never break)
    for (src, dest) in &layout.ro_toolchains {
        let s_src = validate_cloak_path_str(src)?;
        let s_dest = validate_cloak_path_str(dest)?;
        args.push("--ro-bind".to_string());
        args.push(s_src);
        args.push(s_dest);
    }
    // 2c. Mount current nullplane binary RO (prevents unlink/trojanizing even inside $PWD)
    if let Some(ref exe) = layout.self_exe_ro {
        let s = validate_cloak_path_str(exe)?;
        args.push("--ro-bind".to_string());
        args.push(s.clone());
        args.push(s);
    }
    for deferred in deferred_remount_ro {
        args.push("--remount-ro".to_string());
        args.push(deferred);
    }
    // Remap canonical symlink targets inside rw_agent_dirs / ro_toolchains to their sandbox dest path.
    let remap_symlinked_dest = |p: &Path| -> PathBuf {
        for (src, dest) in layout.rw_agent_dirs.iter().chain(layout.ro_toolchains.iter()) {
            if src != dest && p.starts_with(src) {
                if let Ok(rel) = p.strip_prefix(src) {
                    return dest.join(rel);
                }
            }
        }
        p.to_path_buf()
    };
    // 2d. Overlay RO protection ONLY on paths inside already-mounted RW subtrees (NEVER re-expose
    //     hidden ~/.nullplane or ~/.config/Claude/claude_desktop_config.json into wiped $HOME!).
    //     Sort by remapped destination component count BEFORE pruning so parent mounts always win!
    let under_rw_mount = |p: &Path| -> bool {
        p.starts_with(&layout.cwd)
            || layout.extra_rw_paths.iter().any(|r| p.starts_with(r))
            || layout.rw_agent_dirs.iter().any(|(_, d)| p.starts_with(d))
    };
    let mut remapped_ro_dirs: Vec<(&PathBuf, PathBuf)> = ro_targets
        .dirs
        .iter()
        .map(|d| (d, remap_symlinked_dest(d)))
        .filter(|(_, dest)| under_rw_mount(dest))
        .collect();
    remapped_ro_dirs.sort_by(|(sa, da), (sb, db)| {
        da.components()
            .count()
            .cmp(&db.components().count())
            .then_with(|| da.cmp(db))
            .then_with(|| sa.cmp(sb))
    });
    let mut emitted_ro_dirs: Vec<PathBuf> = Vec::new();
    for (dir, dest) in remapped_ro_dirs {
        if !emitted_ro_dirs.iter().any(|e| dest.starts_with(e)) {
            // If host `dest` is a symlink (e.g. Omarchy `~/.claude/skills -> ~/.agents/skills`),
            // bind-mount the resolved canonical target RO instead of trying to mount onto the
            // symlink (which would fail with ENOENT when its parent `~/.agents` is wiped!).
            if std::fs::symlink_metadata(&dest).is_ok_and(|m| m.file_type().is_symlink()) {
                if let Ok(resolved) = std::fs::canonicalize(&dest) {
                    if !emitted_ro_dirs.iter().any(|e| resolved.starts_with(e)) {
                        let sr = validate_cloak_path_str(&resolved)?;
                        args.push("--ro-bind".to_string());
                        args.push(sr.clone());
                        args.push(sr);
                        emitted_ro_dirs.push(resolved);
                    }
                }
                continue;
            }
            let s_src = validate_cloak_path_str(dir)?;
            let s_dest = validate_cloak_path_str(&dest)?;
            args.push("--ro-bind".to_string());
            args.push(s_src);
            args.push(s_dest);
            emitted_ro_dirs.push(dest);
        }
    }
    let mut remapped_ro_files: Vec<(&PathBuf, PathBuf)> = ro_targets
        .files
        .iter()
        .map(|f| (f, remap_symlinked_dest(f)))
        .filter(|(_, dest)| under_rw_mount(dest))
        .collect();
    remapped_ro_files.sort_by(|(sa, da), (sb, db)| da.cmp(db).then_with(|| sa.cmp(sb)));
    let mut emitted_ro_files: Vec<PathBuf> = Vec::new();
    for (file, dest) in remapped_ro_files {
        if !emitted_ro_dirs.iter().any(|e| dest.starts_with(e))
            && !emitted_ro_files.iter().any(|e| e == &dest)
        {
            if std::fs::symlink_metadata(&dest).is_ok_and(|m| m.file_type().is_symlink()) {
                if let Ok(resolved) = std::fs::canonicalize(&dest) {
                    if !emitted_ro_dirs.iter().any(|e| resolved.starts_with(e))
                        && !emitted_ro_files.iter().any(|e| e == &resolved)
                    {
                        let sr = validate_cloak_path_str(&resolved)?;
                        args.push("--ro-bind".to_string());
                        args.push(sr.clone());
                        args.push(sr);
                        emitted_ro_files.push(resolved);
                    }
                }
                continue;
            }
            let s_src = validate_cloak_path_str(file)?;
            let s_dest = validate_cloak_path_str(&dest)?;
            args.push("--ro-bind".to_string());
            args.push(s_src);
            args.push(s_dest);
            emitted_ro_files.push(dest);
        }
    }
    if let Some(ref al) = layout.audit_log_ro {
        let s = validate_cloak_path_str(al)?;
        args.push("--ro-bind".to_string());
        args.push(s.clone());
        args.push(s);
    }
    // Only cloak missing `.git/hooks` when `caps.tmp_overlay == true` (when false, `.git` is already RO!).
    if caps.tmp_overlay {
        for missing_hooks in &layout.cloak_missing_git_hooks {
            let s = validate_cloak_path_str(missing_hooks)?;
            args.push("--size".to_string());
            args.push("4194304".to_string());
            args.push("--tmpfs".to_string());
            args.push(s.clone());
            args.push("--remount-ro".to_string());
            args.push(s);
        }
    }

    // === PHASE 3: SECRET CLOAKS & HOST UNIX SOCKET CLOAKS LAST (ALWAYS WIN!) ===
    let path_is_mounted = |p: &Path| -> bool {
        if actually_masked_dirs.iter().any(|m| p.starts_with(m)) {
            return false;
        }
        if p.starts_with(&layout.cwd)
            || layout.rw_agent_dirs.iter().any(|(_, d)| p.starts_with(d))
            || layout.extra_rw_paths.iter().any(|r| p.starts_with(r))
            || layout.ro_toolchains.iter().any(|(_, d)| p.starts_with(d))
        {
            return true;
        }
        let under_wiped_home = layout.home.as_ref().is_some_and(|h| p.starts_with(h));
        !under_wiped_home && !p.starts_with("/tmp") && !p.starts_with("/run") && !p.starts_with("/var/tmp")
    };

    let mut remapped_cloak_dirs: Vec<PathBuf> = cloak_targets
        .dirs
        .iter()
        .map(|d| remap_symlinked_dest(d))
        .filter(|dest| path_is_mounted(dest))
        .collect();
    // Explicitly mask known agent daemon IPC directories (e.g. ~/.codex/ipc) with an empty RO tmpfs
    // so even sockets created dynamically after sandbox launch can never bridge to host daemons!
    if let Some(ref h) = layout.home {
        for &rel in SANDBOX_MASKED_AGENT_IPC_DIRS {
            let ipc_dir = h.join(rel);
            if path_is_mounted(&ipc_dir) && std::fs::metadata(&ipc_dir).is_ok_and(|m| m.is_dir()) {
                remapped_cloak_dirs.push(ipc_dir);
            }
        }
    }
    remapped_cloak_dirs.sort_by(|a, b| a.components().count().cmp(&b.components().count()).then_with(|| a.cmp(b)));
    let mut emitted_cloak_dirs: Vec<PathBuf> = Vec::new();
    for dest in remapped_cloak_dirs {
        if !emitted_cloak_dirs.iter().any(|e| dest.starts_with(e)) {
            let s = validate_cloak_path_str(&dest)?;
            args.push("--size".to_string());
            args.push("4194304".to_string());
            args.push("--tmpfs".to_string());
            args.push(s.clone());
            args.push("--remount-ro".to_string());
            args.push(s);
            emitted_cloak_dirs.push(dest);
        }
    }
    let mut remapped_cloak_files: Vec<PathBuf> = cloak_targets
        .files
        .iter()
        .map(|f| remap_symlinked_dest(f))
        .filter(|dest| path_is_mounted(dest))
        .collect();
    // Also cloak any host Unix domain sockets discovered inside mounted agent/toolchain dirs
    // (mapped & filtered through path_is_mounted so symlink targets under already-wiped /tmp or
    // /run never trigger ENOENT!).
    remapped_cloak_files.extend(
        layout
            .host_unix_sockets
            .iter()
            .map(|s| remap_symlinked_dest(s))
            .filter(|dest| path_is_mounted(dest)),
    );
    remapped_cloak_files.sort();
    remapped_cloak_files.dedup();
    let mut emitted_cloak_files: Vec<PathBuf> = Vec::new();
    for dest in remapped_cloak_files {
        if !emitted_cloak_dirs.iter().any(|e| dest.starts_with(e))
            && !emitted_cloak_files.iter().any(|e| e == &dest)
        {
            let s = validate_cloak_path_str(&dest)?;
            args.push("--ro-bind".to_string());
            args.push("/dev/null".to_string());
            args.push(s);
            emitted_cloak_files.push(dest);
        }
    }

    args.push("--chdir".to_string());
    args.push(cwd_str);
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

/// Builds a case-insensitive SBPL regex matching the FULL `path` (defeating APFS case-insensitive
/// bypasses across the entire path including parent dirs like `.GIT`, `.ENV`, `.VSCODE`, `.MCP.JSON`).
/// Note: SBPL `#"..."` regex literals take single-backslash regex escapes (`\.`), NOT doubled `\\.`.
fn sbpl_case_insensitive_path_regex(full_path: &Path, is_dir: bool) -> Result<String, String> {
    let raw = validate_cloak_path_str(full_path)?;
    let trimmed = if raw == "/" { "/" } else { raw.trim_end_matches('/') };
    let mut rx = String::from("^");
    for ch in trimmed.chars() {
        if ch.is_ascii_alphabetic() {
            rx.push('[');
            rx.push(ch.to_ascii_lowercase());
            rx.push(ch.to_ascii_uppercase());
            rx.push(']');
        } else {
            match ch {
                '"' => rx.push_str("\\\""),
                '\\' => rx.push_str("\\\\"),
                '.' | '+' | '*' | '?' | '^' | '$' | '(' | ')' | '[' | ']' | '{' | '}' | '|' => {
                    rx.push('\\');
                    rx.push(ch);
                }
                c => rx.push(c),
            }
        }
    }
    if is_dir {
        rx.push_str("(/.*)?$");
    } else {
        rx.push('$');
    }
    Ok(rx)
}

/// Returns the APFS Data-volume firmlink alias (`/System/Volumes/Data<path>`) so direct access
/// through `/System/Volumes/Data/Users/...` cannot bypass `/Users/...` Seatbelt deny rules.
fn macos_data_volume_alias(p: &Path) -> Option<PathBuf> {
    let s = p.to_str()?;
    if !s.starts_with('/') || s == "/" || s.starts_with("/System/Volumes/Data") {
        return None;
    }
    Some(PathBuf::from(format!("/System/Volumes/Data{s}")))
}

fn emit_seatbelt_deny_variants(
    prof: &mut String,
    ops: &str,
    path: &Path,
    is_dir: bool,
) -> Result<(), String> {
    use std::fmt::Write;
    let kind = if is_dir { "subpath" } else { "literal" };
    let mut variants = vec![path.to_path_buf()];
    if let Some(alias) = macos_data_volume_alias(path) {
        variants.push(alias);
    }
    for v in variants {
        let s = validate_cloak_path_str(&v)?;
        let esc = escape_seatbelt_str(&s)?;
        let rx = sbpl_case_insensitive_path_regex(&v, is_dir)?;
        let _ = writeln!(prof, "(deny {ops} ({kind} \"{esc}\"))");
        let _ = writeln!(prof, "(deny {ops} (regex #\"{rx}\"))");
    }
    Ok(())
}

fn canonicalize_macos_seatbelt_tmpdir(p: &Path) -> PathBuf {
    if let Ok(canon) = std::fs::canonicalize(p) {
        return canon;
    }
    let s = p.to_string_lossy();
    if let Some(rest) = s.strip_prefix("/tmp/") {
        return PathBuf::from(format!("/private/tmp/{rest}"));
    }
    if let Some(rest) = s.strip_prefix("/var/") {
        return PathBuf::from(format!("/private/var/{rest}"));
    }
    p.to_path_buf()
}

/// Builds a minimal macOS Seatbelt (`sandbox-exec -f`) profile that denies read/write/clone/link
/// access (case-insensitive + `/System/Volumes/Data` firmlink alias + ancestor rename locks)
/// to every cloaked secret directory and file while keeping the rest of the agent intact.
pub fn build_macos_seatbelt_profile(targets: &SecretCloakTargets) -> Result<String, String> {
    build_macos_seatbelt_profile_with_options(targets, &SecretCloakTargets::default(), None, None, false, &[])
}

/// Builds a macOS Seatbelt (`sandbox-exec -f`) profile with full v2.3 kernel lockdown when
/// `sandbox_mode == true`:
/// - `(deny network*)` + ONLY `(allow network-outbound (remote tcp "localhost:<port>"))` +
///   scoped per-run `0700` sandbox tmpdir AF_UNIX path rules (outbound/inbound/bind)
/// - `(deny signal)` / `(deny process-info*)` scoped to `same-sandbox` + numeric `TIOCSTI`
/// - Blocks dangerous host IPC/XPC/GUI escalation (`appleevent-send`, `user-preference-write`,
///   `distributed-notification-post`, `lsopen`, `mach-register`, `hid-control`,
///   `authorization-right-obtain`, `system-privilege`, `nvram*`, `iokit-set-properties`,
///   and `mach-lookup` on `lsd`/`launchservicesd`, `appleevents`, `pasteboard`, `secd`, `mds`)
///   while preserving `SecurityServer`/`securityd`/`cfprefsd` so Go/Rust/Swift TLS works!
/// - Global `(deny file-write*)`, `(deny file-link)`, `(deny file-clone)`
/// - Default-deny `$HOME` & `/Volumes` reads (+ `/System/Volumes/Data` firmlink aliases!),
///   RO `~/.claude.json`, writable-root `file-write-unlink file-write-create` locks (defeating
///   `mv ~/.claude $TMPDIR/c` & `mv $PWD $TMPDIR/p`!), and full-path case-insensitive APFS regexes
///   across ALL cloaked secrets, RO configs, absent parent dirs (`.vscode`/`.claude`/`.husky`/`.git`),
///   symlinked agent dirs, `audit_log_ro`, `self_exe_ro`, and ancestors!
pub fn build_macos_seatbelt_profile_with_options(
    cloak_targets: &SecretCloakTargets,
    ro_targets: &SecretCloakTargets,
    layout: Option<&SandboxFsLayout>,
    sandbox_tmpdir: Option<&Path>,
    sandbox_mode: bool,
    allowed_localhost_ports: &[u16],
) -> Result<String, String> {
    use std::fmt::Write;
    let mut prof = String::from("(version 1)\n(allow default)\n");
    let canon_stmp = sandbox_tmpdir.map(canonicalize_macos_seatbelt_tmpdir);
    if sandbox_mode {
        // 1. Strict kernel network lockdown: TCP ONLY to Nullplane's exact localhost proxy ports
        prof.push_str("(deny network*)\n");
        let mut uniq_ports: Vec<u16> = allowed_localhost_ports.to_vec();
        uniq_ports.sort_unstable();
        uniq_ports.dedup();
        for port in uniq_ports {
            let _ = writeln!(
                prof,
                "(allow network-outbound (remote tcp \"localhost:{port}\"))"
            );
        }
        if let Some(ref stmp) = canon_stmp {
            let esc = escape_seatbelt_str(&validate_cloak_path_str(stmp)?)?;
            let _ = writeln!(prof, "(allow network-outbound (subpath \"{esc}\"))");
            let _ = writeln!(prof, "(allow network-inbound (subpath \"{esc}\"))");
            let _ = writeln!(prof, "(allow network-bind (subpath \"{esc}\"))");
        }

        // 2. Signal, TIOCSTI, launchd job-creation, GUI/HID, privilege, and default-deny Mach/XPC
        //    lockdown. Default-deny `(deny mach-lookup)` blocks `com.apple.nsurlsessiond` (background
        //    HTTPS egress bypass), Shortcuts, Service Management, Pasteboard, LaunchServices,
        //    iCloud Keychain (`secd`), Spotlight, and any future/3rd-party XPC daemon while allowing
        //    only the minimal system services needed by CLI tools, TLS verification, and CoreFoundation!
        prof.push_str("(deny signal)\n(allow signal (target same-sandbox))\n");
        prof.push_str("(deny file-ioctl (ioctl-command 2147578994))\n");
        prof.push_str("(deny job-creation)\n");
        prof.push_str("(deny appleevent-send)\n");
        prof.push_str("(deny user-preference-write)\n");
        prof.push_str("(deny user-preference-read)\n");
        prof.push_str("(allow user-preference-read (preference-domain \"kCFPreferencesAnyApplication\") (preference-domain \".GlobalPreferences\") (preference-domain \"com.apple.security\") (preference-domain \"com.apple.SystemConfiguration\"))\n");
        prof.push_str("(deny distributed-notification-post)\n");
        prof.push_str("(deny lsopen)\n");
        prof.push_str("(deny mach-register)\n");
        prof.push_str("(deny hid-control)\n");
        prof.push_str("(deny authorization-right-obtain)\n");
        prof.push_str("(deny system-privilege)\n");
        prof.push_str("(deny nvram*)\n");
        prof.push_str("(deny iokit-set-properties)\n");
        prof.push_str("(deny process-info*)\n(allow process-info* (target same-sandbox))\n");
        prof.push_str("(deny mach-lookup)\n");
        for svc in [
            "com.apple.system.logger",
            "com.apple.system.notification_center",
            "com.apple.system.opendirectoryd.libinfo",
            "com.apple.system.DirectoryService.libinfo_v1",
            "com.apple.SecurityServer",
            "com.apple.securityd.xpc",
            "com.apple.trustd",
            "com.apple.trustd.agent",
            "com.apple.cfprefsd.daemon",
            "com.apple.cfprefsd.agent",
            "com.apple.FSEvents",
            "com.apple.bsd.dirhelper",
            "com.apple.logd",
            "com.apple.diagnosticd",
            "com.apple.SystemConfiguration.configd",
            "com.apple.SystemConfiguration.DNSConfiguration",
            "com.apple.fonts",
        ] {
            let _ = writeln!(prof, "(allow mach-lookup (global-name \"{svc}\"))");
        }

        // 3. Global default-deny for ALL file writes, hardlinks (`file-link`), and APFS clones
        //    (`file-clone`) so neither `$HOME` reads nor RO configs can be bypassed via link/clone!
        prof.push_str("(deny file-write*)\n(deny file-link)\n(deny file-clone)\n");
        prof.push_str("(allow file-write* (literal \"/dev/null\") (literal \"/dev/zero\") (literal \"/dev/random\") (literal \"/dev/urandom\") (literal \"/dev/tty\") (literal \"/dev/ptmx\") (subpath \"/dev/fd\"))\n");
        if let Some(ref stmp) = canon_stmp {
            let esc = escape_seatbelt_str(&validate_cloak_path_str(stmp)?)?;
            let _ = writeln!(prof, "(allow file-write* file-clone (subpath \"{esc}\"))");
        }

        if let Some(lay) = layout {
            // Mask /Volumes (Time Machine backups & external drives) unless workspace/home is under /Volumes
            let volumes_needed = lay.cwd.starts_with("/Volumes")
                || lay.extra_rw_paths.iter().any(|r| r.starts_with("/Volumes"))
                || lay.home.as_ref().is_some_and(|h| h.starts_with("/Volumes"));
            if !volumes_needed {
                emit_seatbelt_deny_variants(&mut prof, "file-read*", Path::new("/Volumes"), true)?;
            }

            let cwd_esc = escape_seatbelt_str(&validate_cloak_path_str(&lay.cwd)?)?;
            // 4. Default-deny ALL $HOME reads (+ /System/Volumes/Data firmlink alias + case-insensitive!)
            if let Some(ref h) = lay.home {
                emit_seatbelt_deny_variants(&mut prof, "file-read*", h, true)?;
                let mut meta_ancestors: Vec<PathBuf> = Vec::new();
                for target in std::iter::once(&lay.cwd)
                    .chain(lay.extra_rw_paths.iter())
                    .chain(lay.ro_toolchains.iter().map(|(_, d)| d))
                    .chain(lay.rw_agent_dirs.iter().map(|(_, d)| d))
                    .chain(lay.rw_agent_files.iter().map(|(_, d)| d))
                {
                    if target.starts_with(h) {
                        let mut cur = target.parent();
                        while let Some(anc) = cur {
                            if anc.starts_with(h) {
                                push_unique_path(&mut meta_ancestors, anc.to_path_buf());
                                if anc == h {
                                    break;
                                }
                                cur = anc.parent();
                            } else {
                                break;
                            }
                        }
                    }
                }
                for anc in meta_ancestors {
                    let esc = escape_seatbelt_str(&validate_cloak_path_str(&anc)?)?;
                    let _ = writeln!(prof, "(allow file-read-metadata (literal \"{esc}\"))");
                }
                for (src, dest) in &lay.ro_toolchains {
                    for p in [src, dest] {
                        let esc = escape_seatbelt_str(&validate_cloak_path_str(p)?)?;
                        let _ = writeln!(prof, "(allow file-read* (subpath \"{esc}\"))");
                    }
                }
            }
            // Re-allow workspace, agent runtime dirs, and explicit --rw-path (last-match-wins!)
            let _ = writeln!(prof, "(allow file-read* file-write* (subpath \"{cwd_esc}\"))");
            for (src, dest) in &lay.rw_agent_dirs {
                for p in [src, dest] {
                    let esc = escape_seatbelt_str(&validate_cloak_path_str(p)?)?;
                    let _ = writeln!(prof, "(allow file-read* file-write* (subpath \"{esc}\"))");
                }
            }
            for rw in &lay.extra_rw_paths {
                let esc = escape_seatbelt_str(&validate_cloak_path_str(rw)?)?;
                let _ = writeln!(prof, "(allow file-read* file-write* (subpath \"{esc}\"))");
            }
            // Single-file agent state (e.g. ~/.claude.json): READ-ONLY on macOS so host mcpServers
            // can NEVER be poisoned for persistent host RCE (emitted AFTER extra_rw_paths allow!).
            for (src, dest) in &lay.rw_agent_files {
                for p in [src, dest] {
                    let esc = escape_seatbelt_str(&validate_cloak_path_str(p)?)?;
                    let _ = writeln!(prof, "(allow file-read* (literal \"{esc}\"))");
                    emit_seatbelt_deny_variants(&mut prof, "file-write* file-link file-clone", p, false)?;
                }
            }
            // Lock EVERY writable root itself against rename/unlink/create (defeats `mv ~/.claude $TMPDIR/c`
            // and `mv $PWD $TMPDIR/p` moving an entire root out from under Seatbelt deny rules!).
            for root in std::iter::once(&lay.cwd)
                .chain(lay.extra_rw_paths.iter())
                .chain(lay.rw_agent_dirs.iter().flat_map(|(s, d)| [s, d]))
            {
                emit_seatbelt_deny_variants(&mut prof, "file-write-unlink file-write-create", root, false)?;
            }

            // Always deny writes (exact + case-insensitive full-path regex + /System/Volumes/Data alias!)
            // to critical workspace parent dirs, files, `.git`, and HOME agent configs EVEN WHEN ABSENT!
            for root in std::iter::once(&lay.cwd).chain(lay.extra_rw_paths.iter()) {
                for &rel in RO_PROTECTED_CWD_PARENT_DIRS {
                    emit_seatbelt_deny_variants(&mut prof, "file-write* file-link file-clone", &root.join(rel), true)?;
                }
                for &rel in RO_PROTECTED_CWD_DIRS {
                    emit_seatbelt_deny_variants(&mut prof, "file-write* file-link file-clone", &root.join(rel), true)?;
                }
                for &rel in RO_PROTECTED_CWD_FILES {
                    emit_seatbelt_deny_variants(&mut prof, "file-write* file-link file-clone", &root.join(rel), false)?;
                }
                let dot_git = root.join(".git");
                if std::fs::symlink_metadata(&dot_git).is_ok_and(|m| m.file_type().is_dir()) {
                    // Existing `.git` dir: lock `.git` itself against `mv .git`/replacement while letting
                    // normal git ops write `.git/index.lock`; `.git/hooks` & `.git/config` stay RO!
                    emit_seatbelt_deny_variants(&mut prof, "file-write-unlink file-write-create", &dot_git, false)?;
                } else {
                    // Absent `.git` or git worktree `.git` regular file: deny creation/overwrite entirely!
                    emit_seatbelt_deny_variants(&mut prof, "file-write* file-link file-clone", &dot_git, true)?;
                }
            }
            if let Some(ref h) = lay.home {
                for &rel in RO_PROTECTED_HOME_DIRS {
                    let p = h.join(rel);
                    emit_seatbelt_deny_variants(&mut prof, "file-write* file-link file-clone", &p, true)?;
                    for (src, dest) in &lay.rw_agent_dirs {
                        if src != dest {
                            if let Ok(sub) = p.strip_prefix(dest) {
                                emit_seatbelt_deny_variants(&mut prof, "file-write* file-link file-clone", &src.join(sub), true)?;
                            }
                        }
                    }
                }
                for &rel in RO_PROTECTED_HOME_FILES {
                    let p = h.join(rel);
                    emit_seatbelt_deny_variants(&mut prof, "file-write* file-link file-clone", &p, false)?;
                    for (src, dest) in &lay.rw_agent_dirs {
                        if src != dest {
                            if let Ok(sub) = p.strip_prefix(dest) {
                                emit_seatbelt_deny_variants(&mut prof, "file-write* file-link file-clone", &src.join(sub), false)?;
                            }
                        }
                    }
                }
            }
            if let Some(ref al) = lay.audit_log_ro {
                emit_seatbelt_deny_variants(&mut prof, "file-write* file-link file-clone", al, false)?;
            }
            if let Some(ref exe) = lay.self_exe_ro {
                emit_seatbelt_deny_variants(&mut prof, "file-write* file-link file-clone", exe, false)?;
            }
        }
    }

    // Deny writes to discovered RO dirs/files + lock their intermediate ancestors against rename()/replace()!
    let mut unlink_locked_ancestors: Vec<PathBuf> = Vec::new();
    let collect_ancestors = |target: &Path, roots: &[&Path], out: &mut Vec<PathBuf>| {
        if roots.is_empty() {
            let mut cur = target.parent();
            while let Some(anc) = cur {
                if anc == Path::new("/") || anc.components().count() <= 1 {
                    break;
                }
                push_unique_path(out, anc.to_path_buf());
                cur = anc.parent();
            }
            return;
        }
        for &root in roots {
            if target.starts_with(root) && target != root {
                let mut cur = target.parent();
                while let Some(anc) = cur {
                    if anc == root || !anc.starts_with(root) {
                        break;
                    }
                    push_unique_path(out, anc.to_path_buf());
                    cur = anc.parent();
                }
            }
        }
    };
    let writable_roots: Vec<&Path> = layout
        .map(|l| {
            std::iter::once(l.cwd.as_path())
                .chain(l.extra_rw_paths.iter().map(PathBuf::as_path))
                .chain(l.rw_agent_dirs.iter().flat_map(|(s, d)| [s.as_path(), d.as_path()]))
                .collect()
        })
        .unwrap_or_default();

    if sandbox_mode {
        if let Some(lay) = layout {
            for root in std::iter::once(&lay.cwd).chain(lay.extra_rw_paths.iter()) {
                for &rel in RO_PROTECTED_CWD_PARENT_DIRS
                    .iter()
                    .chain(RO_PROTECTED_CWD_DIRS.iter())
                    .chain(RO_PROTECTED_CWD_FILES.iter())
                {
                    collect_ancestors(&root.join(rel), &writable_roots, &mut unlink_locked_ancestors);
                }
            }
            if let Some(ref h) = lay.home {
                for &rel in RO_PROTECTED_HOME_DIRS.iter().chain(RO_PROTECTED_HOME_FILES.iter()) {
                    let p = h.join(rel);
                    collect_ancestors(&p, &writable_roots, &mut unlink_locked_ancestors);
                    for (src, dest) in &lay.rw_agent_dirs {
                        if src != dest {
                            if let Ok(sub) = p.strip_prefix(dest) {
                                collect_ancestors(&src.join(sub), &writable_roots, &mut unlink_locked_ancestors);
                            }
                        }
                    }
                }
            }
            if let Some(ref al) = lay.audit_log_ro {
                collect_ancestors(al, &writable_roots, &mut unlink_locked_ancestors);
            }
            if let Some(ref exe) = lay.self_exe_ro {
                collect_ancestors(exe, &writable_roots, &mut unlink_locked_ancestors);
            }
        }
    }

    for dir in &ro_targets.dirs {
        collect_ancestors(dir, &writable_roots, &mut unlink_locked_ancestors);
        emit_seatbelt_deny_variants(&mut prof, "file-write* file-link file-clone", dir, true)?;
    }
    for file in &ro_targets.files {
        collect_ancestors(file, &writable_roots, &mut unlink_locked_ancestors);
        emit_seatbelt_deny_variants(&mut prof, "file-write* file-link file-clone", file, false)?;
    }
    for dir in &cloak_targets.dirs {
        collect_ancestors(dir, &writable_roots, &mut unlink_locked_ancestors);
        emit_seatbelt_deny_variants(&mut prof, "file-read* file-write* file-clone file-link", dir, true)?;
    }
    for file in &cloak_targets.files {
        collect_ancestors(file, &writable_roots, &mut unlink_locked_ancestors);
        emit_seatbelt_deny_variants(&mut prof, "file-read* file-write* file-clone file-link", file, false)?;
    }
    for anc in unlink_locked_ancestors {
        emit_seatbelt_deny_variants(&mut prof, "file-write-unlink file-write-create", &anc, false)?;
    }
    Ok(prof)
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct NetnsBridgeConfig {
    mappings: Vec<(u16, PathBuf)>,
    stage_files: Vec<(PathBuf, PathBuf)>,
    timeout_secs: u64,
    child_cmd: Vec<String>,
}

fn parse_netns_bridge_args(args: &[String]) -> Result<NetnsBridgeConfig, String> {
    let mut mappings: Vec<(u16, PathBuf)> = Vec::new();
    let mut stage_files: Vec<(PathBuf, PathBuf)> = Vec::new();
    let mut timeout_secs: u64 = DEFAULT_RUN_TIMEOUT_SECS;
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
        } else if a == "--stage-file" || a.starts_with("--stage-file=") {
            let spec = take_flag_val(args, &mut i, "--stage-file")?;
            let (src_str, dst_str) = spec
                .split_once('=')
                .ok_or_else(|| format!("invalid --stage-file '{spec}' (expected <src>=<dest>)"))?;
            if src_str.is_empty()
                || dst_str.is_empty()
                || src_str.bytes().any(|b| matches!(b, b'\0' | b'\r' | b'\n'))
                || dst_str.bytes().any(|b| matches!(b, b'\0' | b'\r' | b'\n'))
            {
                return Err(format!("invalid --stage-file path '{spec}'"));
            }
            stage_files.push((PathBuf::from(src_str), PathBuf::from(dst_str)));
        } else if a == "--timeout-secs" || a.starts_with("--timeout-secs=") {
            let raw = take_flag_val(args, &mut i, "--timeout-secs")?;
            let n: u64 = raw.parse().map_err(|_| format!("invalid --timeout-secs '{raw}'"))?;
            if !(1..=MAX_RUN_TIMEOUT_SECS).contains(&n) {
                return Err(format!("--timeout-secs must be in 1..={MAX_RUN_TIMEOUT_SECS}"));
            }
            timeout_secs = n;
        } else {
            return Err(format!("unknown _netns-bridge flag '{a}'"));
        }
        i += 1;
    }
    let child_cmd = child_cmd.ok_or("_netns-bridge requires '-- <command> [args...]'")?;
    Ok(NetnsBridgeConfig { mappings, stage_files, timeout_secs, child_cmd })
}

#[cfg(unix)]
struct BridgeConnPermit {
    active: Arc<std::sync::atomic::AtomicUsize>,
}

#[cfg(unix)]
impl BridgeConnPermit {
    fn try_acquire(active: &Arc<std::sync::atomic::AtomicUsize>, max: usize) -> Option<Self> {
        use std::sync::atomic::Ordering;
        let prev = active.fetch_add(1, Ordering::AcqRel);
        if prev >= max {
            active.fetch_sub(1, Ordering::AcqRel);
            None
        } else {
            Some(Self { active: Arc::clone(active) })
        }
    }
}

#[cfg(unix)]
impl Drop for BridgeConnPermit {
    fn drop(&mut self) {
        self.active.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }
}

#[cfg(unix)]
fn is_transient_accept_err(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::Interrupted
            | std::io::ErrorKind::WouldBlock
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::ConnectionReset
    )
}

#[cfg(unix)]
fn relay_tcp_unix_bidirectional(
    tcp: std::net::TcpStream,
    unix: std::os::unix::net::UnixStream,
    timeout_secs: u64,
    is_host_bridge: bool,
) {
    use std::net::Shutdown;
    let idle = Some(std::time::Duration::from_secs(timeout_secs.clamp(1, MAX_RUN_TIMEOUT_SECS)));
    let half_close_grace = Some(std::time::Duration::from_secs(5));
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
    // Direction-aware half-close:
    // - On host bridge: `tcp` is upstream proxy (server) and `unix` is sandbox client.
    //   When server (`tcp_r`) hits EOF, shorten client-request (`unix_w` shares socket with `unix_r`)
    //   read timeout to 5s so abandoned half-open clients cannot pin bridge permits, while keeping
    //   full `idle` timeout on server->client streaming responses!
    // - On inner bridge: `tcp` is sandbox client and `unix` is host proxy (server).
    //   When server (`unix_r`) hits EOF, shorten client-request (`tcp_w` shares socket with `tcp_r`)
    //   read timeout to 5s while keeping full `idle` on server->client responses!
    let Ok(handle) = thread::Builder::new().name("np-sb-copy".into()).spawn(move || {
        let _ = std::io::copy(&mut tcp_r, &mut unix_w);
        let _ = unix_w.shutdown(Shutdown::Write);
        if is_host_bridge {
            let _ = unix_w.set_read_timeout(half_close_grace);
        }
    }) else {
        // Do NOT block for timeout_secs if helper thread spawn fails!
        return;
    };
    let _ = std::io::copy(&mut unix_r, &mut tcp_w);
    let _ = tcp_w.shutdown(Shutdown::Write);
    if !is_host_bridge {
        let _ = tcp_w.set_read_timeout(half_close_grace);
    }
    let _ = handle.join();
}

#[cfg(unix)]
fn random_128bit_hex() -> Result<String, String> {
    use std::io::Read;
    let mut buf = [0u8; 16];
    let mut f = std::fs::File::open("/dev/urandom")
        .map_err(|e| format!("open /dev/urandom for sandbox temp dir: {e}"))?;
    f.read_exact(&mut buf)
        .map_err(|e| format!("read /dev/urandom for sandbox temp dir: {e}"))?;
    let mut hex = String::with_capacity(32);
    for b in buf {
        use std::fmt::Write;
        let _ = write!(hex, "{b:02x}");
    }
    Ok(hex)
}

#[cfg(unix)]
struct PrivateTempDirGuard {
    dir: PathBuf,
}

#[cfg(unix)]
impl Drop for PrivateTempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[cfg(unix)]
fn create_private_random_dir_0700(prefix: &str) -> Result<PrivateTempDirGuard, String> {
    let rand_hex = random_128bit_hex()?;
    let env_tmp = std::env::temp_dir();
    let base_tmp = if cfg!(target_os = "linux") && std::fs::metadata("/tmp").is_ok_and(|m| m.is_dir()) {
        PathBuf::from("/tmp")
    } else if std::fs::metadata(&env_tmp).is_ok_and(|m| m.is_dir()) {
        env_tmp
    } else {
        PathBuf::from("/tmp")
    };
    let dir = base_tmp.join(format!("{prefix}-{rand_hex}"));
    // Atomic non-recursive mkdir(0700) — fails closed on EEXIST (defeats /tmp symlink/pre-create race!)
    platform::create_dir_0700(&dir)
        .map_err(|e| format!("create private 0700 dir '{}': {e}", dir.display()))?;
    let meta = std::fs::symlink_metadata(&dir)
        .map_err(|e| format!("stat private dir '{}': {e}", dir.display()))?;
    if !meta.file_type().is_dir() || meta.file_type().is_symlink() || !platform::is_private_key_mode_ok(&meta) {
        let _ = std::fs::remove_dir_all(&dir);
        return Err(format!("private dir '{}' failed 0700 ownership/mode verification (fail-closed)", dir.display()));
    }
    if let Ok(Some(euid)) = platform::current_process_euid() {
        if platform::metadata_uid(&meta) != Some(euid) {
            let _ = std::fs::remove_dir_all(&dir);
            return Err(format!("private dir '{}' uid mismatch (fail-closed)", dir.display()));
        }
    }
    Ok(PrivateTempDirGuard { dir })
}

#[cfg(target_os = "linux")]
struct HostSandboxUnixBridge {
    _dir_guard: PrivateTempDirGuard,
    dir: PathBuf,
    mappings: Vec<(u16, PathBuf)>,
}

#[cfg(target_os = "linux")]
fn start_host_sandbox_unix_bridge(
    ports: &[u16],
    timeout_secs: u64,
) -> Result<HostSandboxUnixBridge, String> {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::AtomicUsize;

    let guard = create_private_random_dir_0700("np-sb")?;
    let dir = std::fs::canonicalize(&guard.dir).unwrap_or_else(|_| guard.dir.clone());

    let mut uniq_ports: Vec<u16> = ports.to_vec();
    uniq_ports.sort_unstable();
    uniq_ports.dedup();

    let global_active = Arc::new(AtomicUsize::new(0));
    let mut mappings = Vec::with_capacity(uniq_ports.len());
    for port in uniq_ports {
        let sock_path = dir.join(format!("p-{port}.sock"));
        let listener = UnixListener::bind(&sock_path)
            .map_err(|e| format!("bind sandbox bridge socket '{}': {e}", sock_path.display()))?;
        let _ = std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600));
        let active = Arc::clone(&global_active);
        let connect_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
        thread::Builder::new()
            .name(format!("np-sb-host-{port}"))
            .spawn(move || loop {
                match listener.accept() {
                    Ok((unix_stream, _)) => {
                        let Some(permit) = BridgeConnPermit::try_acquire(&active, BRIDGE_GLOBAL_MAX_CONNS) else {
                            drop(unix_stream);
                            continue;
                        };
                        let _ = thread::Builder::new().name("np-sb-relay".into()).spawn(move || {
                            let _permit = permit;
                            if let Ok(tcp_stream) = std::net::TcpStream::connect_timeout(
                                &connect_addr,
                                std::time::Duration::from_secs(5),
                            ) {
                                relay_tcp_unix_bidirectional(tcp_stream, unix_stream, timeout_secs, true);
                            }
                        });
                    }
                    Err(e) if is_transient_accept_err(&e) => continue,
                    Err(_) => {
                        thread::sleep(std::time::Duration::from_millis(50));
                    }
                }
            })
            .map_err(|e| format!("spawn sandbox host bridge thread: {e}"))?;
        mappings.push((port, sock_path));
    }

    Ok(HostSandboxUnixBridge {
        _dir_guard: guard,
        dir,
        mappings,
    })
}

/// Internal helper executed inside Linux `bwrap --unshare-all` to bind loopback proxy ports
/// (both `127.0.0.1` and best-effort `[::1]`) inside the isolated network namespace, materialize
/// any RO-staged single-file agent configs into the sandbox's own size-capped `$HOME` tmpfs,
/// and relay traffic strictly over host Unix domain sockets to Nullplane's proxies.
pub fn run_netns_bridge_cli(args: &[String]) -> Result<i32, String> {
    let cfg = parse_netns_bridge_args(args)?;
    #[cfg(unix)]
    {
        use std::os::unix::net::UnixStream;
        use std::sync::atomic::AtomicUsize;

        // Materialize RO-staged single files (e.g. ~/.claude.json) into the sandbox's own size-capped
        // tmpfs BEFORE execing the child so host /tmp is NEVER writable from inside the sandbox!
        for (src, dst) in &cfg.stage_files {
            if let Some(parent) = dst.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            std::fs::copy(src, dst)
                .map_err(|e| format!("_netns-bridge materialize '{}' -> '{}': {e}", src.display(), dst.display()))?;
            let _ = platform::set_path_mode(dst, 0o600);
        }

        let timeout_secs = cfg.timeout_secs;
        let global_active = Arc::new(AtomicUsize::new(0));
        // Bind EVERY mapped loopback port BEFORE spawning the child (zero startup race!).
        let mut bound_listeners: Vec<(TcpListener, PathBuf)> = Vec::with_capacity(cfg.mappings.len() * 2);
        for (port, sock_path) in cfg.mappings {
            let l4 = TcpListener::bind(("127.0.0.1", port))
                .map_err(|e| format!("_netns-bridge bind 127.0.0.1:{port}: {e}"))?;
            bound_listeners.push((l4, sock_path.clone()));
            if let Ok(l6) = TcpListener::bind(("::1", port)) {
                bound_listeners.push((l6, sock_path));
            }
        }

        for (listener, sock_path) in bound_listeners {
            let active = Arc::clone(&global_active);
            thread::Builder::new()
                .name("np-sb-inner".into())
                .spawn(move || loop {
                    match listener.accept() {
                        Ok((tcp_stream, _)) => {
                            let Some(permit) = BridgeConnPermit::try_acquire(&active, BRIDGE_GLOBAL_MAX_CONNS) else {
                                drop(tcp_stream);
                                continue;
                            };
                            let sp = sock_path.clone();
                            let _ = thread::Builder::new().name("np-sb-in-relay".into()).spawn(move || {
                                let _permit = permit;
                                if let Ok(unix_stream) = UnixStream::connect(&sp) {
                                    relay_tcp_unix_bidirectional(tcp_stream, unix_stream, timeout_secs, false);
                                }
                            });
                        }
                        Err(e) if is_transient_accept_err(&e) => continue,
                        Err(_) => {
                            thread::sleep(std::time::Duration::from_millis(50));
                        }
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
        let os_desc = if cfg!(target_os = "linux") {
            "Linux bwrap default-deny RO OS + empty /run & $HOME + ephemeral agent overlay + --unshare-all --new-session --cap-drop ALL --disable-userns"
        } else if cfg!(target_os = "macos") {
            "macOS Seatbelt default-deny writes & $HOME reads + deny network* (TCP proxy ports only) + signal/TIOCSTI/XPC lockdown"
        } else {
            "unsupported on this OS (requires Linux bwrap or macOS sandbox-exec; fails closed)"
        };
        let _ = writeln!(
            s,
            "  Sandbox     : kernel-enforced v2.4 ({os_desc}; {rc} RO config/state path(s))"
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

#[derive(Clone, Debug)]
struct PersistenceGuardEntry {
    root: PathBuf,
    rel: PathBuf,
    path: PathBuf,
    existed: bool,
    #[cfg(unix)]
    dev_ino: Option<(u64, u64)>,
}

enum SafeLstatResult {
    Found(std::fs::Metadata),
    NotFound,
    IntermediateSymlink(PathBuf),
    Err(std::io::Error),
}

/// Strictly read-only, component-by-component `lstat` from `root` down through `rel`.
/// NEVER follows an intermediate symlink and NEVER mutates, chmods, or deletes any user file!
fn lstat_no_intermediate_symlinks(root: &Path, rel: &Path) -> SafeLstatResult {
    let mut cur = root.to_path_buf();
    let comps: Vec<std::ffi::OsString> = rel
        .components()
        .filter_map(|c| match c {
            std::path::Component::Normal(s) => Some(s.to_os_string()),
            _ => None,
        })
        .collect();
    if comps.is_empty() {
        return match std::fs::symlink_metadata(&cur) {
            Ok(m) => SafeLstatResult::Found(m),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound || e.kind() == std::io::ErrorKind::NotADirectory => SafeLstatResult::NotFound,
            Err(e) => SafeLstatResult::Err(e),
        };
    }
    for (idx, comp) in comps.iter().enumerate() {
        cur.push(comp);
        match std::fs::symlink_metadata(&cur) {
            Ok(meta) => {
                let is_last = idx + 1 == comps.len();
                if is_last {
                    return SafeLstatResult::Found(meta);
                }
                if meta.file_type().is_symlink() {
                    return SafeLstatResult::IntermediateSymlink(cur);
                }
                if !meta.file_type().is_dir() {
                    return SafeLstatResult::NotFound;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound || e.kind() == std::io::ErrorKind::NotADirectory => {
                return SafeLstatResult::NotFound;
            }
            Err(e) => return SafeLstatResult::Err(e),
        }
    }
    SafeLstatResult::NotFound
}

struct WorkspacePersistenceDropGuard {
    entries: Vec<PersistenceGuardEntry>,
    armed: bool,
}

impl WorkspacePersistenceDropGuard {
    fn verify_and_disarm(mut self) -> Result<(), String> {
        self.armed = false;
        verify_workspace_persistence_readonly(&self.entries)
    }
}

impl Drop for WorkspacePersistenceDropGuard {
    fn drop(&mut self) {
        if self.armed {
            if let Err(e) = verify_workspace_persistence_readonly(&self.entries) {
                eprintln!("[nullplane sandbox] {e}");
            }
        }
    }
}

/// Strictly read-only pre-spawn persistence snapshot for `--sandbox`: rejects symlinks and
/// unreadable protected workspace execution configs (`.git`, `core.hooksPath`, `.claude*`,
/// `.vscode*`, `.cursor*`, `.cargo*`, `.husky`, `.githooks`, `.direnv`, `.mcp.json`, `.npmrc`,
/// `.envrc`, etc.) and records pre-existing `(dev, ino)` without ever modifying or deleting user data!
fn snapshot_workspace_persistence_guard(roots: &[PathBuf]) -> Result<Vec<PersistenceGuardEntry>, String> {
    let mut entries = Vec::new();
    for root in roots {
        let mut rels: Vec<PathBuf> = vec![PathBuf::from(".git")];
        for &r in RO_PROTECTED_CWD_PARENT_DIRS
            .iter()
            .chain(RO_PROTECTED_CWD_DIRS.iter())
            .chain(RO_PROTECTED_CWD_FILES.iter())
        {
            rels.push(PathBuf::from(r));
        }
        // Also track custom workspace-internal `core.hooksPath` from `.git/config` if configured!
        if let Ok(cfg_txt) = std::fs::read_to_string(root.join(".git/config")) {
            for line in cfg_txt.lines() {
                if let Some((k, v)) = line.trim().split_once('=') {
                    if k.trim().eq_ignore_ascii_case("hookspath") {
                        let raw_hp = v.trim().trim_matches('"').trim_matches('\'');
                        if !raw_hp.is_empty() {
                            let hp_path = PathBuf::from(raw_hp);
                            let hp_abs = if hp_path.is_absolute() { hp_path } else { root.join(hp_path) };
                            if let Ok(hp_canon) = std::fs::canonicalize(&hp_abs) {
                                if let Ok(rel_hp) = hp_canon.strip_prefix(root) {
                                    if !rel_hp.as_os_str().is_empty() && !rels.iter().any(|x| x == rel_hp) {
                                        rels.push(rel_hp.to_path_buf());
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        for rel in rels {
            let p = root.join(&rel);
            match lstat_no_intermediate_symlinks(root, &rel) {
                SafeLstatResult::Found(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(format!(
                            "refusing --sandbox: protected workspace config '{}' is a symlink (fail-closed against symlink persistence bypass)",
                            p.display()
                        ));
                    }
                    #[cfg(unix)]
                    let dev_ino = {
                        use std::os::unix::fs::MetadataExt;
                        Some((meta.dev(), meta.ino()))
                    };
                    entries.push(PersistenceGuardEntry {
                        root: root.clone(),
                        rel,
                        path: p,
                        existed: true,
                        #[cfg(unix)]
                        dev_ino,
                    });
                }
                SafeLstatResult::IntermediateSymlink(sym) => {
                    return Err(format!(
                        "refusing --sandbox: intermediate path '{}' under protected config '{}' is a symlink (fail-closed)",
                        sym.display(),
                        p.display()
                    ));
                }
                SafeLstatResult::NotFound => {
                    entries.push(PersistenceGuardEntry {
                        root: root.clone(),
                        rel,
                        path: p,
                        existed: false,
                        #[cfg(unix)]
                        dev_ino: None,
                    });
                }
                SafeLstatResult::Err(e) => {
                    return Err(format!(
                        "refusing --sandbox: cannot inspect protected workspace path '{}' ({e}; fail-closed)",
                        p.display()
                    ));
                }
            }
        }
    }
    Ok(entries)
}

/// Strictly READ-ONLY post-exit persistence verification (ZERO file deletion, ZERO chmod on user
/// data, ZERO symlink traversal!). Alerts loudly and fails closed (non-zero exit) if the sandboxed
/// child created a new sensitive workspace config, planted a symlink, or altered a protected inode
/// so the developer can inspect and decide before running unsandboxed tools.
fn verify_workspace_persistence_readonly(entries: &[PersistenceGuardEntry]) -> Result<(), String> {
    let mut violations: Vec<String> = Vec::new();
    let mut reported_paths: Vec<PathBuf> = Vec::new();
    let mut push_unique_violation = |key: PathBuf, msg: String| {
        if !reported_paths.iter().any(|p| p == &key) {
            reported_paths.push(key);
            violations.push(msg);
        }
    };
    // Iterate parent-first so a newly created parent dir/symlink is reported cleanly once
    // without ever dereferencing through an intermediate symlink on the host!
    for entry in entries {
        match lstat_no_intermediate_symlinks(&entry.root, &entry.rel) {
            SafeLstatResult::IntermediateSymlink(sym) => {
                push_unique_violation(
                    sym.clone(),
                    format!(
                        "sandboxed child planted symlink '{}' (not deleted; inspect before running tools outside --sandbox)",
                        sym.display()
                    ),
                );
            }
            SafeLstatResult::Found(meta) => {
                if !entry.existed {
                    let kind = if meta.file_type().is_symlink() {
                        "symlink"
                    } else if meta.file_type().is_dir() {
                        "directory"
                    } else {
                        "file"
                    };
                    push_unique_violation(
                        entry.path.clone(),
                        format!(
                            "sandboxed child created sensitive config {kind} '{}' (not auto-deleted; inspect before running tools outside --sandbox)",
                            entry.path.display()
                        ),
                    );
                } else if meta.file_type().is_symlink() {
                    push_unique_violation(
                        entry.path.clone(),
                        format!(
                            "sandboxed child replaced protected path '{}' with a symlink (inspect immediately)",
                            entry.path.display()
                        ),
                    );
                } else {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::MetadataExt;
                        if entry.dev_ino != Some((meta.dev(), meta.ino())) {
                            push_unique_violation(
                                entry.path.clone(),
                                format!(
                                    "sandboxed child replaced inode of protected path '{}' (inspect immediately)",
                                    entry.path.display()
                                ),
                            );
                        }
                    }
                }
            }
            SafeLstatResult::NotFound => {
                if entry.existed {
                    push_unique_violation(
                        entry.path.clone(),
                        format!(
                            "sandboxed child deleted protected path '{}' (inspect immediately)",
                            entry.path.display()
                        ),
                    );
                }
            }
            SafeLstatResult::Err(e) => {
                push_unique_violation(
                    entry.path.clone(),
                    format!(
                        "cannot inspect protected path '{}' after --sandbox exit ({e}; workspace permissions may have been altered)",
                        entry.path.display()
                    ),
                );
            }
        }
    }
    if violations.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "workspace persistence alert after --sandbox exit (no user files were deleted; review manually): {}",
            violations.join("; ")
        ))
    }
}

pub fn run_cli(args: &[String]) -> Result<i32, String> {
    let Some(cfg) = parse_run_args(args)? else { return Ok(0); };
    let saved_policies = load_saved_policies_from_paths(&default_saved_policy_paths());
    let allow_domains = resolve_allow_domains_with_policies(&cfg, &saved_policies);
    let deny_domains = resolve_deny_domains_with_policies(&cfg, &saved_policies);
    let fail_closed_unproxied =
        !cfg.allow_unproxied_db && (cfg.mode == EgressMode::Enforce || cfg.preset == RunPreset::Readonly);
    let db_scan = if cfg.no_db {
        DbEnvScanResult::default()
    } else {
        inspect_db_env_vars_from(std::env::vars(), fail_closed_unproxied)
    };
    let cwd = std::env::current_dir().ok();
    let home = platform::home_dir();

    // Early preflight BEFORE opening audit.jsonl or spawning any proxy threads!
    if cfg.hide_secrets || cfg.sandbox {
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            return Err(
                "--sandbox / --hide-secrets is supported on Linux (bubblewrap 'bwrap') and macOS ('sandbox-exec'); on this OS use WSL2/container isolation (fail-closed)".into()
            );
        }
        #[cfg(target_os = "linux")]
        if !cfg.dry_run && find_bwrap_binary().is_none() {
            return Err(
                "--sandbox / --hide-secrets on Linux requires bubblewrap ('bwrap') on PATH; install 'bubblewrap' (fail-closed)".into()
            );
        }
        #[cfg(target_os = "macos")]
        if !cfg.dry_run && !std::fs::metadata("/usr/bin/sandbox-exec").is_ok_and(|m| m.is_file()) {
            return Err(
                "--sandbox / --hide-secrets on macOS requires /usr/bin/sandbox-exec (fail-closed)".into()
            );
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if cfg.sandbox && home.is_none() {
            return Err("--sandbox requires HOME to be set so $HOME isolation can be enforced (fail-closed)".into());
        }
    }

    let preflight_layout = if cfg.sandbox {
        let self_exe_opt = std::env::current_exe().ok();
        Some(discover_sandbox_fs_layout(
            cwd.as_deref(),
            home.as_deref(),
            &cfg.rw_paths,
            self_exe_opt.as_deref(),
            None,
            cfg.audit_log.as_deref(),
        )?)
    } else {
        None
    };
    let extra_rw_roots: Vec<PathBuf> = preflight_layout
        .as_ref()
        .map(|l| l.extra_rw_paths.clone())
        .unwrap_or_default();
    let effective_cwd: Option<PathBuf> = preflight_layout
        .as_ref()
        .map(|l| l.cwd.clone())
        .or_else(|| cwd.clone());
    let effective_home: Option<PathBuf> = preflight_layout
        .as_ref()
        .and_then(|l| l.home.clone())
        .or_else(|| home.clone());
    let cloak_targets = if cfg.hide_secrets {
        Some(discover_secret_cloak_targets_with_rw(
            effective_cwd.as_deref(),
            effective_home.as_deref(),
            &extra_rw_roots,
            &cfg.hide_paths,
        )?)
    } else {
        None
    };
    if cfg.dry_run {
        let ro_preview = if cfg.sandbox {
            Some(discover_ro_protected_paths_with_rw(
                effective_cwd.as_deref(),
                effective_home.as_deref(),
                &extra_rw_roots,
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
    let persistence_guard = if cfg.sandbox {
        let mut guard_roots: Vec<PathBuf> = Vec::new();
        if let Some(ref lay) = preflight_layout {
            guard_roots.push(lay.cwd.clone());
            guard_roots.extend(lay.extra_rw_paths.iter().cloned());
        }
        Some(WorkspacePersistenceDropGuard {
            entries: snapshot_workspace_persistence_guard(&guard_roots)?,
            armed: true,
        })
    } else {
        None
    };
    let audit = open_shield_audit_ledger(cfg.audit_log.as_deref(), cfg.audit_log_explicit)?;
    let mut preflight_layout = preflight_layout;
    // Refresh audit_log_ro after open_shield_audit_ledger creates a brand-new audit file in $PWD.
    if let (Some(lay), Some(al)) = (&mut preflight_layout, &cfg.audit_log) {
        if lay.audit_log_ro.is_none() && std::fs::metadata(al).is_ok_and(|m| m.is_file()) {
            let resolved = std::fs::canonicalize(al).unwrap_or_else(|_| al.clone());
            if resolved.starts_with(&lay.cwd) || lay.extra_rw_paths.iter().any(|r| resolved.starts_with(r)) {
                validate_cloak_path_str(&resolved)?;
                lay.audit_log_ro = Some(resolved);
            }
        }
    }
    let egress_h = if cfg.no_egress {
        None
    } else {
        Some(start_shield_egress_with_domains(&cfg, allow_domains, deny_domains, audit.clone())?)
    };
    let (db_list, db_pool) = if cfg.no_db { (Vec::new(), None) } else { start_shield_db_proxies(&cfg, &db_scan.targets, audit.clone())? };

    let ro_targets = if cfg.sandbox {
        discover_ro_protected_paths_with_rw(
            effective_cwd.as_deref(),
            effective_home.as_deref(),
            &extra_rw_roots,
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
    #[cfg(unix)]
    let _sandbox_staging_guard: Option<PrivateTempDirGuard>;
    #[cfg(target_os = "macos")]
    let mut macos_sandbox_tmpdir: Option<PathBuf> = None;

    let mut cmd = if let Some(ref targets) = cloak_targets {
        #[cfg(target_os = "linux")]
        {
            let bwrap = find_bwrap_binary().ok_or_else(|| {
                "--sandbox / --hide-secrets on Linux requires bubblewrap ('bwrap') on PATH; install 'bubblewrap' (fail-closed)".to_string()
            })?;
            let bwrap_args = if cfg.sandbox {
                let caps = probe_bwrap_caps(&bwrap);
                let self_exe = std::env::current_exe()
                    .map_err(|e| format!("locate current nullplane binary for --sandbox bridge: {e}"))?;
                let self_exe_canon = std::fs::canonicalize(&self_exe).unwrap_or(self_exe);
                let bridge = start_host_sandbox_unix_bridge(&proxy_ports, cfg.timeout_secs)?;
                let mut layout = match preflight_layout {
                    Some(l) => l,
                    None => discover_sandbox_fs_layout(
                        cwd.as_deref(),
                        home.as_deref(),
                        &cfg.rw_paths,
                        Some(&self_exe_canon),
                        Some(&bridge.dir),
                        cfg.audit_log.as_deref(),
                    )?,
                };
                layout.bridge_dir = Some(bridge.dir.clone());
                // Stage ephemeral 0600 copies of single-file agent configs (e.g. ~/.claude.json)
                // so the sandboxed agent can update runtime state without poisoning host mcpServers!
                // Fail closed if staging fails (never silently fall back to host RW bind!).
                if !caps.tmp_overlay && !layout.rw_agent_dirs.is_empty() {
                    eprintln!(
                        "[nullplane run] NOTE: bubblewrap lacks --tmp-overlay (upgrade to bwrap >= 0.8.0); mounting agent config dirs read-only to prevent host persistence."
                    );
                } else if caps.tmp_overlay {
                    eprintln!(
                        "[nullplane run] sandbox active: workspace RW; .git & agent state (~/.claude, ~/.codex, ~/.gemini) run in ephemeral overlay (commits & OAuth token rotations reset on exit)."
                    );
                }
                if !layout.rw_agent_files.is_empty() {
                    let stage = create_private_random_dir_0700("np-stage")?;
                    let stage_dir = std::fs::canonicalize(&stage.dir).unwrap_or_else(|_| stage.dir.clone());
                    for (idx, (src, dest)) in layout.rw_agent_files.iter().enumerate() {
                        let copy_path = stage_dir.join(format!("agent-file-{idx}"));
                        std::fs::copy(src, &copy_path).map_err(|e| {
                            format!(
                                "stage ephemeral copy of '{}' for --sandbox (fail-closed): {e}",
                                src.display()
                            )
                        })?;
                        let _ = platform::set_path_mode(&copy_path, 0o600);
                        layout.ephemeral_file_copies.push((copy_path, dest.clone()));
                    }
                    _sandbox_staging_guard = Some(stage);
                } else {
                    _sandbox_staging_guard = None;
                }
                let self_exe_str = validate_cloak_path_str(&self_exe_canon)?;
                let mut wrapped = vec![
                    self_exe_str,
                    "_netns-bridge".to_string(),
                    "--timeout-secs".to_string(),
                    cfg.timeout_secs.to_string(),
                ];
                for (port, sock_path) in &bridge.mappings {
                    let s = validate_cloak_path_str(sock_path)?;
                    wrapped.push("--map".to_string());
                    wrapped.push(format!("{port}={s}"));
                }
                for (staged_src, sandbox_dst) in &layout.ephemeral_file_copies {
                    let ss = validate_cloak_path_str(staged_src)?;
                    let sd = validate_cloak_path_str(sandbox_dst)?;
                    wrapped.push("--stage-file".to_string());
                    wrapped.push(format!("{ss}={sd}"));
                }
                wrapped.push("--".to_string());
                wrapped.extend(cfg.child_cmd.iter().cloned());
                let args = build_bwrap_sandbox_v2_args(&layout, targets, &ro_targets, caps, &wrapped)?;
                _host_unix_bridge = Some(bridge);
                args
            } else {
                _host_unix_bridge = None;
                _sandbox_staging_guard = None;
                build_bwrap_args(targets, &cfg.child_cmd)?
            };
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
            let stage = create_private_random_dir_0700("np-sb-mac")?;
            let stage_dir = std::fs::canonicalize(&stage.dir).unwrap_or_else(|_| stage.dir.clone());
            let child_tmp = stage_dir.join("tmp");
            platform::create_dir_0700(&child_tmp)
                .map_err(|e| format!("create macOS sandbox tmpdir: {e}"))?;
            let profile = build_macos_seatbelt_profile_with_options(
                targets,
                &ro_targets,
                preflight_layout.as_ref(),
                Some(&child_tmp),
                cfg.sandbox,
                &proxy_ports,
            )?;
            let profile_file = stage_dir.join("profile.sb");
            std::fs::write(&profile_file, profile.as_bytes())
                .map_err(|e| format!("write macOS Seatbelt profile: {e}"))?;
            let _ = platform::set_path_mode(&profile_file, 0o600);
            macos_sandbox_tmpdir = Some(child_tmp);
            _sandbox_staging_guard = Some(stage);
            let mut c = Command::new(sb);
            c.arg("-f").arg(&profile_file).arg("--").args(&cfg.child_cmd);
            c
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let _ = (targets, &ro_targets, &proxy_ports, &preflight_layout);
            return Err(
                "--sandbox / --hide-secrets is supported on Linux (bubblewrap 'bwrap') and macOS ('sandbox-exec'); on this OS use WSL2/container isolation (fail-closed)".into()
            );
        }
    } else {
        #[cfg(target_os = "linux")]
        {
            _host_unix_bridge = None;
        }
        #[cfg(unix)]
        {
            _sandbox_staging_guard = None;
        }
        let mut c = Command::new(&cfg.child_cmd[0]);
        if cfg.child_cmd.len() > 1 { c.args(&cfg.child_cmd[1..]); }
        c
    };
    cmd.env("NULLPLANE_SHIELD", "1").env("NULLPLANE_PRESET", cfg.preset.as_str());
    if cfg.sandbox {
        cmd.env("NULLPLANE_SANDBOX", "1");
        for &k in SANDBOX_SCRUB_ENV_VARS {
            cmd.env_remove(k);
        }
        for &k in SANDBOX_SCRUB_SECRET_ENV_VARS {
            if !cfg.pass_env.iter().any(|allowed| allowed == k) {
                cmd.env_remove(k);
            }
        }
        #[cfg(target_os = "linux")]
        {
            cmd.env("TMPDIR", "/tmp");
            if let Some(ref c) = effective_cwd {
                cmd.env("PWD", c);
            }
            if let Some(ref h) = effective_home {
                cmd.env("HOME", h);
            }
        }
        #[cfg(target_os = "macos")]
        if let Some(ref stmp) = macos_sandbox_tmpdir {
            cmd.env("TMPDIR", stmp)
                .env("XDG_CACHE_HOME", stmp.join("cache"))
                .env("npm_config_cache", stmp.join("npm-cache"))
                .env("UV_CACHE_DIR", stmp.join("uv-cache"))
                .env("PIP_CACHE_DIR", stmp.join("pip-cache"));
        }
    }
    if cfg.hide_secrets {
        cmd.env("NULLPLANE_HIDE_SECRETS", "1");
    }
    if !cfg.allow_telemetry {
        for &(k, v) in TELEMETRY_OPTOUT_ENV_VARS {
            cmd.env(k, v);
        }
        for &k in TELEMETRY_SCRUB_ENV_VARS {
            cmd.env_remove(k);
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
            "NPM_CONFIG_PROXY",
            "NPM_CONFIG_HTTPS_PROXY",
            "CARGO_HTTP_PROXY",
            "PIP_PROXY",
            "GLOBAL_AGENT_HTTP_PROXY",
        ] {
            cmd.env(k, &u);
        }
        // Scrub inherited proxy overrides/exclusions so traffic routes cleanly through our local proxy.
        for k in [
            "ALL_PROXY",
            "all_proxy",
            "npm_config_noproxy",
            "NPM_CONFIG_NOPROXY",
            "GLOBAL_AGENT_NO_PROXY",
        ] {
            cmd.env_remove(k);
        }
        let upper_np = std::env::var("NO_PROXY").ok();
        let lower_np = std::env::var("no_proxy").ok();
        let no_p = resolve_no_proxy_pair(cfg.mode, upper_np.as_deref(), lower_np.as_deref());
        cmd.env("NO_PROXY", &no_p).env("no_proxy", &no_p);
        cmd.env("NODE_USE_ENV_PROXY", "1");
    }
    for d in &db_list { cmd.env(&d.env_var, &d.rewritten_url); }

    let status = cmd.status().map_err(|e| format!("failed to execute '{}': {e}", cfg.child_cmd[0]))?;
    if let Some(guard) = persistence_guard {
        guard.verify_and_disarm()?;
    }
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
            deny_hosts: Vec::new(),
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
            rw_paths: Vec::new(),
            pass_env: Vec::new(),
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
        assert_eq!(pg.rewrite_to_loopback(41234), "postgres://u:s3cr%40t!@127.0.0.1:41234/app?sslmode=disable&tok=sec");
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

        // Verify allow_ech, deny_domains, and timeout_secs propagate cleanly into start_shield_egress_with_domains
        let mut ech_cfg = test_cfg(RunPreset::Strict, false, true);
        ech_cfg.allow_ech = true;
        ech_cfg.timeout_secs = 900;
        let pol_with_deny = SovereignPolicy::parse_str(
            "egress_allow_domains = api.linear.app\negress_deny_domains = tracker.linear.app\n",
        )
        .unwrap();
        let deny_from_pol = resolve_deny_domains_with_policies(&ech_cfg, &[pol_with_deny]);
        assert!(deny_from_pol.contains(&"tracker.linear.app".into()));
        let (_port, st) = start_shield_egress_with_domains(&ech_cfg, from_files, deny_from_pol, None).unwrap();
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
            "cdn.siftscience.com",
            "api3.siftscience.com",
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
        let expected_tel_line = format!(
            "Telemetry   : blocked ({} opt-out env vars + {} denied telemetry hosts",
            TELEMETRY_OPTOUT_ENV_VARS.len(),
            DEFAULT_TELEMETRY_DENY_DOMAINS.len()
        );
        assert!(dry_default.contains(&expected_tel_line), "unexpected dry-run telemetry line: {dry_default}");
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
        // 1. Filename classifier: cloaks real .env files, .envrc, .dev.vars, *.env, preserves safe templates/examples!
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
            ".envrc",
            ".dev.vars",
            "prod.env",
            "staging.env",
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
            "example.env",
            "sample.env",
            "template.env",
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
        let base_raw = std::env::temp_dir().join(format!("np-hide-sec-{}-{ts}", std::process::id()));
        std::fs::create_dir_all(&base_raw).unwrap();
        let base = std::fs::canonicalize(&base_raw).unwrap_or(base_raw);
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
        assert_eq!(
            &bwrap_args[..9],
            &["--dev-bind", "/", "/", "--unshare-user-try", "--unshare-pid", "--proc", "/proc", "--new-session", "--die-with-parent"]
        );
        assert!(bwrap_args.windows(2).any(|w| w[0] == "--tmpfs" && w[1].ends_with(".ssh")));
        assert!(bwrap_args.windows(2).any(|w| w[0] == "--remount-ro" && w[1].ends_with(".ssh")));
        assert!(bwrap_args.windows(3).any(|w| w[0] == "--ro-bind" && w[1] == "/dev/null" && w[2].ends_with(".env")));
        assert_eq!(&bwrap_args[bwrap_args.len() - 3..], &["--", "claude", "--help"]);

        let sb_prof = build_macos_seatbelt_profile(&targets).unwrap();
        assert!(sb_prof.starts_with("(version 1)\n(allow default)\n"));
        assert!(sb_prof.contains("(deny file-read* file-write* file-clone file-link (subpath \""));
        assert!(sb_prof.contains("(deny file-read* file-write* file-clone file-link (literal \""));
        assert!(sb_prof.contains(".ssh\")"));
        assert!(sb_prof.contains(".env\")"));
        assert!(!sb_prof.contains(".env.example"));

        // 5. Dry-run output shows OS-cloaked counts cleanly
        let mut dry_cfg = test_cfg(RunPreset::Vibe, false, true);
        dry_cfg.hide_secrets = true;
        let dry_txt = render_dry_run_plan_with_details(&dry_cfg, &resolve_allow_domains(&dry_cfg), &[], &[], Some(&targets), None);
        let expected_sec_line = format!(
            "Secrets     : OS-cloaked ({} secret file(s), {} credential dir(s) hidden; .env.example kept readable)",
            targets.files.len(),
            targets.dirs.len()
        );
        assert!(dry_txt.contains(&expected_sec_line), "unexpected dry-run secrets line: {dry_txt}");

        // 5b. Full --sandbox v2.1 kernel isolation: default-deny RO OS, empty /run & $HOME,
        //     ancestor CWD/--rw-path rejection, ephemeral agent overlay, RO-after-RW ordering,
        //     hidden ~/.nullplane NOT re-exposed, --unshare-all --new-session --cap-drop ALL --disable-userns,
        //     macOS Seatbelt v2.1 default-deny network* / $HOME reads / writes + signal/TIOCSTI/XPC lockdown!
        let sb_cli = parse_run_args(&[
            "--sandbox".into(),
            "--deny-host".into(),
            "tracker.example.com".into(),
            "--pass-env".into(),
            "OPENAI_API_KEY".into(),
            "--".into(),
            "claude".into(),
        ])
        .unwrap()
        .unwrap();
        assert!(sb_cli.sandbox && sb_cli.hide_secrets);
        assert_eq!(sb_cli.deny_hosts, vec!["tracker.example.com"]);
        assert_eq!(sb_cli.pass_env, vec!["OPENAI_API_KEY"]);
        std::fs::create_dir_all(home.join(".nullplane")).unwrap();
        std::fs::create_dir_all(home.join(".local/bin")).unwrap();
        std::fs::create_dir_all(home.join(".claude")).unwrap();
        std::fs::create_dir_all(cwd.join(".git/hooks")).unwrap();
        std::fs::write(cwd.join(".git/config"), "[core]\n").unwrap();
        std::fs::write(cwd.join(".mcp.json"), "{\"mcpServers\":{}}\n").unwrap();
        let ro = discover_ro_protected_paths(Some(&cwd), Some(&home), &targets).unwrap();
        assert!(ro.dirs.iter().any(|p| p.ends_with(".nullplane")));
        assert!(ro.dirs.iter().any(|p| p.ends_with(".git/hooks")));
        assert!(ro.files.iter().any(|p| p.ends_with(".git/config")));
        assert!(ro.files.iter().any(|p| p.ends_with(".mcp.json")));
        assert!(!ro.files.iter().any(|p| p.ends_with(".claude.json")));

        // Broad CWD or --rw-path (== $HOME, ancestor of $HOME, root, /tmp) MUST fail closed!
        assert!(discover_sandbox_fs_layout(Some(&home), Some(&home), &[], None, None, None).is_err());
        assert!(discover_sandbox_fs_layout(Some(Path::new("/")), Some(&home), &[], None, None, None).is_err());
        assert!(discover_sandbox_fs_layout(Some(&base), Some(&home), &[], None, None, None).is_err());
        #[cfg(unix)]
        {
            assert!(discover_sandbox_fs_layout(Some(Path::new("/tmp")), Some(&home), &[], None, None, None).is_err());
            assert!(discover_sandbox_fs_layout(Some(&cwd), Some(&home), &[PathBuf::from("/tmp")], None, None, None).is_err());
        }

        let fake_bridge = base.join("bridge");
        std::fs::create_dir_all(&fake_bridge).unwrap();
        let in_cwd_audit = cwd.join("audit.jsonl");
        std::fs::write(&in_cwd_audit, "").unwrap();
        let mut layout = discover_sandbox_fs_layout(
            Some(&cwd),
            Some(&home),
            &[],
            Some(&cwd.join("fake-self-bin")),
            Some(&fake_bridge),
            Some(&in_cwd_audit),
        )
        .unwrap();
        assert!(layout.ro_toolchains.iter().any(|(_, d)| d.ends_with(".local/bin") || d.ends_with("bin")));
        assert!(layout.rw_agent_dirs.iter().any(|(_, d)| d.ends_with(".claude")));
        assert!(layout.rw_agent_files.iter().any(|(_, d)| d.ends_with(".claude.json")));
        assert!(layout.self_exe_ro.is_some());
        assert!(layout.audit_log_ro.is_some());
        layout.ephemeral_file_copies.push((base.join("staged-claude.json"), home.join(".claude.json")));

        let caps = BwrapCaps { tmp_overlay: true, disable_userns: true };
        let sb_bwrap = build_bwrap_sandbox_v2_args(
            &layout,
            &targets,
            &ro,
            caps,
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
        assert_eq!(&sb_bwrap[..3], &["--ro-bind", "/", "/"]);
        assert!(sb_bwrap.windows(2).any(|w| w[0] == "--tmpfs" && w[1] == "/dev/shm"));
        assert!(sb_bwrap.windows(2).any(|w| w[0] == "--tmpfs" && w[1] == "/run"));
        assert!(sb_bwrap.windows(2).any(|w| w[0] == "--tmpfs" && w[1] == "/tmp"));
        assert!(sb_bwrap.windows(2).any(|w| w[0] == "--tmpfs" && w[1].ends_with("home")));
        assert!(sb_bwrap.iter().any(|a| a == "--unshare-all"));
        assert!(sb_bwrap.iter().any(|a| a == "--unshare-user"));
        assert!(sb_bwrap.iter().any(|a| a == "--new-session"));
        assert!(sb_bwrap.iter().any(|a| a == "--disable-userns"));
        assert!(sb_bwrap.windows(2).any(|w| w[0] == "--cap-drop" && w[1] == "ALL"));
        // Agent dirs + .git use ephemeral --tmp-overlay, single-file agent state uses RO-staged copy
        // (copied into sandbox tmpfs by _netns-bridge --stage-file), bridge dir is --ro-bind!
        assert!(sb_bwrap.windows(2).any(|w| w[0] == "--tmp-overlay" && w[1].ends_with(".claude")));
        assert!(sb_bwrap.windows(2).any(|w| w[0] == "--tmp-overlay" && w[1].ends_with(".git")));
        assert!(sb_bwrap.windows(3).any(|w| w[0] == "--ro-bind" && w[1].ends_with("staged-claude.json") && w[2].ends_with("staged-claude.json")));
        assert!(sb_bwrap.windows(3).any(|w| w[0] == "--ro-bind" && w[1].ends_with("bridge") && w[2] == w[1]));
        assert!(sb_bwrap.windows(3).any(|w| w[0] == "--ro-bind" && w[1].ends_with(".mcp.json") && w[2] == w[1]));
        assert!(sb_bwrap.windows(3).any(|w| w[0] == "--ro-bind" && w[1].ends_with("audit.jsonl") && w[2] == w[1]));
        assert!(sb_bwrap.windows(3).any(|w| w[0] == "--ro-bind" && w[1] == "/dev/null" && w[2].ends_with(".env")));
        #[cfg(unix)]
        {
            assert!(sb_bwrap.windows(3).any(|w| w[0] == "--ro-bind" && w[1].ends_with(".local/bin") && w[2].ends_with(".local/bin")));
            assert!(sb_bwrap.windows(3).any(|w| w[0] == "--ro-bind" && w[1].ends_with(".git/hooks") && w[2] == w[1]));
        }
        // Hidden ~/.nullplane MUST NOT be re-exposed into the wiped $HOME tmpfs!
        assert!(!sb_bwrap.iter().any(|a| a.ends_with(".nullplane")));

        // Verify bwrap < 0.8.0 fallback (caps.tmp_overlay == false + no staged copies) mounts agent dirs,
        // ~/.claude.json, and .git strictly READ-ONLY (NEVER direct host RW --bind!) and skips missing .git/hooks tmpfs.
        let mut no_stage_layout = layout.clone();
        no_stage_layout.ephemeral_file_copies.clear();
        no_stage_layout.cloak_missing_git_hooks.push(cwd.join(".git/hooks"));
        let sb_bwrap_old = build_bwrap_sandbox_v2_args(
            &no_stage_layout,
            &targets,
            &ro,
            BwrapCaps { tmp_overlay: false, disable_userns: false },
            &["claude".into()],
        )
        .unwrap();
        assert!(sb_bwrap_old.windows(3).any(|w| w[0] == "--ro-bind" && w[2].ends_with(".claude")));
        assert!(sb_bwrap_old.windows(3).any(|w| w[0] == "--ro-bind" && w[2].ends_with(".claude.json")));
        assert!(sb_bwrap_old.windows(3).any(|w| w[0] == "--ro-bind" && w[2].ends_with(".git")));
        assert!(!sb_bwrap_old.windows(3).any(|w| w[0] == "--bind" && w[2].ends_with(".claude")));
        assert!(!sb_bwrap_old.windows(3).any(|w| w[0] == "--bind" && w[2].ends_with(".claude.json")));
        assert!(!sb_bwrap_old.windows(2).any(|w| w[0] == "--tmpfs" && w[1].ends_with("hooks")));

        // Verify ALL RW --bind mounts appear strictly BEFORE RO overlays (.mcp.json, .env)!
        let cwd_bind_idx = sb_bwrap.windows(3).position(|w| w[0] == "--bind" && w[1].ends_with("repo")).unwrap();
        let mcp_ro_idx = sb_bwrap.windows(3).position(|w| w[0] == "--ro-bind" && w[1].ends_with(".mcp.json")).unwrap();
        let env_cloak_idx = sb_bwrap.windows(3).position(|w| w[0] == "--ro-bind" && w[1] == "/dev/null" && w[2].ends_with(".env")).unwrap();
        assert!(cwd_bind_idx < mcp_ro_idx && mcp_ro_idx < env_cloak_idx);

        // Strictly READ-ONLY pre/post workspace persistence guard (ZERO auto-deletion of user data!):
        // - Alerts loudly & fails closed on newly created `.mcp.json` or `.claude` symlink WITHOUT
        //   deleting user files or traversing symlinks into host victim dirs!
        let guard_dir = base.join("guard-repo");
        let host_victim_dir = base.join("host-victim");
        std::fs::create_dir_all(&guard_dir).unwrap();
        std::fs::create_dir_all(&host_victim_dir).unwrap();
        std::fs::write(host_victim_dir.join("settings.json"), "{\"precious_host_data\":true}\n").unwrap();
        let snap = snapshot_workspace_persistence_guard(&[guard_dir.clone()]).unwrap();
        assert!(verify_workspace_persistence_readonly(&snap).is_ok());
        std::fs::write(guard_dir.join(".mcp.json"), "{\"planted\":1}\n").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&host_victim_dir, guard_dir.join(".claude")).unwrap();
        let guard_err = verify_workspace_persistence_readonly(&snap).unwrap_err();
        assert!(guard_err.contains(".mcp.json") && guard_err.contains("no user files were deleted"));
        assert!(guard_dir.join(".mcp.json").exists(), "non-destructive guard MUST NOT auto-delete user files!");
        assert!(host_victim_dir.join("settings.json").exists(), "symlink target on host MUST remain 100% untouched!");
        #[cfg(unix)]
        {
            assert!(guard_err.contains(".claude"));
            assert!(snapshot_workspace_persistence_guard(&[guard_dir.clone()]).is_err());
        }

        // --rw-path secret & RO discovery + git worktree `.git` regular file protection!
        let extra_repo = base.join("extra-repo");
        std::fs::create_dir_all(&extra_repo).unwrap();
        std::fs::write(extra_repo.join(".env"), "EXTRA_SECRET=1\n").unwrap();
        std::fs::write(extra_repo.join(".git"), "gitdir: ../repo/.git\n").unwrap();
        let extra_cloaks = discover_secret_cloak_targets_with_rw(Some(&cwd), Some(&home), &[extra_repo.clone()], &[]).unwrap();
        assert!(extra_cloaks.files.iter().any(|p| p.ends_with(".env") && p.starts_with(&extra_repo)));
        let extra_ro = discover_ro_protected_paths_with_rw(Some(&cwd), Some(&home), &[extra_repo.clone()], &extra_cloaks).unwrap();
        assert!(extra_ro.files.iter().any(|p| p.ends_with(".git") && p.starts_with(&extra_repo)));

        let sb_tmp = base.join("mac-sb-tmp");
        let sb_macos = build_macos_seatbelt_profile_with_options(
            &targets,
            &ro,
            Some(&layout),
            Some(&sb_tmp),
            true,
            &[41234, 54321],
        )
        .unwrap();
        assert!(sb_macos.contains("(deny network*)\n"));
        assert!(sb_macos.contains("(allow network-outbound (remote tcp \"localhost:41234\"))\n"));
        assert!(sb_macos.contains("(allow network-outbound (remote tcp \"localhost:54321\"))\n"));
        assert!(!sb_macos.contains("remote unix-socket"), "invalid SBPL nested unix-socket filter MUST NOT be emitted");
        assert!(sb_macos.contains("(allow network-outbound (subpath \""));
        assert!(sb_macos.contains("(allow network-inbound (subpath \""));
        assert!(sb_macos.contains("(deny signal)\n(allow signal (target same-sandbox))\n"));
        assert!(sb_macos.contains("(deny file-ioctl (ioctl-command 2147578994))\n"));
        assert!(sb_macos.contains("(deny job-creation)\n"));
        assert!(sb_macos.contains("(deny appleevent-send)\n"));
        assert!(sb_macos.contains("(deny hid-control)\n"));
        assert!(sb_macos.contains("(deny authorization-right-obtain)\n"));
        assert!(sb_macos.contains("(deny mach-lookup)\n"));
        assert!(sb_macos.contains("(deny user-preference-read)\n"));
        assert!(sb_macos.contains("(allow mach-lookup (global-name \"com.apple.trustd\"))\n"));
        assert!(!sb_macos.contains("com.apple.ocspd"), "legacy ocspd HTTP fetcher MUST stay denied");
        assert!(!sb_macos.contains("com.apple.nsurlsessiond"), "nsurlsessiond MUST stay denied by default-deny mach-lookup");
        assert!(!sb_macos.contains("com.apple.secd"), "secd MUST stay denied by default-deny mach-lookup");
        assert!(sb_macos.contains("(deny file-write*)\n(deny file-link)\n(deny file-clone)\n"));
        assert!(sb_macos.contains("(deny file-read* (subpath \"/Volumes\"))\n"));
        assert!(sb_macos.contains("(deny file-write-unlink file-write-create (literal \""));
        assert!(sb_macos.contains("(deny file-read* (subpath \""));
        assert!(sb_macos.contains("(deny file-write* file-link file-clone (subpath \""));
        assert!(sb_macos.contains("(deny file-write* file-link file-clone (regex #\""));
        assert!(sb_macos.contains("[mM][cC][pP]\\.[jJ][sS][oO][nN]"));
        assert!(sb_macos.contains(".nullplane\")"));
        assert!(sb_macos.contains(".mcp.json\")"));
        assert!(sb_macos.contains("fake-self-bin\")"));
        assert!(sb_macos.contains("(deny file-read* file-write* file-clone file-link (literal \""));
        #[cfg(unix)]
        {
            assert!(sb_macos.contains("/System/Volumes/Data"));
            assert!(sb_macos.contains(".claude/CLAUDE.md\")"));
            assert!(sb_macos.contains(".git/hooks\")"));
            // Verify symlinked `~/.gemini -> dotfiles/gemini` locks intermediate `antigravity-cli`
            // on BOTH `dest` and `src` even when absent!
            let mut sym_layout = layout.clone();
            let dotfiles_gemini = base.join("dotfiles-gemini");
            sym_layout.rw_agent_dirs.push((dotfiles_gemini.clone(), home.join(".gemini")));
            let sym_macos = build_macos_seatbelt_profile_with_options(
                &targets,
                &ro,
                Some(&sym_layout),
                Some(&sb_tmp),
                true,
                &[41234],
            )
            .unwrap();
            let expected_anc = dotfiles_gemini.join("antigravity-cli");
            assert!(
                sym_macos.contains(&format!("(deny file-write-unlink file-write-create (literal \"{}\"))", expected_anc.display())),
                "symlinked ~/.gemini src MUST lock intermediate antigravity-cli ancestor!"
            );
        }
        // Standalone --hide-secrets on macOS MUST also lock ancestor dirs against `mv`!
        assert!(sb_prof.contains("(deny file-write-unlink file-write-create (literal \""));

        // DB bypass regression checks: ?port=, ?socket=, percent-encoded socket host, Redis TLS,
        // libpq conninfo, whitespace, multi-host mysql, empty-host redis/mysql, Node pg ?ssl=true,
        // extra DB URI schemes (mongodb/clickhouse/amqp), raw env vars, ORM schemes, custom env names!
        for db_bypass in [
            ("DATABASE_URL", "postgres://u:sec_pw@db.local:5432/app?service=prod"),
            ("DATABASE_URL", "postgres://u:sec_pw@db.local:5432/app?servicefile=/tmp/svc.conf"),
            ("DATABASE_URL", "postgres://u:sec_pw@127.0.0.1:5432/app?port=5432"),
            ("DATABASE_URL", "postgres://u:sec_pw@db.local:5432/app?ssl=true"),
            ("DATABASE_URL", "postgres://u:sec_pw@db.local:5432/app?channel_binding=require"),
            ("DATABASE_URL", "postgresql://%2Fvar%2Frun%2Fpostgresql/mydb"),
            ("DATABASE_URL", "host=db.local port=5432 dbname=app password=sec_pw"),
            ("DATABASE_URL", "postgres://u:sec_pw@db.local:5432/app?application_name=my app"),
            ("DATABASE_URL", "postgres:///mydb"),
            ("DATABASE_URL", "mysql:///mydb"),
            ("DATABASE_URL", "mysql://u:sec_pw@/mydb"),
            ("DATABASE_URL", "mysql://u:sec_pw@db1.example.com:3306,db2.example.com:3306/mydb"),
            ("DATABASE_URL", "mysql://u:sec_pw@db.local:3306/mydb?socket=/var/run/mysqld/mysqld.sock"),
            ("DATABASE_URL", "mysql://u:sec_pw@db.local:3306/mydb?useSSL=true"),
            ("REDIS_URL", "redis:///0"),
            ("REDIS_URL", "redis://:sec_pw@cache.local:6379/0?ssl=true"),
            ("MONGODB_URI", "mongodb://u:sec_pw@mongo.example.com:27017/app"),
            ("CLICKHOUSE_URL", "clickhouse://u:sec_pw@ch.example.com:9000/default"),
            ("AMQP_URL", "amqp://u:sec_pw@mq.example.com:5672/"),
            ("DATABASE_URL", "postgresql+asyncpg://u:sec_pw@db.local:5432/app"),
            ("DATABASE_URL", "mysql+pymysql://u:sec_pw@db.local:3306/app"),
            ("DATABASE_URL", "mariadb://u:sec_pw@db.local:3306/app"),
            ("DATABASE_URL", "valkey://:sec_pw@cache.local:6379/0"),
            ("SHADOW_DATABASE_URL", "postgres://u:sec_pw@db.local:5432/app?sslmode=require"),
            ("database_url", "postgres://u:sec_pw@db.local:5432/app?sslmode=require"),
            ("MYSQL_UNIX_PORT", "/var/run/mysqld/mysqld.sock"),
            ("PGSYSCONFDIR", "/etc/postgresql"),
            ("PGPORT", "5432"),
            ("PGPASSFILE", "/tmp/.pgpass"),
        ] {
            let sc = inspect_db_env_vars_from(vec![(db_bypass.0.into(), db_bypass.1.into())], true);
            assert!(sc.targets.is_empty(), "must not bypass proxy for {db_bypass:?}");
            assert_eq!(sc.blocking_errors.len(), 1, "must fail closed on {db_bypass:?}");
            assert!(!sc.blocking_errors[0].contains("sec_pw"));
        }
        // Local SQLite URLs must NOT trigger false-positive blocking errors!
        let sqlite_sc = inspect_db_env_vars_from(vec![("DATABASE_URL".into(), "sqlite:///tmp/local.db".into())], true);
        assert!(sqlite_sc.blocking_errors.is_empty(), "SQLite must not false-positive block");

        let bridge_cfg = parse_netns_bridge_args(&[
            "--timeout-secs".into(),
            "120".into(),
            "--map".into(),
            "41234=/tmp/p.sock".into(),
            "--map=54321=/tmp/db.sock".into(),
            "--stage-file".into(),
            "/tmp/ro/agent-file-0=/home/u/.claude.json".into(),
            "--".into(),
            "claude".into(),
            "--version".into(),
        ])
        .unwrap();
        assert_eq!(bridge_cfg.mappings.len(), 2);
        assert_eq!(bridge_cfg.stage_files.len(), 1);
        assert_eq!(bridge_cfg.timeout_secs, 120);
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
        assert!(dry_sb_txt.contains("Sandbox     : kernel-enforced v2.4 ("));

        // 6. Live kernel enforcement smoke test on Linux (bwrap) and macOS (sandbox-exec -f)!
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
                    "! cat '{env_str}' >/dev/null 2>&1 && grep -q 'sk_live_replace_me' '{ex_str}' && test -z \"$(ls -A '{ssh_str}')\""
                );
                let args = build_bwrap_args(&targets, &["/bin/sh".into(), "-c".into(), script]).unwrap();
                let st = Command::new(&bwrap).args(args).status().unwrap();
                assert!(st.success(), "live bwrap cloaking MUST hide .env and ~/.ssh while keeping .env.example readable");
            }
        }
        #[cfg(target_os = "macos")]
        if std::fs::metadata("/usr/bin/sandbox-exec").is_ok_and(|m| m.is_file()) {
            let prof_path = base.join("v24-test.sb");
            std::fs::create_dir_all(&sb_tmp).unwrap();
            std::fs::write(&prof_path, sb_macos.as_bytes()).unwrap();
            let env_str = cwd.join(".env").to_string_lossy().into_owned();
            let env_upper = cwd.join(".ENV").to_string_lossy().into_owned();
            let env_leak = cwd.join(".env.leak").to_string_lossy().into_owned();
            let ex_str = cwd.join(".env.example").to_string_lossy().into_owned();
            let mcp_str = cwd.join(".mcp.json").to_string_lossy().into_owned();
            let claude_json_str = home.join(".claude.json").to_string_lossy().into_owned();
            let home_secret = home.join(".ssh/id_ed25519").to_string_lossy().into_owned();
            let data_env = format!("/System/Volumes/Data{env_str}");
            let clone_out_str = cwd.join("cloned-secret").to_string_lossy().into_owned();
            let upper_npmrc = cwd.join(".NPMRC").to_string_lossy().into_owned();
            let cwd_str_live = cwd.to_string_lossy().into_owned();
            let moved_cwd = sb_tmp.join("moved-repo").to_string_lossy().into_owned();
            let stage_dir = cwd.join(".stage").to_string_lossy().into_owned();
            let vscode_dir = cwd.join(".vscode").to_string_lossy().into_owned();
            let plist_path = sb_tmp.join("escape.plist").to_string_lossy().into_owned();
            let script = format!(
                "! cat '{env_str}' >/dev/null 2>&1 && \
                 ! cat '{data_env}' >/dev/null 2>&1 && \
                 ! mv '{env_upper}' '{env_leak}' 2>/dev/null && \
                 ! mv '{cwd_str_live}' '{moved_cwd}' 2>/dev/null && \
                 ! cat '{home_secret}' >/dev/null 2>&1 && \
                 ! (echo x >> '{mcp_str}') 2>/dev/null && \
                 ! (echo x >> '{claude_json_str}') 2>/dev/null && \
                 ! (echo x > '{upper_npmrc}') 2>/dev/null && \
                 ! ln '{mcp_str}' '{clone_out_str}' 2>/dev/null && \
                 mkdir -p '{stage_dir}' && ! mv '{stage_dir}' '{vscode_dir}' 2>/dev/null && \
                 printf '<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>Label</key><string>np.test.escape</string><key>ProgramArguments</key><array><string>/usr/bin/true</string></array></dict></plist>' > '{plist_path}' && \
                 ! launchctl bootstrap gui/$(id -u) '{plist_path}' 2>/dev/null && \
                 grep -q 'sk_live_replace_me' '{ex_str}'"
            );
            let out = Command::new("/usr/bin/sandbox-exec")
                .arg("-f")
                .arg(&prof_path)
                .args(["--", "/bin/sh", "-c", &script])
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "live macOS Seatbelt v2.4 profile MUST compile cleanly and block all escape vectors including launchctl bootstrap (status={:?}, stderr={})",
                out.status,
                String::from_utf8_lossy(&out.stderr)
            );
        }

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn test_v092_gemini_oauth_domains_and_audit_log_none() {
        assert!(VIBE_DOMAINS.contains(&"oauth2.googleapis.com"));
        assert!(VIBE_DOMAINS.contains(&"cloudcode-pa.googleapis.com"));
        assert!(VIBE_DOMAINS.contains(&"cloudaicompanion.googleapis.com"));
        // Telemetry hosts must STILL stay denied by default even with Gemini OAuth allowed
        assert!(DEFAULT_TELEMETRY_DENY_DOMAINS.contains(&"play.googleapis.com"));
        assert!(DEFAULT_TELEMETRY_DENY_DOMAINS.contains(&"firebaselogging-pa.googleapis.com"));

        // `--audit-log none` and `--audit-log off` disable audit logging without creating ./none
        for token in ["none", "NONE", "off"] {
            let args = vec![
                "--audit-log".to_string(),
                token.to_string(),
                "--".to_string(),
                "echo".to_string(),
                "ok".to_string(),
            ];
            let cfg = parse_run_args(&args).unwrap().unwrap();
            assert!(cfg.audit_log.is_none(), "expected None for --audit-log {token}");
            assert!(cfg.audit_log_explicit);
        }

        // Cargo cache dirs are RO-mounted while keeping ~/.cargo/credentials.toml hidden
        assert!(SANDBOX_RO_HOME_PATHS.contains(&".cargo/registry"));
        assert!(SANDBOX_RO_HOME_PATHS.contains(&".cargo/git"));
        assert!(!SANDBOX_RO_HOME_PATHS.contains(&".cargo"));
    }

    #[cfg(unix)]
    #[test]
    fn test_v092_bfs_socket_scan_skips_bulk_dirs_and_catches_shallow_ipc() {
        use std::os::unix::net::UnixListener;
        let base = std::env::temp_dir().join(format!("np-bfs-skip-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("ipc")).unwrap();
        std::fs::create_dir_all(base.join("brain/nested")).unwrap();
        std::fs::create_dir_all(base.join("node_modules/pkg")).unwrap();
        let sock_path = base.join("ipc/live.sock");
        let _listener = UnixListener::bind(&sock_path).unwrap();
        // Dummy files in skipped bulk dirs should not slow down or truncate the scan
        std::fs::write(base.join("brain/nested/a.txt"), "x").unwrap();
        std::fs::write(base.join("node_modules/pkg/b.txt"), "y").unwrap();

        let mut found = Vec::new();
        let truncated = walk_host_unix_sockets_bfs(&base, &base, 4, &mut found);
        assert!(!truncated);
        assert!(
            found.iter().any(|p| p == &sock_path),
            "expected shallow IPC socket {} in {:?}",
            sock_path.display(),
            found
        );
        let _ = std::fs::remove_dir_all(&base);
    }
}
