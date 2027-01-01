//! Real Binary PostgreSQL Wire Protocol v3.0 (TCP Port 5432 / 15432) Zero-OS Hardware-Attested
//! SQL / RCE / Data-Exfiltration Firewall Proxy.
//!
//! Zero external crates, `#![forbid(unsafe_code)]` clean-room implementation protecting European
//! hospital EHR databases (GDPR/EHDS Art. 9), core banking ledgers (EU DORA), energy SCADA
//! historians (TimescaleDB/PostgreSQL under EU NIS2), and enterprise AI-Agent RAG backends.
//!
//! Hardened through Round-16 Independent Adversarial Audit:
//! - **UTF-8-Safe & Desync-Proof PostgreSQL SQL Lexer:** Handles nested `/* /* ... */ */` block
//!   comments, `--` comments terminated on BOTH `\n` AND `\r` (exact `scan.l` semantics), UTF-8-safe
//!   `E'...'` escape decoding, `B'...'`/`X'...'`/`N'...'` prefixed literals, strict ASCII `$$`/`$tag$`
//!   dollar quotes (rejects non-ASCII tags and bare `$` fail-closed!), and rejects `U&'...'`/`U&"..."`
//!   + `UESCAPE` Unicode-escape obfuscation fail-closed!
//! - **Strict Startup GUC Allowlist + Backend `ParameterStatus ('S')` Enforcement:** Only permits
//!   safe client parameters (`user`, `database`, `application_name`, `client_encoding=UTF8`,
//!   `standard_conforming_strings=on`, `DateStyle`, `TimeZone`, `IntervalStyle`, `extra_float_digits`),
//!   rejecting ALL other startup GUCs unconditionally AND verifying backend `ParameterStatus ('S')`
//!   reports `standard_conforming_strings=on` and UTF-8 encoding!
//! - **Unconditional RCE & Host-File Defense:** Blocks `COPY ... PROGRAM` AND server-side file
//!   `COPY ... FROM/TO '/path'`, `DO $$...$$`, untrusted `LANGUAGE` (word/quoted/string), and all
//!   dangerous PG function families (`pg_read_*`, `pg_ls_*`, `pg_file_*`, `lo_*`/`loread`/`lowrite`,
//!   `dblink*`, `*_to_xml*`, `xmlparse`/`xpath*`/`xmltable`, `set_config`, `pg_sleep*`, `pg_notify`,
//!   `nextval`/`setval`, `pg_advisory_*`, `pg_logical_*`, `pg_replication_*`, `pg_backup_*`,
//!   `pg_stat_reset*`, `pg_wal_*`, `pg_hba_file_rules`, `current_setting`, etc.).
//! - **Scope-Accurate `pg_allow_tables` Extraction:** Scopes `WITH` CTE names strictly to the `WITH`
//!   header and post-definition positions (zero CTE shadowing or `AS` leakage!), extracts tables from
//!   `FROM`/`JOIN`/`TABLE` shorthand/subqueries/parenthesized tables/`ONLY (tbl)`/`TABLESAMPLE`/comma
//!   lists/DML/DDL, ignores `FROM` inside scalar `EXTRACT`/`TRIM`/`SUBSTRING`/`OVERLAY`/`POSITION`,
//!   and rejects literal dots inside double-quoted identifiers!
//! - **Fail-Closed Atomic Extended-Query FSM (`Parse`/`Bind`/`Describe`/`Execute`/`Close`/`Sync`):**
//!   Maintains committed `approved_stmts` + `approved_portals` allowlists (zero eviction `.clear()`,
//!   staged per-pipeline and committed ONLY on clean `Sync`, discarded on blocked `Sync`), audits
//!   repeated `Bind + Execute + Sync` pipelines in Ring-0 (`--mode enclave-all` invariant), and keeps
//!   persistent `libpq`/`psycopg`/JDBC connection pools 100% synchronized via `ErrorResponse (42501)`
//!   + `ReadyForQuery ('Z')`.
//! - **Explicit `AuthState` FSM + Zero-Credential-Leak Scrubbing:** Validates every backend auth
//!   packet before forwarding, enforces exact auth lengths and `ready_seen`, scrubs all passwords /
//!   MD5 / SCRAM proofs from logs & audit ledgers, and scans backend `E`/`N`/`D`/`A`/`T` frames!

use crate::features::{EventDomain, SecurityEvent, has_structural_threat};
use crate::policy::{GuardMode, VerdictAction};
use crate::pool::GuardPool;
use std::collections::{HashMap, HashSet};
use std::io::{ErrorKind, Read, Write};
use crate::transport::{GuardStream, TlsTransportConfig};
use std::net::{IpAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const PG_PROTO_V3: u32 = 196_608; // 0x0003_0000
const PG_SSL_REQUEST: u32 = 80_877_103;
const PG_CANCEL_REQUEST: u32 = 80_877_102;
const PG_GSSENC_REQUEST: u32 = 80_877_104;

const MAX_STARTUP_BYTES: usize = 8_192;
const MAX_AUTH_MSG_BYTES: usize = 4_096;
const MAX_FRONTEND_MSG_BYTES: usize = 65_536;
const MAX_BACKEND_MSG_BYTES: usize = 4 * 1024 * 1024;
const MAX_PIPELINE_MSGS: usize = 64;
const MAX_PIPELINE_BYTES: usize = 131_072;
const MAX_PREPARED_STMTS: usize = 256;
const MAX_BIND_PARAMS: usize = 1_024;
const MAX_BACKEND_MSGS_PER_QUERY: usize = 4_096;
const MAX_BACKEND_BYTES_PER_QUERY: usize = 4 * 1024 * 1024;
const MAX_SQL_TOKENS: usize = 4_096;
const PG_DATAROW_DLP_WINDOW_BYTES: usize = 16_384;

pub(crate) const DEFAULT_PG_MAX_FRONTEND_MSG_BYTES: usize = MAX_FRONTEND_MSG_BYTES;
pub(crate) const DEFAULT_PG_MAX_PREPARED_STMTS: usize = MAX_PREPARED_STMTS;
pub(crate) const DEFAULT_PG_MAX_BACKEND_BYTES_PER_QUERY: usize = MAX_BACKEND_BYTES_PER_QUERY;
pub(crate) const DEFAULT_PG_BACKEND_TIMEOUT_SECS: u64 = 60;
pub(crate) const DEFAULT_PG_MAX_ROW_BYTES: usize = MAX_BACKEND_MSG_BYTES;
pub(crate) const DEFAULT_PG_MAX_PIPELINE_MSGS: usize = MAX_PIPELINE_MSGS;
pub(crate) const DEFAULT_PG_MAX_BIND_PARAMS: usize = MAX_BIND_PARAMS;

/// Fail-closed-by-default PostgreSQL Sovereign Policy tuning options (`v6.3.1`..`v6.3.4`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PgPolicyOptions {
    pub allow_tables: Vec<String>,
    pub allow_config_prefixes: Vec<String>,
    pub allow_startup_gucs: Vec<String>,
    pub allow_local_roles: Vec<String>,
    pub allow_xact_advisory_locks: bool,
    pub allow_sequences: bool,
    pub max_prepared_stmts: usize,
    pub max_frontend_bytes: usize,
    pub max_backend_bytes: usize,
    pub backend_timeout_secs: u64,
    pub max_row_bytes: usize,
    pub max_pipeline_msgs: usize,
    pub max_bind_params: usize,
}

impl Default for PgPolicyOptions {
    fn default() -> Self {
        Self {
            allow_tables: Vec::new(),
            allow_config_prefixes: Vec::new(),
            allow_startup_gucs: Vec::new(),
            allow_local_roles: Vec::new(),
            allow_xact_advisory_locks: false,
            allow_sequences: false,
            max_prepared_stmts: MAX_PREPARED_STMTS,
            max_frontend_bytes: MAX_FRONTEND_MSG_BYTES,
            max_backend_bytes: MAX_BACKEND_BYTES_PER_QUERY,
            backend_timeout_secs: DEFAULT_PG_BACKEND_TIMEOUT_SECS,
            max_row_bytes: DEFAULT_PG_MAX_ROW_BYTES,
            max_pipeline_msgs: DEFAULT_PG_MAX_PIPELINE_MSGS,
            max_bind_params: DEFAULT_PG_MAX_BIND_PARAMS,
        }
    }
}

impl PgPolicyOptions {
    pub fn max_sql_tokens(&self) -> usize {
        if self.max_frontend_bytes > MAX_FRONTEND_MSG_BYTES {
            16_384
        } else {
            MAX_SQL_TOKENS
        }
    }

    pub fn max_pipeline_bytes(&self) -> usize {
        MAX_PIPELINE_BYTES.max(self.max_frontend_bytes.saturating_mul(2))
    }

    pub fn backend_first_byte_timeout(&self) -> Duration {
        Duration::from_secs(self.backend_timeout_secs.clamp(1, 86_400))
    }

    pub fn effective_max_row_bytes(&self) -> usize {
        self.max_row_bytes.min(self.max_backend_bytes).max(4_096)
    }

    pub fn is_table_allowed(&self, table: &str) -> bool {
        if self.allow_tables.is_empty() {
            return true;
        }
        let norm = table.to_ascii_lowercase();
        self.allow_tables.iter().any(|allowed| {
            if allowed.contains('.') {
                allowed == &norm
            } else {
                allowed == &norm || norm == format!("public.{allowed}")
            }
        })
    }

    pub fn max_backend_msgs_per_query(&self) -> usize {
        if self.max_backend_bytes > MAX_BACKEND_BYTES_PER_QUERY {
            let scaled = (MAX_BACKEND_MSGS_PER_QUERY as u64)
                .saturating_mul(self.max_backend_bytes as u64)
                / (MAX_BACKEND_BYTES_PER_QUERY as u64);
            scaled.clamp(MAX_BACKEND_MSGS_PER_QUERY as u64, 32_768) as usize
        } else {
            MAX_BACKEND_MSGS_PER_QUERY
        }
    }
}

const PG_FRAME_DEADLINE: Duration = Duration::from_secs(5);
const PG_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const PG_MAX_CONNS: usize = 32;
const PG_MAX_PER_IP: usize = 4;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PgStartupPacket {
    SslRequest,
    GssEncRequest,
    StartupV3 {
        user: String,
        database: String,
        has_disallowed_guc: bool,
        has_embedded_threat: bool,
        raw_scan_text: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PgFrontendMsg {
    Query {
        sql: String,
    },
    Parse {
        stmt_name: String,
        sql: String,
        param_oids: Vec<u32>,
    },
    Bind {
        portal_name: String,
        stmt_name: String,
        param_count: usize,
        has_param_threat: bool,
        param_scan_text: String,
    },
    Describe {
        kind: u8, // b'S' | b'P'
        name: String,
    },
    Execute {
        portal_name: String,
        max_rows: u32,
    },
    Close {
        kind: u8, // b'S' | b'P'
        name: String,
    },
    Flush,
    Sync,
    Terminate,
    /// Disallowed legacy fast-path or COPY data messages (always rejected fail-closed!).
    Disallowed {
        msg_type: u8,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PgSqlAnalysis {
    pub leading_op: String,
    pub is_readonly_safe: bool,
    pub is_show_sensitive: bool,
    pub is_fetch_cursor: bool,
    pub is_listen_notify: bool,
    pub has_rce_or_file_abuse: bool,
    pub has_multi_statement: bool,
    pub has_embedded_threat: bool,
    pub has_tableless_maintenance: bool,
    pub has_unsafe_schema_move: bool,
    pub tables: Vec<String>,
    pub raw_scan_text: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum SqlToken {
    Word(String),        // unquoted keyword or identifier (lowercased)
    QuotedIdent(String), // "..." identifier (exact unescaped)
    StringLit(String),   // '...' / E'...' / $$...$$ literal
    Number(String),      // numeric literal (1, 1.5, .5, 1e5, 0x10) so dropped literals NEVER collapse token adjacency!
    Op(String),          // SQL operator (=, <, >, +, -, ||, &&, ::, ->, ->>, @>, ?|, ?&, #>>, etc.)
    Punct(char),         // ; , ( ) . [ ] *
}

fn sanitize_path_token(s: &str, max_len: usize) -> String {
    let mut out = String::with_capacity(s.len().min(max_len));
    for ch in s.chars() {
        if out.len() >= max_len {
            break;
        }
        if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-') {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        out.push_str("none");
    }
    out
}

fn append_scan_text_with_limit(out: &mut String, text: &str, max_bytes: usize) {
    if text.is_empty() || out.len() >= max_bytes {
        return;
    }
    if !out.is_empty() && out.len() < max_bytes {
        out.push(' ');
    }
    let rem = max_bytes.saturating_sub(out.len());
    if rem == 0 {
        return;
    }
    if text.len() <= rem {
        out.push_str(text);
    } else {
        let mut end = rem;
        while end > 0 && !text.is_char_boundary(end) {
            end -= 1;
        }
        out.push_str(&text[..end]);
    }
}

fn append_scan_text(out: &mut String, text: &str) {
    append_scan_text_with_limit(out, text, MAX_FRONTEND_MSG_BYTES);
}

fn scan_raw_bytes_with_limit(
    raw: &[u8],
    out_scan: &mut String,
    has_threat: &mut bool,
    max_bytes: usize,
) {
    if raw.is_empty() {
        return;
    }
    if crate::features::has_polyglot_signature(raw) {
        *has_threat = true;
    }
    let filtered: Vec<u8> = raw.iter().copied().filter(|&b| b != 0).collect();
    if filtered.is_empty() {
        return;
    }
    let s = match std::str::from_utf8(&filtered) {
        Ok(v) => v.to_string(),
        Err(_) => filtered
            .iter()
            .map(|&b| if (0x20..=0x7E).contains(&b) { b as char } else { ' ' })
            .collect(),
    };
    let trimmed = s.trim();
    if !trimmed.is_empty() {
        if has_structural_threat(trimmed) {
            *has_threat = true;
        }
        append_scan_text_with_limit(out_scan, trimmed, max_bytes);
    }
}

/// Targeted scanner for out-of-band parameterized `Bind` values and backend `E`/`N`/`T` payloads:
/// avoids coarse HTTP-WAF false positives on legitimate app text/JSON/SQL prose while still
/// blocking polyglot binaries/scripts, DLP secrets, stealth Unicode steganography, and capturing
/// bounded text for Sovereign Policy `block_keyword` enforcement (`v6.3.4`).
/// Uses `String::from_utf8_lossy` so invalid UTF-8 bytes NEVER wipe valid UTF-8 stealth Unicode!
fn scan_data_value_bytes_with_limit(
    raw: &[u8],
    out_scan: &mut String,
    has_threat: &mut bool,
    max_bytes: usize,
) {
    if raw.is_empty() {
        return;
    }
    if crate::features::has_polyglot_signature(raw) {
        *has_threat = true;
    }
    let filtered: Vec<u8> = raw.iter().copied().filter(|&b| b != 0).collect();
    if filtered.is_empty() {
        return;
    }
    let s = String::from_utf8_lossy(&filtered);
    let trimmed = s.trim();
    if !trimmed.is_empty() {
        if crate::mcp_wrap::detect_dlp_secret(trimmed).is_some()
            || crate::features::has_stealth_unicode(trimmed)
        {
            *has_threat = true;
        }
        append_scan_text_with_limit(out_scan, trimmed, max_bytes);
    }
}

/// Strictly parses a PostgreSQL v3.0 backend `DataRow ('D')` message body into exact column
/// byte slices (`None` for SQL `NULL`, i.e., `col_len == -1`), rejecting truncated frames,
/// `col_len < -1`, overflow, or trailing garbage bytes fail-closed.
fn parse_pg_datarow_columns(body: &[u8]) -> Result<Vec<Option<&[u8]>>, ()> {
    if body.len() < 2 {
        return Err(());
    }
    let col_count = u16::from_be_bytes([body[0], body[1]]) as usize;
    let mut pos = 2usize;
    if col_count.saturating_mul(4) > body.len().saturating_sub(2) {
        return Err(());
    }
    let mut cols = Vec::with_capacity(col_count);
    for _ in 0..col_count {
        if pos + 4 > body.len() {
            return Err(());
        }
        let col_len = i32::from_be_bytes([body[pos], body[pos + 1], body[pos + 2], body[pos + 3]]);
        pos += 4;
        if col_len == -1 {
            cols.push(None);
            continue;
        }
        if col_len < -1 {
            return Err(());
        }
        let ulen = col_len as usize;
        let end = pos.checked_add(ulen).ok_or(())?;
        if end > body.len() {
            return Err(());
        }
        cols.push(Some(&body[pos..end]));
        pos = end;
    }
    if pos != body.len() {
        return Err(());
    }
    Ok(cols)
}

/// Bounded per-query rolling DLP reassembly window (`16 KiB`) across columns and consecutive
/// `DataRow ('D')` frames: catches cross-column and cross-row secret/PI/stealth/keyword splits
/// across both space-joined and compact/newline-stripped views (plus per-column-index streams).
struct PgDataRowDlpWindow {
    space_joined: String,
    compact: String,
    per_col_compact: Vec<String>,
}

impl PgDataRowDlpWindow {
    fn new() -> Self {
        Self {
            space_joined: String::new(),
            compact: String::new(),
            per_col_compact: Vec::new(),
        }
    }

    fn clear(&mut self) {
        self.space_joined.clear();
        self.compact.clear();
        self.per_col_compact.clear();
    }

    fn trim_front_to_cap(buf: &mut String, cap: usize) {
        if buf.len() <= cap {
            return;
        }
        let mut drop_n = buf.len() - cap;
        while drop_n < buf.len() && !buf.is_char_boundary(drop_n) {
            drop_n += 1;
        }
        buf.drain(..drop_n);
    }

    fn push_compact_bounded(buf: &mut String, text: &str, cap: usize) {
        for ch in text.chars() {
            if !matches!(ch, '\r' | '\n') {
                buf.push(ch);
            }
        }
        Self::trim_front_to_cap(buf, cap);
    }

    fn push_column_text(&mut self, col_idx: usize, col_count: usize, col_text: &str) {
        if col_text.is_empty() {
            return;
        }
        if !self.space_joined.is_empty() {
            self.space_joined.push(' ');
        }
        if col_text.len() >= PG_DATAROW_DLP_WINDOW_BYTES {
            let mut start = col_text.len() - PG_DATAROW_DLP_WINDOW_BYTES;
            while start < col_text.len() && !col_text.is_char_boundary(start) {
                start += 1;
            }
            self.space_joined.clear();
            self.space_joined.push_str(&col_text[start..]);
        } else {
            self.space_joined.push_str(col_text);
            Self::trim_front_to_cap(&mut self.space_joined, PG_DATAROW_DLP_WINDOW_BYTES);
        }

        Self::push_compact_bounded(&mut self.compact, col_text, PG_DATAROW_DLP_WINDOW_BYTES);

        const MAX_TRACKED_COLS: usize = 32;
        if col_idx < MAX_TRACKED_COLS {
            let needed = (col_idx + 1).min(MAX_TRACKED_COLS);
            if self.per_col_compact.len() < needed {
                self.per_col_compact.resize_with(needed, String::new);
            }
            let per_col_cap = (PG_DATAROW_DLP_WINDOW_BYTES / col_count.clamp(1, MAX_TRACKED_COLS))
                .max(1_024);
            Self::push_compact_bounded(&mut self.per_col_compact[col_idx], col_text, per_col_cap);
        }
    }

    fn space_joined_tail(&self, max_bytes: usize) -> &str {
        if self.space_joined.len() <= max_bytes {
            return &self.space_joined;
        }
        let mut start = self.space_joined.len() - max_bytes;
        while start < self.space_joined.len() && !self.space_joined.is_char_boundary(start) {
            start += 1;
        }
        &self.space_joined[start..]
    }
}

fn read_cstring<'a>(buf: &'a [u8], pos: &mut usize) -> Result<&'a str, &'static str> {
    if *pos >= buf.len() {
        return Err("truncated PostgreSQL C-string");
    }
    let rel = buf[*pos..]
        .iter()
        .position(|&b| b == 0)
        .ok_or("unterminated PostgreSQL C-string")?;
    let s = std::str::from_utf8(&buf[*pos..*pos + rel]).map_err(|_| "non-UTF8 PostgreSQL string")?;
    *pos += rel + 1;
    Ok(s)
}

fn validate_pg_ident_name(s: &str, max_len: usize) -> Result<(), &'static str> {
    if s.len() > max_len || s.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err("invalid control character or length in PostgreSQL statement/portal name");
    }
    Ok(())
}

fn is_safe_pg_encoding(v: &str) -> bool {
    let low = v.trim().to_ascii_lowercase();
    matches!(low.as_str(), "utf8" | "utf-8" | "unicode")
}

/// Strictly validates numeric PostgreSQL startup timeout GUC values (`statement_timeout`,
/// `lock_timeout`, `idle_in_transaction_session_timeout`, `idle_session_timeout`), as sent by
/// `node-postgres` (`pg.Pool`), Go `pgx`, and Python `psycopg` (`v6.3.2`).
///
/// Accepts non-negative integer milliseconds (`0..=86_400_000`) or integer + explicit unit
/// (`ms`, `s`, `min`, `h`, equivalent `<= 24h`), rejecting signs, decimals, quotes, whitespace,
/// comments, semicolons, and overflow fail-closed!
fn is_safe_pg_timeout_guc_value(v: &str) -> bool {
    let s = v.trim_matches(|c: char| c == ' ' || c == '\t');
    if s.is_empty() || s.len() > 16 {
        return false;
    }
    let bytes = s.as_bytes();
    let mut digit_end = 0usize;
    while digit_end < bytes.len() && bytes[digit_end].is_ascii_digit() {
        digit_end += 1;
    }
    if digit_end == 0 {
        return false;
    }
    let Ok(num) = s[..digit_end].parse::<u64>() else {
        return false;
    };
    let unit = s[digit_end..].to_ascii_lowercase();
    let mult: u64 = match unit.as_str() {
        "" | "ms" => 1,
        "s" => 1_000,
        "min" => 60_000,
        "h" => 3_600_000,
        _ => return false,
    };
    num.checked_mul(mult)
        .is_some_and(|ms| (1..=86_400_000).contains(&ms))
}

/// Strictly validates values for operator-allowlisted `pg_allow_startup_gucs` entries (`v6.3.2`).
fn is_safe_pg_custom_startup_guc_value(v: &str) -> bool {
    let s = v.trim_matches(|c: char| c == ' ' || c == '\t');
    if s.is_empty() || s.len() > 64 {
        return false;
    }
    if s.contains("--") || s.contains("/*") || s.contains("*/") {
        return false;
    }
    s.bytes().all(|b| {
        b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b' ' | b':' | b'/')
    }) && !has_structural_threat(s)
}

/// Strictly parses a PostgreSQL v3.0 StartupPacket with an EXPLICIT parameter allowlist
/// (rejecting `standard_conforming_strings=off`, non-UTF8 `client_encoding`, `options`, `role`,
/// `search_path`, `row_security`, `replication`, and ALL unrecognized startup GUCs unconditionally!)
/// while permitting standard numeric timeout GUCs (`statement_timeout`, `lock_timeout`,
/// `idle_in_transaction_session_timeout`, `idle_session_timeout`) with strict integer/unit bounds
/// and enforcing the mandatory list-terminating `\0` byte (`M1`).
#[allow(dead_code)]
pub fn parse_pg_startup(frame: &[u8]) -> Result<PgStartupPacket, &'static str> {
    parse_pg_startup_with_policy(frame, &PgPolicyOptions::default())
}

/// Strictly parses a PostgreSQL v3.0 StartupPacket honoring operator-configured `pg_allow_startup_gucs`.
pub fn parse_pg_startup_with_policy(
    frame: &[u8],
    opts: &PgPolicyOptions,
) -> Result<PgStartupPacket, &'static str> {
    if frame.len() < 8 || frame.len() > MAX_STARTUP_BYTES {
        return Err("PostgreSQL startup packet length out of 8..=8192 bounds");
    }
    let declared_len = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]) as usize;
    if declared_len != frame.len() {
        return Err("PostgreSQL startup packet length mismatch");
    }
    let code = u32::from_be_bytes([frame[4], frame[5], frame[6], frame[7]]);
    if code == PG_SSL_REQUEST {
        if frame.len() != 8 {
            return Err("malformed PostgreSQL SSLRequest length");
        }
        return Ok(PgStartupPacket::SslRequest);
    }
    if code == PG_GSSENC_REQUEST {
        if frame.len() != 8 {
            return Err("malformed PostgreSQL GSSENCRequest length");
        }
        return Ok(PgStartupPacket::GssEncRequest);
    }
    if code == PG_CANCEL_REQUEST {
        return Err("PostgreSQL CancelRequest rejected");
    }
    if code != PG_PROTO_V3 {
        return Err("unsupported PostgreSQL protocol version (only v3.0 supported)");
    }
    let body = &frame[8..];
    if body.is_empty() || *body.last().unwrap_or(&1) != 0 {
        return Err("PostgreSQL startup packet missing trailing NUL terminator");
    }
    let mut pos = 0usize;
    let mut seen_keys = HashSet::new();
    let mut user: Option<String> = None;
    let mut database: Option<String> = None;
    let mut has_disallowed_guc = false;
    let mut has_embedded_threat = false;
    let mut raw_scan_text = String::new();
    let mut pair_count = 0usize;
    let mut saw_terminator = false;

    while pos < body.len() {
        if body[pos] == 0 {
            if pos + 1 != body.len() {
                return Err("trailing bytes after PostgreSQL startup terminator");
            }
            saw_terminator = true;
            break;
        }
        pair_count += 1;
        if pair_count > 32 {
            return Err("excessive PostgreSQL startup parameters");
        }
        let k = read_cstring(body, &mut pos)?;
        let v = read_cstring(body, &mut pos)?;
        if k.is_empty() || k.len() > 64 || v.len() > 512 {
            return Err("PostgreSQL startup parameter key/value length invalid");
        }
        if k.bytes().any(|b| b < 0x20 || b == 0x7F) || v.bytes().any(|b| b < 0x20 || b == 0x7F) {
            return Err("forbidden control character in PostgreSQL startup parameter");
        }
        let kl = k.to_ascii_lowercase();
        if !seen_keys.insert(kl.clone()) {
            return Err("duplicate PostgreSQL startup parameter");
        }
        if has_structural_threat(v) || crate::features::has_polyglot_signature(v.as_bytes()) {
            has_embedded_threat = true;
        }
        append_scan_text(&mut raw_scan_text, v);

        // C5 FIX: Explicit Startup Parameter Allowlist (defeats standard_conforming_strings=off, SQL_ASCII, options, search_path, role, local_preload_libraries!)
        match kl.as_str() {
            "user" => {
                if v.is_empty()
                    || v.len() > 128
                    || v.starts_with('@')
                    || v.ends_with('@')
                    || v.bytes().filter(|&b| b == b'@').count() > 1
                    || !v
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'@'))
                {
                    return Err("invalid PostgreSQL user identifier");
                }
                user = Some(v.to_string());
            }
            "database" => {
                if v.is_empty()
                    || v.len() > 64
                    || !v
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
                {
                    return Err("invalid PostgreSQL database identifier");
                }
                database = Some(v.to_string());
            }
            "client_encoding" => {
                if !is_safe_pg_encoding(v) {
                    has_disallowed_guc = true;
                }
            }
            "standard_conforming_strings" => {
                if !v.trim().eq_ignore_ascii_case("on") {
                    has_disallowed_guc = true;
                }
            }
            "client_min_messages" => {
                let vlow = v.trim().to_ascii_lowercase();
                if !matches!(
                    vlow.as_str(),
                    "debug5"
                        | "debug4"
                        | "debug3"
                        | "debug2"
                        | "debug1"
                        | "log"
                        | "notice"
                        | "warning"
                        | "error"
                ) {
                    has_disallowed_guc = true;
                }
            }
            "application_name" | "datestyle" | "timezone" | "intervalstyle" | "extra_float_digits" => {}
            "statement_timeout"
            | "lock_timeout"
            | "idle_in_transaction_session_timeout"
            | "idle_session_timeout" => {
                if !is_safe_pg_timeout_guc_value(v) {
                    has_disallowed_guc = true;
                }
            }
            other => {
                let policy_allowed = opts.allow_startup_gucs.iter().any(|g| g == other)
                    && !crate::policy_file::is_forbidden_pg_startup_guc(other)
                    && is_safe_pg_custom_startup_guc_value(v);
                if !policy_allowed {
                    has_disallowed_guc = true;
                }
            }
        }
    }

    if !saw_terminator {
        return Err("PostgreSQL startup packet missing final list-terminating NUL");
    }
    let user = user.ok_or("PostgreSQL startup packet missing mandatory 'user' parameter")?;
    let database = database.unwrap_or_else(|| user.clone());
    if !has_embedded_threat && has_structural_threat(&raw_scan_text) {
        has_embedded_threat = true;
    }

    Ok(PgStartupPacket::StartupV3 {
        user,
        database,
        has_disallowed_guc,
        has_embedded_threat,
        raw_scan_text,
    })
}

/// Strictly parses a PostgreSQL v3.0 Frontend message (post-startup, `[type: 1B][len: 4B BE][body]`).
#[allow(dead_code)]
pub fn parse_pg_frontend_msg(frame: &[u8]) -> Result<PgFrontendMsg, &'static str> {
    parse_pg_frontend_msg_with_limit(frame, MAX_FRONTEND_MSG_BYTES)
}

/// Strictly parses a PostgreSQL v3.0 Frontend message with a configurable max payload cap (`pg_max_frontend_bytes`).
#[allow(dead_code)]
pub fn parse_pg_frontend_msg_with_limit(
    frame: &[u8],
    max_frontend_bytes: usize,
) -> Result<PgFrontendMsg, &'static str> {
    parse_pg_frontend_msg_with_limits(frame, max_frontend_bytes, DEFAULT_PG_MAX_BIND_PARAMS)
}

/// Strictly parses a PostgreSQL v3.0 Frontend message honoring all `PgPolicyOptions` caps (`v6.3.4`).
pub fn parse_pg_frontend_msg_with_policy(
    frame: &[u8],
    opts: &PgPolicyOptions,
) -> Result<PgFrontendMsg, &'static str> {
    parse_pg_frontend_msg_with_limits(frame, opts.max_frontend_bytes, opts.max_bind_params.max(1))
}

fn parse_pg_frontend_msg_with_limits(
    frame: &[u8],
    max_frontend_bytes: usize,
    max_bind_params: usize,
) -> Result<PgFrontendMsg, &'static str> {
    if frame.len() < 5 || frame.len() - 5 > max_frontend_bytes {
        return Err("PostgreSQL frontend frame length out of bounds");
    }
    let msg_type = frame[0];
    let declared_len = u32::from_be_bytes([frame[1], frame[2], frame[3], frame[4]]) as usize;
    if declared_len < 4 || declared_len + 1 != frame.len() {
        return Err("PostgreSQL frontend message length mismatch");
    }
    let body = &frame[5..];

    match msg_type {
        b'Q' => {
            if body.is_empty() || *body.last().unwrap_or(&1) != 0 {
                return Err("PostgreSQL Simple Query missing NUL terminator");
            }
            let raw = &body[..body.len() - 1];
            if raw.contains(&0) {
                return Err("PostgreSQL Simple Query contains interior NUL byte");
            }
            let sql = std::str::from_utf8(raw).map_err(|_| "non-UTF8 PostgreSQL Simple Query")?;
            Ok(PgFrontendMsg::Query {
                sql: sql.to_string(),
            })
        }
        b'P' => {
            let mut pos = 0usize;
            let stmt_name = read_cstring(body, &mut pos)?;
            let sql = read_cstring(body, &mut pos)?;
            validate_pg_ident_name(stmt_name, 64)?;
            if pos + 2 > body.len() {
                return Err("malformed PostgreSQL Parse message");
            }
            let n_params = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
            pos += 2;
            if n_params > max_bind_params || pos + n_params * 4 != body.len() {
                return Err("PostgreSQL Parse param OIDs length mismatch");
            }
            let mut param_oids = Vec::with_capacity(n_params);
            for _ in 0..n_params {
                let oid = u32::from_be_bytes([body[pos], body[pos + 1], body[pos + 2], body[pos + 3]]);
                param_oids.push(oid);
                pos += 4;
            }
            Ok(PgFrontendMsg::Parse {
                stmt_name: stmt_name.to_string(),
                sql: sql.to_string(),
                param_oids,
            })
        }
        b'B' => {
            let mut pos = 0usize;
            let portal_name = read_cstring(body, &mut pos)?;
            let stmt_name = read_cstring(body, &mut pos)?;
            validate_pg_ident_name(portal_name, 64)?;
            validate_pg_ident_name(stmt_name, 64)?;
            if pos + 2 > body.len() {
                return Err("malformed PostgreSQL Bind header");
            }
            let n_fmt = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
            pos += 2;
            if n_fmt > max_bind_params || pos.checked_add(n_fmt * 2).is_none_or(|e| e + 2 > body.len()) {
                return Err("PostgreSQL Bind format codes out of bounds");
            }
            for _ in 0..n_fmt {
                let fc = u16::from_be_bytes([body[pos], body[pos + 1]]);
                if fc > 1 {
                    return Err("invalid PostgreSQL Bind parameter format code");
                }
                pos += 2;
            }
            let n_vals = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
            pos += 2;
            // M5 FIX: Enforce PostgreSQL protocol invariant on Bind format-code count!
            if n_vals > max_bind_params || !(n_fmt == 0 || n_fmt == 1 || n_fmt == n_vals) {
                return Err("invalid PostgreSQL Bind parameter/format count");
            }
            let mut has_param_threat = false;
            let mut param_scan_text = String::new();
            for _ in 0..n_vals {
                if pos + 4 > body.len() {
                    return Err("truncated PostgreSQL Bind parameter length");
                }
                let plen = i32::from_be_bytes([body[pos], body[pos + 1], body[pos + 2], body[pos + 3]]);
                pos += 4;
                if plen == -1 {
                    continue;
                }
                if plen < 0 {
                    return Err("invalid negative PostgreSQL Bind parameter length");
                }
                let ulen = plen as usize;
                let end = pos.checked_add(ulen).ok_or("PostgreSQL Bind param overflow")?;
                if end > body.len() {
                    return Err("truncated PostgreSQL Bind parameter value");
                }
                scan_data_value_bytes_with_limit(
                    &body[pos..end],
                    &mut param_scan_text,
                    &mut has_param_threat,
                    max_frontend_bytes,
                );
                pos = end;
            }
            if pos + 2 > body.len() {
                return Err("truncated PostgreSQL Bind result format count");
            }
            let n_rfmt = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
            pos += 2;
            if n_rfmt > max_bind_params || pos + n_rfmt * 2 != body.len() {
                return Err("PostgreSQL Bind result format codes mismatch or trailing bytes");
            }
            for _ in 0..n_rfmt {
                let fc = u16::from_be_bytes([body[pos], body[pos + 1]]);
                if fc > 1 {
                    return Err("invalid PostgreSQL Bind result format code");
                }
                pos += 2;
            }
            if !has_param_threat
                && (crate::mcp_wrap::detect_dlp_secret(&param_scan_text).is_some()
                    || crate::features::has_stealth_unicode(&param_scan_text))
            {
                has_param_threat = true;
            }
            Ok(PgFrontendMsg::Bind {
                portal_name: portal_name.to_string(),
                stmt_name: stmt_name.to_string(),
                param_count: n_vals,
                has_param_threat,
                param_scan_text,
            })
        }
        b'D' => {
            if body.len() < 2 || !matches!(body[0], b'S' | b'P') {
                return Err("malformed PostgreSQL Describe message");
            }
            let mut pos = 1usize;
            let name = read_cstring(body, &mut pos)?;
            validate_pg_ident_name(name, 64)?;
            if pos != body.len() {
                return Err("trailing bytes in PostgreSQL Describe");
            }
            Ok(PgFrontendMsg::Describe {
                kind: body[0],
                name: name.to_string(),
            })
        }
        b'E' => {
            let mut pos = 0usize;
            let portal_name = read_cstring(body, &mut pos)?;
            validate_pg_ident_name(portal_name, 64)?;
            if pos + 4 != body.len() {
                return Err("malformed PostgreSQL Execute message");
            }
            let max_rows = u32::from_be_bytes([body[pos], body[pos + 1], body[pos + 2], body[pos + 3]]);
            Ok(PgFrontendMsg::Execute {
                portal_name: portal_name.to_string(),
                max_rows,
            })
        }
        b'C' => {
            if body.len() < 2 || !matches!(body[0], b'S' | b'P') {
                return Err("malformed PostgreSQL Close message");
            }
            let mut pos = 1usize;
            let name = read_cstring(body, &mut pos)?;
            validate_pg_ident_name(name, 64)?;
            if pos != body.len() {
                return Err("trailing bytes in PostgreSQL Close");
            }
            Ok(PgFrontendMsg::Close {
                kind: body[0],
                name: name.to_string(),
            })
        }
        b'H' => {
            if !body.is_empty() {
                return Err("non-empty PostgreSQL Flush message");
            }
            Ok(PgFrontendMsg::Flush)
        }
        b'S' => {
            if !body.is_empty() {
                return Err("non-empty PostgreSQL Sync message");
            }
            Ok(PgFrontendMsg::Sync)
        }
        b'X' => {
            if !body.is_empty() {
                return Err("non-empty PostgreSQL Terminate message");
            }
            Ok(PgFrontendMsg::Terminate)
        }
        b'F' | b'd' | b'c' | b'f' => Ok(PgFrontendMsg::Disallowed { msg_type }),
        _ => Err("unknown or disallowed PostgreSQL frontend message type"),
    }
}

/// PostgreSQL-compliant, UTF-8-safe, desync-proof SQL lexical tokenizer returning both tokens
/// and exact `(start, end)` byte spans into `sql` so skipped operators/digits can NEVER bypass
/// argument validation (`v6.3.1`):
/// - Nested `/* /* ... */ */` block comments (fail-closed on unclosed)
/// - `--` line comments stopping on BOTH `\n` AND `\r` (`C2` fix!)
/// - UTF-8-safe `E'...'` escape decoding (`C1` fix — zero panics on `\é`, decodes `\x`/`\u`/`\NNN`!)
/// - Properly lexes `B'...'`, `X'...'`, `N'...'` prefixed literals (`C4` fix)
/// - Rejects `U&'...'` / `U&"..."` Unicode-escape syntax fail-closed (`C4` fix!)
/// - Strict ASCII `$$` / `$tag$` dollar quotes + positional `$1..$9999` (rejects non-ASCII tags,
///   unclosed dollar quotes, bare `$`, and unquoted non-ASCII bytes outside strings/comments! `C3` fix!)
fn lex_pg_sql_with_limit(
    sql: &str,
    max_sql_tokens: usize,
) -> Result<(Vec<SqlToken>, Vec<(usize, usize)>), &'static str> {
    let bytes = sql.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    let mut tokens = Vec::new();
    let mut spans = Vec::new();

    while i < n {
        if tokens.len() >= max_sql_tokens {
            return Err("SQL token budget exceeded");
        }
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        // C2 FIX: PostgreSQL `--` line comments terminate on EITHER `\n` OR `\r`!
        if b == b'-' && i + 1 < n && bytes[i + 1] == b'-' {
            i += 2;
            while i < n && bytes[i] != b'\n' && bytes[i] != b'\r' {
                i += 1;
            }
            continue;
        }
        // Nested block comment: `/* ... /* ... */ ... */`
        if b == b'/' && i + 1 < n && bytes[i + 1] == b'*' {
            i += 2;
            let mut depth = 1usize;
            while i < n && depth > 0 {
                if bytes[i] == b'/' && i + 1 < n && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && i + 1 < n && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            if depth != 0 {
                return Err("unterminated PostgreSQL block comment");
            }
            continue;
        }
        // C4 FIX: Reject PostgreSQL Unicode-escaped identifiers/strings `U&"..."` / `U&'...'` fail-closed!
        if matches!(b, b'u' | b'U')
            && i + 2 < n
            && bytes[i + 1] == b'&'
            && matches!(bytes[i + 2], b'\'' | b'"')
        {
            return Err("PostgreSQL Unicode-escaped literal/identifier (U&) disallowed");
        }
        // C1 FIX: UTF-8-safe PostgreSQL `E'...'` escape string with `\x`/`\u`/`\U`/octal decoding!
        if matches!(b, b'e' | b'E') && i + 1 < n && bytes[i + 1] == b'\'' {
            let tok_start = i;
            i += 2;
            let mut lit = String::new();
            let mut closed = false;
            while i < n {
                if bytes[i] == b'\\' {
                    if i + 1 >= n {
                        return Err("unterminated escape in PostgreSQL E-string");
                    }
                    let esc_ch = sql[i + 1..].chars().next().ok_or("bad UTF-8 in E-string")?;
                    i += 1 + esc_ch.len_utf8();
                    match esc_ch {
                        'n' => lit.push('\n'),
                        'r' => lit.push('\r'),
                        't' => lit.push('\t'),
                        'b' => lit.push('\x08'),
                        'f' => lit.push('\x0C'),
                        'x' => {
                            let mut val = 0u32;
                            let mut digs = 0usize;
                            while i < n && digs < 2 && bytes[i].is_ascii_hexdigit() {
                                val = (val << 4) | (bytes[i] as char).to_digit(16).unwrap();
                                i += 1;
                                digs += 1;
                            }
                            if digs == 0 {
                                return Err("invalid \\x escape in PostgreSQL E-string");
                            }
                            if let Some(c) = char::from_u32(val) {
                                lit.push(c);
                            }
                        }
                        'u' | 'U' => {
                            let need = if esc_ch == 'u' { 4 } else { 8 };
                            if i + need > n || !bytes[i..i + need].iter().all(|c| c.is_ascii_hexdigit()) {
                                return Err("invalid \\u/\\U escape in PostgreSQL E-string");
                            }
                            let hex_s = &sql[i..i + need];
                            let val = u32::from_str_radix(hex_s, 16).map_err(|_| "bad \\u hex")?;
                            i += need;
                            let Some(c) = char::from_u32(val) else {
                                return Err("invalid Unicode escape in E'...' literal");
                            };
                            lit.push(c);
                        }
                        '0'..='7' => {
                            let mut val = (esc_ch as u8 - b'0') as u32;
                            let mut digs = 1usize;
                            while i < n && digs < 3 && (b'0'..=b'7').contains(&bytes[i]) {
                                val = (val << 3) | ((bytes[i] - b'0') as u32);
                                i += 1;
                                digs += 1;
                            }
                            if let Some(c) = char::from_u32(val & 0xFF) {
                                lit.push(c);
                            }
                        }
                        other => lit.push(other),
                    }
                } else if bytes[i] == b'\'' {
                    if i + 1 < n && bytes[i + 1] == b'\'' {
                        lit.push('\'');
                        i += 2;
                    } else {
                        i += 1;
                        closed = true;
                        break;
                    }
                } else {
                    let ch = sql[i..].chars().next().ok_or("bad UTF-8 in E-string")?;
                    lit.push(ch);
                    i += ch.len_utf8();
                }
            }
            if !closed {
                return Err("unterminated PostgreSQL escape string literal");
            }
            tokens.push(SqlToken::StringLit(lit));
            spans.push((tok_start, i));
            continue;
        }
        // C4 FIX: Properly consume `B'...'`, `X'...'`, `N'...'` prefixed string/bit literals!
        if matches!(b, b'b' | b'B' | b'x' | b'X' | b'n' | b'N') && i + 1 < n && bytes[i + 1] == b'\'' {
            let tok_start = i;
            i += 2;
            let mut lit = String::new();
            let mut closed = false;
            while i < n {
                if bytes[i] == b'\'' {
                    if i + 1 < n && bytes[i + 1] == b'\'' {
                        lit.push('\'');
                        i += 2;
                    } else {
                        i += 1;
                        closed = true;
                        break;
                    }
                } else {
                    let ch = sql[i..].chars().next().ok_or("bad UTF-8 in prefixed literal")?;
                    lit.push(ch);
                    i += ch.len_utf8();
                }
            }
            if !closed {
                return Err("unterminated prefixed SQL literal");
            }
            tokens.push(SqlToken::StringLit(lit));
            spans.push((tok_start, i));
            continue;
        }
        // Standard SQL single-quoted string `'...'` (under verified `standard_conforming_strings=on`)
        if b == b'\'' {
            let tok_start = i;
            i += 1;
            let mut lit = String::new();
            let mut closed = false;
            while i < n {
                if bytes[i] == b'\'' {
                    if i + 1 < n && bytes[i + 1] == b'\'' {
                        lit.push('\'');
                        i += 2;
                    } else {
                        i += 1;
                        closed = true;
                        break;
                    }
                } else {
                    let ch = sql[i..].chars().next().ok_or("bad UTF-8 in string")?;
                    lit.push(ch);
                    i += ch.len_utf8();
                }
            }
            if !closed {
                return Err("unterminated SQL string literal");
            }
            tokens.push(SqlToken::StringLit(lit));
            spans.push((tok_start, i));
            continue;
        }
        // Double-quoted identifier `"..."`
        if b == b'"' {
            let tok_start = i;
            i += 1;
            let mut ident = String::new();
            let mut closed = false;
            while i < n {
                if bytes[i] == b'"' {
                    if i + 1 < n && bytes[i + 1] == b'"' {
                        ident.push('"');
                        i += 2;
                    } else {
                        i += 1;
                        closed = true;
                        break;
                    }
                } else {
                    let ch = sql[i..].chars().next().ok_or("bad UTF-8 in quoted ident")?;
                    ident.push(ch);
                    i += ch.len_utf8();
                }
            }
            if !closed {
                return Err("unterminated SQL quoted identifier");
            }
            if ident.is_empty() {
                return Err("empty SQL quoted identifier");
            }
            // M4 FIX: Disallow literal '.' inside quoted identifiers (prevents `"public.tbl"` spoofing!)
            if ident.contains('.') {
                return Err("literal '.' inside quoted SQL identifier disallowed");
            }
            tokens.push(SqlToken::QuotedIdent(ident));
            spans.push((tok_start, i));
            continue;
        }
        // C3 FIX: Strict ASCII dollar-quoting (`$$...$$` / `$tag$...$tag$`) & positional `$1..$9999` ONLY!
        if b == b'$' {
            if i + 1 < n && bytes[i + 1].is_ascii_digit() {
                let start = i;
                i += 1;
                while i < n && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                if i < n && (bytes[i] == b'$' || bytes[i] >= 0x80 || bytes[i].is_ascii_alphabetic() || bytes[i] == b'_') {
                    return Err("malformed PostgreSQL positional parameter / dollar tag");
                }
                tokens.push(SqlToken::Word(sql[start..i].to_string()));
                spans.push((start, i));
                continue;
            }
            let tok_start = i;
            let mut j = i + 1;
            if j < n && (bytes[j].is_ascii_alphabetic() || bytes[j] == b'_') {
                j += 1;
                while j < n && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
                    j += 1;
                }
            }
            if j < n && bytes[j] == b'$' {
                let delim = &sql[i..=j];
                let content_start = j + 1;
                let rel_end = sql[content_start..]
                    .find(delim)
                    .ok_or("unterminated PostgreSQL dollar-quoted string")?;
                let lit = sql[content_start..content_start + rel_end].to_string();
                i = content_start + rel_end + delim.len();
                tokens.push(SqlToken::StringLit(lit));
                spans.push((tok_start, i));
                continue;
            }
            return Err("disallowed bare '$' or non-ASCII dollar-quote tag");
        }
        // Pass-4 P0 #1: Emit `SqlToken::Number` for numeric literals (`1`, `1.`, `1.5`, `.5`, `1e5`, `0x10`, `0o7`, `0b1`)
        // so trailing `.` NEVER emits a stray `Punct('.')` AND dropped numbers NEVER collapse token adjacency
        // (defeating `SELECT DISTINCT 1 FROM secret_tbl` -> `[distinct, from]` desync)!
        if b.is_ascii_digit() || (b == b'.' && i + 1 < n && bytes[i + 1].is_ascii_digit()) {
            let tok_start = i;
            let started_with_dot = b == b'.';
            if b == b'0' && i + 2 < n && matches!(bytes[i + 1], b'x' | b'X') && bytes[i + 2].is_ascii_hexdigit() {
                i += 2;
                while i < n && (bytes[i].is_ascii_hexdigit() || bytes[i] == b'_') {
                    i += 1;
                }
            } else if b == b'0' && i + 2 < n && matches!(bytes[i + 1], b'o' | b'O') && (b'0'..=b'7').contains(&bytes[i + 2]) {
                i += 2;
                while i < n && ((b'0'..=b'7').contains(&bytes[i]) || bytes[i] == b'_') {
                    i += 1;
                }
            } else if b == b'0' && i + 2 < n && matches!(bytes[i + 1], b'b' | b'B') && matches!(bytes[i + 2], b'0' | b'1') {
                i += 2;
                while i < n && matches!(bytes[i], b'0' | b'1' | b'_') {
                    i += 1;
                }
            } else {
                i += 1;
                while i < n && (bytes[i].is_ascii_digit() || bytes[i] == b'_') {
                    i += 1;
                }
                if !started_with_dot
                    && i < n
                    && bytes[i] == b'.'
                    && !(i + 1 < n && bytes[i + 1] == b'.')
                {
                    i += 1;
                    while i < n && (bytes[i].is_ascii_digit() || bytes[i] == b'_') {
                        i += 1;
                    }
                }
                if i < n && matches!(bytes[i], b'e' | b'E') {
                    let mut ep = i + 1;
                    if ep < n && matches!(bytes[ep], b'+' | b'-') {
                        ep += 1;
                    }
                    if ep < n && bytes[ep].is_ascii_digit() {
                        i = ep + 1;
                        while i < n && (bytes[i].is_ascii_digit() || bytes[i] == b'_') {
                            i += 1;
                        }
                    }
                }
            }
            tokens.push(SqlToken::Number(sql[tok_start..i].to_string()));
            spans.push((tok_start, i));
            continue;
        }
        // Punctuation (emit `[`, `]`, and `*` so `ARRAY['a', 'b']` commas in `JOIN ... ON` stay
        // depth-tracked AND `SELECT tbl.* FROM secret_tbl` NEVER mistakes `FROM` for `tbl.from`!)
        if matches!(b, b';' | b',' | b'(' | b')' | b'.' | b'[' | b']' | b'*') {
            tokens.push(SqlToken::Punct(b as char));
            spans.push((i, i + 1));
            i += 1;
            continue;
        }
        // Unquoted ASCII identifier / keyword
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            i += 1;
            while i < n && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'_' | b'$')) {
                i += 1;
            }
            // Reject non-ASCII immediately following unquoted identifier (defeats `SELECT * FROM über_tbl` desync!)
            if i < n && bytes[i] >= 0x80 {
                return Err("unquoted non-ASCII identifier disallowed");
            }
            tokens.push(SqlToken::Word(sql[start..i].to_ascii_lowercase()));
            spans.push((start, i));
            continue;
        }
        // C3 FIX: Reject ANY unquoted non-ASCII byte outside string literals/quoted idents/comments!
        if b >= 0x80 {
            return Err("unquoted non-ASCII character outside SQL literal disallowed");
        }
        // P1-3: Emit `SqlToken::Op` for SQL operators (`=`, `<`, `>`, `+`, `-`, `||`, `&&`, `::`,
        // `->`, `->>`, `@>`, `?|`, `?&`, `#>>`, etc.) so `WHERE update = true AND truncate = false
        // AND inherit = true` NEVER collapses token adjacency!
        if b == b':' {
            let tok_start = i;
            if i + 1 < n && matches!(bytes[i + 1], b':' | b'=') {
                i += 2;
            } else {
                i += 1;
            }
            tokens.push(SqlToken::Op(sql[tok_start..i].to_string()));
            spans.push((tok_start, i));
            continue;
        }
        if matches!(
            b,
            b'=' | b'<' | b'>' | b'+' | b'-' | b'/' | b'%' | b'^' | b'|' | b'&' | b'~' | b'!' | b'@' | b'#' | b'?'
        ) {
            let tok_start = i;
            i += 1;
            while i < n
                && i - tok_start < 16
                && matches!(
                    bytes[i],
                    b'=' | b'<' | b'>' | b'+' | b'-' | b'/' | b'%' | b'^' | b'|' | b'&' | b'~' | b'!' | b'@' | b'#' | b'?'
                )
            {
                if (bytes[i] == b'-' && i + 1 < n && bytes[i + 1] == b'-')
                    || (bytes[i] == b'/' && i + 1 < n && bytes[i + 1] == b'*')
                {
                    break;
                }
                if matches!(bytes[i], b'+' | b'-')
                    && matches!(bytes[i - 1], b'=' | b'<' | b'>' | b'!' | b'+' | b'-' | b'/' | b'%')
                {
                    break;
                }
                i += 1;
            }
            tokens.push(SqlToken::Op(sql[tok_start..i].to_string()));
            spans.push((tok_start, i));
            continue;
        }
        i += 1;
    }

    Ok((tokens, spans))
}

/// C7 + P0-5 FIX: Comprehensive prefix & family coverage for dangerous PostgreSQL server/file/XML/WAL/CDC/mutation functions!
fn is_dangerous_pg_function(word: &str) -> bool {
    if word.starts_with("dblink")
        || word.starts_with("lo_")
        || word.starts_with("pg_read_")
        || word.starts_with("pg_ls_")
        || word.starts_with("pg_file_")
        || word.starts_with("pg_logical_")
        || word.starts_with("pg_replication_")
        || word.starts_with("pg_create_")
        || word.starts_with("pg_drop_")
        || word.starts_with("pg_copy_")
        || word.starts_with("pg_backup_")
        || word.starts_with("pg_advisory_")
        || word.starts_with("pg_try_advisory_")
        || word.starts_with("pg_stat_reset")
        || word.starts_with("pg_stat_get_backend_")
        || word.starts_with("pg_stat_get_wal_")
        || word.starts_with("pg_wal_")
        || word.starts_with("pg_control_")
        || word.starts_with("pg_execute_")
        || word.starts_with("pg_log_")
        || word.starts_with("pg_sleep")
        || word.starts_with("brin_")
        || word.starts_with("gin_clean_")
        || word.starts_with("xpath")
        || word.contains("_to_xml")
    {
        return true;
    }
    matches!(
        word,
        "loread"
            | "lowrite"
            | "pg_logdir_ls"
            | "pg_stat_file"
            | "pg_start_backup"
            | "pg_stop_backup"
            | "pg_terminate_backend"
            | "pg_cancel_backend"
            | "pg_reload_conf"
            | "pg_rotate_logfile"
            | "pg_switch_wal"
            | "pg_promote"
            | "pg_notify"
            | "pg_export_snapshot"
            | "pg_import_system_collations"
            | "pg_stat_get_activity"
            | "pg_show_all_settings"
            | "pg_show_all_file_settings"
            | "pg_get_replication_slots"
            | "pg_sync_replication_slots"
            | "pg_current_logfile"
            | "pg_tablespace_location"
            | "pg_relation_filepath"
            | "pg_get_shmem_allocations"
            | "pg_get_backend_memory_contexts"
            | "pg_hba_file_rules"
            | "pg_ident_file_mappings"
            | "pg_config"
            | "set_config"
            | "current_setting"
            | "nextval"
            | "setval"
            | "txid_current"
            | "pg_current_xact_id"
            | "xmlparse"
            | "xmltable"
    )
}

/// P0-5: Metadata/schema/existence oracle functions blocked whenever `pg_allow_tables` is active
/// so un-allowlisted views, functions, rules, triggers, table sizes, and OIDs cannot be probed.
fn is_table_policy_blocked_pg_function(word: &str) -> bool {
    matches!(
        word,
        "pg_get_viewdef"
            | "pg_get_functiondef"
            | "pg_get_ruledef"
            | "pg_get_triggerdef"
            | "pg_table_size"
            | "pg_total_relation_size"
            | "pg_relation_size"
            | "pg_indexes_size"
            | "to_regclass"
    )
}

fn is_untrusted_pg_language(lang: &str) -> bool {
    let l = lang.to_ascii_lowercase();
    l == "c"
        || l == "internal"
        || l.starts_with("plpython")
        || l.starts_with("plperl")
        || l.starts_with("pljava")
        || matches!(l.as_str(), "plsh" | "pltclu" | "plluau" | "plr" | "plv8" | "plrust")
}

fn is_mutating_sql_keyword(word: &str) -> bool {
    matches!(
        word,
        "insert"
            | "update"
            | "delete"
            | "merge"
            | "drop"
            | "create"
            | "alter"
            | "truncate"
            | "grant"
            | "revoke"
            | "copy"
            | "call"
            | "do"
            | "lock"
            | "vacuum"
            | "reindex"
            | "cluster"
            | "refresh"
            | "listen"
            | "notify"
            | "unlisten"
            | "prepare"
            | "execute"
            | "discard"
            | "reset"
            | "set"
            | "security"
            | "comment"
            | "import"
            | "reassign"
            | "checkpoint"
            | "move"
            | "load"
            | "savepoint"
            | "release"
            | "into"
            | "declare"
            | "analyze"
            | "analyse"
    )
}

fn is_safe_show_guc(name: &str) -> bool {
    matches!(
        name,
        "server_version"
            | "server_version_num"
            | "server_encoding"
            | "client_encoding"
            | "standard_conforming_strings"
            | "transaction_isolation"
            | "default_transaction_isolation"
            | "transaction_read_only"
            | "search_path"
            | "timezone"
            | "datestyle"
            | "max_identifier_length"
            | "integer_datetimes"
    )
}

fn token_as_ident(tok: &SqlToken) -> Option<String> {
    match tok {
        SqlToken::Word(w) => Some(w.clone()),
        SqlToken::QuotedIdent(q) => Some(q.to_ascii_lowercase()),
        _ => None,
    }
}

/// P0-2: Returns exact PostgreSQL identifier semantics: unquoted `Word` is folded to lowercase
/// (already lowercased by lexer) while double-quoted `QuotedIdent` preserves exact unmodified case.
fn token_as_pg_exact_ident(tok: &SqlToken) -> Option<String> {
    match tok {
        SqlToken::Word(w) => Some(w.clone()),
        SqlToken::QuotedIdent(q) => Some(q.clone()),
        _ => None,
    }
}

/// Returns the identifier name ONLY if PostgreSQL resolves it to an all-lowercase built-in
/// identifier (unquoted `Word` or all-lowercase `QuotedIdent`), rejecting uppercase quoted
/// Trojan identifiers such as `"PG_CATALOG"` or `"SET_CONFIG"`.
fn token_as_pg_builtin_ident(tok: &SqlToken) -> Option<&str> {
    match tok {
        SqlToken::Word(w) => Some(w.as_str()),
        SqlToken::QuotedIdent(q) if !q.bytes().any(|b| b.is_ascii_uppercase()) => {
            Some(q.as_str())
        }
        _ => None,
    }
}

/// Checks whether a token is an UNQUOTED SQL clause stopper (M4/C6/Pass-3 FIX: NEVER treats `QuotedIdent` as a keyword,
/// includes `"from"` & `"when"` so they are never consumed as implicit aliases, and excludes unreserved/bare-label
/// keywords `"set"` and `"values"` so `FROM tbl set, secret_tbl` is parsed accurately!).
fn is_unquoted_clause_stopper(tok: &SqlToken) -> bool {
    let SqlToken::Word(w) = tok else {
        return false;
    };
    matches!(
        w.as_str(),
        "where"
            | "group"
            | "having"
            | "order"
            | "limit"
            | "offset"
            | "fetch"
            | "union"
            | "intersect"
            | "except"
            | "for"
            | "window"
            | "on"
            | "using"
            | "join"
            | "inner"
            | "left"
            | "right"
            | "full"
            | "cross"
            | "natural"
            | "lateral"
            | "as"
            | "select"
            | "from"
            | "returning"
            | "when"
    )
}

fn is_join_modifier(tok: &SqlToken) -> bool {
    matches!(
        tok,
        SqlToken::Word(w) if matches!(w.as_str(), "inner" | "left" | "right" | "full" | "cross" | "natural" | "outer" | "join")
    )
}

/// Returns `true` if `stmt[p]` starts a SQL `JOIN` modifier chain (never treating qualified
/// column names like `a.left` or function calls `LEFT('x', 1)` / `RIGHT('x', 1)` as joins!).
fn is_pg_join_start(stmt: &[SqlToken], p: usize) -> bool {
    if p > 0 && matches!(stmt.get(p - 1), Some(SqlToken::Punct('.'))) {
        return false;
    }
    let Some(tok) = stmt.get(p) else {
        return false;
    };
    if matches!(
        tok,
        SqlToken::Word(w)
            if matches!(w.as_str(), "inner" | "left" | "right" | "full" | "cross" | "natural" | "outer")
    ) && matches!(stmt.get(p + 1), Some(SqlToken::Punct('(')))
    {
        return false;
    }
    is_join_modifier(tok)
}

/// Returns `true` if `stmt[p]` terminates a `JOIN ... ON <expr>` predicate at paren & bracket depth 0
/// (ignoring qualified columns like `a.order`/`a.left`, SQL functions `LEFT(...)`/`RIGHT(...)`,
/// unreserved column-name keywords like `set`/`values`/`value`, `IS [NOT] DISTINCT FROM`, and `CASE WHEN`).
fn is_pg_on_clause_terminator(stmt: &[SqlToken], p: usize) -> bool {
    if p > 0 && matches!(stmt.get(p - 1), Some(SqlToken::Punct('.'))) {
        return false;
    }
    if is_pg_join_start(stmt, p) {
        return true;
    }
    matches!(
        stmt.get(p),
        Some(SqlToken::Word(w))
            if matches!(
                w.as_str(),
                "where"
                    | "group"
                    | "having"
                    | "order"
                    | "limit"
                    | "offset"
                    | "fetch"
                    | "union"
                    | "intersect"
                    | "except"
                    | "for"
                    | "window"
                    | "returning"
                    | "select"
            )
    )
}

fn skip_balanced_parens(stmt: &[SqlToken], open_idx: usize) -> usize {
    if !matches!(stmt.get(open_idx), Some(SqlToken::Punct('('))) {
        return open_idx;
    }
    let mut depth = 1usize;
    let mut p = open_idx + 1;
    while p < stmt.len() && depth > 0 {
        match stmt[p] {
            SqlToken::Punct('(') => depth += 1,
            SqlToken::Punct(')') => depth -= 1,
            _ => {}
        }
        p += 1;
    }
    p
}

/// Pass-8 P2 #8: Advances past PostgreSQL `EXPLAIN [ ( option [, ...] ) | [ANALYZE|ANALYSE|VERBOSE|...] ]`
/// prefix tokens so ALL statement-level verb checks (`CREATE`, `ALTER`, `DROP`, `REFRESH`, `REINDEX`,
/// `DO`, `CALL`, `COPY`, `SET`, `RESET`, `VACUUM`, etc.) inspect the wrapped inner statement uniformly!
fn unwrap_pg_explain_prefix(stmt: &[SqlToken]) -> usize {
    if !matches!(stmt.first(), Some(SqlToken::Word(w)) if w == "explain") {
        return 0;
    }
    let mut p = 1usize;
    while p < stmt.len() {
        match &stmt[p] {
            SqlToken::Punct('(') => {
                p = skip_balanced_parens(stmt, p);
            }
            SqlToken::Word(w)
                if matches!(
                    w.as_str(),
                    "analyze"
                        | "analyse"
                        | "verbose"
                        | "costs"
                        | "buffers"
                        | "timing"
                        | "summary"
                        | "settings"
                        | "wal"
                        | "generic_plan"
                        | "memory"
                        | "serialize"
                ) =>
            {
                p += 1;
            }
            _ => break,
        }
    }
    p
}

/// P0-3: Detects a PostgreSQL table-valued function call `[schema.]func_name(` at `p` BEFORE
/// applying `is_unquoted_clause_stopper`, so SQL keywords like `left(`, `right(`, `cast(`,
/// `coalesce(`, `nullif(`, `trim(`, `substring(`, `extract(`, `overlay(`, `position(`,
/// `json_object(`, `json_array(`, `unnest(`, `generate_series(` never abort `FROM` list scanning!
/// Returns the index of the opening `(` token if matched.
fn match_pg_from_func_call(stmt: &[SqlToken], p: usize, limit: usize) -> Option<usize> {
    let tok = stmt.get(p)?;
    if token_as_ident(tok).is_none() {
        return None;
    }
    let mut cur = p + 1;
    while cur < limit && matches!(stmt.get(cur), Some(SqlToken::Punct('.'))) {
        cur += 1;
        if cur < limit && stmt.get(cur).and_then(token_as_ident).is_some() {
            cur += 1;
        } else {
            return None;
        }
    }
    if cur < limit && matches!(stmt.get(cur), Some(SqlToken::Punct('('))) {
        Some(cur)
    } else {
        None
    }
}

/// Reads an optional schema-qualified table name (`[schema.]table`) at `idx`,
/// returning `(exact_name, norm_name, next_idx)`.
fn parse_qualified_table_name_exact(
    stmt: &[SqlToken],
    idx: usize,
) -> Option<(String, String, usize)> {
    let tok = stmt.get(idx)?;
    if is_unquoted_clause_stopper(tok) {
        return None;
    }
    let mut exact = token_as_pg_exact_ident(tok)?;
    let mut norm = exact.to_ascii_lowercase();
    let mut p = idx + 1;
    while matches!(stmt.get(p), Some(SqlToken::Punct('.'))) {
        p += 1;
        if let Some(part) = stmt.get(p).and_then(token_as_pg_exact_ident) {
            exact.push('.');
            exact.push_str(&part);
            norm.push('.');
            norm.push_str(&part.to_ascii_lowercase());
            p += 1;
        } else {
            break;
        }
    }
    Some((exact, norm, p))
}

/// Reads an optional schema-qualified table name (`[schema.]table`) at `idx`, returning `(norm_name, next_idx)`.
fn parse_qualified_table_name(stmt: &[SqlToken], idx: usize) -> Option<(String, usize)> {
    let (_, norm, next) = parse_qualified_table_name_exact(stmt, idx)?;
    Some((norm, next))
}

/// Reads a PostgreSQL `relation_expr` (`[ONLY] [schema.]table [*]` or `ONLY ( [schema.]table [*] )`),
/// returning `(exact_name, norm_name, name_tok_idx, next_idx, saw_only)`.
fn parse_pg_relation_expr(
    stmt: &[SqlToken],
    idx: usize,
) -> Option<(String, String, usize, usize, bool)> {
    let mut p = idx;
    let mut saw_only = false;
    while matches!(stmt.get(p), Some(SqlToken::Word(x)) if x == "only") {
        saw_only = true;
        p += 1;
    }
    if saw_only && matches!(stmt.get(p), Some(SqlToken::Punct('('))) {
        let close = skip_balanced_parens(stmt, p);
        let inner_end = close.saturating_sub(1);
        let mut inner_p = p + 1;
        while inner_p < inner_end
            && matches!(stmt.get(inner_p), Some(SqlToken::Word(x)) if x == "only")
        {
            inner_p += 1;
        }
        if let Some((exact_tn, norm_tn, after_inner)) =
            parse_qualified_table_name_exact(stmt, inner_p)
        {
            if after_inner <= inner_end {
                let mut next = close;
                if matches!(stmt.get(next), Some(SqlToken::Punct('*'))) {
                    next += 1;
                }
                return Some((exact_tn, norm_tn, inner_p, next, true));
            }
        }
        return None;
    }
    let (exact_tn, norm_tn, mut after_name) = parse_qualified_table_name_exact(stmt, p)?;
    if matches!(stmt.get(after_name), Some(SqlToken::Punct('*'))) {
        after_name += 1;
    }
    Some((exact_tn, norm_tn, p, after_name, saw_only))
}

/// Skips optional inheritance `*`, `WITH ORDINALITY`, table alias `[AS] alias [(col1, col2)]`,
/// and `TABLESAMPLE method(...) [REPEATABLE (...)]` in ANY order (both before AND after alias!).
fn skip_table_alias_and_sample(stmt: &[SqlToken], mut p: usize) -> usize {
    let mut consumed_alias = false;
    loop {
        let start = p;
        if matches!(stmt.get(p), Some(SqlToken::Punct('*'))) {
            p += 1;
            continue;
        }
        if matches!(stmt.get(p), Some(SqlToken::Word(w)) if w == "tablesample") {
            p += 1;
            if let Some((_, after_method)) = parse_qualified_table_name(stmt, p) {
                p = after_method;
            }
            if matches!(stmt.get(p), Some(SqlToken::Punct('('))) {
                p = skip_balanced_parens(stmt, p);
            }
            if matches!(stmt.get(p), Some(SqlToken::Word(w)) if w == "repeatable") {
                p += 1;
                if matches!(stmt.get(p), Some(SqlToken::Punct('('))) {
                    p = skip_balanced_parens(stmt, p);
                }
            }
            continue;
        }
        if matches!(stmt.get(p), Some(SqlToken::Word(w)) if w == "with")
            && matches!(stmt.get(p + 1), Some(SqlToken::Word(w)) if w == "ordinality")
        {
            p += 2;
            continue;
        }
        if !consumed_alias {
            if matches!(stmt.get(p), Some(SqlToken::Word(w)) if w == "as") {
                consumed_alias = true;
                p += 1;
                if stmt.get(p).and_then(token_as_ident).is_some() {
                    p += 1;
                }
                if matches!(stmt.get(p), Some(SqlToken::Punct('('))) {
                    p = skip_balanced_parens(stmt, p);
                }
                continue;
            } else if let Some(tok) = stmt.get(p) {
                if matches!(tok, SqlToken::QuotedIdent(_))
                    || (matches!(tok, SqlToken::Word(_))
                        && !is_unquoted_clause_stopper(tok)
                        && !is_join_modifier(tok))
                {
                    consumed_alias = true;
                    p += 1;
                    if matches!(stmt.get(p), Some(SqlToken::Punct('('))) {
                        p = skip_balanced_parens(stmt, p);
                    }
                    continue;
                }
            }
        }
        if p == start {
            break;
        }
    }
    p
}

/// Parses a comma-separated DML/DDL target table list (`[ONLY] [schema.]table [*] | ONLY ( [schema.]table [*] ) [, ...]`),
/// tagging every extracted target with `can_be_cte = false` so a `WITH` CTE can NEVER shadow
/// real DML/DDL targets (`DROP TABLE`, `LOCK [TABLE]`, `TRUNCATE [TABLE]`).
fn parse_target_table_list(
    stmt: &[SqlToken],
    start: usize,
    out: &mut Vec<(String, String, usize, bool)>,
) {
    let mut p = start;
    while p < stmt.len() {
        let Some((exact_tn, norm_tn, name_pos, after_name, _)) = parse_pg_relation_expr(stmt, p) else {
            break;
        };
        out.push((exact_tn, norm_tn, name_pos, false));
        p = after_name;
        if matches!(stmt.get(p), Some(SqlToken::Punct(','))) {
            p += 1;
            continue;
        }
        break;
    }
}

/// C6 & M2 & R4-P0 & P0-2 & P0-3 & P1-3 & P2-2 FIX: Extracts ALL referenced table names
/// (recording `(exact_name, norm_name, token_idx, can_be_cte)` so CTE scoping matches exact PG
/// identifier case and NEVER masks DML/DDL targets or `ONLY` relations!) across `FROM` (incl.
/// table-valued functions like `left('a', 1)`, comma lists, nested parenthesized joins, `ONLY`,
/// `TABLESAMPLE`, subqueries), `JOIN`, `USING`, `TABLE` shorthand, `INTO`, `UPDATE`, `COPY`,
/// `TRUNCATE`, `DROP TABLE`, `LOCK [TABLE]`, and `COMMENT ON COLUMN|CONSTRAINT|TRIGGER|RULE|POLICY`.
/// Sets `*has_unparsed_from_item = true` (fail-closed) if a mandatory `FROM`/`,`/`JOIN` table-factor
/// position cannot be parsed and is not a valid clause terminator.
fn extract_table_refs(
    stmt: &[SqlToken],
    out: &mut Vec<(String, String, usize, bool)>,
    has_unparsed_from_item: &mut bool,
) {
    // R4-P0 #1: Track paren depth inside scalar functions and ONLY mask `FROM` at `depth == 1`,
    // aborting masking immediately on any `select`/`with`/`table`/`values` subquery keyword!
    let mut scalar_from_mask = vec![false; stmt.len()];
    let mut k = 0usize;
    while k < stmt.len() {
        if matches!(
            &stmt[k],
            SqlToken::Word(w) if matches!(w.as_str(), "extract" | "trim" | "substring" | "overlay" | "position")
        ) && matches!(stmt.get(k + 1), Some(SqlToken::Punct('(')))
        {
            let mut depth = 1usize;
            let mut bracket_depth = 0usize;
            let mut p = k + 2;
            while p < stmt.len() && depth > 0 {
                match &stmt[p] {
                    SqlToken::Punct('(') => depth += 1,
                    SqlToken::Punct(')') => depth -= 1,
                    SqlToken::Punct('[') => bracket_depth += 1,
                    SqlToken::Punct(']') => bracket_depth = bracket_depth.saturating_sub(1),
                    SqlToken::Word(w)
                        if matches!(w.as_str(), "select" | "with" | "table" | "values") =>
                    {
                        break;
                    }
                    SqlToken::Word(w) if depth == 1 && bracket_depth == 0 && w == "from" => {
                        scalar_from_mask[p] = true;
                    }
                    _ => {}
                }
                p += 1;
            }
        }
        k += 1;
    }

    // Shared helper consuming ONE PostgreSQL FROM/JOIN table factor (`ROWS FROM (...)`,
    // `JSON_TABLE(...)`, `XMLTABLE(...)`, parenthesized join/subquery, ANY `[schema.]func(...)`
    // table-valued fn incl. SQL keywords like `left(`/`right(`/etc., or table ref) so BOTH primary
    // and JOIN branches stay 100% in lockstep (Pass-3 P0 #2 + Pass-4 P0 #1 + P0-3)!
    let consume_from_item = |p: usize,
                             limit: usize,
                             item_can_be_cte: bool,
                             worklist: &mut Vec<(usize, usize, bool)>,
                             rows_from_mask: &mut [bool],
                             out: &mut Vec<(String, String, usize, bool)>|
     -> Option<usize> {
        let tok = stmt.get(p)?;
        // PostgreSQL `ROWS FROM (fn1(...), fn2(...)) [WITH ORDINALITY] [AS alias(...)]`
        if matches!(tok, SqlToken::Word(w) if w == "rows")
            && matches!(stmt.get(p + 1), Some(SqlToken::Word(w)) if w == "from")
            && matches!(stmt.get(p + 2), Some(SqlToken::Punct('(')))
        {
            if let Some(slot) = rows_from_mask.get_mut(p + 1) {
                *slot = true;
            }
            let close = skip_balanced_parens(stmt, p + 2).min(limit);
            return Some(skip_table_alias_and_sample(stmt, close).min(limit));
        }
        // PostgreSQL 10+/17+ `XMLTABLE(...)` / `JSON_TABLE(...)` table constructs
        if matches!(tok, SqlToken::Word(w) if matches!(w.as_str(), "json_table" | "xmltable"))
            && matches!(stmt.get(p + 1), Some(SqlToken::Punct('(')))
        {
            let close = skip_balanced_parens(stmt, p + 1).min(limit);
            return Some(skip_table_alias_and_sample(stmt, close).min(limit));
        }
        if *tok == SqlToken::Punct('(') {
            let close = skip_balanced_parens(stmt, p).min(limit);
            let inner_end = close.saturating_sub(1);
            // Peel leading `ONLY`/`LATERAL` inside parens to inspect first inner token
            let mut inner_first_pos = p + 1;
            let mut inner_saw_only = false;
            while inner_first_pos < inner_end
                && matches!(stmt.get(inner_first_pos), Some(SqlToken::Word(w)) if w == "only" || w == "lateral")
            {
                if matches!(stmt.get(inner_first_pos), Some(SqlToken::Word(w)) if w == "only") {
                    inner_saw_only = true;
                }
                inner_first_pos += 1;
            }
            let is_subquery = matches!(
                stmt.get(inner_first_pos),
                Some(SqlToken::Word(w)) if matches!(w.as_str(), "select" | "with" | "values" | "table")
            );
            if !is_subquery && p + 1 < inner_end {
                // Queue full parenthesized relation/join/comma list for recursive parsing!
                worklist.push((p + 1, inner_end, item_can_be_cte && !inner_saw_only));
            }
            return Some(skip_table_alias_and_sample(stmt, close).min(limit));
        }
        // P0-3: Match ANY `[schema.]func(...)` table-valued function call BEFORE `is_unquoted_clause_stopper`
        // so `FROM left('a', 1), pg_shadow`, `FROM right('a', 1), pg_shadow`, `FROM cast(...), pg_shadow`, etc.
        // skip balanced args + `WITH ORDINALITY` + alias and keep scanning the comma/JOIN list!
        if let Some(open_paren) = match_pg_from_func_call(stmt, p, limit) {
            let after_args = skip_balanced_parens(stmt, open_paren).min(limit);
            return Some(skip_table_alias_and_sample(stmt, after_args).min(limit));
        }
        if let Some((exact_name, norm_name, after_name)) =
            parse_qualified_table_name_exact(stmt, p)
        {
            out.push((exact_name, norm_name, p, item_can_be_cte));
            return Some(skip_table_alias_and_sample(stmt, after_name).min(limit));
        }
        None
    };

    let is_valid_from_terminator = |tok: &SqlToken| -> bool {
        match tok {
            SqlToken::Punct(')' | ';') => true,
            SqlToken::Word(w) => matches!(
                w.as_str(),
                "where"
                    | "group"
                    | "having"
                    | "order"
                    | "limit"
                    | "offset"
                    | "fetch"
                    | "union"
                    | "intersect"
                    | "except"
                    | "for"
                    | "window"
                    | "returning"
                    | "when"
            ),
            _ => false,
        }
    };

    let mut visited_from_items = vec![false; stmt.len()];
    let mut rows_from_mask = vec![false; stmt.len()];
    let mut join_using_mask = vec![false; stmt.len()];
    // R4-P0 #2 + Pass-3 P0 #1/#2 + Pass-4 P0 #1/#3 + P0-2 + P0-3: Stack-safe iterative worklist parser
    // that recursively unwraps parenthesized table expressions, joins, `ROWS FROM`, TVFs, comma lists,
    // and `ONLY`/`LATERAL`, failing closed if any mandatory table factor cannot be parsed!
    let parse_from_list = |initial_start: usize,
                           initial_limit: usize,
                           can_be_cte: bool,
                           visited: &mut [bool],
                           rows_from_mask: &mut [bool],
                           join_using_mask: &mut [bool],
                           out: &mut Vec<(String, String, usize, bool)>,
                           unparsed_flag: &mut bool| {
        let mut worklist: Vec<(usize, usize, bool)> =
            vec![(initial_start, initial_limit.min(stmt.len()), can_be_cte)];
        while let Some((slice_start, limit, slice_can_be_cte)) = worklist.pop() {
            let mut p = slice_start;
            while p < limit {
                let mut saw_only = false;
                while p < limit
                    && matches!(stmt.get(p), Some(SqlToken::Word(w)) if w == "only" || w == "lateral")
                {
                    if matches!(stmt.get(p), Some(SqlToken::Word(w)) if w == "only") {
                        saw_only = true;
                    }
                    p += 1;
                }
                if p >= limit || visited[p] {
                    break;
                }
                visited[p] = true;
                let Some(next_p) = consume_from_item(
                    p,
                    limit,
                    slice_can_be_cte && !saw_only,
                    &mut worklist,
                    rows_from_mask,
                    out,
                ) else {
                    if stmt.get(p).is_some_and(|t| !is_valid_from_terminator(t)) {
                        *unparsed_flag = true;
                    }
                    break;
                };
                p = next_p;

                // Handle chained `JOIN ... ON/USING` before a possible `, next_table`!
                while p < limit {
                    let Some(next_tok) = stmt.get(p) else {
                        break;
                    };
                    if *next_tok == SqlToken::Punct(',') {
                        break;
                    }
                    if is_pg_join_start(stmt, p) {
                        while p < limit && is_pg_join_start(stmt, p) {
                            p += 1;
                        }
                        let mut join_saw_only = false;
                        while p < limit
                            && matches!(stmt.get(p), Some(SqlToken::Word(w)) if w == "only" || w == "lateral")
                        {
                            if matches!(stmt.get(p), Some(SqlToken::Word(w)) if w == "only") {
                                join_saw_only = true;
                            }
                            p += 1;
                        }
                        if p >= limit || visited[p] {
                            break;
                        }
                        visited[p] = true;
                        let Some(next_p) = consume_from_item(
                            p,
                            limit,
                            !join_saw_only,
                            &mut worklist,
                            rows_from_mask,
                            out,
                        ) else {
                            if stmt.get(p).is_some_and(|t| !is_valid_from_terminator(t)) {
                                *unparsed_flag = true;
                            }
                            break;
                        };
                        p = next_p;
                        // Skip ON / USING predicate up to next JOIN / comma / clause stopper / `)`!
                        if p < limit
                            && matches!(stmt.get(p), Some(SqlToken::Word(w)) if w == "on" || w == "using")
                        {
                            let is_using = matches!(stmt.get(p), Some(SqlToken::Word(w)) if w == "using");
                            if is_using {
                                join_using_mask[p] = true;
                            }
                            p += 1;
                            if is_using
                                && p < limit
                                && matches!(stmt.get(p), Some(SqlToken::Punct('(')))
                            {
                                p = skip_balanced_parens(stmt, p).min(limit);
                                // PostgreSQL 14+: `JOIN ... USING (id) AS join_alias`
                                if p < limit
                                    && matches!(stmt.get(p), Some(SqlToken::Word(w)) if w == "as")
                                {
                                    p += 1;
                                    if p < limit && stmt.get(p).and_then(token_as_ident).is_some() {
                                        p += 1;
                                    }
                                }
                            } else {
                                let mut d = 0usize;
                                let mut bracket_depth = 0usize;
                                while p < limit {
                                    match &stmt[p] {
                                        SqlToken::Punct('(') => {
                                            d += 1;
                                            p += 1;
                                        }
                                        SqlToken::Punct(')') => {
                                            if d == 0 {
                                                break;
                                            }
                                            d -= 1;
                                            p += 1;
                                        }
                                        SqlToken::Punct('[') => {
                                            bracket_depth += 1;
                                            p += 1;
                                        }
                                        SqlToken::Punct(']') => {
                                            bracket_depth = bracket_depth.saturating_sub(1);
                                            p += 1;
                                        }
                                        SqlToken::Punct(',') if d == 0 && bracket_depth == 0 => {
                                            break;
                                        }
                                        _ if d == 0
                                            && bracket_depth == 0
                                            && is_pg_on_clause_terminator(stmt, p) =>
                                        {
                                            break;
                                        }
                                        _ => p += 1,
                                    }
                                }
                            }
                        }
                        continue;
                    }
                    break;
                }

                if p < limit && matches!(stmt.get(p), Some(SqlToken::Punct(','))) {
                    p += 1;
                    continue;
                }
                break;
            }
        }
    };

    let explain_stmt_start = unwrap_pg_explain_prefix(stmt);
    let is_copy_stmt = matches!(stmt.get(explain_stmt_start), Some(SqlToken::Word(w)) if w == "copy");
    let first_stmt_word = match stmt.get(explain_stmt_start) {
        Some(SqlToken::Word(fw)) => Some(fw.as_str()),
        _ => None,
    };
    let mut paren_depth = 0usize;
    let mut alter_table_target: Option<String> = None;
    let mut i = 0usize;
    while i < stmt.len() {
        match &stmt[i] {
            SqlToken::Punct('(') => {
                paren_depth += 1;
                i += 1;
                continue;
            }
            SqlToken::Punct(')') => {
                paren_depth = paren_depth.saturating_sub(1);
                i += 1;
                continue;
            }
            _ => {}
        }
        // Qualified column/member access (`m.from`, `t.update`, `r.table`, `d.copy`, `x.using`, `x.join`)
        // is NEVER a SQL clause keyword!
        if i > 0 && matches!(stmt.get(i - 1), Some(SqlToken::Punct('.'))) {
            i += 1;
            continue;
        }
        let prev_word = i.checked_sub(1).and_then(|idx| match stmt.get(idx) {
            Some(SqlToken::Word(pw)) => Some(pw.as_str()),
            _ => None,
        });
        let prev2_word = i.checked_sub(2).and_then(|idx| match stmt.get(idx) {
            Some(SqlToken::Word(pw)) => Some(pw.as_str()),
            _ => None,
        });
        let prev3_word = i.checked_sub(3).and_then(|idx| match stmt.get(idx) {
            Some(SqlToken::Word(pw)) => Some(pw.as_str()),
            _ => None,
        });
        let next_word = match stmt.get(i + 1) {
            Some(SqlToken::Word(nw)) => Some(nw.as_str()),
            _ => None,
        };
        match &stmt[i] {
            SqlToken::Word(w) if w == "from" && !scalar_from_mask[i] => {
                // Pass-4 P0 #1: Strictly ignore ONLY verified `IS [NOT] DISTINCT FROM <expr>`,
                // consumed `ROWS FROM (...)` table factors (`rows_from_mask`), `REVOKE ... FROM role`,
                // and depth-0 `COPY tbl FROM <source>`!
                let is_rows_from = rows_from_mask[i];
                let is_distinct_from = prev_word == Some("distinct")
                    && ((prev2_word == Some("is")
                        && !(i >= 3 && matches!(stmt.get(i - 3), Some(SqlToken::Punct('.')))))
                        || (prev2_word == Some("not")
                            && prev3_word == Some("is")
                            && !(i >= 4 && matches!(stmt.get(i - 4), Some(SqlToken::Punct('.'))))));
                let is_copy_io_from = is_copy_stmt && paren_depth == 0;
                let is_revoke_role_from = paren_depth == 0 && first_stmt_word == Some("revoke");
                let is_non_table_from =
                    is_rows_from || is_distinct_from || is_copy_io_from || is_revoke_role_from;
                if !is_non_table_from {
                    // P0-2: `DELETE FROM [ONLY] <tbl>` ALWAYS targets a real base table (NEVER a CTE!).
                    let can_be_cte = prev_word != Some("delete");
                    // Note: advance `i` by 1 (not past subqueries!) so outer loop ALSO visits inner subquery `FROM`s!
                    parse_from_list(
                        i + 1,
                        stmt.len(),
                        can_be_cte,
                        &mut visited_from_items,
                        &mut rows_from_mask,
                        &mut join_using_mask,
                        out,
                        has_unparsed_from_item,
                    );
                }
                i += 1;
            }
            // P2-2: `COMMENT ON COLUMN [schema.]tbl.col IS '...'` -> extract `[schema.]tbl`!
            SqlToken::Word(w)
                if w == "column"
                    && paren_depth == 0
                    && first_stmt_word == Some("comment")
                    && prev_word == Some("on") =>
            {
                if let Some((exact_full, norm_full, _)) =
                    parse_qualified_table_name_exact(stmt, i + 1)
                {
                    let exact_tbl = match exact_full.rsplit_once('.') {
                        Some((prefix, _col)) if !prefix.is_empty() => prefix.to_string(),
                        _ => exact_full,
                    };
                    let norm_tbl = match norm_full.rsplit_once('.') {
                        Some((prefix, _col)) if !prefix.is_empty() => prefix.to_string(),
                        _ => norm_full,
                    };
                    out.push((exact_tbl, norm_tbl, i + 1, false));
                }
                i += 1;
            }
            // Pass-4 P1 #5 + P2-2: `CREATE [UNIQUE] INDEX ... ON [ONLY] <table>`,
            // `CREATE/ALTER/DROP TRIGGER|POLICY|RULE ... ON <table>`,
            // `COMMENT ON CONSTRAINT|TRIGGER|RULE|POLICY <obj> ON <table>`!
            SqlToken::Word(w)
                if w == "on"
                    && paren_depth == 0
                    && i > explain_stmt_start
                    && ((matches!(first_stmt_word, Some("create" | "drop" | "alter"))
                        && stmt[explain_stmt_start + 1..i].iter().any(|tok| {
                            matches!(
                                tok,
                                SqlToken::Word(kw)
                                    if matches!(kw.as_str(), "index" | "trigger" | "policy" | "rule")
                            )
                        }))
                        || (first_stmt_word == Some("comment")
                            && stmt[explain_stmt_start + 1..i].iter().any(|tok| {
                                matches!(
                                    tok,
                                    SqlToken::Word(kw)
                                        if matches!(
                                            kw.as_str(),
                                            "constraint" | "trigger" | "policy" | "rule"
                                        )
                                )
                            }))) =>
            {
                if let Some((exact_tn, norm_tn, name_pos, _, _)) =
                    parse_pg_relation_expr(stmt, i + 1)
                {
                    out.push((exact_tn, norm_tn, name_pos, false));
                }
                i += 1;
            }
            // Pass-4 P1 #5: `CREATE [OR REPLACE] RULE name AS ON event TO <table>`
            SqlToken::Word(w)
                if w == "to"
                    && paren_depth == 0
                    && first_stmt_word == Some("create")
                    && i > explain_stmt_start
                    && stmt[explain_stmt_start + 1..i]
                        .iter()
                        .any(|tok| matches!(tok, SqlToken::Word(kw) if kw == "rule")) =>
            {
                if let Some((exact_tn, norm_tn, name_pos, _, _)) =
                    parse_pg_relation_expr(stmt, i + 1)
                {
                    out.push((exact_tn, norm_tn, name_pos, false));
                }
                i += 1;
            }
            // Pass-3 P1 #8: `GRANT`/`REVOKE ... ON [TABLE] tbl1, tbl2 [TO|FROM] ...`
            SqlToken::Word(w)
                if w == "on"
                    && paren_depth == 0
                    && matches!(first_stmt_word, Some("grant" | "revoke")) =>
            {
                let mut p = i + 1;
                if matches!(stmt.get(p), Some(SqlToken::Word(x)) if x == "table") {
                    p += 1;
                    parse_target_table_list(stmt, p, out);
                } else if !matches!(
                    stmt.get(p),
                    Some(SqlToken::Word(x))
                        if matches!(
                            x.as_str(),
                            "all"
                                | "sequence"
                                | "database"
                                | "domain"
                                | "foreign"
                                | "function"
                                | "procedure"
                                | "routine"
                                | "language"
                                | "large"
                                | "parameter"
                                | "schema"
                                | "tablespace"
                                | "type"
                        )
                ) {
                    parse_target_table_list(stmt, p, out);
                }
                i += 1;
            }
            // Pass-3 P1 #8: `VACUUM`/`ANALYZE`/`ANALYSE`/`CLUSTER` with optional `(...)`/options and target table(s)
            SqlToken::Word(w)
                if i == explain_stmt_start
                    && matches!(w.as_str(), "vacuum" | "analyze" | "analyse" | "cluster") =>
            {
                let mut p = i + 1;
                if matches!(stmt.get(p), Some(SqlToken::Punct('('))) {
                    p = skip_balanced_parens(stmt, p);
                } else {
                    while matches!(
                        stmt.get(p),
                        Some(SqlToken::Word(opt))
                            if matches!(
                                opt.as_str(),
                                "full"
                                    | "freeze"
                                    | "verbose"
                                    | "analyze"
                                    | "analyse"
                                    | "skip_locked"
                                    | "truncate"
                                    | "disable_page_skipping"
                                    | "process_toast"
                            )
                    ) {
                        p += 1;
                    }
                }
                while p < stmt.len() {
                    let Some((exact_tn, norm_tn, name_pos, mut after_name, _)) =
                        parse_pg_relation_expr(stmt, p)
                    else {
                        break;
                    };
                    out.push((exact_tn, norm_tn, name_pos, false));
                    if matches!(stmt.get(after_name), Some(SqlToken::Punct('('))) {
                        after_name = skip_balanced_parens(stmt, after_name);
                    }
                    p = after_name;
                    // Pass-6 P2 #6 sweep: Also handle legacy `CLUSTER [VERBOSE] index_name ON table_name`!
                    if w == "cluster" && matches!(stmt.get(p), Some(SqlToken::Word(x)) if x == "on") {
                        if let Some((on_exact, on_norm, on_pos, on_after, _)) =
                            parse_pg_relation_expr(stmt, p + 1)
                        {
                            out.push((on_exact, on_norm, on_pos, false));
                            p = on_after;
                        }
                    }
                    if matches!(stmt.get(p), Some(SqlToken::Punct(','))) {
                        p += 1;
                        continue;
                    }
                    break;
                }
                i += 1;
            }
            // Pass-3 P1 #8: `CREATE TABLE allowed_tbl (..., LIKE secret_tbl ...)`
            SqlToken::Word(w)
                if w == "like"
                    && first_stmt_word == Some("create")
                    && paren_depth >= 1
                    && i > 0
                    && matches!(stmt.get(i - 1), Some(SqlToken::Punct('(' | ','))) =>
            {
                if let Some((exact_tn, norm_tn, name_pos, _, _)) =
                    parse_pg_relation_expr(stmt, i + 1)
                {
                    out.push((exact_tn, norm_tn, name_pos, false));
                }
                i += 1;
            }
            // Pass-3 P1 #8: Foreign key `REFERENCES secret_tbl` in `CREATE`/`ALTER TABLE`
            SqlToken::Word(w)
                if w == "references" && !matches!(first_stmt_word, Some("grant" | "revoke")) =>
            {
                if let Some((exact_tn, norm_tn, name_pos, _, _)) =
                    parse_pg_relation_expr(stmt, i + 1)
                {
                    out.push((exact_tn, norm_tn, name_pos, false));
                }
                i += 1;
            }
            // Whole-repo sweep + P1-3: `CREATE TABLE ... INHERITS (t1, t2)` & `ALTER TABLE ... [NO] INHERIT t`
            SqlToken::Word(w)
                if w == "inherits"
                    && first_stmt_word == Some("create")
                    && matches!(stmt.get(i + 1), Some(SqlToken::Punct('('))) =>
            {
                parse_target_table_list(stmt, i + 2, out);
                i += 1;
            }
            SqlToken::Word(w) if w == "inherit" && first_stmt_word == Some("alter") => {
                if let Some((exact_tn, norm_tn, name_pos, _, _)) =
                    parse_pg_relation_expr(stmt, i + 1)
                {
                    out.push((exact_tn, norm_tn, name_pos, false));
                }
                i += 1;
            }
            SqlToken::Word(w) if w == "join" => {
                parse_from_list(
                    i + 1,
                    stmt.len(),
                    true,
                    &mut visited_from_items,
                    &mut rows_from_mask,
                    &mut join_using_mask,
                    out,
                    has_unparsed_from_item,
                );
                i += 1;
            }
            // R4-P0 #3 + Pass-4 P0 #3: `DELETE FROM a USING ...` and `MERGE INTO a USING ...`
            // (Skip ONLY verified `JOIN ... USING (col)` tokens via `join_using_mask`, NEVER skip `USING (`
            // for `DELETE ... USING (SELECT 1) x, secret_tbl` or `MERGE ... USING (secret_tbl CROSS JOIN ...)`!)
            SqlToken::Word(w) if w == "using" && !join_using_mask[i] => {
                let in_delete_or_merge = stmt[..i].iter().enumerate().any(|(idx, tok)| {
                    matches!(tok, SqlToken::Word(tw) if tw == "merge" || (tw == "delete" && !matches!(idx.checked_sub(1).and_then(|p| stmt.get(p)), Some(SqlToken::Word(pw)) if pw == "on")))
                });
                if in_delete_or_merge {
                    parse_from_list(
                        i + 1,
                        stmt.len(),
                        true,
                        &mut visited_from_items,
                        &mut rows_from_mask,
                        &mut join_using_mask,
                        out,
                        has_unparsed_from_item,
                    );
                }
                i += 1;
            }
            // P0-5: `LOCK [TABLE] [ONLY] t1, t2 [IN ... MODE] [NOWAIT]`
            SqlToken::Word(w) if w == "lock" && i == explain_stmt_start => {
                let mut p = i + 1;
                if matches!(stmt.get(p), Some(SqlToken::Word(x)) if x == "table") {
                    p += 1;
                }
                parse_target_table_list(stmt, p, out);
                i += 1;
            }
            // C6 + P0-2 + P0-5 + Pass-3 P1 #8 FIX: `TABLE pg_shadow` shorthand (`can_be_cte = !saw_only`) +
            // DDL/DML `DROP/TRUNCATE/LOCK/GRANT/REVOKE/ALTER/CREATE/REINDEX TABLE [IF [NOT] EXISTS] [CONCURRENTLY] [ONLY] t1[, t2...]` (`can_be_cte = false`)!
            SqlToken::Word(w) if w == "table" => {
                let is_multi_target_ddl = matches!(prev_word, Some("drop" | "lock" | "truncate" | "grant" | "revoke"))
                    || (prev_word == Some("on") && matches!(first_stmt_word, Some("grant" | "revoke")))
                    || (prev_word == Some("foreign")
                        && i >= 2
                        && matches!(stmt.get(i - 2), Some(SqlToken::Word(x)) if x == "drop"));
                let is_single_target_ddl = matches!(
                    prev_word,
                    Some(
                        "alter"
                            | "create"
                            | "into"
                            | "on"
                            | "temp"
                            | "temporary"
                            | "unlogged"
                            | "local"
                            | "global"
                            | "foreign"
                            | "comment"
                            | "cluster"
                            | "vacuum"
                            | "analyze"
                            | "analyse"
                            | "reindex"
                    )
                );
                let mut p = i + 1;
                if matches!(stmt.get(p), Some(SqlToken::Word(x)) if x == "if") {
                    p += 1;
                    if matches!(stmt.get(p), Some(SqlToken::Word(x)) if x == "not") {
                        p += 1;
                    }
                    if matches!(stmt.get(p), Some(SqlToken::Word(x)) if x == "exists") {
                        p += 1;
                    }
                }
                if prev_word == Some("reindex")
                    && matches!(stmt.get(p), Some(SqlToken::Word(x)) if x == "concurrently")
                {
                    p += 1;
                }
                if is_multi_target_ddl {
                    parse_target_table_list(stmt, p, out);
                } else if let Some((exact_tn, norm_tn, name_pos, _, saw_only)) =
                    parse_pg_relation_expr(stmt, p)
                {
                    if prev_word == Some("alter") && alter_table_target.is_none() {
                        alter_table_target = Some(norm_tn.clone());
                    }
                    out.push((exact_tn, norm_tn, name_pos, !is_single_target_ddl && !saw_only));
                }
                i += 1;
            }
            // Pass-7 P2 #9: `ALTER TABLE [IF EXISTS] [ONLY] <tbl> RENAME TO <new_tbl>`
            // (ONLY when `RENAME` is immediately followed by reserved keyword `TO`, NEVER matching
            // `RENAME [COLUMN] <c1> TO <c2>` or `RENAME CONSTRAINT <k1> TO <k2>`!)
            SqlToken::Word(w)
                if w == "rename"
                    && paren_depth == 0
                    && first_stmt_word == Some("alter")
                    && next_word == Some("to") =>
            {
                if let Some((_exact_new, new_tn, name_pos, _, _)) =
                    parse_pg_relation_expr(stmt, i + 2)
                {
                    let resolved = if !new_tn.contains('.') {
                        if let Some(sch) = alter_table_target
                            .as_deref()
                            .and_then(|t| t.split_once('.').map(|(s, _)| s))
                        {
                            format!("{sch}.{new_tn}")
                        } else {
                            new_tn
                        }
                    } else {
                        new_tn
                    };
                    out.push((resolved.clone(), resolved, name_pos, false));
                }
                i += 1;
            }
            // Pass-7 P2 #9: `ALTER TABLE [IF EXISTS] [ONLY] <tbl> SET SCHEMA <new_schema>`
            SqlToken::Word(w)
                if w == "set"
                    && paren_depth == 0
                    && first_stmt_word == Some("alter")
                    && next_word == Some("schema") =>
            {
                if let Some(new_schema) = stmt.get(i + 2).and_then(token_as_ident) {
                    let base = alter_table_target
                        .as_deref()
                        .map(|t| t.rsplit('.').next().unwrap_or(t))
                        .unwrap_or("*");
                    let qual = format!("{new_schema}.{base}");
                    out.push((qual.clone(), qual, i + 2, false));
                }
                i += 1;
            }
            // Pass-7 P2 #9: `ALTER TABLE <tbl> OF <type_name>` / `CREATE TABLE <tbl> OF <type_name>`
            SqlToken::Word(w)
                if w == "of"
                    && paren_depth == 0
                    && matches!(first_stmt_word, Some("alter" | "create"))
                    && !matches!(prev_word, Some("not" | "partition"))
                    && !stmt[..i].iter().any(|tok| {
                        matches!(tok, SqlToken::Word(kw) if matches!(kw.as_str(), "select" | "for"))
                    }) =>
            {
                if let Some((exact_tn, norm_tn, name_pos, _, _)) =
                    parse_pg_relation_expr(stmt, i + 1)
                {
                    out.push((exact_tn, norm_tn, name_pos, false));
                }
                i += 1;
            }
            // Pass-2 P1 #12: `ALTER TABLE parent ATTACH|DETACH PARTITION child` & `CREATE TABLE child PARTITION OF parent`!
            SqlToken::Word(w) if w == "partition" && matches!(prev_word, Some("attach" | "detach")) => {
                if let Some((exact_tn, norm_tn, name_pos, _, _)) =
                    parse_pg_relation_expr(stmt, i + 1)
                {
                    out.push((exact_tn, norm_tn, name_pos, false));
                }
                i += 1;
            }
            SqlToken::Word(w) if w == "partition" && next_word == Some("of") => {
                if let Some((exact_tn, norm_tn, name_pos, _, _)) =
                    parse_pg_relation_expr(stmt, i + 2)
                {
                    out.push((exact_tn, norm_tn, name_pos, false));
                }
                i += 1;
            }
            // DML/DDL target tables (NEVER CTE-resolvable — `can_be_cte = false`!)
            // P1-3: Scope `update` & `truncate` to real DML/EXPLAIN/CTE-body/WITH-main/RULE positions
            // (so `WHERE update = true AND truncate = false` NEVER falsely extracts `"true"`/`"false"`!).
            SqlToken::Word(w) if matches!(w.as_str(), "into" | "update" | "copy" | "truncate") => {
                let next_is_expr_tok = matches!(
                    stmt.get(i + 1),
                    Some(SqlToken::Op(_) | SqlToken::Punct(',' | ')' | ']' | ';'))
                ) || matches!(
                    next_word,
                    Some(
                        "is" | "and" | "or" | "in" | "not" | "like" | "ilike" | "asc" | "desc"
                            | "then" | "else" | "end" | "when" | "as"
                    )
                );
                let is_non_dml_update = w == "update"
                    && (next_is_expr_tok
                        || match prev_word {
                            Some("for") => true,
                            Some("key")
                                if i >= 3
                                    && matches!(stmt.get(i - 2), Some(SqlToken::Word(x)) if x == "no")
                                    && matches!(stmt.get(i - 3), Some(SqlToken::Word(x)) if x == "for") =>
                            {
                                true
                            }
                            Some("do") if next_word == Some("set") => true,
                            Some("on")
                                if matches!(next_word, Some("cascade" | "restrict" | "no" | "set")) =>
                            {
                                true
                            }
                            _ => false,
                        }
                        || !(i == explain_stmt_start
                            || matches!(stmt.get(i.wrapping_sub(1)), Some(SqlToken::Punct('(')))
                            || (first_stmt_word == Some("with")
                                && paren_depth == 0
                                && !matches!(
                                    prev_word,
                                    Some(
                                        "as" | "where" | "and" | "or" | "select" | "distinct"
                                            | "by" | "on" | "not" | "having" | "when" | "then"
                                            | "else"
                                    )
                                ))
                            || (first_stmt_word == Some("create")
                                && matches!(prev_word, Some("do" | "instead" | "also")))));
                let is_non_stmt_truncate = w == "truncate"
                    && (next_is_expr_tok
                        || !(i == explain_stmt_start
                            || matches!(stmt.get(i.wrapping_sub(1)), Some(SqlToken::Punct('(')))
                            || (first_stmt_word == Some("with")
                                && paren_depth == 0
                                && matches!(stmt.get(i.wrapping_sub(1)), Some(SqlToken::Punct(')'))))
                            || (first_stmt_word == Some("create")
                                && matches!(prev_word, Some("do" | "instead" | "also")))));
                let is_non_stmt_copy = w == "copy" && i != explain_stmt_start;
                if !is_non_dml_update && !is_non_stmt_truncate && !is_non_stmt_copy {
                    let mut p = i + 1;
                    if w == "into" {
                        while matches!(
                            stmt.get(p),
                            Some(SqlToken::Word(x))
                                if matches!(x.as_str(), "temp" | "temporary" | "unlogged" | "table")
                        ) {
                            p += 1;
                        }
                    } else if matches!(stmt.get(p), Some(SqlToken::Word(x)) if x == "table") {
                        p += 1;
                    }
                    if w == "truncate" {
                        // `TRUNCATE [TABLE] [ONLY] t1, ONLY (t2), ...` -> extract ALL comma-separated target tables (`can_be_cte = false`)!
                        parse_target_table_list(stmt, p, out);
                    } else if let Some((exact_tn, norm_tn, name_pos, _, _)) =
                        parse_pg_relation_expr(stmt, p)
                    {
                        out.push((exact_tn, norm_tn, name_pos, false));
                    }
                }
                i += 1;
            }
            _ => i += 1,
        }
    }
}

/// P0-1: Checks whether `stmt[p]` begins a CTE definition `<name> [ (cols...) ] AS [ [NOT] MATERIALIZED ] (`
/// so unreserved keywords like `values` (e.g. `WITH values AS (DELETE FROM orders RETURNING *)`)
/// are parsed as CTE names instead of terminating the CTE loop prematurely!
fn is_cte_def_header(stmt: &[SqlToken], p: usize, limit: usize) -> bool {
    if p >= limit {
        return false;
    }
    let mut probe = p + 1;
    if probe < limit && matches!(stmt.get(probe), Some(SqlToken::Punct('('))) {
        probe = skip_balanced_parens(stmt, probe).min(limit);
    }
    if probe >= limit || !matches!(stmt.get(probe), Some(SqlToken::Word(w)) if w == "as") {
        return false;
    }
    probe += 1;
    if probe < limit && matches!(stmt.get(probe), Some(SqlToken::Word(w)) if w == "not") {
        probe += 1;
    }
    if probe < limit && matches!(stmt.get(probe), Some(SqlToken::Word(w)) if w == "materialized") {
        probe += 1;
    }
    probe < limit && matches!(stmt.get(probe), Some(SqlToken::Punct('(')))
}

fn parse_with_cte_scopes_at(
    stmt: &[SqlToken],
    with_idx: usize,
    scope_end: usize,
    scopes: &mut Vec<(String, usize, usize)>,
    has_cte_dml: &mut bool,
) {
    if !matches!(stmt.get(with_idx), Some(SqlToken::Word(w)) if w == "with") {
        return;
    }
    let limit = scope_end.min(stmt.len());
    let mut p = with_idx + 1;
    let is_recursive = matches!(stmt.get(p), Some(SqlToken::Word(w)) if w == "recursive");
    if is_recursive {
        p += 1;
    }
    while p < limit {
        let Some(tok) = stmt.get(p) else {
            break;
        };
        // P0-1: Only stop on main-statement keywords when NOT followed by `[ (cols) ] AS [ [NOT] MATERIALIZED ] (`!
        if matches!(
            tok,
            SqlToken::Word(w) if matches!(w.as_str(), "select" | "values" | "table" | "insert" | "update" | "delete" | "merge")
        ) && !is_cte_def_header(stmt, p, limit)
        {
            break;
        }
        // P0-2: Store exact PostgreSQL identifier case (unquoted lowercased, quoted unmodified)!
        let Some(cte_exact_name) = token_as_pg_exact_ident(tok) else {
            break;
        };
        p += 1;
        // Optional column list `(c1, c2)`
        if p < limit && matches!(stmt.get(p), Some(SqlToken::Punct('('))) {
            p = skip_balanced_parens(stmt, p).min(limit);
        }
        if p >= limit || !matches!(stmt.get(p), Some(SqlToken::Word(w)) if w == "as") {
            break;
        }
        p += 1;
        // Optional `NOT MATERIALIZED` / `MATERIALIZED`
        if p < limit && matches!(stmt.get(p), Some(SqlToken::Word(w)) if w == "not") {
            p += 1;
        }
        if p < limit && matches!(stmt.get(p), Some(SqlToken::Word(w)) if w == "materialized") {
            p += 1;
        }
        if p >= limit || !matches!(stmt.get(p), Some(SqlToken::Punct('('))) {
            break;
        }
        let body_start = p;
        if matches!(
            stmt.get(body_start + 1),
            Some(SqlToken::Word(w)) if matches!(w.as_str(), "insert" | "update" | "delete" | "merge")
        ) {
            *has_cte_dml = true;
        }
        let body_end = skip_balanced_parens(stmt, p).min(limit);
        p = body_end;
        // Optional `SEARCH ...` / `CYCLE ...` clauses until `,` or main verb (respecting `[...]` brackets!)
        let mut cycle_bracket_depth = 0usize;
        while p < limit {
            if matches!(stmt[p], SqlToken::Punct('[')) {
                cycle_bracket_depth += 1;
                p += 1;
                continue;
            }
            if matches!(stmt[p], SqlToken::Punct(']')) {
                cycle_bracket_depth = cycle_bracket_depth.saturating_sub(1);
                p += 1;
                continue;
            }
            if cycle_bracket_depth == 0 && matches!(stmt[p], SqlToken::Punct(',')) {
                break;
            }
            if cycle_bracket_depth == 0
                && matches!(
                    &stmt[p],
                    SqlToken::Word(w) if matches!(w.as_str(), "select" | "values" | "table" | "insert" | "update" | "delete" | "merge")
                )
            {
                break;
            }
            if matches!(stmt[p], SqlToken::Punct('(')) {
                p = skip_balanced_parens(stmt, p).min(limit);
            } else {
                p += 1;
            }
        }
        // C6 + P0-2 FIX: Never allow CTE names starting with `pg_` or `information_schema` to mask system catalogs!
        // And for non-recursive CTEs, CTE name is only in scope AFTER `body_end` (cannot shadow its own `FROM`!)
        let cte_norm = cte_exact_name.to_ascii_lowercase();
        if !cte_norm.starts_with("pg_") && cte_norm != "information_schema" {
            let eff_start = if is_recursive { body_start } else { body_end };
            scopes.push((cte_exact_name, eff_start, limit));
        }
        if p < limit && matches!(stmt.get(p), Some(SqlToken::Punct(','))) {
            p += 1;
            continue;
        }
        break;
    }
    if p < limit {
        let safe_main = match stmt.get(p) {
            Some(SqlToken::Word(w)) => matches!(w.as_str(), "select" | "values" | "table" | "with"),
            Some(SqlToken::Punct('(')) => matches!(
                stmt.get(p + 1),
                Some(SqlToken::Word(w)) if matches!(w.as_str(), "select" | "values" | "table" | "with")
            ) || matches!(stmt.get(p + 1), Some(SqlToken::Punct('('))),
            _ => false,
        };
        if !safe_main {
            *has_cte_dml = true;
        }
    }
}

/// Strictly parses BOTH leading `WITH [RECURSIVE] cte1 AS (...), cte2 AS (...)` headers AND
/// subquery-scoped `(WITH [RECURSIVE] ...)` headers, returning `(scopes, has_cte_dml)` so CTE names
/// NEVER leak outside their enclosing query/subquery AND data-modifying CTEs / `WITH ... INSERT|UPDATE|DELETE|MERGE`
/// are ALWAYS caught under `--readonly`!
fn parse_with_cte_scopes(stmt: &[SqlToken], stmt_start: usize) -> (Vec<(String, usize, usize)>, bool) {
    let mut scopes = Vec::new();
    let mut has_cte_dml = false;
    if matches!(stmt.get(stmt_start), Some(SqlToken::Word(w)) if w == "with") {
        parse_with_cte_scopes_at(stmt, stmt_start, stmt.len(), &mut scopes, &mut has_cte_dml);
    } else if stmt_start > 0 && matches!(stmt.first(), Some(SqlToken::Word(w)) if w == "with") {
        parse_with_cte_scopes_at(stmt, 0, stmt.len(), &mut scopes, &mut has_cte_dml);
    }
    // P1-1: Subquery-scoped CTEs (`SELECT * FROM (WITH active AS (SELECT * FROM allowed) SELECT * FROM active) s`)
    for i in 0..stmt.len().saturating_sub(1) {
        if stmt[i] == SqlToken::Punct('(')
            && matches!(stmt.get(i + 1), Some(SqlToken::Word(w)) if w == "with")
        {
            let sub_end = skip_balanced_parens(stmt, i);
            if sub_end > i + 1 && stmt.get(sub_end - 1) == Some(&SqlToken::Punct(')')) {
                parse_with_cte_scopes_at(stmt, i + 1, sub_end - 1, &mut scopes, &mut has_cte_dml);
            }
        }
    }
    (scopes, has_cte_dml)
}

fn is_xact_advisory_lock_fn(wl: &str) -> bool {
    matches!(
        wl,
        "pg_advisory_xact_lock"
            | "pg_advisory_xact_lock_shared"
            | "pg_try_advisory_xact_lock"
            | "pg_try_advisory_xact_lock_shared"
    )
}

fn is_unqualified_or_pg_catalog(
    sql: &str,
    stmt: &[SqlToken],
    spans: &[(usize, usize)],
    idx: usize,
) -> bool {
    if idx == 0 || stmt[idx - 1] != SqlToken::Punct('.') {
        return true;
    }
    if idx < 2 || (idx >= 3 && stmt[idx - 3] == SqlToken::Punct('.')) {
        return false;
    }
    if token_as_pg_builtin_ident(&stmt[idx - 2]) != Some("pg_catalog") {
        return false;
    }
    sql[spans[idx - 2].1..spans[idx - 1].0]
        .bytes()
        .all(|b| b.is_ascii_whitespace())
        && sql[spans[idx - 1].1..spans[idx].0]
            .bytes()
            .all(|b| b.is_ascii_whitespace())
}

fn find_call_args_depth1(
    sql: &str,
    stmt: &[SqlToken],
    spans: &[(usize, usize)],
    fn_idx: usize,
) -> Option<(usize, usize, Vec<usize>)> {
    let open_idx = fn_idx + 1;
    if stmt.get(open_idx) != Some(&SqlToken::Punct('(')) {
        return None;
    }
    if !sql[spans[fn_idx].1..spans[open_idx].0]
        .bytes()
        .all(|b| b.is_ascii_whitespace())
    {
        return None;
    }
    let mut depth = 1usize;
    let mut bracket_depth = 0usize;
    let mut commas = Vec::new();
    let mut p = open_idx + 1;
    while p < stmt.len() {
        match stmt[p] {
            SqlToken::Punct('(') => depth += 1,
            SqlToken::Punct(')') => {
                depth -= 1;
                if depth == 0 {
                    return Some((open_idx, p, commas));
                }
            }
            SqlToken::Punct('[') => bracket_depth += 1,
            SqlToken::Punct(']') => bracket_depth = bracket_depth.saturating_sub(1),
            SqlToken::Punct(',') if depth == 1 && bracket_depth == 0 => commas.push(p),
            _ => {}
        }
        p += 1;
    }
    None
}

fn validate_allowed_guc_arg(
    sql: &str,
    stmt: &[SqlToken],
    spans: &[(usize, usize)],
    open_tok: usize,
    end_tok: usize,
    opts: &PgPolicyOptions,
) -> bool {
    if opts.allow_config_prefixes.is_empty() || end_tok != open_tok + 2 {
        return false;
    }
    let tok_idx = open_tok + 1;
    let SqlToken::StringLit(ref guc) = stmt[tok_idx] else {
        return false;
    };
    let (tok_start, tok_end) = spans[tok_idx];
    // Reject bit/hex prefixed literals (`B'...'`, `X'...'`) and require raw trimmed span == exact token span!
    if matches!(sql.as_bytes().get(tok_start), Some(b'b' | b'B' | b'x' | b'X')) {
        return false;
    }
    if !sql[spans[open_tok].1..tok_start]
        .bytes()
        .all(|b| b.is_ascii_whitespace())
        || !sql[tok_end..spans[end_tok].0]
            .bytes()
            .all(|b| b.is_ascii_whitespace())
    {
        return false;
    }
    let raw_trimmed = sql[spans[open_tok].1..spans[end_tok].0]
        .trim_matches(|c: char| c.is_ascii_whitespace());
    if raw_trimmed != &sql[tok_start..tok_end] {
        return false;
    }
    let guc_low = guc.to_ascii_lowercase();
    if guc_low.is_empty()
        || guc_low.len() > 63
        || guc_low.contains("..")
        || guc_low.ends_with('.')
        || !guc_low
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.'))
    {
        return false;
    }
    opts.allow_config_prefixes
        .iter()
        .any(|pfx| guc_low.starts_with(pfx.as_str()) && guc_low.len() > pfx.len())
}

fn validate_safe_set_config_call(
    sql: &str,
    stmt: &[SqlToken],
    spans: &[(usize, usize)],
    fn_idx: usize,
    opts: &PgPolicyOptions,
) -> bool {
    if opts.allow_config_prefixes.is_empty()
        || !is_unqualified_or_pg_catalog(sql, stmt, spans, fn_idx)
    {
        return false;
    }
    let Some((open_idx, close_idx, commas)) = find_call_args_depth1(sql, stmt, spans, fn_idx) else {
        return false;
    };
    if commas.len() != 2 {
        return false;
    }
    let c1 = commas[0];
    let c2 = commas[1];
    // Arg 1: Exact single StringLit matching an allowed custom namespace prefix (zero skipped ops/casts)
    if !validate_allowed_guc_arg(sql, stmt, spans, open_idx, c1, opts) {
        return false;
    }
    // Arg 2: Non-empty, no subqueries or statement/DML verbs (all inner tokens STILL analyzed by main loop!)
    let raw_arg2 = &sql[spans[c1].1..spans[c2].0];
    if raw_arg2
        .trim_matches(|c: char| c.is_ascii_whitespace())
        .is_empty()
    {
        return false;
    }
    for tok in &stmt[c1 + 1..c2] {
        match tok {
            SqlToken::Punct(';') => return false,
            SqlToken::Word(w)
                if matches!(
                    w.as_str(),
                    "select"
                        | "with"
                        | "table"
                        | "values"
                        | "insert"
                        | "update"
                        | "delete"
                        | "merge"
                        | "copy"
                        | "do"
                        | "create"
                        | "drop"
                        | "alter"
                        | "grant"
                        | "revoke"
                        | "call"
                        | "execute"
                        | "prepare"
                        | "set"
                        | "reset"
                ) =>
            {
                return false;
            }
            _ => {}
        }
    }
    // Arg 3 (`is_local`): MUST be literal transaction-local TRUE (NEVER false, $3, omitted, !true, or expr!)
    let raw_arg3 = &sql[spans[c2].1..spans[close_idx].0];
    let arg3 = raw_arg3.trim_matches(|c: char| c.is_ascii_whitespace());
    arg3.eq_ignore_ascii_case("true")
        || arg3.eq_ignore_ascii_case("'true'")
        || arg3.eq_ignore_ascii_case("'t'")
}

fn validate_safe_current_setting_call(
    sql: &str,
    stmt: &[SqlToken],
    spans: &[(usize, usize)],
    fn_idx: usize,
    opts: &PgPolicyOptions,
) -> bool {
    if opts.allow_config_prefixes.is_empty()
        || !is_unqualified_or_pg_catalog(sql, stmt, spans, fn_idx)
    {
        return false;
    }
    let Some((open_idx, close_idx, commas)) = find_call_args_depth1(sql, stmt, spans, fn_idx) else {
        return false;
    };
    if commas.len() > 1 {
        return false;
    }
    let arg1_end = commas.first().copied().unwrap_or(close_idx);
    if !validate_allowed_guc_arg(sql, stmt, spans, open_idx, arg1_end, opts) {
        return false;
    }
    if let Some(&c1) = commas.first() {
        let raw_arg2 = &sql[spans[c1].1..spans[close_idx].0];
        let arg2 = raw_arg2.trim_matches(|c: char| c.is_ascii_whitespace());
        arg2.eq_ignore_ascii_case("true")
            || arg2.eq_ignore_ascii_case("false")
            || arg2.eq_ignore_ascii_case("'true'")
            || arg2.eq_ignore_ascii_case("'false'")
            || arg2.eq_ignore_ascii_case("'t'")
            || arg2.eq_ignore_ascii_case("'f'")
    } else {
        true
    }
}

fn is_allowed_custom_pg_guc(guc: &str, opts: &PgPolicyOptions) -> bool {
    if opts.allow_config_prefixes.is_empty() {
        return false;
    }
    let low = guc.to_ascii_lowercase();
    if low.is_empty()
        || low.len() > 63
        || low.contains("..")
        || low.ends_with('.')
        || !low
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.'))
    {
        return false;
    }
    opts.allow_config_prefixes
        .iter()
        .any(|pfx| low.starts_with(pfx.as_str()) && low.len() > pfx.len())
}

/// P1-3: Single-pass token-span masking for coarse HTTP-WAF `has_structural_threat()` false positives
/// on verified-clean PostgreSQL SQL (NEVER touching string literals or comments!):
/// 1. Explicitly allowlisted `information_schema.<tbl>` schema qualifiers (`v6.3.2`)
/// 2. Allowlisted / clean `UNION [ALL | DISTINCT] SELECT` set operations (`v6.3.4`, incl.
///    leading/trailing `/* sqlcommenter */` comments and `EXPLAIN SELECT ... UNION ...`)
/// 3. Allowlisted single-statement RW `DROP TABLE <allowed>` (`P1-3`)
/// 4. Lexed SQL `||` / `&&` operators (`o.code || sh.code`, `o.tags && sh.tags`) (`P1-3`)
#[allow(clippy::too_many_arguments)]
fn mask_safe_sql_spans_for_waf(
    sql: &str,
    tokens: &[SqlToken],
    spans: &[(usize, usize)],
    opts: &PgPolicyOptions,
    allow_union_mask: bool,
    allow_drop_table_mask: bool,
    allow_sql_op_mask: bool,
) -> Option<String> {
    let mut repls: Vec<(usize, usize, &'static str)> = Vec::new();
    let push_span = |repls: &mut Vec<(usize, usize, &'static str)>,
                     idx: usize,
                     rep: &'static str| {
        if let Some(&(s, e)) = spans.get(idx) {
            if s < e && e <= sql.len() && sql.is_char_boundary(s) && sql.is_char_boundary(e) {
                repls.push((s, e, rep));
            }
        }
    };

    // 1. Explicitly allowlisted `information_schema.<tbl>` schema qualifiers
    if opts
        .allow_tables
        .iter()
        .any(|t| t.starts_with("information_schema."))
    {
        let mut i = 0usize;
        while i + 2 < tokens.len() {
            let is_info_schema = match &tokens[i] {
                SqlToken::Word(w) | SqlToken::QuotedIdent(w) => {
                    w.eq_ignore_ascii_case("information_schema")
                }
                _ => false,
            };
            if is_info_schema && tokens[i + 1] == SqlToken::Punct('.') {
                if let SqlToken::Word(tbl) | SqlToken::QuotedIdent(tbl) = &tokens[i + 2] {
                    if !tbl.contains('.') {
                        let qual = format!("information_schema.{}", tbl.to_ascii_lowercase());
                        if opts.allow_tables.iter().any(|a| a == &qual) {
                            push_span(&mut repls, i, "allowed_catalog");
                            i += 3;
                            continue;
                        }
                    }
                }
            }
            i += 1;
        }
    }

    // 2. Allowlisted / clean `UNION [ALL | DISTINCT] SELECT`
    if allow_union_mask {
        for i in 0..tokens.len().saturating_sub(1) {
            if matches!(&tokens[i], SqlToken::Word(w) if w == "union") {
                let mut next_idx = i + 1;
                if matches!(tokens.get(next_idx), Some(SqlToken::Word(w)) if w == "all" || w == "distinct")
                {
                    next_idx += 1;
                }
                let is_union_select = matches!(tokens.get(next_idx), Some(SqlToken::Word(w)) if w == "select")
                    || (matches!(tokens.get(next_idx), Some(SqlToken::Punct('(')))
                        && matches!(tokens.get(next_idx + 1), Some(SqlToken::Word(w)) if w == "select"));
                if is_union_select {
                    push_span(&mut repls, i, "setop");
                }
            }
        }
    }

    // 3. Allowlisted single-statement RW `DROP TABLE <allowed>`
    if allow_drop_table_mask {
        push_span(&mut repls, 0, "rmtbl");
    }

    // 4. Lexed SQL `||` / `&&` operators (outside strings & comments)
    if allow_sql_op_mask {
        for (i, tok) in tokens.iter().enumerate() {
            if matches!(tok, SqlToken::Op(op) if op == "||" || op == "&&") {
                push_span(&mut repls, i, "op");
            }
        }
    }

    if repls.is_empty() {
        return None;
    }
    repls.sort_unstable_by_key(|&(s, e, _)| (s, e));
    let mut out = String::with_capacity(sql.len() + 16);
    let mut cursor = 0usize;
    for (s, e, rep) in repls {
        if s < cursor {
            continue;
        }
        out.push_str(&sql[cursor..s]);
        out.push_str(rep);
        cursor = e;
    }
    out.push_str(&sql[cursor..]);
    Some(out)
}

/// Validates a safe runtime PostgreSQL session `SET [SESSION | LOCAL] <guc> {=|TO} <val>`
/// (or `SET [SESSION | LOCAL] TIME ZONE <val>` / `SET [SESSION | LOCAL] NAMES <val>`).
/// Returns `Some(readonly_safe)` if explicitly allowed and value-validated, or `None` (fail-closed).
fn validate_safe_runtime_pg_guc_set(
    sql: &str,
    stmt: &[SqlToken],
    stmt_spans: &[(usize, usize)],
    stmt_byte_end: usize,
    guc_low: &str,
    after_name_tok: usize,
    require_eq_or_to: bool,
) -> Option<bool> {
    if after_name_tok == 0 || after_name_tok > stmt_spans.len() {
        return None;
    }
    let after_name_byte = stmt_spans[after_name_tok - 1].1;
    if after_name_byte > stmt_byte_end || stmt_byte_end > sql.len() {
        return None;
    }
    let raw_after = &sql[after_name_byte..stmt_byte_end];
    if raw_after.contains("--")
        || raw_after.contains("/*")
        || raw_after.contains("*/")
        || raw_after.contains(';')
    {
        return None;
    }

    let (val_tok_start, raw_val) = if require_eq_or_to {
        let is_to_or_eq = matches!(stmt.get(after_name_tok), Some(SqlToken::Word(w)) if w == "to")
            || matches!(stmt.get(after_name_tok), Some(SqlToken::Op(op)) if op == "=");
        if !is_to_or_eq {
            return None;
        }
        let sep_span = stmt_spans.get(after_name_tok)?;
        if !sql[after_name_byte..sep_span.0]
            .bytes()
            .all(|b| b.is_ascii_whitespace())
        {
            return None;
        }
        (after_name_tok + 1, sql[sep_span.1..stmt_byte_end].trim())
    } else {
        (after_name_tok, raw_after.trim())
    };
    if raw_val.is_empty() {
        return None;
    }
    let val_toks = &stmt[val_tok_start..];
    let val_spans = &stmt_spans[val_tok_start..];

    // P2-3: Allow parentheses strictly inside single-quoted string literals for `SET application_name = 'my-app (v1.2)'`
    // while rejecting parens anywhere else (defeating subqueries like `SET timezone = (SELECT ...)`).
    let is_single_quoted_app_name = guc_low == "application_name"
        && matches!(val_toks, [SqlToken::StringLit(_)])
        && raw_val.starts_with('\'')
        && raw_val.ends_with('\'')
        && val_spans
            .first()
            .is_some_and(|&(a, b)| raw_val == &sql[a..b]);
    if !is_single_quoted_app_name && (raw_after.contains('(') || raw_after.contains(')')) {
        return None;
    }

    // Special syntax for `SET DateStyle TO ISO, MDY` (either single string literal or 1..=2 comma-separated words)
    if guc_low == "datestyle" {
        let mut parts: Vec<String> = Vec::new();
        match val_toks {
            [SqlToken::StringLit(s)] => {
                let (a, b) = val_spans[0];
                if raw_val != &sql[a..b] {
                    return None;
                }
                for p in s.split(',') {
                    parts.push(p.trim().to_ascii_lowercase());
                }
            }
            [SqlToken::Word(w)] => {
                let (a, b) = val_spans[0];
                if raw_val != &sql[a..b] {
                    return None;
                }
                parts.push(w.to_ascii_lowercase());
            }
            [SqlToken::Word(w1), SqlToken::Punct(','), SqlToken::Word(w2)] => {
                if raw_val != &sql[val_spans[0].0..val_spans[2].1] {
                    return None;
                }
                parts.push(w1.to_ascii_lowercase());
                parts.push(w2.to_ascii_lowercase());
            }
            _ => return None,
        }
        if parts.is_empty() || parts.len() > 2 {
            return None;
        }
        let ok = parts.iter().all(|p| {
            matches!(
                p.as_str(),
                "iso"
                    | "postgres"
                    | "sql"
                    | "german"
                    | "mdy"
                    | "dmy"
                    | "ymd"
                    | "us"
                    | "european"
                    | "noneuropean"
                    | "default"
            )
        });
        return ok.then_some(true);
    }

    // Special syntax for `SET TIME ZONE INTERVAL '+02:00'`
    if guc_low == "timezone" {
        if let [SqlToken::Word(kw), SqlToken::StringLit(s)] = val_toks {
            if kw == "interval"
                && raw_val == &sql[val_spans[0].0..val_spans[1].1]
                && !s.is_empty()
                && s.len() <= 32
                && s.bytes()
                    .all(|b| b.is_ascii_digit() || matches!(b, b'+' | b'-' | b':' | b' '))
            {
                return Some(true);
            }
            return None;
        }
    }

    // Standard single-value extraction: Number (optional leading +/-), StringLit, or Word
    let val_owned: String = match val_toks {
        [SqlToken::Number(_)] => {
            let (a, b) = val_spans[0];
            if raw_val != &sql[a..b] {
                return None;
            }
            raw_val.to_string()
        }
        [SqlToken::Op(op), SqlToken::Number(_)] if op == "+" || op == "-" => {
            let (op_a, op_b) = val_spans[0];
            let (num_a, num_b) = val_spans[1];
            if raw_val != &sql[op_a..num_b]
                || !sql[op_b..num_a].bytes().all(|b| b.is_ascii_whitespace())
            {
                return None;
            }
            format!("{op}{}", &sql[num_a..num_b])
        }
        [SqlToken::StringLit(s)] => {
            let (a, b) = val_spans[0];
            if raw_val != &sql[a..b] {
                return None;
            }
            s.clone()
        }
        [SqlToken::Word(w)] => {
            let (a, b) = val_spans[0];
            if raw_val != &sql[a..b] {
                return None;
            }
            w.clone()
        }
        _ => return None,
    };
    let val = val_owned.as_str();
    let val_low = val.trim().to_ascii_lowercase();

    match guc_low {
        "timezone" => {
            if val.is_empty() || val.len() > 64 {
                return None;
            }
            if val.contains("--") || val.contains("/*") || val.contains("*/") {
                return None;
            }
            let ok = val.bytes().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'+' | b'/' | b':' | b'.')
            }) && !has_structural_threat(val);
            ok.then_some(true)
        }
        "statement_timeout"
        | "lock_timeout"
        | "idle_in_transaction_session_timeout"
        | "idle_session_timeout" => {
            let is_default = matches!(val_toks, [SqlToken::Word(w)] if w == "default");
            (is_default || is_safe_pg_timeout_guc_value(val)).then_some(true)
        }
        "application_name" => {
            if val.len() > 64 || val.contains("--") || val.contains("/*") || val.contains("*/") {
                return None;
            }
            let ok = val.bytes().all(|b| (0x20..=0x7E).contains(&b)) && !has_structural_threat(val);
            ok.then_some(true)
        }
        "client_encoding" => is_safe_pg_encoding(val).then_some(true),
        "extra_float_digits" => {
            let ok = val_low == "default"
                || val
                    .trim()
                    .parse::<i32>()
                    .is_ok_and(|n| (-15..=3).contains(&n));
            ok.then_some(true)
        }
        "standard_conforming_strings" => {
            matches!(val_low.as_str(), "on" | "true" | "1").then_some(true)
        }
        "client_min_messages" => matches!(
            val_low.as_str(),
            "debug5"
                | "debug4"
                | "debug3"
                | "debug2"
                | "debug1"
                | "log"
                | "notice"
                | "warning"
                | "error"
                | "default"
        )
        .then_some(true),
        "intervalstyle" => matches!(
            val_low.as_str(),
            "postgres" | "postgres_verbose" | "sql_standard" | "iso_8601" | "default"
        )
        .then_some(true),
        "default_transaction_isolation" => matches!(
            val_low.as_str(),
            "read committed"
                | "repeatable read"
                | "serializable"
                | "read uncommitted"
                | "default"
        )
        .then_some(true),
        "bytea_output" => matches!(val_low.as_str(), "hex" | "escape" | "default").then_some(true),
        "default_transaction_read_only" => match val_low.as_str() {
            "on" | "true" | "1" => Some(true),
            "off" | "false" | "0" | "default" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

fn pg_trailing_after_stmt_is_clean(sql: &str, stmt_byte_end: usize) -> bool {
    if stmt_byte_end > sql.len() {
        return false;
    }
    let tail = &sql[stmt_byte_end..];
    let after_semi = tail.strip_prefix(';').unwrap_or(tail);
    after_semi.bytes().all(|b| b.is_ascii_whitespace())
}

fn pg_raw_stmt_has_forbidden_chars(raw_stmt: &str, forbid_dollar: bool) -> bool {
    raw_stmt.contains("--")
        || raw_stmt.contains("/*")
        || raw_stmt.contains("*/")
        || raw_stmt.contains('(')
        || raw_stmt.contains(')')
        || raw_stmt.contains(';')
        || (forbid_dollar && raw_stmt.contains('$'))
}

/// Strictly validates transaction-local `SET LOCAL ROLE <role>` / `SET LOCAL ROLE = <role>` /
/// `SET LOCAL ROLE TO <role>` against operator-configured `pg_allow_local_roles`, rejecting ALL
/// comments, parentheses, semicolons, `$`-tags, non-whitespace gaps, escaped/prefixed literals,
/// case mismatches on quoted roles, and privileged/forbidden roles fail-closed!
fn validate_safe_local_role_set(
    sql: &str,
    stmt_toks: &[SqlToken],
    stmt_tok_spans: &[(usize, usize)],
    stmt_byte_end: usize,
    sp: usize,
    opts: &PgPolicyOptions,
) -> bool {
    if opts.allow_local_roles.is_empty()
        || sp != 2
        || stmt_toks.len() != stmt_tok_spans.len()
        || !(stmt_toks.len() == 4 || stmt_toks.len() == 5)
        || stmt_byte_end > sql.len()
    {
        return false;
    }
    let raw_stmt = &sql[..stmt_byte_end];
    if pg_raw_stmt_has_forbidden_chars(raw_stmt, true)
        || !pg_trailing_after_stmt_is_clean(sql, stmt_byte_end)
    {
        return false;
    }
    if !sql[..stmt_tok_spans[0].0]
        .bytes()
        .all(|b| b.is_ascii_whitespace())
        || !sql[stmt_tok_spans[0].1..stmt_tok_spans[1].0]
            .bytes()
            .all(|b| b.is_ascii_whitespace())
        || !sql[stmt_tok_spans[1].1..stmt_tok_spans[2].0]
            .bytes()
            .all(|b| b.is_ascii_whitespace())
    {
        return false;
    }

    let role_idx = if stmt_toks.len() == 5 {
        let is_to_or_eq = matches!(&stmt_toks[3], SqlToken::Word(w) if w == "to")
            || matches!(&stmt_toks[3], SqlToken::Op(op) if op == "=");
        if !is_to_or_eq {
            return false;
        }
        if !sql[stmt_tok_spans[2].1..stmt_tok_spans[3].0]
            .bytes()
            .all(|b| b.is_ascii_whitespace())
            || !sql[stmt_tok_spans[3].1..stmt_tok_spans[4].0]
                .bytes()
                .all(|b| b.is_ascii_whitespace())
        {
            return false;
        }
        4usize
    } else {
        let gap = &sql[stmt_tok_spans[2].1..stmt_tok_spans[3].0];
        if !gap.bytes().all(|b| b.is_ascii_whitespace()) {
            return false;
        }
        3usize
    };

    let (role_start, role_end) = stmt_tok_spans[role_idx];
    if role_end > stmt_byte_end
        || !sql[role_end..stmt_byte_end]
            .bytes()
            .all(|b| b.is_ascii_whitespace())
    {
        return false;
    }
    let raw_role = &sql[role_start..role_end];
    let role: &str = match &stmt_toks[role_idx] {
        SqlToken::Word(w) => w.as_str(),
        SqlToken::QuotedIdent(q) => {
            if raw_role.len() < 3
                || !raw_role.starts_with('"')
                || !raw_role.ends_with('"')
                || raw_role[1..raw_role.len() - 1].contains('"')
                || &raw_role[1..raw_role.len() - 1] != q.as_str()
            {
                return false;
            }
            q.as_str()
        }
        SqlToken::StringLit(s) => {
            if raw_role.len() < 3
                || !raw_role.starts_with('\'')
                || !raw_role.ends_with('\'')
                || raw_role[1..raw_role.len() - 1].contains('\'')
                || &raw_role[1..raw_role.len() - 1] != s.as_str()
            {
                return false;
            }
            s.as_str()
        }
        _ => return false,
    };

    let valid_role_syntax = (1..=63).contains(&role.len())
        && matches!(role.as_bytes()[0], b'a'..=b'z' | b'_')
        && role
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'));
    valid_role_syntax
        && !crate::policy_file::is_forbidden_pg_local_role(role)
        && opts.allow_local_roles.iter().any(|r| r == role)
}

/// Strictly validates `SET [SESSION CHARACTERISTICS AS] TRANSACTION <mode> [, <mode>...]`
/// (`ISOLATION LEVEL {SERIALIZABLE|REPEATABLE READ|READ COMMITTED|READ UNCOMMITTED}`, `READ ONLY`,
/// `READ WRITE`, `[NOT] DEFERRABLE`), rejecting comments, parens, `$`, `SNAPSHOT`, and multi-stmt.
/// Returns `Some(is_ro_safe)` (true iff `READ WRITE` is absent) or `None`.
fn validate_safe_pg_set_transaction(
    sql: &str,
    stmt_toks: &[SqlToken],
    stmt_tok_spans: &[(usize, usize)],
    stmt_byte_end: usize,
    modes_start: usize,
) -> Option<bool> {
    if stmt_toks.len() != stmt_tok_spans.len()
        || modes_start == 0
        || modes_start >= stmt_toks.len()
        || stmt_byte_end > sql.len()
    {
        return None;
    }
    let raw_stmt = &sql[..stmt_byte_end];
    if pg_raw_stmt_has_forbidden_chars(raw_stmt, true)
        || !pg_trailing_after_stmt_is_clean(sql, stmt_byte_end)
    {
        return None;
    }
    if !sql[..stmt_tok_spans[0].0]
        .bytes()
        .all(|b| b.is_ascii_whitespace())
    {
        return None;
    }
    for pair in stmt_tok_spans.windows(2) {
        if !sql[pair[0].1..pair[1].0]
            .bytes()
            .all(|b| b.is_ascii_whitespace())
        {
            return None;
        }
    }
    if !sql[stmt_tok_spans[stmt_tok_spans.len() - 1].1..stmt_byte_end]
        .bytes()
        .all(|b| b.is_ascii_whitespace())
    {
        return None;
    }

    let word_at = |idx: usize| -> Option<&str> {
        match stmt_toks.get(idx) {
            Some(SqlToken::Word(w)) => Some(w.as_str()),
            _ => None,
        }
    };
    let mut p = modes_start;
    let mut has_read_write = false;
    let mut mode_count = 0usize;
    loop {
        match word_at(p) {
            Some("isolation") => {
                if word_at(p + 1) != Some("level") {
                    return None;
                }
                match (word_at(p + 2), word_at(p + 3)) {
                    (Some("serializable"), _) => p += 3,
                    (Some("repeatable"), Some("read"))
                    | (Some("read"), Some("committed"))
                    | (Some("read"), Some("uncommitted")) => p += 4,
                    _ => return None,
                }
            }
            Some("read") => match word_at(p + 1) {
                Some("only") => p += 2,
                Some("write") => {
                    has_read_write = true;
                    p += 2;
                }
                _ => return None,
            },
            Some("not") => {
                if word_at(p + 1) != Some("deferrable") {
                    return None;
                }
                p += 2;
            }
            Some("deferrable") => p += 1,
            _ => return None,
        }
        mode_count += 1;
        if p == stmt_toks.len() {
            break;
        }
        if stmt_toks.get(p) == Some(&SqlToken::Punct(',')) {
            p += 1;
            if p >= stmt_toks.len() {
                return None;
            }
        } else {
            return None;
        }
    }
    (mode_count > 0).then_some(!has_read_write)
}

/// Strictly validates `SET LOCAL <allowed_prefix>.* {=|TO} <safe_val>` (allowing safe transaction-local
/// custom GUCs in both RW and `--readonly` while rejecting comments, parens, subqueries, and threats).
fn validate_safe_local_custom_guc_set(
    sql: &str,
    stmt_toks: &[SqlToken],
    stmt_tok_spans: &[(usize, usize)],
    stmt_byte_end: usize,
    after_name_tok: usize,
) -> bool {
    if stmt_toks.len() != stmt_tok_spans.len()
        || after_name_tok < 3
        || after_name_tok > stmt_toks.len()
        || stmt_byte_end > sql.len()
    {
        return false;
    }
    let raw_stmt = &sql[..stmt_byte_end];
    if pg_raw_stmt_has_forbidden_chars(raw_stmt, false)
        || !pg_trailing_after_stmt_is_clean(sql, stmt_byte_end)
    {
        return false;
    }
    if !sql[..stmt_tok_spans[0].0]
        .bytes()
        .all(|b| b.is_ascii_whitespace())
    {
        return false;
    }
    for pair in stmt_tok_spans[..after_name_tok].windows(2) {
        if !sql[pair[0].1..pair[1].0]
            .bytes()
            .all(|b| b.is_ascii_whitespace())
        {
            return false;
        }
    }
    let after_name_byte = stmt_tok_spans[after_name_tok - 1].1;
    let is_to_or_eq = matches!(stmt_toks.get(after_name_tok), Some(SqlToken::Word(w)) if w == "to")
        || matches!(stmt_toks.get(after_name_tok), Some(SqlToken::Op(op)) if op == "=");
    if !is_to_or_eq {
        return false;
    }
    let Some(sep_span) = stmt_tok_spans.get(after_name_tok) else {
        return false;
    };
    if !sql[after_name_byte..sep_span.0]
        .bytes()
        .all(|b| b.is_ascii_whitespace())
    {
        return false;
    }
    let val_tok_start = after_name_tok + 1;
    let raw_val = sql[sep_span.1..stmt_byte_end].trim();
    if raw_val.is_empty() {
        return false;
    }
    let val_toks = &stmt_toks[val_tok_start..];
    let val_spans = &stmt_tok_spans[val_tok_start..];
    match val_toks {
        [SqlToken::StringLit(s)] => {
            let (a, b) = val_spans[0];
            raw_val == &sql[a..b]
                && s.len() <= 256
                && !s.contains("--")
                && !s.contains("/*")
                && !s.contains("*/")
                && !has_structural_threat(s)
        }
        [SqlToken::Number(_)] => {
            let (a, b) = val_spans[0];
            raw_val == &sql[a..b]
        }
        [SqlToken::Op(op), SqlToken::Number(_)] if op == "+" || op == "-" => {
            let (op_a, op_b) = val_spans[0];
            let (num_a, num_b) = val_spans[1];
            raw_val == &sql[op_a..num_b]
                && sql[op_b..num_a].bytes().all(|b| b.is_ascii_whitespace())
        }
        [SqlToken::Word(w)] => {
            let (a, b) = val_spans[0];
            raw_val == &sql[a..b] && !w.starts_with('$') && !has_structural_threat(w)
        }
        _ => false,
    }
}

/// Strictly validates `RESET <safe_runtime_guc>` / `RESET TIME ZONE` / `RESET <allowed_custom_guc>`,
/// NEVER allowing `RESET ALL`, `RESET ROLE`, or `RESET SESSION AUTHORIZATION`.
/// Returns `Some(ro_safe)` if allowed, or `None` (blocked).
fn validate_safe_runtime_pg_guc_reset(
    sql: &str,
    stmt_toks: &[SqlToken],
    stmt_tok_spans: &[(usize, usize)],
    stmt_byte_end: usize,
    opts: &PgPolicyOptions,
) -> Option<bool> {
    if stmt_toks.len() != stmt_tok_spans.len()
        || stmt_toks.len() < 2
        || stmt_byte_end > sql.len()
    {
        return None;
    }
    let raw_stmt = &sql[..stmt_byte_end];
    if pg_raw_stmt_has_forbidden_chars(raw_stmt, true)
        || !pg_trailing_after_stmt_is_clean(sql, stmt_byte_end)
    {
        return None;
    }
    if !sql[..stmt_tok_spans[0].0]
        .bytes()
        .all(|b| b.is_ascii_whitespace())
    {
        return None;
    }
    for pair in stmt_tok_spans.windows(2) {
        if !sql[pair[0].1..pair[1].0]
            .bytes()
            .all(|b| b.is_ascii_whitespace())
        {
            return None;
        }
    }
    if !sql[stmt_tok_spans[stmt_tok_spans.len() - 1].1..stmt_byte_end]
        .bytes()
        .all(|b| b.is_ascii_whitespace())
    {
        return None;
    }
    if matches!(
        stmt_toks.get(1),
        Some(SqlToken::Word(w)) if matches!(w.as_str(), "all" | "role" | "session" | "session_authorization")
    ) {
        return None;
    }
    if stmt_toks.len() == 3
        && matches!(&stmt_toks[1], SqlToken::Word(a) if a == "time")
        && matches!(&stmt_toks[2], SqlToken::Word(b) if b == "zone")
    {
        return Some(true);
    }
    let (guc_name, next_idx) = parse_qualified_table_name(stmt_toks, 1)?;
    if next_idx != stmt_toks.len() {
        return None;
    }
    let guc_low = guc_name.to_ascii_lowercase();
    // P2-1 FIX: Use `is_forbidden_pg_config_prefix` (not `is_forbidden_pg_startup_guc`, which rejects
    // every dotted name!) so `RESET app.tenant` works for operator-allowed `pg_allow_config_prefixes`!
    if is_allowed_custom_pg_guc(&guc_low, opts)
        && !crate::policy_file::is_forbidden_pg_config_prefix(&guc_low)
    {
        return Some(false);
    }
    match guc_low.as_str() {
        "timezone"
        | "datestyle"
        | "statement_timeout"
        | "lock_timeout"
        | "idle_in_transaction_session_timeout"
        | "idle_session_timeout"
        | "application_name"
        | "client_encoding"
        | "extra_float_digits"
        | "standard_conforming_strings"
        | "client_min_messages"
        | "intervalstyle"
        | "default_transaction_isolation"
        | "bytea_output" => Some(true),
        "default_transaction_read_only" => Some(false),
        _ => None,
    }
}

fn is_pg_system_catalog_table(t: &str) -> bool {
    let low = t.to_ascii_lowercase();
    low.starts_with("pg_")
        || low.starts_with("pg_catalog.")
        || low.starts_with("information_schema.")
        || low == "information_schema"
        || low.contains(".pg_")
}

/// P1-3: Returns `true` if `sql` contains any `--` line comment, any mid-query comment (between
/// tokens), any executable/nested comment (`/*!`, `/*M!`, nested `/*`), or any leading/trailing
/// block comment with a structural threat. Allows benign leading/trailing `/* sqlcommenter */`!
fn sql_has_suspicious_comment(sql: &str, spans: &[(usize, usize)]) -> bool {
    let is_safe_sqlcommenter_gap = |gap: &str| -> bool {
        if gap.contains("--") {
            return false;
        }
        let mut rest = gap.trim();
        while !rest.is_empty() {
            let Some(after_open) = rest.strip_prefix("/*") else {
                return false;
            };
            if after_open.starts_with('!')
                || after_open.starts_with("M!")
                || after_open.starts_with("m!")
            {
                return false;
            }
            let Some(close_idx) = after_open.find("*/") else {
                return false;
            };
            let inner = &after_open[..close_idx];
            if inner.contains("/*") || has_structural_threat(inner) {
                return false;
            }
            rest = after_open[close_idx + 2..].trim();
        }
        true
    };

    let Some(&(first_s, _)) = spans.first() else {
        return false;
    };
    if first_s > 0 && first_s <= sql.len() && !is_safe_sqlcommenter_gap(&sql[..first_s]) {
        return true;
    }
    for pair in spans.windows(2) {
        let gap_start = pair[0].1.min(sql.len());
        let gap_end = pair[1].0.min(sql.len());
        if gap_end > gap_start {
            let gap = &sql[gap_start..gap_end];
            if gap.contains("--") || gap.contains("/*") {
                return true;
            }
        }
    }
    if let Some(&(_, last_e)) = spans.last() {
        if last_e < sql.len() && !is_safe_sqlcommenter_gap(&sql[last_e..]) {
            return true;
        }
    }
    false
}

/// P1-3 + P2-2: Inspects PostgreSQL `EXPLAIN [ ( option [, ...] ) | ANALYZE | ANALYSE | ... ]`
/// prefix tokens (`stmt[..stmt_start]`), returning `(has_explain_analyze, has_explain_settings)`:
/// - `ANALYZE` / `ANALYSE` is enabled unless explicitly paired with `false | off | 0`.
/// - `SETTINGS` is enabled unless explicitly paired with `false | off | 0` (flagged `is_show_sensitive`!).
fn inspect_pg_explain_options(stmt: &[SqlToken], stmt_start: usize) -> (bool, bool) {
    if stmt_start <= 1 {
        return (false, false);
    }
    let is_explicit_false = |tok: &SqlToken| -> bool {
        match tok {
            SqlToken::Word(w) => matches!(w.as_str(), "false" | "off"),
            SqlToken::Number(n) => n == "0",
            SqlToken::StringLit(s) => {
                let low = s.trim().to_ascii_lowercase();
                matches!(low.as_str(), "false" | "off" | "0")
            }
            _ => false,
        }
    };
    let mut has_analyze = false;
    let mut has_settings = false;
    let mut p = 1usize;
    while p < stmt_start {
        if stmt[p] == SqlToken::Punct('(') {
            let close = skip_balanced_parens(stmt, p).min(stmt_start);
            let inner_end = close.saturating_sub(1);
            let mut cur = p + 1;
            while cur < inner_end {
                let mut item_end = cur;
                let mut depth = 0usize;
                while item_end < inner_end {
                    match stmt[item_end] {
                        SqlToken::Punct('(') => depth += 1,
                        SqlToken::Punct(')') => depth = depth.saturating_sub(1),
                        SqlToken::Punct(',') if depth == 0 => break,
                        _ => {}
                    }
                    item_end += 1;
                }
                let item = &stmt[cur..item_end];
                if let Some(SqlToken::Word(opt)) = item.first() {
                    if matches!(opt.as_str(), "analyze" | "analyse") {
                        let explicitly_off = item.len() == 2 && is_explicit_false(&item[1]);
                        if !explicitly_off {
                            has_analyze = true;
                        }
                    } else if opt == "settings" {
                        let explicitly_off = item.len() == 2 && is_explicit_false(&item[1]);
                        if !explicitly_off {
                            has_settings = true;
                        }
                    }
                }
                cur = if item_end < inner_end && stmt[item_end] == SqlToken::Punct(',') {
                    item_end + 1
                } else {
                    item_end
                };
            }
            p = close;
            continue;
        }
        if let SqlToken::Word(w) = &stmt[p] {
            if matches!(w.as_str(), "analyze" | "analyse") {
                has_analyze = true;
            } else if w == "settings" {
                has_settings = true;
            }
        }
        p += 1;
    }
    (has_analyze, has_settings)
}

/// Analyzes a PostgreSQL SQL statement (Simple Query or Extended-Query `Parse`) cleanly against
/// RCE/file-exfil, `--readonly` mutations, `pg_allow_tables`, and structural/keyword threats
/// using fail-closed default `PgPolicyOptions`.
#[allow(dead_code)]
pub fn analyze_pg_sql(sql: &str) -> Result<PgSqlAnalysis, &'static str> {
    analyze_pg_sql_with_policy(sql, &PgPolicyOptions::default())
}

/// Analyzes a PostgreSQL SQL statement with explicit Sovereign Policy options (`v6.3.1`..`v6.3.4`).
pub fn analyze_pg_sql_with_policy(
    sql: &str,
    opts: &PgPolicyOptions,
) -> Result<PgSqlAnalysis, &'static str> {
    let (tokens, spans) = lex_pg_sql_with_limit(sql, opts.max_sql_tokens())?;
    let mut stmts: Vec<(&[SqlToken], &[(usize, usize)], usize)> = Vec::new();
    let mut start = 0usize;
    for (idx, tok) in tokens.iter().enumerate() {
        if *tok == SqlToken::Punct(';') {
            if idx > start {
                stmts.push((&tokens[start..idx], &spans[start..idx], spans[idx].0));
            }
            start = idx + 1;
        }
    }
    if start < tokens.len() {
        stmts.push((&tokens[start..], &spans[start..], sql.len()));
    }
    if stmts.is_empty() {
        return Ok(PgSqlAnalysis {
            leading_op: "empty".to_string(),
            is_readonly_safe: true,
            is_show_sensitive: false,
            is_fetch_cursor: false,
            is_listen_notify: false,
            has_rce_or_file_abuse: false,
            has_multi_statement: false,
            has_embedded_threat: false,
            has_tableless_maintenance: false,
            has_unsafe_schema_move: false,
            tables: Vec::new(),
            raw_scan_text: String::new(),
        });
    }

    let has_multi_statement = stmts.len() > 1;
    let mut has_rce_or_file_abuse = false;
    let mut has_embedded_threat = crate::features::has_polyglot_signature(sql.as_bytes());
    let mut has_tableless_maintenance = false;
    let mut has_unsafe_schema_move = false;
    let mut has_unparsed_from_item = false;
    let raw_scan_limit = opts.max_frontend_bytes.saturating_mul(2);
    let mut raw_scan_text = String::new();
    append_scan_text_with_limit(&mut raw_scan_text, sql, raw_scan_limit);

    let mut is_readonly_safe = !has_multi_statement;
    let mut is_show_sensitive = false;
    let mut is_fetch_cursor = false;
    let mut is_listen_notify = false;
    let mut tables = Vec::new();
    let mut seen_tables: HashSet<String> = HashSet::new();
    let mut leading_op = String::from("unknown");
    let mut unwrapped_leading_op = String::from("unknown");

    for (stmt_idx, (stmt, stmt_spans, stmt_byte_end)) in stmts.iter().enumerate() {
        if stmt.is_empty() {
            continue;
        }
        let raw_first_word = match &stmt[0] {
            SqlToken::Word(w) => w.as_str(),
            _ => {
                is_readonly_safe = false;
                "unknown"
            }
        };
        if stmt_idx == 0 {
            leading_op = raw_first_word.to_string();
        }
        // Pass-8 P2 #8: Unwrap `EXPLAIN [ (options...) | ANALYZE | ANALYSE | VERBOSE | ... ]` so ALL
        // statement-level verb checks apply to the wrapped inner statement (`stmt_toks`)!
        let stmt_start = unwrap_pg_explain_prefix(stmt);
        let (has_explain_analyze, has_explain_settings) =
            inspect_pg_explain_options(stmt, stmt_start);
        if has_explain_analyze {
            is_readonly_safe = false;
        }
        if has_explain_settings {
            is_show_sensitive = true;
        }
        let stmt_toks = &stmt[stmt_start..];
        let stmt_tok_spans = &stmt_spans[stmt_start..];
        let first_word = match stmt_toks.first() {
            Some(SqlToken::Word(w)) => w.as_str(),
            _ => {
                is_readonly_safe = false;
                "unknown"
            }
        };
        if stmt_idx == 0 {
            unwrapped_leading_op = first_word.to_string();
        }

        // Strict read-only top-level verbs (note `table` shorthand is allowed ONLY if table is allowlisted!)
        let top_allowed = matches!(
            first_word,
            "select"
                | "with"
                | "show"
                | "values"
                | "table"
                | "explain"
                | "begin"
                | "start"
                | "commit"
                | "rollback"
                | "end"
                | "deallocate"
                | "savepoint"
                | "release"
                | "close"
                | "fetch"
        );
        let mut stmt_is_safe_ro_set = false;
        if !top_allowed && !matches!(first_word, "set" | "reset" | "discard") {
            is_readonly_safe = false;
        }
        if matches!(first_word, "listen" | "notify" | "unlisten") {
            is_listen_notify = true;
            is_readonly_safe = false;
        }
        if matches!(first_word, "commit" | "rollback")
            && matches!(stmt_toks.get(1), Some(SqlToken::Word(w)) if w == "prepared")
        {
            is_readonly_safe = false;
        }
        if first_word == "deallocate" {
            let valid_dealloc = stmt_start == 0
                && !has_multi_statement
                && ((stmt_toks.len() == 2 && token_as_ident(&stmt_toks[1]).is_some())
                    || (stmt_toks.len() == 3
                        && matches!(&stmt_toks[1], SqlToken::Word(w) if w == "prepare")
                        && token_as_ident(&stmt_toks[2]).is_some()));
            if !valid_dealloc {
                is_readonly_safe = false;
            }
        }
        if first_word == "savepoint" {
            let valid_sp = stmt_start == 0
                && !has_multi_statement
                && stmt_toks.len() == 2
                && token_as_ident(&stmt_toks[1]).is_some();
            if !valid_sp {
                is_readonly_safe = false;
            }
        }
        if first_word == "release" {
            let valid_rel = stmt_start == 0
                && !has_multi_statement
                && ((stmt_toks.len() == 2 && token_as_ident(&stmt_toks[1]).is_some())
                    || (stmt_toks.len() == 3
                        && matches!(&stmt_toks[1], SqlToken::Word(w) if w == "savepoint")
                        && token_as_ident(&stmt_toks[2]).is_some()));
            if !valid_rel {
                is_readonly_safe = false;
            }
        }
        if first_word == "fetch" {
            is_fetch_cursor = true;
        }
        if first_word == "show" {
            let target = stmt_toks.get(1).and_then(token_as_ident).unwrap_or_default();
            if !is_safe_show_guc(&target) {
                is_show_sensitive = true;
            }
        }
        // H4 + R4-P1 + P0-5 + P1-4 + Pass-3..8 FIX:
        // Unconditional RCE/stored-routine/extension/FDW/function/view/trigger/rule/policy/priv-esc/COPY controls!
        // Reject ALL `COPY` statements cleanly (`42501` + `ReadyForQuery`, never letting PG enter COPY sub-protocol!).
        if matches!(
            first_word,
            "do" | "call" | "load" | "grant" | "revoke" | "reassign" | "security" | "copy"
        ) {
            has_rce_or_file_abuse = true;
            is_readonly_safe = false;
        }
        if first_word == "alter" {
            let mut ap = 1usize;
            while matches!(
                stmt_toks.get(ap),
                Some(SqlToken::Word(w)) if matches!(w.as_str(), "materialized" | "procedural")
            ) {
                ap += 1;
            }
            if matches!(
                stmt_toks.get(ap),
                Some(SqlToken::Word(w))
                    if matches!(
                        w.as_str(),
                        "system"
                            | "extension"
                            | "foreign"
                            | "server"
                            | "function"
                            | "procedure"
                            | "routine"
                            | "subscription"
                            | "publication"
                            | "trigger"
                            | "rule"
                            | "event"
                            | "view"
                            | "policy"
                            | "role"
                            | "user"
                            | "group"
                            | "schema"
                            | "database"
                            | "default"
                            | "tablespace"
                            | "language"
                            | "access"
                            | "cast"
                            | "transform"
                            | "index"
                            | "aggregate"
                            | "operator"
                            | "collation"
                            | "conversion"
                            | "domain"
                            | "type"
                            | "text"
                            | "statistics"
                            | "sequence"
                            | "large"
                    )
            ) {
                has_rce_or_file_abuse = true;
                is_readonly_safe = false;
            }
            // Pass-2 P1 #12 + Pass-3 P1 #8: Block `DISABLE ROW LEVEL SECURITY`, `NO FORCE ROW LEVEL SECURITY`,
            // `DISABLE TRIGGER`, and `DISABLE RULE` anywhere in ALTER!
            let disables_rls_or_guard = stmt_toks.windows(4).any(|w| {
                matches!(
                    w,
                    [
                        SqlToken::Word(a),
                        SqlToken::Word(b),
                        SqlToken::Word(c),
                        SqlToken::Word(d)
                    ] if a == "disable" && b == "row" && c == "level" && d == "security"
                )
            }) || stmt_toks.windows(5).any(|w| {
                matches!(
                    w,
                    [
                        SqlToken::Word(a),
                        SqlToken::Word(b),
                        SqlToken::Word(c),
                        SqlToken::Word(d),
                        SqlToken::Word(e)
                    ] if a == "no" && b == "force" && c == "row" && d == "level" && e == "security"
                )
            }) || stmt_toks.windows(2).any(|w| {
                matches!(
                    w,
                    [SqlToken::Word(a), SqlToken::Word(b)]
                        if (a == "disable" && (b == "trigger" || b == "rule"))
                            || (a == "owner" && b == "to")
                )
            }) || stmt_toks.windows(3).any(|w| {
                matches!(
                    w,
                    [SqlToken::Word(a), SqlToken::Word(b), SqlToken::Word(c)]
                        if a == "all" && b == "in" && c == "tablespace"
                )
            });
            if disables_rls_or_guard {
                has_rce_or_file_abuse = true;
                is_readonly_safe = false;
            }
            // Pass-7 P2 #9: Flag `ALTER TABLE ... SET SCHEMA <other_schema>` fail-closed under `pg_allow_tables`!
            let mut sd = 0usize;
            for idx in 0..stmt_toks.len() {
                match &stmt_toks[idx] {
                    SqlToken::Punct('(') => sd += 1,
                    SqlToken::Punct(')') => sd = sd.saturating_sub(1),
                    SqlToken::Word(a)
                        if sd == 0
                            && a == "set"
                            && matches!(stmt_toks.get(idx + 1), Some(SqlToken::Word(b)) if b == "schema") =>
                    {
                        has_unsafe_schema_move = true;
                        break;
                    }
                    _ => {}
                }
            }
        }
        if first_word == "drop" {
            let mut dp = 1usize;
            while matches!(
                stmt_toks.get(dp),
                Some(SqlToken::Word(w)) if matches!(w.as_str(), "materialized" | "procedural")
            ) {
                dp += 1;
            }
            if matches!(
                stmt_toks.get(dp),
                Some(SqlToken::Word(w))
                    if matches!(
                        w.as_str(),
                        "policy"
                            | "schema"
                            | "database"
                            | "owned"
                            | "role"
                            | "user"
                            | "group"
                            | "publication"
                            | "subscription"
                            | "extension"
                            | "trigger"
                            | "rule"
                            | "event"
                            | "view"
                            | "function"
                            | "procedure"
                            | "routine"
                            | "index"
                            | "foreign"
                            | "server"
                            | "tablespace"
                            | "language"
                            | "access"
                            | "cast"
                            | "transform"
                            | "aggregate"
                            | "operator"
                            | "collation"
                            | "conversion"
                            | "domain"
                            | "type"
                            | "text"
                            | "statistics"
                            | "sequence"
                    )
            ) {
                has_rce_or_file_abuse = true;
                is_readonly_safe = false;
            }
        }
        // Pass-5 P1 #4: Block `REFRESH MATERIALIZED VIEW` and non-TABLE `REINDEX` (`INDEX|SCHEMA|DATABASE|SYSTEM`
        // or parenthesized options bypassing table extraction) fail-closed!
        if first_word == "refresh" {
            has_rce_or_file_abuse = true;
            is_readonly_safe = false;
        }
        if first_word == "reindex"
            && !matches!(stmt_toks.get(1), Some(SqlToken::Word(w)) if w == "table")
        {
            has_rce_or_file_abuse = true;
            is_readonly_safe = false;
        }
        if first_word == "import"
            && matches!(stmt_toks.get(1), Some(SqlToken::Word(w)) if w == "foreign")
        {
            has_rce_or_file_abuse = true;
            is_readonly_safe = false;
        }
        if first_word == "create" {
            let mut cp = 1usize;
            if matches!(stmt_toks.get(cp), Some(SqlToken::Word(w)) if w == "or")
                && matches!(stmt_toks.get(cp + 1), Some(SqlToken::Word(w)) if w == "replace")
            {
                cp += 2;
            }
            while matches!(
                stmt_toks.get(cp),
                Some(SqlToken::Word(w))
                    if matches!(
                        w.as_str(),
                        "temp"
                            | "temporary"
                            | "unlogged"
                            | "local"
                            | "global"
                            | "recursive"
                            | "materialized"
                            | "constraint"
                            | "trusted"
                            | "procedural"
                            | "default"
                    )
            ) {
                cp += 1;
            }
            if matches!(
                stmt_toks.get(cp),
                Some(SqlToken::Word(w))
                    if matches!(
                        w.as_str(),
                        "extension"
                            | "foreign"
                            | "server"
                            | "function"
                            | "procedure"
                            | "routine"
                            | "subscription"
                            | "publication"
                            | "trigger"
                            | "rule"
                            | "event"
                            | "view"
                            | "policy"
                            | "role"
                            | "user"
                            | "group"
                            | "schema"
                            | "database"
                            | "tablespace"
                            | "language"
                            | "access"
                            | "cast"
                            | "transform"
                            | "aggregate"
                            | "operator"
                            | "collation"
                            | "conversion"
                            | "domain"
                            | "type"
                            | "text"
                            | "statistics"
                            | "sequence"
                    )
            ) {
                has_rce_or_file_abuse = true;
                is_readonly_safe = false;
            }
        }
        if first_word == "set" {
            let mut sp = 1usize;
            let mut is_local = false;
            let mut is_session = false;
            if matches!(stmt_toks.get(sp), Some(SqlToken::Word(w)) if w == "local") {
                is_local = true;
                sp += 1;
            } else if matches!(stmt_toks.get(sp), Some(SqlToken::Word(w)) if w == "session") {
                if matches!(stmt_toks.get(sp + 1), Some(SqlToken::Word(w)) if w == "authorization") {
                    has_rce_or_file_abuse = true;
                } else {
                    is_session = true;
                    sp += 1;
                }
            }
            if !has_rce_or_file_abuse {
                if matches!(stmt_toks.get(sp), Some(SqlToken::Word(w)) if w == "constraints") {
                    // `SET CONSTRAINTS ...` is not a GUC mutation
                } else if matches!(stmt_toks.get(sp), Some(SqlToken::Word(w)) if w == "role") {
                    if is_local
                        && stmt_start == 0
                        && !has_multi_statement
                        && validate_safe_local_role_set(
                            sql,
                            stmt_toks,
                            stmt_tok_spans,
                            *stmt_byte_end,
                            sp,
                            opts,
                        )
                    {
                        stmt_is_safe_ro_set = true;
                    } else {
                        has_rce_or_file_abuse = true;
                    }
                } else if matches!(stmt_toks.get(sp), Some(SqlToken::Word(w)) if w == "session")
                    && matches!(stmt_toks.get(sp + 1), Some(SqlToken::Word(w)) if w == "authorization")
                {
                    has_rce_or_file_abuse = true;
                } else if !is_local
                    && !is_session
                    && matches!(stmt_toks.get(sp), Some(SqlToken::Word(w)) if w == "transaction")
                {
                    if stmt_start == 0 && !has_multi_statement {
                        match validate_safe_pg_set_transaction(
                            sql,
                            stmt_toks,
                            stmt_tok_spans,
                            *stmt_byte_end,
                            sp + 1,
                        ) {
                            Some(ro_ok) => stmt_is_safe_ro_set = ro_ok,
                            None => has_rce_or_file_abuse = true,
                        }
                    } else {
                        has_rce_or_file_abuse = true;
                    }
                } else if is_session
                    && matches!(stmt_toks.get(sp), Some(SqlToken::Word(w)) if w == "characteristics")
                    && matches!(stmt_toks.get(sp + 1), Some(SqlToken::Word(w)) if w == "as")
                    && matches!(stmt_toks.get(sp + 2), Some(SqlToken::Word(w)) if w == "transaction")
                {
                    if stmt_start == 0 && !has_multi_statement {
                        match validate_safe_pg_set_transaction(
                            sql,
                            stmt_toks,
                            stmt_tok_spans,
                            *stmt_byte_end,
                            sp + 3,
                        ) {
                            Some(ro_ok) => stmt_is_safe_ro_set = ro_ok,
                            None => has_rce_or_file_abuse = true,
                        }
                    } else {
                        has_rce_or_file_abuse = true;
                    }
                } else if matches!(stmt_toks.get(sp), Some(SqlToken::Word(w)) if w == "time")
                    && matches!(stmt_toks.get(sp + 1), Some(SqlToken::Word(w)) if w == "zone")
                {
                    // P1-1: Safe runtime `SET [SESSION | LOCAL] TIME ZONE <val>`!
                    match validate_safe_runtime_pg_guc_set(
                        sql,
                        stmt_toks,
                        stmt_tok_spans,
                        *stmt_byte_end,
                        "timezone",
                        sp + 2,
                        false,
                    ) {
                        Some(ro_ok) => stmt_is_safe_ro_set = stmt_start == 0 && ro_ok,
                        None => has_rce_or_file_abuse = true,
                    }
                } else if matches!(stmt_toks.get(sp), Some(SqlToken::Word(w)) if w == "names") {
                    // Safe runtime `SET [SESSION | LOCAL] NAMES 'UTF8'` (PostgreSQL alias for client_encoding)
                    match validate_safe_runtime_pg_guc_set(
                        sql,
                        stmt_toks,
                        stmt_tok_spans,
                        *stmt_byte_end,
                        "client_encoding",
                        sp + 1,
                        false,
                    ) {
                        Some(ro_ok) => stmt_is_safe_ro_set = stmt_start == 0 && ro_ok,
                        None => has_rce_or_file_abuse = true,
                    }
                } else if let Some((guc_name, after_name_tok)) =
                    parse_qualified_table_name(stmt_toks, sp)
                {
                    let guc_low = guc_name.to_ascii_lowercase();
                    if is_allowed_custom_pg_guc(&guc_low, opts) {
                        // Custom `pg_allow_config_prefixes` GUCs MUST use transaction-local `SET LOCAL`
                        // with strict raw-slice comment/paren/value validation (allowed in RW & --readonly).
                        if is_local
                            && stmt_start == 0
                            && !has_multi_statement
                            && validate_safe_local_custom_guc_set(
                                sql,
                                stmt_toks,
                                stmt_tok_spans,
                                *stmt_byte_end,
                                after_name_tok,
                            )
                        {
                            stmt_is_safe_ro_set = true;
                        } else {
                            has_rce_or_file_abuse = true;
                        }
                    } else if let Some(ro_ok) = validate_safe_runtime_pg_guc_set(
                        sql,
                        stmt_toks,
                        stmt_tok_spans,
                        *stmt_byte_end,
                        &guc_low,
                        after_name_tok,
                        true,
                    ) {
                        // P1-1: Explicitly allowlisted, value-validated safe runtime session GUC!
                        stmt_is_safe_ro_set = stmt_start == 0 && ro_ok;
                    } else {
                        // Any dangerous GUC (`session_preload_libraries`, `local_preload_libraries`,
                        // `role`, `session_authorization`, `search_path`, `log_statement`, `work_mem`,
                        // `statement_timeout = '0ms'`, etc.) or unrecognized GUC fails closed!
                        has_rce_or_file_abuse = true;
                    }
                } else {
                    has_rce_or_file_abuse = true;
                }
            }
            if !stmt_is_safe_ro_set {
                is_readonly_safe = false;
            }
        }
        if first_word == "reset" {
            if stmt_start == 0 && !has_multi_statement {
                match validate_safe_runtime_pg_guc_reset(
                    sql,
                    stmt_toks,
                    stmt_tok_spans,
                    *stmt_byte_end,
                    opts,
                ) {
                    Some(ro_ok) => stmt_is_safe_ro_set = ro_ok,
                    None => has_rce_or_file_abuse = true,
                }
            } else {
                has_rce_or_file_abuse = true;
            }
            if !stmt_is_safe_ro_set {
                is_readonly_safe = false;
            }
        }
        // P2-3: Block `DISCARD ALL` (executes `SET SESSION AUTHORIZATION DEFAULT; RESET ALL;
        // pg_advisory_unlock_all()`), permit `DISCARD PLANS` in BOTH RW and `--readonly`, and
        // permit scoped `DISCARD TEMP|TEMPORARY|SEQUENCES` in RW mode only.
        if first_word == "discard" {
            let is_discard_plans = stmt_start == 0
                && !has_multi_statement
                && stmt_toks.len() == 2
                && matches!(&stmt_toks[1], SqlToken::Word(w) if w == "plans");
            let allowed_scoped = is_discard_plans
                || (stmt_start == 0
                    && !has_multi_statement
                    && stmt_toks.len() == 2
                    && matches!(
                        &stmt_toks[1],
                        SqlToken::Word(w) if matches!(w.as_str(), "temp" | "temporary" | "sequences")
                    ));
            if is_discard_plans {
                stmt_is_safe_ro_set = true;
            } else {
                is_readonly_safe = false;
            }
            if !allowed_scoped {
                has_rce_or_file_abuse = true;
            }
        }

        let (cte_scopes, has_cte_dml) = parse_with_cte_scopes(stmt, stmt_start);
        if has_cte_dml {
            is_readonly_safe = false;
        }

        let mut saw_language = false;
        for (i, tok) in stmt.iter().enumerate() {
            match tok {
                SqlToken::StringLit(lit) => {
                    if has_structural_threat(lit) || crate::features::has_polyglot_signature(lit.as_bytes()) {
                        has_embedded_threat = true;
                    }
                    append_scan_text_with_limit(&mut raw_scan_text, lit, raw_scan_limit);
                    // H4 FIX: `LANGUAGE 'c'`!
                    if saw_language {
                        if is_untrusted_pg_language(lit) {
                            has_rce_or_file_abuse = true;
                        }
                        saw_language = false;
                    }
                }
                SqlToken::Word(w) | SqlToken::QuotedIdent(w) => {
                    let wl = w.to_ascii_lowercase();
                    // C4 FIX: Reject `UESCAPE` keyword anywhere!
                    if matches!(tok, SqlToken::Word(_)) && wl == "uescape" {
                        return Err("PostgreSQL UESCAPE keyword disallowed");
                    }
                    if is_dangerous_pg_function(&wl) {
                        let builtin_fn = token_as_pg_builtin_ident(tok);
                        if builtin_fn == Some("set_config")
                            && !has_rce_or_file_abuse
                            && validate_safe_set_config_call(sql, stmt, stmt_spans, i, opts)
                        {
                            // Transaction-local custom app GUC (`is_local=true`) explicitly permitted by policy
                            // (including inside `BEGIN READ ONLY` for multi-tenant RLS reads).
                        } else if builtin_fn == Some("current_setting")
                            && !has_rce_or_file_abuse
                            && validate_safe_current_setting_call(sql, stmt, stmt_spans, i, opts)
                        {
                            // Custom app GUC read explicitly permitted by policy.
                        } else if opts.allow_xact_advisory_locks
                            && builtin_fn.is_some_and(is_xact_advisory_lock_fn)
                            && is_unqualified_or_pg_catalog(sql, stmt, stmt_spans, i)
                        {
                            // Transaction-scoped advisory lock permitted in RW mode (blocked under `--readonly`).
                            is_readonly_safe = false;
                        } else if opts.allow_sequences
                            && builtin_fn == Some("nextval")
                            && is_unqualified_or_pg_catalog(sql, stmt, stmt_spans, i)
                        {
                            // Sequence increment permitted in RW mode (blocked under `--readonly`; `setval` stays blocked).
                            is_readonly_safe = false;
                        } else {
                            has_rce_or_file_abuse = true;
                            is_readonly_safe = false;
                        }
                    } else if !opts.allow_tables.is_empty()
                        && is_table_policy_blocked_pg_function(&wl)
                    {
                        // P0-5: Block view/function/rule/trigger definition & size/OID oracles under `pg_allow_tables`!
                        has_rce_or_file_abuse = true;
                        is_readonly_safe = false;
                    }
                    if saw_language {
                        if is_untrusted_pg_language(&wl) {
                            has_rce_or_file_abuse = true;
                        }
                        saw_language = false;
                    }
                    let is_qualified_col =
                        i > 0 && matches!(stmt.get(i - 1), Some(SqlToken::Punct('.')));
                    let prev_word = i.checked_sub(1).and_then(|idx| match stmt.get(idx) {
                        Some(SqlToken::Word(pw)) => Some(pw.as_str()),
                        _ => None,
                    });
                    if matches!(tok, SqlToken::Word(_)) && !is_qualified_col {
                        if wl == "copy" && (i == 0 || i == stmt_start || prev_word == Some("explain")) {
                            has_rce_or_file_abuse = true;
                            is_readonly_safe = false;
                        }
                        if wl == "language" && matches!(first_word, "create" | "alter" | "do") {
                            saw_language = true;
                        }
                        if i == stmt_start
                            && is_mutating_sql_keyword(&wl)
                            && !(stmt_is_safe_ro_set
                                && stmt_start == 0
                                && matches!(wl.as_str(), "set" | "reset" | "discard"))
                            && !matches!(wl.as_str(), "savepoint" | "release")
                        {
                            is_readonly_safe = false;
                        }
                        // P0-1 Defense-in-Depth: Anywhere in `stmt`, if an unquoted non-`.`-preceded
                        // mutating keyword appears in verb/statement position (not as a benign column/alias
                        // like `SELECT copy AS copy_flag` or `WHERE update = true AND truncate = false`),
                        // unconditionally mark `is_readonly_safe = false`!
                        let is_expr_ident_pos = |allow_from_after: bool| -> bool {
                            if prev_word == Some("as") {
                                return true;
                            }
                            match stmt.get(i + 1) {
                                None => true,
                                Some(SqlToken::Op(_))
                                | Some(SqlToken::Punct(',' | ')' | ']' | ';')) => true,
                                Some(SqlToken::Word(nw)) => {
                                    (allow_from_after && nw == "from")
                                        || matches!(
                                            nw.as_str(),
                                            "as" | "and"
                                                | "or"
                                                | "is"
                                                | "in"
                                                | "not"
                                                | "like"
                                                | "ilike"
                                                | "between"
                                                | "asc"
                                                | "desc"
                                                | "nulls"
                                                | "limit"
                                                | "offset"
                                                | "where"
                                                | "group"
                                                | "order"
                                                | "having"
                                                | "union"
                                                | "except"
                                                | "intersect"
                                                | "then"
                                                | "else"
                                                | "end"
                                                | "when"
                                                | "on"
                                                | "using"
                                        )
                                }
                                _ => false,
                            }
                        };
                        match wl.as_str() {
                            "delete" => {
                                let is_col_select_delete = matches!(
                                    stmt.get(i + 1),
                                    Some(SqlToken::Word(nw)) if nw == "from"
                                ) && (matches!(
                                    prev_word,
                                    Some("select" | "distinct" | "all")
                                ) || matches!(
                                    stmt.get(i.wrapping_sub(1)),
                                    Some(SqlToken::Punct(','))
                                ));
                                if i == stmt_start
                                    || (!is_col_select_delete && !is_expr_ident_pos(false))
                                {
                                    is_readonly_safe = false;
                                }
                            }
                            "insert" | "merge" => {
                                if i == stmt_start
                                    || matches!(
                                        stmt.get(i + 1),
                                        Some(SqlToken::Word(nw)) if nw == "into"
                                    )
                                    || !is_expr_ident_pos(true)
                                {
                                    is_readonly_safe = false;
                                }
                            }
                            "update" => {
                                let is_non_dml_update = match prev_word {
                                    Some("for") => true,
                                    Some("key")
                                        if i >= 3
                                            && matches!(stmt.get(i - 2), Some(SqlToken::Word(x)) if x == "no")
                                            && matches!(stmt.get(i - 3), Some(SqlToken::Word(x)) if x == "for") =>
                                    {
                                        true
                                    }
                                    Some("do")
                                        if matches!(stmt.get(i + 1), Some(SqlToken::Word(nw)) if nw == "set") =>
                                    {
                                        true
                                    }
                                    Some("on")
                                        if matches!(
                                            stmt.get(i + 1),
                                            Some(SqlToken::Word(nw))
                                                if matches!(nw.as_str(), "cascade" | "restrict" | "no" | "set")
                                        ) =>
                                    {
                                        true
                                    }
                                    _ => false,
                                };
                                if i == stmt_start
                                    || (!is_non_dml_update && !is_expr_ident_pos(true))
                                {
                                    is_readonly_safe = false;
                                }
                            }
                            "truncate" | "drop" | "alter" | "create" | "grant" | "revoke"
                            | "copy" | "do" | "call" | "lock" | "vacuum" | "reindex"
                            | "cluster" => {
                                if i == stmt_start || !is_expr_ident_pos(true) {
                                    is_readonly_safe = false;
                                }
                            }
                            _ => {}
                        }
                        if wl == "into" {
                            is_readonly_safe = false;
                        }
                        if matches!(first_word, "begin" | "start") && wl == "write" {
                            is_readonly_safe = false;
                        }
                        if wl == "for" {
                            let next = stmt.get(i + 1).and_then(token_as_ident);
                            if matches!(next.as_deref(), Some("update" | "share" | "no" | "key")) {
                                is_readonly_safe = false;
                            }
                        }
                    }
                }
                SqlToken::Punct(_) | SqlToken::Number(_) | SqlToken::Op(_) => {}
            }
        }

        let mut raw_refs = Vec::new();
        extract_table_refs(stmt, &mut raw_refs, &mut has_unparsed_from_item);
        if matches!(first_word, "vacuum" | "analyze" | "analyse" | "cluster" | "reindex")
            && raw_refs.is_empty()
        {
            has_tableless_maintenance = true;
        }
        // P0-2: Only mask a reference as a CTE when `exact_cte_name == exact_ref_name`
        // (and `can_be_cte == true`, never masking DML/DDL targets or `ONLY` relations)!
        for (exact_tbl, norm_tbl, tok_pos, can_be_cte) in raw_refs {
            let masked_by_cte = can_be_cte
                && !norm_tbl.contains('.')
                && cte_scopes.iter().any(|(cname, eff_start, scope_end)| {
                    cname == &exact_tbl && tok_pos >= *eff_start && tok_pos < *scope_end
                });
            if !masked_by_cte && seen_tables.insert(norm_tbl.clone()) {
                tables.push(norm_tbl);
            }
        }
    }

    // P0-3: Fail closed if any mandatory `FROM`/`,`/`JOIN` table-factor position could not be parsed!
    if has_unparsed_from_item {
        return Err("unrecognized PostgreSQL FROM/JOIN table factor");
    }

    if has_rce_or_file_abuse {
        is_readonly_safe = false;
    }

    if !has_embedded_threat {
        // R4-P1 + P1-1 + P1-3: Exempt verified-clean single-statement SQL patterns from coarse
        // HTTP-WAF `has_structural_threat` without weakening SQLi/RCE detection:
        // - `UNION [ALL | DISTINCT] SELECT` (incl. `/* sqlcommenter */` & `EXPLAIN SELECT ... UNION ...`)
        // - Allowlisted RW `DROP TABLE <allowed>`
        // - Lexed SQL `||` / `&&` operators (`o.code || sh.code`, `o.tags && sh.tags`)
        let allow_union_mask = !has_multi_statement
            && !has_rce_or_file_abuse
            && if !opts.allow_tables.is_empty() {
                !tables.is_empty() && tables.iter().all(|t| opts.is_table_allowed(t))
            } else {
                is_readonly_safe
                    && matches!(unwrapped_leading_op.as_str(), "select" | "with")
                    && !sql_has_suspicious_comment(sql, &spans)
                    && !tables.iter().any(|t| is_pg_system_catalog_table(t))
            };
        let allow_drop_table_mask = !has_multi_statement
            && !has_rce_or_file_abuse
            && !opts.allow_tables.is_empty()
            && !tables.is_empty()
            && tables
                .iter()
                .all(|t| opts.is_table_allowed(t) && !is_pg_system_catalog_table(t))
            && !sql_has_suspicious_comment(sql, &spans)
            && matches!(tokens.first(), Some(SqlToken::Word(w)) if w == "drop")
            && matches!(tokens.get(1), Some(SqlToken::Word(w)) if w == "table");
        let allow_sql_op_mask = !has_rce_or_file_abuse;
        let scan_sql_owned = mask_safe_sql_spans_for_waf(
            sql,
            &tokens,
            &spans,
            opts,
            allow_union_mask,
            allow_drop_table_mask,
            allow_sql_op_mask,
        );
        if has_structural_threat(scan_sql_owned.as_deref().unwrap_or(sql)) {
            has_embedded_threat = true;
        }
    }

    Ok(PgSqlAnalysis {
        leading_op,
        is_readonly_safe,
        is_show_sensitive,
        is_fetch_cursor,
        is_listen_notify,
        has_rce_or_file_abuse,
        has_multi_statement,
        has_embedded_threat,
        has_tableless_maintenance,
        has_unsafe_schema_move,
        tables,
        raw_scan_text,
    })
}

/// Builds a standards-compliant PostgreSQL v3.0 `ErrorResponse ('E')` message.
pub fn build_pg_error_response(sqlstate: &str, message: &str) -> Vec<u8> {
    let mut body = Vec::new();
    body.push(b'S');
    body.extend_from_slice(b"ERROR\0");
    body.push(b'V');
    body.extend_from_slice(b"ERROR\0");
    body.push(b'C');
    body.extend_from_slice(sqlstate.as_bytes());
    body.push(0);
    body.push(b'M');
    body.extend_from_slice(message.as_bytes());
    body.push(0);
    body.push(0);

    let total_len = (4 + body.len()) as u32;
    let mut out = Vec::with_capacity(1 + total_len as usize);
    out.push(b'E');
    out.extend_from_slice(&total_len.to_be_bytes());
    out.extend_from_slice(&body);
    out
}

/// Builds a standards-compliant PostgreSQL v3.0 `ReadyForQuery ('Z')` message (`'I'` Idle, `'T'` Tx, `'E'` Failed Tx).
pub fn build_pg_ready_for_query(tx_status: u8) -> [u8; 6] {
    let st = if matches!(tx_status, b'I' | b'T' | b'E') {
        tx_status
    } else {
        b'I'
    };
    [b'Z', 0, 0, 0, 5, st]
}

enum ReadPgErr {
    Eof,
    Timeout,
    Malformed(&'static str),
    Io,
}

fn read_exact_with_anchor(
    stream: &mut GuardStream,
    buf: &mut [u8],
    first_byte_idle: Option<Duration>,
    fixed_deadline: Option<Instant>,
) -> Result<Instant, ReadPgErr> {
    let mut filled = 0usize;
    let mut active_deadline = match fixed_deadline {
        Some(d) => d,
        None => Instant::now() + first_byte_idle.unwrap_or(PG_FRAME_DEADLINE),
    };
    while filled < buf.len() {
        let now = Instant::now();
        let wait = active_deadline.saturating_duration_since(now);
        if wait.is_zero() {
            return Err(ReadPgErr::Timeout);
        }
        let _ = stream.set_read_timeout(Some(wait));
        match stream.read(&mut buf[filled..]) {
            Ok(0) => return Err(ReadPgErr::Eof),
            Ok(n) => {
                if filled == 0 && fixed_deadline.is_none() {
                    active_deadline = Instant::now() + PG_FRAME_DEADLINE;
                }
                filled += n;
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                return Err(ReadPgErr::Timeout);
            }
            Err(_) => return Err(ReadPgErr::Io),
        }
    }
    Ok(active_deadline)
}

fn read_pg_startup_frame(
    stream: &mut GuardStream,
    idle_wait: Duration,
) -> Result<Vec<u8>, ReadPgErr> {
    let mut hdr = [0u8; 4];
    let frame_deadline = read_exact_with_anchor(stream, &mut hdr, Some(idle_wait), None)?;
    let len = u32::from_be_bytes(hdr) as usize;
    if !(8..=MAX_STARTUP_BYTES).contains(&len) {
        return Err(ReadPgErr::Malformed("PostgreSQL startup packet length out of 8..=8192"));
    }
    let mut frame = vec![0u8; len];
    frame[..4].copy_from_slice(&hdr);
    let _ = read_exact_with_anchor(stream, &mut frame[4..], None, Some(frame_deadline))?;
    Ok(frame)
}

fn read_pg_typed_frame(
    stream: &mut GuardStream,
    idle_wait: Option<Duration>,
    max_body: usize,
) -> Result<Vec<u8>, ReadPgErr> {
    let mut hdr = [0u8; 5];
    let frame_deadline = read_exact_with_anchor(stream, &mut hdr, idle_wait, None)?;
    let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
    if len < 4 || len - 4 > max_body {
        return Err(ReadPgErr::Malformed("PostgreSQL message length out of bounds"));
    }
    let mut frame = vec![0u8; 1 + len];
    frame[..5].copy_from_slice(&hdr);
    if len > 4 {
        let _ = read_exact_with_anchor(stream, &mut frame[5..], None, Some(frame_deadline))?;
    }
    Ok(frame)
}

fn write_all_eintr(stream: &mut GuardStream, mut data: &[u8]) -> std::io::Result<()> {
    while !data.is_empty() {
        match stream.write(data) {
            Ok(0) => return Err(std::io::Error::new(ErrorKind::WriteZero, "write zero")),
            Ok(n) => data = &data[n..],
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Validates backend `ParameterStatus ('S')` so a misconfigured or compromised server cannot
/// force `standard_conforming_strings=off` or non-UTF8 `client_encoding` (`C5` + `H1` fix!).
fn validate_backend_parameter_status(body: &[u8]) -> Result<(), &'static str> {
    let mut pos = 0usize;
    let k = read_cstring(body, &mut pos)?;
    let v = read_cstring(body, &mut pos)?;
    if pos != body.len() {
        return Err("trailing bytes in backend ParameterStatus");
    }
    if k.eq_ignore_ascii_case("standard_conforming_strings") && !v.eq_ignore_ascii_case("on") {
        return Err("backend reported standard_conforming_strings != on (quote desync risk)");
    }
    if k.eq_ignore_ascii_case("client_encoding") && !is_safe_pg_encoding(v) {
        return Err("backend reported non-UTF8 client_encoding");
    }
    Ok(())
}

struct PgConnGuard {
    active: Arc<AtomicUsize>,
    per_ip: Arc<Mutex<HashMap<IpAddr, usize>>>,
    peer_ip: IpAddr,
}

impl Drop for PgConnGuard {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::Release);
        if let Ok(mut map) = self.per_ip.lock() {
            if let Some(c) = map.get_mut(&self.peer_ip) {
                *c = c.saturating_sub(1);
                if *c == 0 {
                    map.remove(&self.peer_ip);
                }
            }
        }
    }
}

/// Runs the live Binary PostgreSQL Wire Protocol v3.0 Zero-OS AI Firewall.
pub fn run_postgres_firewall(
    pool: Arc<GuardPool>,
    bind_addr: &str,
    upstream: &str,
    readonly: bool,
    tls: TlsTransportConfig,
) -> Result<(), String> {
    let listener = TcpListener::bind(bind_addr).map_err(|e| format!("bind {bind_addr}: {e}"))?;
    run_postgres_firewall_listener_inner(pool, listener, bind_addr, upstream, readonly, tls, true)
}

pub fn run_postgres_firewall_with_listener(
    pool: Arc<GuardPool>,
    listener: TcpListener,
    upstream: &str,
    readonly: bool,
    tls: TlsTransportConfig,
) -> Result<(), String> {
    let bind_s = listener
        .local_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|_| "127.0.0.1:0".to_string());
    run_postgres_firewall_listener_inner(pool, listener, &bind_s, upstream, readonly, tls, false)
}

fn run_postgres_firewall_listener_inner(
    pool: Arc<GuardPool>,
    listener: TcpListener,
    bind_addr: &str,
    upstream: &str,
    readonly: bool,
    tls: TlsTransportConfig,
    announce_stdout: bool,
) -> Result<(), String> {
    let _up_check = upstream
        .to_socket_addrs()
        .map_err(|e| format!("resolve upstream {upstream}: {e}"))?
        .next()
        .ok_or_else(|| format!("upstream {upstream} resolved to zero addresses"))?;
    let up_str = Arc::new(upstream.to_string());
    if announce_stdout {
        println!(
            "[nullplane postgres] Wire Protocol v3.0 firewall listening on {bind_addr} -> {upstream} (readonly={readonly}, mode={:?}, tls={})",
            pool.mode,
            GuardStream::transport_label(&tls)
        );
    }

    let max_conns = pool.effective_max_conns(PG_MAX_CONNS);
    let max_per_ip = pool.effective_max_per_ip(PG_MAX_PER_IP, max_conns);
    let active = Arc::new(AtomicUsize::new(0));
    let per_ip: Arc<Mutex<HashMap<IpAddr, usize>>> = Arc::new(Mutex::new(HashMap::new()));

    for stream in listener.incoming().flatten() {
        let peer_ip = match stream.peer_addr() {
            Ok(a) => a.ip(),
            Err(_) => continue,
        };
        if !pool.is_ip_allowed(peer_ip) {
            continue;
        }
        let emit_conn_limit_err = |mut s: TcpStream, reason: &'static str| {
            let _ = s.set_write_timeout(Some(Duration::from_millis(250)));
            let err = build_pg_error_response(
                "53300",
                "Nullplane Firewall: too many PostgreSQL connections",
            );
            let _ = s.write_all(&err);
            let _ = s.shutdown(std::net::Shutdown::Both);
            eprintln!(
                "[nullplane postgres] Connection limit reached for {peer_ip} ({reason}; max_conns={max_conns}, max_per_ip={max_per_ip})"
            );
            let ev = SecurityEvent {
                domain: EventDomain::WireProtocol,
                client_ip: peer_ip.to_string(),
                method: "POSTGRES".to_string(),
                path: "/postgres/conn_limit".to_string(),
                headers: format!("Postgres-Reason: {reason}"),
                body: format!("postgres connection_limit_exceeded {reason}"),
                is_unauth_udp: false,
                verified_binary_wire: true,
            };
            let _ = pool.inspect_with_override(&ev, None, Some(reason));
        };
        if active.fetch_add(1, Ordering::AcqRel) >= max_conns {
            active.fetch_sub(1, Ordering::Release);
            emit_conn_limit_err(stream, "pg_max_conns_exceeded");
            continue;
        }
        let ip_ok = if let Ok(mut map) = per_ip.lock() {
            let e = map.entry(peer_ip).or_insert(0);
            if *e >= max_per_ip {
                false
            } else {
                *e += 1;
                true
            }
        } else {
            false
        };
        if !ip_ok {
            active.fetch_sub(1, Ordering::Release);
            emit_conn_limit_err(stream, "pg_max_per_ip_exceeded");
            continue;
        }

        let p = Arc::clone(&pool);
        let act = Arc::clone(&active);
        let ipm = Arc::clone(&per_ip);
        let up_s = Arc::clone(&up_str);
        let spawn_res = thread::Builder::new()
            .name("postgres-conn".to_string())
            .spawn(move || {
                let _guard = PgConnGuard {
                    active: act,
                    per_ip: ipm,
                    peer_ip,
                };
                handle_postgres_conn(stream, &p, &up_s, peer_ip, readonly);
            });
        if spawn_res.is_err() {
            active.fetch_sub(1, Ordering::Release);
            if let Ok(mut map) = per_ip.lock() {
                if let Some(c) = map.get_mut(&peer_ip) {
                    *c = c.saturating_sub(1);
                    if *c == 0 {
                        map.remove(&peer_ip);
                    }
                }
            }
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PgPendingReply {
    Parse,
    Bind,
    DescribeStmt,
    DescribePortal,
    Execute,
    Close,
}

enum BackendFrameDecision {
    Allow,
    BlockDataRow,
    Fatal(&'static str),
}

#[cfg(test)]
fn inspect_backend_frame(
    mtype: u8,
    body: &[u8],
    pool: &GuardPool,
    peer_ip: IpAddr,
    max_single_msg: usize,
) -> BackendFrameDecision {
    inspect_backend_frame_with_dlp(mtype, body, pool, peer_ip, max_single_msg, None)
}

fn inspect_backend_frame_with_dlp(
    mtype: u8,
    body: &[u8],
    pool: &GuardPool,
    peer_ip: IpAddr,
    max_single_msg: usize,
    dlp_window: Option<&mut PgDataRowDlpWindow>,
) -> BackendFrameDecision {
    match mtype {
        b'S' => {
            if let Err(reason) = validate_backend_parameter_status(body) {
                let ev = SecurityEvent {
                    domain: EventDomain::WireProtocol,
                    client_ip: peer_ip.to_string(),
                    method: "POSTGRES".to_string(),
                    path: "/postgres/backend/param_status".to_string(),
                    headers: "Postgres-Direction: Backend".to_string(),
                    body: format!("postgres backend_param_status_violation ({reason})"),
                    is_unauth_udp: false,
                    verified_binary_wire: true,
                };
                let verdict =
                    pool.record_output_guard_block("pg_backend_param_status_unsafe", 9, &ev);
                if verdict.action == VerdictAction::Block {
                    return BackendFrameDecision::Fatal(reason);
                }
            }
            BackendFrameDecision::Allow
        }
        b'D' => {
            let peer_ip_str = peer_ip.to_string();
            let cols = match parse_pg_datarow_columns(body) {
                Ok(c) => c,
                Err(()) => {
                    let ev = SecurityEvent {
                        domain: EventDomain::WireProtocol,
                        client_ip: peer_ip_str,
                        method: "POSTGRES".to_string(),
                        path: "/postgres/backend/datarow".to_string(),
                        headers: "Postgres-Direction: Backend".to_string(),
                        body: "postgres backend_datarow_malformed_wire_frame".to_string(),
                        is_unauth_udp: false,
                        verified_binary_wire: true,
                    };
                    let verdict =
                        pool.record_output_guard_block("pg_backend_malformed_datarow", 9, &ev);
                    if verdict.action == VerdictAction::Block {
                        return BackendFrameDecision::Fatal("malformed backend PostgreSQL DataRow");
                    }
                    return BackendFrameDecision::Allow;
                }
            };

            let mut local_win = PgDataRowDlpWindow::new();
            let win = dlp_window.unwrap_or(&mut local_win);
            let col_count = cols.len();
            let mut row_compact = String::new();
            let mut row_col_offsets: Vec<usize> = Vec::new();
            let mut hit_threat: Option<&'static str> = None;

            for (col_idx, col_opt) in cols.iter().enumerate() {
                let Some(col_bytes) = col_opt else {
                    continue;
                };
                if crate::features::has_polyglot_signature(col_bytes) {
                    hit_threat = Some("pg_backend_datarow_polyglot_blocked");
                    break;
                }
                let decoded = String::from_utf8_lossy(col_bytes);
                if crate::features::has_stealth_unicode(&decoded) {
                    hit_threat = Some("pg_backend_datarow_stealth_unicode_blocked");
                    break;
                }
                let col_clean: std::borrow::Cow<'_, str> = if decoded.contains('\0') {
                    std::borrow::Cow::Owned(decoded.chars().filter(|&c| c != '\0').collect())
                } else {
                    decoded
                };
                if col_clean.is_empty() {
                    continue;
                }
                if crate::mcp_wrap::detect_dlp_secret(&col_clean).is_some() {
                    hit_threat = Some("pg_backend_datarow_dlp_blocked");
                    break;
                }
                if pool.policy_matches_block_keyword(&col_clean) {
                    hit_threat = Some("policy_block_keyword");
                    break;
                }
                if crate::features::analyze_data_value_event(&col_clean, &peer_ip_str, "postgres")
                    .structural_risk
                    >= 7
                {
                    hit_threat = Some("pg_backend_datarow_threat_blocked");
                    break;
                }
                if row_compact.len() < PG_DATAROW_DLP_WINDOW_BYTES {
                    if row_col_offsets.len() < 32 {
                        row_col_offsets.push(row_compact.len());
                    }
                    for ch in col_clean.chars() {
                        if !matches!(ch, '\r' | '\n') {
                            if row_compact.len() + ch.len_utf8() > PG_DATAROW_DLP_WINDOW_BYTES {
                                break;
                            }
                            row_compact.push(ch);
                        }
                    }
                }
                win.push_column_text(col_idx, col_count, &col_clean);
            }

            if hit_threat.is_none() && !row_compact.is_empty() {
                for &off in &row_col_offsets {
                    let slice = &row_compact[off..];
                    if crate::mcp_wrap::detect_dlp_secret(slice).is_some() {
                        hit_threat = Some("pg_backend_datarow_dlp_blocked");
                        break;
                    }
                    if pool.policy_matches_block_keyword(slice) {
                        hit_threat = Some("policy_block_keyword");
                        break;
                    }
                }
            }

            if hit_threat.is_none() {
                if crate::mcp_wrap::detect_dlp_secret(&win.compact).is_some()
                    || crate::mcp_wrap::detect_dlp_secret(&win.space_joined).is_some()
                    || win
                        .per_col_compact
                        .iter()
                        .any(|c| crate::mcp_wrap::detect_dlp_secret(c).is_some())
                {
                    hit_threat = Some("pg_backend_datarow_dlp_blocked");
                } else if crate::features::has_stealth_unicode(&win.compact)
                    || crate::features::has_stealth_unicode(&win.space_joined)
                {
                    hit_threat = Some("pg_backend_datarow_stealth_unicode_blocked");
                } else if pool.policy_matches_block_keyword(&win.compact)
                    || pool.policy_matches_block_keyword(&win.space_joined)
                    || win
                        .per_col_compact
                        .iter()
                        .any(|c| pool.policy_matches_block_keyword(c))
                {
                    hit_threat = Some("policy_block_keyword");
                } else if !win.space_joined.is_empty()
                    && crate::features::analyze_data_value_event(
                        win.space_joined_tail(1_024),
                        &peer_ip_str,
                        "postgres",
                    )
                    .structural_risk
                        >= 7
                {
                    hit_threat = Some("pg_backend_datarow_threat_blocked");
                }
            }

            if let Some(threat_tag) = hit_threat {
                let ev = SecurityEvent {
                    domain: EventDomain::WireProtocol,
                    client_ip: peer_ip_str,
                    method: "POSTGRES".to_string(),
                    path: "/postgres/backend/datarow".to_string(),
                    headers: "Postgres-Direction: Backend".to_string(),
                    body: "postgres backend_datarow_dlp_or_policy_blocked".to_string(),
                    is_unauth_udp: false,
                    verified_binary_wire: true,
                };
                // P0-4: Use `record_output_guard_block` so innocent reader IPs are NEVER banned on DataRow DLP blocks!
                let verdict = pool.record_output_guard_block(threat_tag, 9, &ev);
                if verdict.action == VerdictAction::Block {
                    return BackendFrameDecision::BlockDataRow;
                }
            }
            BackendFrameDecision::Allow
        }
        b'E' | b'N' | b'T' => {
            let mut scan = String::new();
            let mut threat = false;
            scan_data_value_bytes_with_limit(body, &mut scan, &mut threat, max_single_msg);
            let kw = pool.policy_matches_block_keyword(&scan);
            if threat || crate::features::has_polyglot_signature(body) || kw {
                let ev = SecurityEvent {
                    domain: EventDomain::WireProtocol,
                    client_ip: peer_ip.to_string(),
                    method: "POSTGRES".to_string(),
                    path: "/postgres/backend/anomaly".to_string(),
                    headers: "Postgres-Direction: Backend".to_string(),
                    body: "postgres backend_response_anomaly unauthorized_payload".to_string(),
                    is_unauth_udp: false,
                    verified_binary_wire: true,
                };
                let threat_tag = if kw {
                    "policy_block_keyword"
                } else {
                    "pg_backend_anomaly_blocked"
                };
                let verdict = pool.record_output_guard_block(threat_tag, 9, &ev);
                if verdict.action == VerdictAction::Block {
                    return BackendFrameDecision::Fatal("blocked injected backend PostgreSQL response");
                }
            }
            BackendFrameDecision::Allow
        }
        b'A' => {
            let mut scan = String::new();
            let mut threat = false;
            scan_raw_bytes_with_limit(body, &mut scan, &mut threat, max_single_msg);
            let kw = pool.policy_matches_block_keyword(&scan);
            if threat || crate::features::has_polyglot_signature(body) || kw {
                let ev = SecurityEvent {
                    domain: EventDomain::WireProtocol,
                    client_ip: peer_ip.to_string(),
                    method: "POSTGRES".to_string(),
                    path: "/postgres/backend/anomaly".to_string(),
                    headers: "Postgres-Direction: Backend".to_string(),
                    body: "postgres backend_response_anomaly unauthorized_payload".to_string(),
                    is_unauth_udp: false,
                    verified_binary_wire: true,
                };
                let threat_tag = if kw {
                    "policy_block_keyword"
                } else {
                    "pg_backend_anomaly_blocked"
                };
                let verdict = pool.record_output_guard_block(threat_tag, 9, &ev);
                if verdict.action == VerdictAction::Block {
                    return BackendFrameDecision::Fatal("blocked injected backend PostgreSQL response");
                }
            }
            BackendFrameDecision::Allow
        }
        _ => BackendFrameDecision::Allow,
    }
}

/// Validates and scans backend PostgreSQL responses until `ReadyForQuery ('Z')`, forwarding
/// cleanly to the client and updating `last_tx_status`.
/// Returns `Ok(saw_backend_error)` where `true` indicates upstream returned `ErrorResponse ('E')`
/// or a `DataRow` was blocked (so failed `Parse`/`Bind` names are NEVER committed!).
fn relay_backend_until_ready(
    up: &mut GuardStream,
    client: &mut GuardStream,
    pool: &GuardPool,
    peer_ip: IpAddr,
    pg_opts: &PgPolicyOptions,
    last_tx_status: &mut u8,
    dlp_window: &mut PgDataRowDlpWindow,
) -> Result<bool, &'static str> {
    let is_shadow = pool.mode == GuardMode::Shadow;
    let max_backend_bytes = pg_opts.max_backend_bytes;
    let max_backend_msgs = pg_opts.max_backend_msgs_per_query();
    let max_single_msg = pg_opts.effective_max_row_bytes();
    let first_byte_timeout = pg_opts.backend_first_byte_timeout();
    let mut total_bytes = 0usize;
    let mut buffered: Vec<Vec<u8>> = Vec::new();
    let mut data_row_blocked = false;
    let mut saw_backend_error = false;
    for msg_idx in 0..max_backend_msgs {
        let wait = if msg_idx == 0 {
            Some(first_byte_timeout)
        } else {
            None
        };
        let frame = read_pg_typed_frame(up, wait, max_single_msg)
            .map_err(|_| "backend PostgreSQL read error")?;
        total_bytes = total_bytes.saturating_add(frame.len());
        if total_bytes > max_backend_bytes {
            return Err("backend PostgreSQL response exceeded configured byte cap");
        }
        let mtype = frame[0];
        let body = &frame[5..];
        match mtype {
            b'Z' => {
                if body.len() != 1 || !matches!(body[0], b'I' | b'T' | b'E') {
                    return Err("malformed backend ReadyForQuery");
                }
                *last_tx_status = body[0];
                dlp_window.clear();
                if data_row_blocked {
                    let err = build_pg_error_response(
                        "42501",
                        "Nullplane Firewall: backend DataRow blocked by DLP/policy",
                    );
                    write_all_eintr(client, &err).map_err(|_| "client write failed")?;
                    write_all_eintr(client, &build_pg_ready_for_query(*last_tx_status))
                        .map_err(|_| "client write failed")?;
                    return Ok(true);
                }
                buffered.push(frame);
                for f in &buffered {
                    write_all_eintr(client, f).map_err(|_| "client write failed")?;
                }
                return Ok(saw_backend_error);
            }
            b'S' | b'T' | b'D' | b'C' | b'E' | b'N' | b'K' | b'1' | b'2' | b'3' | b'n' | b't' | b'I' | b's' | b'A' => {
                if mtype == b'E' {
                    saw_backend_error = true;
                }
                if !data_row_blocked {
                    match inspect_backend_frame_with_dlp(
                        mtype,
                        body,
                        pool,
                        peer_ip,
                        max_single_msg,
                        Some(dlp_window),
                    ) {
                        BackendFrameDecision::Allow => buffered.push(frame),
                        BackendFrameDecision::BlockDataRow => {
                            data_row_blocked = true;
                            buffered.clear();
                        }
                        BackendFrameDecision::Fatal(reason) => return Err(reason),
                    }
                }
            }
            _ => {
                if is_shadow {
                    if !data_row_blocked {
                        buffered.push(frame);
                    }
                } else {
                    return Err("unexpected PostgreSQL backend message type");
                }
            }
        }
    }
    Err("backend PostgreSQL exceeded max message count before ReadyForQuery")
}

/// P1-1: Drains upstream PostgreSQL backend responses after a proxy-issued `Sync ('S')` until
/// `ReadyForQuery ('Z')` without forwarding them to the client, validating `ParameterStatus ('S')`
/// and keeping `last_tx_status` synchronized when an earlier `Flush` already sent frames upstream.
fn drain_backend_until_ready(
    up: &mut GuardStream,
    pool: &GuardPool,
    peer_ip: IpAddr,
    pg_opts: &PgPolicyOptions,
    last_tx_status: &mut u8,
) -> Result<bool, &'static str> {
    let max_backend_bytes = pg_opts.max_backend_bytes;
    let max_backend_msgs = pg_opts.max_backend_msgs_per_query();
    let max_single_msg = pg_opts.effective_max_row_bytes();
    let first_byte_timeout = pg_opts.backend_first_byte_timeout();
    let mut total_bytes = 0usize;
    let mut saw_error = false;
    for msg_idx in 0..max_backend_msgs {
        let wait = if msg_idx == 0 {
            Some(first_byte_timeout)
        } else {
            None
        };
        let frame = read_pg_typed_frame(up, wait, max_single_msg)
            .map_err(|_| "backend PostgreSQL drain read error")?;
        total_bytes = total_bytes.saturating_add(frame.len());
        if total_bytes > max_backend_bytes {
            return Err("backend PostgreSQL drain exceeded configured byte cap");
        }
        let mtype = frame[0];
        let body = &frame[5..];
        match mtype {
            b'Z' => {
                if body.len() != 1 || !matches!(body[0], b'I' | b'T' | b'E') {
                    return Err("malformed backend ReadyForQuery during drain");
                }
                *last_tx_status = body[0];
                return Ok(saw_error);
            }
            b'S' => {
                if let Err(reason) = validate_backend_parameter_status(body) {
                    let ev = SecurityEvent {
                        domain: EventDomain::WireProtocol,
                        client_ip: peer_ip.to_string(),
                        method: "POSTGRES".to_string(),
                        path: "/postgres/backend/param_status".to_string(),
                        headers: "Postgres-Direction: Backend".to_string(),
                        body: format!("postgres backend_param_status_violation ({reason})"),
                        is_unauth_udp: false,
                        verified_binary_wire: true,
                    };
                    let verdict =
                        pool.record_output_guard_block("pg_backend_param_status_unsafe", 9, &ev);
                    if verdict.action == VerdictAction::Block {
                        return Err(reason);
                    }
                }
            }
            b'E' => {
                saw_error = true;
            }
            _ => {}
        }
    }
    Err("backend PostgreSQL drain exceeded max message count before ReadyForQuery")
}

/// R4-P0 + P0-4 + P1-1 FIX: Relays backend PostgreSQL responses matching pending extended-query
/// operations after `Flush ('H')`, maintaining the shared rolling `PgDataRowDlpWindow` and
/// returning `Ok(saw_backend_error)` so failed `Parse`/`Bind` names are never committed!
fn relay_backend_for_flush(
    up: &mut GuardStream,
    client: &mut GuardStream,
    pool: &GuardPool,
    peer_ip: IpAddr,
    pg_opts: &PgPolicyOptions,
    pending: &mut Vec<PgPendingReply>,
    dlp_window: &mut PgDataRowDlpWindow,
) -> Result<bool, &'static str> {
    if pending.is_empty() {
        return Ok(false);
    }
    let is_shadow = pool.mode == GuardMode::Shadow;
    let max_backend_bytes = pg_opts.max_backend_bytes;
    let max_backend_msgs = pg_opts.max_backend_msgs_per_query();
    let max_single_msg = pg_opts.effective_max_row_bytes();
    let first_byte_timeout = pg_opts.backend_first_byte_timeout();
    let mut total_bytes = 0usize;
    let mut total_msgs = 0usize;
    let mut buffered: Vec<Vec<u8>> = Vec::new();
    let mut data_row_blocked = false;
    let mut saw_backend_error = false;

    let ops = std::mem::take(pending);
    'ops_loop: for op in ops {
        let mut need_describe_second = op == PgPendingReply::DescribeStmt;
        loop {
            if total_msgs >= max_backend_msgs {
                return Err("backend PostgreSQL Flush exceeded max message count");
            }
            let wait = if total_msgs == 0 {
                Some(first_byte_timeout)
            } else {
                None
            };
            let frame = read_pg_typed_frame(up, wait, max_single_msg)
                .map_err(|_| "backend PostgreSQL Flush read error")?;
            total_msgs += 1;
            total_bytes = total_bytes.saturating_add(frame.len());
            if total_bytes > max_backend_bytes {
                return Err("backend PostgreSQL Flush response exceeded configured byte cap");
            }
            let mtype = frame[0];
            let body = &frame[5..];
            let allowed_mtype = matches!(
                mtype,
                b'S' | b'T' | b'D' | b'C' | b'E' | b'N' | b'K' | b'1' | b'2' | b'3' | b'n' | b't' | b'I' | b's' | b'A'
            );
            if !allowed_mtype && !is_shadow {
                return Err("unexpected PostgreSQL backend message type during Flush");
            }
            if !data_row_blocked && allowed_mtype {
                match inspect_backend_frame_with_dlp(
                    mtype,
                    body,
                    pool,
                    peer_ip,
                    max_single_msg,
                    Some(dlp_window),
                ) {
                    BackendFrameDecision::Allow => buffered.push(frame),
                    BackendFrameDecision::BlockDataRow => {
                        data_row_blocked = true;
                        buffered.clear();
                    }
                    BackendFrameDecision::Fatal(reason) => return Err(reason),
                }
            } else if !data_row_blocked {
                buffered.push(frame);
            }

            // Async notifications / notices / parameter status can arrive anytime; keep waiting!
            if matches!(mtype, b'N' | b'S' | b'A' | b'K') {
                continue;
            }
            // ErrorResponse terminates remaining pending extended-query processing until Sync.
            if mtype == b'E' {
                saw_backend_error = true;
                break 'ops_loop;
            }
            match op {
                PgPendingReply::Parse => {
                    if mtype == b'1' {
                        break;
                    }
                }
                PgPendingReply::Bind => {
                    if mtype == b'2' {
                        break;
                    }
                }
                PgPendingReply::DescribeStmt => {
                    if need_describe_second && mtype == b't' {
                        need_describe_second = false;
                        continue;
                    }
                    if matches!(mtype, b'T' | b'n') {
                        break;
                    }
                }
                PgPendingReply::DescribePortal => {
                    if matches!(mtype, b'T' | b'n') {
                        break;
                    }
                }
                PgPendingReply::Execute => {
                    if matches!(mtype, b'C' | b'I' | b's') {
                        break;
                    }
                }
                PgPendingReply::Close => {
                    if mtype == b'3' {
                        break;
                    }
                }
            }
        }
    }

    if data_row_blocked {
        let err = build_pg_error_response(
            "42501",
            "Nullplane Firewall: backend DataRow blocked by DLP/policy",
        );
        write_all_eintr(client, &err).map_err(|_| "client write failed")?;
        return Ok(true);
    }
    for f in &buffered {
        write_all_eintr(client, f).map_err(|_| "client write failed")?;
    }
    Ok(saw_backend_error)
}

fn evaluate_sql_verdict(
    pool: &GuardPool,
    peer_ip: IpAddr,
    readonly: bool,
    sql: &str,
    mode_tag: &str,
    pg_opts: &PgPolicyOptions,
) -> VerdictAction {
    let analysis = match analyze_pg_sql_with_policy(sql, pg_opts) {
        Ok(a) => a,
        Err(_) => {
            // M3 FIX: Audit malformed SQL rejections so probing triggers TPM2 audit & behavioral escalation!
            let ev = SecurityEvent {
                domain: EventDomain::WireProtocol,
                client_ip: peer_ip.to_string(),
                method: "POSTGRES".to_string(),
                path: format!("/postgres/{}/malformed", sanitize_path_token(mode_tag, 12)),
                headers: format!("Postgres-ReadOnly: {readonly}"),
                body: format!("postgres {mode_tag} malformed_sql unauthorized_syntax"),
                is_unauth_udp: false,
            verified_binary_wire: true,
            };
            return pool
                .inspect_with_override(&ev, None, Some("pg_malformed_sql_rejected"))
                .action;
        }
    };

    let table_policy_active = pool.has_pg_table_policy();
    let has_unallowed_sensitive_catalog = analysis.tables.iter().any(|t| {
        crate::policy_file::is_sensitive_pg_catalog_table(t)
            && (!table_policy_active || !pool.is_pg_table_allowed(t))
    });
    let mut proto_block: Option<&'static str> = None;
    if analysis.has_rce_or_file_abuse {
        proto_block = Some("pg_rce_or_file_exfil_blocked");
    } else if readonly && analysis.has_multi_statement {
        proto_block = Some("pg_multi_statement_smuggling_blocked");
    } else if readonly && !analysis.is_readonly_safe {
        proto_block = Some("pg_write_ddl_dml_blocked");
    } else if analysis.is_listen_notify && !pool.pg_allow_listen_notify() {
        proto_block = Some("pg_listen_notify_blocked");
    } else if (readonly || table_policy_active) && analysis.is_show_sensitive {
        proto_block = Some("pg_sensitive_show_guc_blocked");
    } else if (readonly || table_policy_active) && analysis.is_fetch_cursor {
        proto_block = Some("pg_cursor_fetch_blocked");
    } else if !table_policy_active && has_unallowed_sensitive_catalog {
        // P0-5: Unconditionally block sensitive credential/config system catalogs even when `pg_allow_tables` is empty!
        proto_block = Some("pg_sensitive_catalog_blocked");
    } else if analysis.has_embedded_threat {
        proto_block = Some("pg_embedded_injection_blocked");
    }

    // Sovereign Policy `pg_allow_tables` + `block_keyword`!
    let mut policy_block: Option<&'static str> = None;
    if table_policy_active
        && (analysis.has_tableless_maintenance
            || analysis.has_unsafe_schema_move
            || analysis.tables.iter().any(|t| !pool.is_pg_table_allowed(t)))
    {
        policy_block = Some("policy_pg_table_denied");
    }
    if policy_block.is_none() && pool.policy_matches_block_keyword(&analysis.raw_scan_text) {
        policy_block = Some("policy_block_keyword");
    }

    let fmt_telemetry_tbl = |t: &str| -> String {
        // When `information_schema.<tbl>` has already passed strict token-level allowlisting AND
        // `pg_allow_tables`, emit `info_schema_<tbl>` in the synthetic telemetry path/body so
        // `features::analyze_event()` does not re-trigger `sqli_pattern` on our own summary label!
        if proto_block.is_none()
            && policy_block.is_none()
            && t.starts_with("information_schema.")
        {
            let rest = &t["information_schema.".len()..];
            sanitize_path_token(&format!("info_schema_{rest}"), 32)
        } else {
            sanitize_path_token(t, 32)
        }
    };

    let first_table = analysis
        .tables
        .first()
        .map(|t| fmt_telemetry_tbl(t))
        .unwrap_or_else(|| "none".to_string());
    let mut tbl_summary: String = analysis
        .tables
        .iter()
        .take(4)
        .map(|t| fmt_telemetry_tbl(t))
        .collect::<Vec<_>>()
        .join(",");
    if tbl_summary.is_empty() {
        tbl_summary.push_str("none");
    } else if analysis.tables.len() > 4 {
        tbl_summary.push_str(&format!("+{}more", analysis.tables.len() - 4));
    }

    let intent_tag = if proto_block.is_some() || policy_block.is_some() {
        "unauthorized_sql_or_policy_violation"
    } else {
        "database_telemetry_readonly"
    };
    let op_tok = sanitize_path_token(&analysis.leading_op, 16);
    let ev = SecurityEvent {
        domain: EventDomain::WireProtocol,
        client_ip: peer_ip.to_string(),
        method: "POSTGRES".to_string(),
        path: format!(
            "/postgres/{}/{}/{}",
            sanitize_path_token(mode_tag, 12),
            op_tok,
            first_table
        ),
        headers: format!("Postgres-Op: {op_tok}\nPostgres-ReadOnly: {readonly}"),
        body: format!("postgres {mode_tag} {op_tok} {intent_tag} tables={tbl_summary}"),
        is_unauth_udp: false,
            verified_binary_wire: true,
    };
    pool.inspect_with_override(&ev, policy_block, proto_block).action
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AuthState {
    Init,
    AwaitingPassword,
    AwaitingSaslContinue,
    AwaitingSaslFinal,
    Authenticated,
}

fn connect_pg_upstream(upstream_addr: &str) -> Result<GuardStream, String> {
    GuardStream::connect_upstream(upstream_addr, UPSTREAM_CONNECT_TIMEOUT)
}

/// P2-3: Strips `SCRAM-SHA-256-PLUS` (TLS channel-binding mechanism) from a PostgreSQL v3.0
/// `AuthenticationSASL` (`'R'`, code 10) frame when TLS termination/re-origination is active so
/// clients negotiate `SCRAM-SHA-256` cleanly instead of failing TLS channel-binding mismatch.
fn strip_scram_plus_from_auth_sasl(frame: &[u8]) -> Option<Vec<u8>> {
    if frame.len() < 10 || frame[0] != b'R' {
        return None;
    }
    let body = &frame[5..];
    if body.len() < 5 || u32::from_be_bytes([body[0], body[1], body[2], body[3]]) != 10 {
        return None;
    }
    let mech_bytes = &body[4..];
    let mut pos = 0usize;
    let mut kept: Vec<&str> = Vec::new();
    let mut removed_any = false;
    let mut saw_end = false;
    while pos < mech_bytes.len() {
        if mech_bytes[pos] == 0 {
            if pos + 1 != mech_bytes.len() {
                return None;
            }
            saw_end = true;
            break;
        }
        let Ok(mech) = read_cstring(mech_bytes, &mut pos) else {
            return None;
        };
        if mech.eq_ignore_ascii_case("SCRAM-SHA-256-PLUS") {
            removed_any = true;
        } else {
            kept.push(mech);
        }
    }
    if !saw_end || !removed_any || kept.is_empty() {
        return None;
    }
    let mut new_body = Vec::with_capacity(body.len());
    new_body.extend_from_slice(&10u32.to_be_bytes());
    for m in kept {
        new_body.extend_from_slice(m.as_bytes());
        new_body.push(0);
    }
    new_body.push(0);
    let new_len = (4 + new_body.len()) as u32;
    let mut out = Vec::with_capacity(1 + new_len as usize);
    out.push(b'R');
    out.extend_from_slice(&new_len.to_be_bytes());
    out.extend_from_slice(&new_body);
    Some(out)
}

/// P1-1: Detects whether a `Parse`-d SQL string contains `DEALLOCATE` or `DISCARD` so executing
/// its portal via Extended Query keeps `approved_stmts`/`approved_portals` synchronized!
fn detect_pg_deallocate_or_discard_sql(sql: &str, opts: &PgPolicyOptions) -> Option<String> {
    let Ok((tokens, _)) = lex_pg_sql_with_limit(sql, opts.max_sql_tokens()) else {
        return None;
    };
    let has_maint = tokens
        .iter()
        .any(|t| matches!(t, SqlToken::Word(w) if w == "deallocate" || w == "discard"));
    has_maint.then(|| sql.to_string())
}

/// Inspects a successfully executed SQL string (Simple Query or Extended `Execute`) to synchronize
/// `approved_stmts` / `approved_portals` after `DEALLOCATE [PREPARE] ALL|<name>` or `DISCARD ALL|PLANS` (`v6.3.4`).
fn sync_deallocate_or_discard_state(
    sql: &str,
    opts: &PgPolicyOptions,
    approved_stmts: &mut HashSet<String>,
    approved_portals: &mut HashSet<String>,
) {
    let Ok((tokens, _)) = lex_pg_sql_with_limit(sql, opts.max_sql_tokens()) else {
        return;
    };
    let mut start = 0usize;
    for idx in 0..=tokens.len() {
        let at_end = idx == tokens.len() || tokens[idx] == SqlToken::Punct(';');
        if !at_end {
            continue;
        }
        let stmt = &tokens[start..idx];
        start = idx + 1;
        if stmt.is_empty() {
            continue;
        }
        match &stmt[0] {
            SqlToken::Word(w) if w == "deallocate" => {
                let mut p = 1usize;
                if matches!(stmt.get(p), Some(SqlToken::Word(x)) if x == "prepare") {
                    p += 1;
                }
                if matches!(stmt.get(p), Some(SqlToken::Word(x)) if x == "all") {
                    approved_stmts.clear();
                } else if let Some(name) = stmt.get(p).and_then(token_as_pg_exact_ident) {
                    approved_stmts.remove(&name);
                }
            }
            SqlToken::Word(w) if w == "discard" => {
                if matches!(stmt.get(1), Some(SqlToken::Word(x)) if x == "all") {
                    approved_stmts.clear();
                    approved_portals.clear();
                } else if matches!(stmt.get(1), Some(SqlToken::Word(x)) if x == "plans") {
                    approved_stmts.clear();
                }
            }
            _ => {}
        }
    }
}

struct PgPipelineState {
    staged_stmts: HashSet<String>,
    staged_portals: HashSet<String>,
    staged_maint_stmts: HashMap<String, String>,
    staged_maint_portals: HashMap<String, String>,
    frames: Vec<Vec<u8>>,
    pending: Vec<PgPendingReply>,
    executed_maint_sqls: Vec<String>,
    bytes: usize,
    blocked: bool,
    block_sqlstate: &'static str,
    error_sent: bool,
    had_parse: bool,
    exec_count: usize,
    active: bool,
}

impl PgPipelineState {
    fn new() -> Self {
        Self {
            staged_stmts: HashSet::new(),
            staged_portals: HashSet::new(),
            staged_maint_stmts: HashMap::new(),
            staged_maint_portals: HashMap::new(),
            frames: Vec::new(),
            pending: Vec::new(),
            executed_maint_sqls: Vec::new(),
            bytes: 0,
            blocked: false,
            block_sqlstate: "42501",
            error_sent: false,
            had_parse: false,
            exec_count: 0,
            active: false,
        }
    }

    fn begin_if_needed(
        &mut self,
        approved_stmts: &HashSet<String>,
        approved_portals: &HashSet<String>,
        approved_maint_stmts: &HashMap<String, String>,
        approved_maint_portals: &HashMap<String, String>,
    ) {
        if !self.active {
            self.staged_stmts = approved_stmts.clone();
            self.staged_portals = approved_portals.clone();
            self.staged_maint_stmts = approved_maint_stmts.clone();
            self.staged_maint_portals = approved_maint_portals.clone();
            self.active = true;
        }
    }

    fn reset(&mut self) {
        self.frames.clear();
        self.pending.clear();
        self.executed_maint_sqls.clear();
        self.bytes = 0;
        self.blocked = false;
        self.block_sqlstate = "42501";
        self.error_sent = false;
        self.had_parse = false;
        self.exec_count = 0;
        self.active = false;
        self.staged_stmts.clear();
        self.staged_portals.clear();
        self.staged_maint_stmts.clear();
        self.staged_maint_portals.clear();
    }
}

fn handle_postgres_conn(
    raw_client: TcpStream,
    pool: &Arc<GuardPool>,
    upstream_addr: &str,
    peer_ip: IpAddr,
    readonly: bool,
) {
    let _ = raw_client.set_nodelay(true);
    let _ = raw_client.set_write_timeout(Some(Duration::from_secs(5)));
    let is_shadow = pool.mode == GuardMode::Shadow;
    let pg_opts = pool.pg_policy_options();
    let max_frontend_bytes = pg_opts.max_frontend_bytes;
    let max_pipeline_bytes = pg_opts.max_pipeline_bytes();
    let max_pipeline_msgs = pg_opts.max_pipeline_msgs.max(1);
    let max_prepared_stmts = pg_opts.max_prepared_stmts;

    let mut client = GuardStream::Plain(raw_client);
    let _ = client.set_nodelay(true);
    let _ = client.set_write_timeout(Some(Duration::from_secs(5)));

    // 1. Startup Phase (allow at most 1 GSSENCRequest -> 'N' and 1 SSLRequest -> 'N', then strict StartupV3!)
    let mut saw_ssl_req = false;
    let mut saw_gss_req = false;
    let raw_startup = loop {
        let raw = match read_pg_startup_frame(&mut client, PG_IDLE_TIMEOUT) {
            Ok(f) => f,
            Err(_) => return,
        };
        match parse_pg_startup_with_policy(&raw, &pg_opts) {
            Ok(PgStartupPacket::GssEncRequest) => {
                // P1-2: Cleanly decline GSSENC (`b"N"`) in BOTH Enforce and Shadow modes (at most once per conn)!
                if saw_gss_req {
                    return;
                }
                saw_gss_req = true;
                if write_all_eintr(&mut client, b"N").is_err() {
                    return;
                }
            }
            Ok(PgStartupPacket::SslRequest) => {
                if saw_ssl_req {
                    return;
                }
                saw_ssl_req = true;
                if write_all_eintr(&mut client, b"N").is_err() {
                    return;
                }
            }
            Ok(PgStartupPacket::StartupV3 {
                user,
                database,
                has_disallowed_guc,
                has_embedded_threat,
                raw_scan_text,
            }) => {
                // C5 FIX: Block disallowed startup GUCs UNCONDITIONALLY (not only under `--readonly`)!
                let proto_blk = if has_disallowed_guc {
                    Some("pg_startup_guc_disallowed")
                } else if has_embedded_threat {
                    Some("pg_startup_injection_blocked")
                } else {
                    None
                };
                let policy_blk = if !pool.is_pg_user_allowed(&user) {
                    Some("policy_pg_user_denied")
                } else if pool.policy_matches_block_keyword(&raw_scan_text) {
                    Some("policy_block_keyword")
                } else {
                    None
                };
                let intent = if proto_blk.is_some() || policy_blk.is_some() {
                    "unauthorized_startup_violation"
                } else {
                    "database_connect_readonly"
                };
                let ev = SecurityEvent {
                    domain: EventDomain::WireProtocol,
                    client_ip: peer_ip.to_string(),
                    method: "POSTGRES".to_string(),
                    path: format!(
                        "/postgres/startup/{}/{}",
                        sanitize_path_token(&user, 24),
                        sanitize_path_token(&database, 24)
                    ),
                    headers: format!("Postgres-Stage: startup\nPostgres-ReadOnly: {readonly}"),
                    body: format!(
                        "postgres startup {intent} user={} db={}",
                        sanitize_path_token(&user, 24),
                        sanitize_path_token(&database, 24)
                    ),
                    is_unauth_udp: false,
                    verified_binary_wire: true,
                };
                let verdict = pool.inspect_with_override(&ev, policy_blk, proto_blk);
                if verdict.action == VerdictAction::Block {
                    let err = build_pg_error_response("28000", "Nullplane Firewall: startup denied");
                    let _ = write_all_eintr(&mut client, &err);
                    return;
                }
                break raw;
            }
            Err(reason) => {
                if is_shadow {
                    let ev = SecurityEvent {
                        domain: EventDomain::WireProtocol,
                        client_ip: peer_ip.to_string(),
                        method: "POSTGRES".to_string(),
                        path: "/postgres/startup/invalid".to_string(),
                        headers: format!("Postgres-Stage: startup\nPostgres-ReadOnly: {readonly}"),
                        body: format!("postgres startup invalid_packet ({reason})"),
                        is_unauth_udp: false,
                        verified_binary_wire: true,
                    };
                    let _ = pool.inspect_with_override(&ev, None, Some("pg_invalid_startup"));
                    break raw;
                }
                eprintln!("[nullplane postgres] Dropping invalid startup from {peer_ip}: {reason}");
                return;
            }
        }
    };

    // 2. Connect upstream over local loopback / WireGuard / external TLS terminator.
    let mut up = match connect_pg_upstream(upstream_addr) {
        Ok(s) => {
            let _ = s.set_nodelay(true);
            let _ = s.set_write_timeout(Some(Duration::from_secs(5)));
            s
        }
        Err(_) => return,
    };
    if write_all_eintr(&mut up, &raw_startup).is_err() {
        return;
    }

    let mut last_tx_status = b'I';
    let mut auth_state = AuthState::Init;
    let mut ready_seen = false;
    for _ in 0..64 {
        let bf = match read_pg_typed_frame(&mut up, None, MAX_AUTH_MSG_BYTES) {
            Ok(f) => f,
            Err(_) => return,
        };
        let mtype = bf[0];
        let body = &bf[5..];
        match mtype {
            b'R' => {
                if auth_state == AuthState::Authenticated || body.len() < 4 {
                    return;
                }
                let auth_code = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
                // Validate exact length & state transition BEFORE forwarding ANY byte to client!
                match (auth_state, auth_code) {
                    (
                        AuthState::Init | AuthState::AwaitingPassword | AuthState::AwaitingSaslFinal,
                        0,
                    ) if body.len() == 4 => {
                        if write_all_eintr(&mut client, &bf).is_err() {
                            return;
                        }
                        auth_state = AuthState::Authenticated;
                    }
                    (AuthState::Init, 3) if body.len() == 4 => {
                        if write_all_eintr(&mut client, &bf).is_err() {
                            return;
                        }
                        let pf = match read_pg_typed_frame(
                            &mut client,
                            Some(PG_FRAME_DEADLINE),
                            MAX_AUTH_MSG_BYTES,
                        ) {
                            Ok(f) => f,
                            Err(_) => return,
                        };
                        // Cleartext PasswordMessage ('p') MUST be NUL-terminated; ZERO logging!
                        if pf[0] != b'p' || pf.len() < 6 || *pf.last().unwrap_or(&1) != 0 {
                            return;
                        }
                        if write_all_eintr(&mut up, &pf).is_err() {
                            return;
                        }
                        auth_state = AuthState::AwaitingPassword;
                    }
                    (AuthState::Init, 5) if body.len() == 8 => {
                        if write_all_eintr(&mut client, &bf).is_err() {
                            return;
                        }
                        let pf = match read_pg_typed_frame(
                            &mut client,
                            Some(PG_FRAME_DEADLINE),
                            MAX_AUTH_MSG_BYTES,
                        ) {
                            Ok(f) => f,
                            Err(_) => return,
                        };
                        if pf[0] != b'p' || pf.len() < 6 || *pf.last().unwrap_or(&1) != 0 {
                            return;
                        }
                        if write_all_eintr(&mut up, &pf).is_err() {
                            return;
                        }
                        auth_state = AuthState::AwaitingPassword;
                    }
                    (AuthState::Init, 10) if body.len() > 4 => {
                        // P2-3: Strip `SCRAM-SHA-256-PLUS` on local proxied sockets so clients
                        // cleanly negotiate `SCRAM-SHA-256` without TLS channel-binding mismatch.
                        let rewritten = strip_scram_plus_from_auth_sasl(&bf);
                        let frame_to_send = rewritten.as_deref().unwrap_or(&bf);
                        if write_all_eintr(&mut client, frame_to_send).is_err() {
                            return;
                        }
                        let pf = match read_pg_typed_frame(
                            &mut client,
                            Some(PG_FRAME_DEADLINE),
                            MAX_AUTH_MSG_BYTES,
                        ) {
                            Ok(f) => f,
                            Err(_) => return,
                        };
                        if pf[0] != b'p' || pf.len() < 6 {
                            return;
                        }
                        if write_all_eintr(&mut up, &pf).is_err() {
                            return;
                        }
                        auth_state = AuthState::AwaitingSaslContinue;
                    }
                    (AuthState::AwaitingSaslContinue, 11) if body.len() > 4 => {
                        if write_all_eintr(&mut client, &bf).is_err() {
                            return;
                        }
                        let pf = match read_pg_typed_frame(
                            &mut client,
                            Some(PG_FRAME_DEADLINE),
                            MAX_AUTH_MSG_BYTES,
                        ) {
                            Ok(f) => f,
                            Err(_) => return,
                        };
                        if pf[0] != b'p' || pf.len() < 6 {
                            return;
                        }
                        if write_all_eintr(&mut up, &pf).is_err() {
                            return;
                        }
                        auth_state = AuthState::AwaitingSaslFinal;
                    }
                    (AuthState::AwaitingSaslFinal, 12) if body.len() > 4 => {
                        if write_all_eintr(&mut client, &bf).is_err() {
                            return;
                        }
                    }
                    _ => return,
                }
            }
            b'S' => {
                if auth_state != AuthState::Authenticated {
                    return;
                }
                if let Err(reason) = validate_backend_parameter_status(body) {
                    let ev = SecurityEvent {
                        domain: EventDomain::WireProtocol,
                        client_ip: peer_ip.to_string(),
                        method: "POSTGRES".to_string(),
                        path: "/postgres/auth/param_status".to_string(),
                        headers: "Postgres-Direction: Backend".to_string(),
                        body: format!("postgres auth_param_status_violation ({reason})"),
                        is_unauth_udp: false,
            verified_binary_wire: true,
                    };
                    if pool.record_output_guard_block("pg_backend_param_status_unsafe", 9, &ev).action == VerdictAction::Block {
                        return;
                    }
                }
                if write_all_eintr(&mut client, &bf).is_err() {
                    return;
                }
            }
            b'K' => {
                if auth_state != AuthState::Authenticated || body.len() != 8 {
                    return;
                }
                if write_all_eintr(&mut client, &bf).is_err() {
                    return;
                }
            }
            b'N' => {
                let mut sc = String::new();
                let mut tr = false;
                scan_data_value_bytes_with_limit(body, &mut sc, &mut tr, MAX_FRONTEND_MSG_BYTES);
                let kw = pool.policy_matches_block_keyword(&sc);
                if tr || kw {
                    let ev = SecurityEvent {
                        domain: EventDomain::WireProtocol,
                        client_ip: peer_ip.to_string(),
                        method: "POSTGRES".to_string(),
                        path: "/postgres/auth/notice".to_string(),
                        headers: "Postgres-Direction: Backend".to_string(),
                        body: "postgres auth_notice_anomaly unauthorized_payload".to_string(),
                        is_unauth_udp: false,
            verified_binary_wire: true,
                    };
                    let tag = if kw { "policy_block_keyword" } else { "pg_backend_anomaly_blocked" };
                    if pool.record_output_guard_block(tag, 9, &ev).action == VerdictAction::Block {
                        return;
                    }
                }
                if write_all_eintr(&mut client, &bf).is_err() {
                    return;
                }
            }
            b'E' => {
                let mut sc = String::new();
                let mut tr = false;
                scan_data_value_bytes_with_limit(body, &mut sc, &mut tr, MAX_FRONTEND_MSG_BYTES);
                if is_shadow || (!tr && !pool.policy_matches_block_keyword(&sc)) {
                    let _ = write_all_eintr(&mut client, &bf);
                }
                return;
            }
            b'Z' => {
                if auth_state != AuthState::Authenticated
                    || body.len() != 1
                    || !matches!(body[0], b'I' | b'T' | b'E')
                {
                    return;
                }
                last_tx_status = body[0];
                ready_seen = true;
                if write_all_eintr(&mut client, &bf).is_err() {
                    return;
                }
                break;
            }
            _ => return,
        }
    }
    if auth_state != AuthState::Authenticated || !ready_seen {
        return;
    }

    // 3. Ready Phase: Persistent 24/7 session (no forced lifetime or total-frame kills!)
    let mut approved_stmts: HashSet<String> = HashSet::new();
    let mut approved_portals: HashSet<String> = HashSet::new();
    let mut approved_maint_stmts: HashMap<String, String> = HashMap::new();
    let mut approved_maint_portals: HashMap<String, String> = HashMap::new();
    let mut pipe = PgPipelineState::new();
    let mut flushed_to_upstream = false;
    let mut dlp_window = PgDataRowDlpWindow::new();

    loop {
        let raw_frame = match read_pg_typed_frame(
            &mut client,
            Some(PG_IDLE_TIMEOUT),
            max_frontend_bytes,
        ) {
            Ok(f) => f,
            Err(ReadPgErr::Malformed(reason)) => {
                eprintln!("[nullplane postgres] Dropping malformed frame from {peer_ip}: {reason}");
                return;
            }
            Err(_) => return,
        };
        let msg = match parse_pg_frontend_msg_with_policy(&raw_frame, &pg_opts) {
            Ok(m) => m,
            Err(reason) => {
                if is_shadow {
                    let ev = SecurityEvent {
                        domain: EventDomain::WireProtocol,
                        client_ip: peer_ip.to_string(),
                        method: "POSTGRES".to_string(),
                        path: "/postgres/malformed".to_string(),
                        headers: format!("Postgres-ReadOnly: {readonly}"),
                        body: format!("postgres malformed_frontend_msg ({reason})"),
                        is_unauth_udp: false,
                        verified_binary_wire: true,
                    };
                    let _ = pool.inspect_with_override(&ev, None, Some("pg_malformed_frontend_msg"));
                    if write_all_eintr(&mut up, &raw_frame).is_err() {
                        return;
                    }
                    continue;
                }
                eprintln!("[nullplane postgres] Dropping invalid message from {peer_ip}: {reason}");
                return;
            }
        };

        match msg {
            PgFrontendMsg::Query { sql } => {
                if pipe.active {
                    return;
                }
                let action = evaluate_sql_verdict(pool, peer_ip, readonly, &sql, "query", &pg_opts);
                if action == VerdictAction::Block {
                    // P1-1: If earlier `Flush` already sent frames upstream, sync upstream cleanly before replying!
                    if flushed_to_upstream {
                        if write_all_eintr(&mut up, &[b'S', 0, 0, 0, 4]).is_err() {
                            return;
                        }
                        if drain_backend_until_ready(
                            &mut up,
                            pool,
                            peer_ip,
                            &pg_opts,
                            &mut last_tx_status,
                        )
                        .is_err()
                        {
                            return;
                        }
                        flushed_to_upstream = false;
                        dlp_window.clear();
                        if last_tx_status == b'I' {
                            approved_portals.clear();
                            approved_maint_portals.clear();
                        }
                    }
                    let err = build_pg_error_response("42501", "Nullplane Firewall: query blocked");
                    if write_all_eintr(&mut client, &err).is_err()
                        || write_all_eintr(&mut client, &build_pg_ready_for_query(last_tx_status)).is_err()
                    {
                        return;
                    }
                    continue;
                }
                if write_all_eintr(&mut up, &raw_frame).is_err() {
                    return;
                }
                dlp_window.clear();
                let Ok(saw_err) = relay_backend_until_ready(
                    &mut up,
                    &mut client,
                    pool,
                    peer_ip,
                    &pg_opts,
                    &mut last_tx_status,
                    &mut dlp_window,
                ) else {
                    return;
                };
                flushed_to_upstream = false;
                if !saw_err {
                    // R4-P1 + P1-1: Keep proxy statement/portal allowlists synced with DEALLOCATE / DISCARD!
                    sync_deallocate_or_discard_state(
                        &sql,
                        &pg_opts,
                        &mut approved_stmts,
                        &mut approved_portals,
                    );
                    approved_maint_stmts.retain(|k, _| approved_stmts.contains(k));
                    approved_maint_portals.retain(|k, _| approved_portals.contains(k));
                }
                if last_tx_status == b'I' {
                    approved_portals.clear();
                    approved_maint_portals.clear();
                }
            }
            PgFrontendMsg::Parse { stmt_name, sql, .. } => {
                pipe.begin_if_needed(
                    &approved_stmts,
                    &approved_portals,
                    &approved_maint_stmts,
                    &approved_maint_portals,
                );
                if pipe.frames.len() >= max_pipeline_msgs
                    || pipe.bytes.saturating_add(raw_frame.len()) > max_pipeline_bytes
                {
                    if is_shadow {
                        for f in &pipe.frames {
                            if write_all_eintr(&mut up, f).is_err() {
                                return;
                            }
                        }
                        pipe.frames.clear();
                        pipe.bytes = 0;
                    } else {
                        return;
                    }
                }
                if !pipe.staged_stmts.contains(&stmt_name)
                    && pipe.staged_stmts.len() >= max_prepared_stmts
                {
                    // C8 + R4-P2 FIX: Fail closed with audited 53300 on statement-table exhaustion!
                    let ev = SecurityEvent {
                        domain: EventDomain::WireProtocol,
                        client_ip: peer_ip.to_string(),
                        method: "POSTGRES".to_string(),
                        path: "/postgres/parse/limit".to_string(),
                        headers: format!("Postgres-MaxPreparedStmts: {max_prepared_stmts}"),
                        body: format!("postgres prepared_stmt_limit_exceeded cap={max_prepared_stmts}"),
                        is_unauth_udp: false,
                        verified_binary_wire: true,
                    };
                    if pool.inspect_with_override(&ev, None, Some("pg_prepared_stmt_limit_exceeded")).action == VerdictAction::Block {
                        pipe.blocked = true;
                        pipe.block_sqlstate = "53300";
                    }
                } else {
                    pipe.had_parse = true;
                    let action = evaluate_sql_verdict(pool, peer_ip, readonly, &sql, "parse", &pg_opts);
                    if action != VerdictAction::Block {
                        pipe.staged_stmts.insert(stmt_name.clone());
                        if let Some(msql) = detect_pg_deallocate_or_discard_sql(&sql, &pg_opts) {
                            pipe.staged_maint_stmts.insert(stmt_name, msql);
                        } else {
                            pipe.staged_maint_stmts.remove(&stmt_name);
                        }
                    } else {
                        pipe.staged_stmts.remove(&stmt_name);
                        pipe.staged_maint_stmts.remove(&stmt_name);
                        pipe.blocked = true;
                    }
                }
                pipe.bytes += raw_frame.len();
                pipe.frames.push(raw_frame);
                pipe.pending.push(PgPendingReply::Parse);
            }
            PgFrontendMsg::Bind {
                portal_name,
                stmt_name,
                param_count,
                has_param_threat,
                param_scan_text,
            } => {
                pipe.begin_if_needed(
                    &approved_stmts,
                    &approved_portals,
                    &approved_maint_stmts,
                    &approved_maint_portals,
                );
                if pipe.frames.len() >= max_pipeline_msgs
                    || pipe.bytes.saturating_add(raw_frame.len()) > max_pipeline_bytes
                {
                    if is_shadow {
                        for f in &pipe.frames {
                            if write_all_eintr(&mut up, f).is_err() {
                                return;
                            }
                        }
                        pipe.frames.clear();
                        pipe.bytes = 0;
                    } else {
                        return;
                    }
                }
                // C8 FIX: Fail-closed allowlist — `stmt_name` MUST be in staged `approved_stmts`!
                let stmt_approved = pipe.staged_stmts.contains(&stmt_name);
                let kw = pool.policy_matches_block_keyword(&param_scan_text);
                let portal_limit_hit = !pipe.staged_portals.contains(&portal_name)
                    && pipe.staged_portals.len() >= max_prepared_stmts;
                if !stmt_approved || has_param_threat || kw || portal_limit_hit {
                    let proto_blk = if !stmt_approved {
                        Some("pg_bind_unapproved_statement")
                    } else if has_param_threat {
                        Some("pg_bind_param_injection_blocked")
                    } else if kw {
                        None
                    } else {
                        Some("pg_portal_limit_exceeded")
                    };
                    let pol_blk = if kw { Some("policy_block_keyword") } else { None };
                    let ev = SecurityEvent {
                        domain: EventDomain::WireProtocol,
                        client_ip: peer_ip.to_string(),
                        method: "POSTGRES".to_string(),
                        path: format!("/postgres/bind/{}", sanitize_path_token(&stmt_name, 24)),
                        headers: format!("Postgres-Op: bind\nPostgres-Params: {param_count}"),
                        body: format!("postgres bind unauthorized_param_or_stmt params={param_count}"),
                        is_unauth_udp: false,
                        verified_binary_wire: true,
                    };
                    let verdict = pool.inspect_with_override(&ev, pol_blk, proto_blk);
                    if verdict.action == VerdictAction::Block {
                        pipe.staged_portals.remove(&portal_name);
                        pipe.staged_maint_portals.remove(&portal_name);
                        pipe.blocked = true;
                        if portal_limit_hit && stmt_approved && !has_param_threat && !kw {
                            pipe.block_sqlstate = "53300";
                        }
                    } else {
                        pipe.staged_portals.insert(portal_name.clone());
                        if let Some(msql) = pipe.staged_maint_stmts.get(&stmt_name).cloned() {
                            pipe.staged_maint_portals.insert(portal_name, msql);
                        } else {
                            pipe.staged_maint_portals.remove(&portal_name);
                        }
                        pipe.exec_count += 1;
                    }
                } else {
                    pipe.staged_portals.insert(portal_name.clone());
                    if let Some(msql) = pipe.staged_maint_stmts.get(&stmt_name).cloned() {
                        pipe.staged_maint_portals.insert(portal_name, msql);
                    } else {
                        pipe.staged_maint_portals.remove(&portal_name);
                    }
                    pipe.exec_count += 1;
                }
                pipe.bytes += raw_frame.len();
                pipe.frames.push(raw_frame);
                pipe.pending.push(PgPendingReply::Bind);
            }
            PgFrontendMsg::Describe { kind, name } => {
                pipe.begin_if_needed(
                    &approved_stmts,
                    &approved_portals,
                    &approved_maint_stmts,
                    &approved_maint_portals,
                );
                if pipe.frames.len() >= max_pipeline_msgs
                    || pipe.bytes.saturating_add(raw_frame.len()) > max_pipeline_bytes
                {
                    if is_shadow {
                        for f in &pipe.frames {
                            if write_all_eintr(&mut up, f).is_err() {
                                return;
                            }
                        }
                        pipe.frames.clear();
                        pipe.bytes = 0;
                    } else {
                        return;
                    }
                }
                let ok = if kind == b'S' {
                    pipe.staged_stmts.contains(&name)
                } else {
                    pipe.staged_portals.contains(&name)
                };
                if !ok && !is_shadow {
                    pipe.blocked = true;
                }
                pipe.bytes += raw_frame.len();
                pipe.frames.push(raw_frame);
                pipe.pending.push(if kind == b'S' {
                    PgPendingReply::DescribeStmt
                } else {
                    PgPendingReply::DescribePortal
                });
            }
            PgFrontendMsg::Execute { portal_name, .. } => {
                pipe.begin_if_needed(
                    &approved_stmts,
                    &approved_portals,
                    &approved_maint_stmts,
                    &approved_maint_portals,
                );
                if pipe.frames.len() >= max_pipeline_msgs
                    || pipe.bytes.saturating_add(raw_frame.len()) > max_pipeline_bytes
                {
                    if is_shadow {
                        for f in &pipe.frames {
                            if write_all_eintr(&mut up, f).is_err() {
                                return;
                            }
                        }
                        pipe.frames.clear();
                        pipe.bytes = 0;
                    } else {
                        return;
                    }
                }
                if !pipe.staged_portals.contains(&portal_name) && !is_shadow {
                    pipe.blocked = true;
                } else {
                    pipe.exec_count += 1;
                    if let Some(msql) = pipe.staged_maint_portals.get(&portal_name) {
                        pipe.executed_maint_sqls.push(msql.clone());
                    }
                }
                pipe.bytes += raw_frame.len();
                pipe.frames.push(raw_frame);
                pipe.pending.push(PgPendingReply::Execute);
            }
            PgFrontendMsg::Close { kind, name } => {
                pipe.begin_if_needed(
                    &approved_stmts,
                    &approved_portals,
                    &approved_maint_stmts,
                    &approved_maint_portals,
                );
                if pipe.frames.len() >= max_pipeline_msgs
                    || pipe.bytes.saturating_add(raw_frame.len()) > max_pipeline_bytes
                {
                    if is_shadow {
                        for f in &pipe.frames {
                            if write_all_eintr(&mut up, f).is_err() {
                                return;
                            }
                        }
                        pipe.frames.clear();
                        pipe.bytes = 0;
                    } else {
                        return;
                    }
                }
                if kind == b'S' {
                    pipe.staged_stmts.remove(&name);
                    pipe.staged_maint_stmts.remove(&name);
                } else {
                    pipe.staged_portals.remove(&name);
                    pipe.staged_maint_portals.remove(&name);
                }
                pipe.bytes += raw_frame.len();
                pipe.frames.push(raw_frame);
                pipe.pending.push(PgPendingReply::Close);
            }
            PgFrontendMsg::Flush => {
                // R4-P0 + P1-1 FIX: Handle Extended-Query `Flush ('H')`, track `flushed_to_upstream`,
                // only commit on zero backend `'E'`, and reset `pipe.active = false` so legal `'Q'` works!
                if !pipe.blocked && !pipe.had_parse && pipe.exec_count > 0 {
                    let ev = SecurityEvent {
                        domain: EventDomain::WireProtocol,
                        client_ip: peer_ip.to_string(),
                        method: "POSTGRES".to_string(),
                        path: "/postgres/execute/prepared".to_string(),
                        headers: format!("Postgres-Op: execute\nPostgres-ReadOnly: {readonly}"),
                        body: format!(
                            "postgres execute prepared database_telemetry_readonly ops={}",
                            pipe.exec_count
                        ),
                        is_unauth_udp: false,
                        verified_binary_wire: true,
                    };
                    if pool.inspect_with_override(&ev, None, None).action == VerdictAction::Block {
                        pipe.blocked = true;
                    } else {
                        pipe.exec_count = 0;
                    }
                }
                if pipe.blocked && !is_shadow {
                    pipe.frames.clear();
                    pipe.pending.clear();
                    pipe.executed_maint_sqls.clear();
                    pipe.bytes = 0;
                    if !pipe.error_sent {
                        let err = build_pg_error_response(
                            pipe.block_sqlstate,
                            "Nullplane Firewall: extended query blocked",
                        );
                        if write_all_eintr(&mut client, &err).is_err() {
                            return;
                        }
                        pipe.error_sent = true;
                    }
                    continue;
                }
                for f in &pipe.frames {
                    if write_all_eintr(&mut up, f).is_err() {
                        return;
                    }
                }
                pipe.frames.clear();
                pipe.bytes = 0;
                if write_all_eintr(&mut up, &raw_frame).is_err() {
                    return;
                }
                flushed_to_upstream = true;
                let Ok(saw_err) = relay_backend_for_flush(
                    &mut up,
                    &mut client,
                    pool,
                    peer_ip,
                    &pg_opts,
                    &mut pipe.pending,
                    &mut dlp_window,
                ) else {
                    return;
                };
                if pipe.active && !saw_err {
                    approved_stmts = std::mem::take(&mut pipe.staged_stmts);
                    approved_portals = std::mem::take(&mut pipe.staged_portals);
                    approved_maint_stmts = std::mem::take(&mut pipe.staged_maint_stmts);
                    approved_maint_portals = std::mem::take(&mut pipe.staged_maint_portals);
                    for msql in &pipe.executed_maint_sqls {
                        sync_deallocate_or_discard_state(
                            msql,
                            &pg_opts,
                            &mut approved_stmts,
                            &mut approved_portals,
                        );
                    }
                    approved_maint_stmts.retain(|k, _| approved_stmts.contains(k));
                    approved_maint_portals.retain(|k, _| approved_portals.contains(k));
                }
                // P1-1: Reset `pipe.active = false` after draining `pipe.frames` cleanly, while
                // retaining `flushed_to_upstream = true` until `Sync` or `'Q'`!
                pipe.reset();
                continue;
            }
            PgFrontendMsg::Sync => {
                // H5 FIX: Repeated `Bind + Execute + Sync` pipelines (without a `Parse` in the same
                // pipeline) MUST still undergo Ring-0 Enclave & TPM 2.0 audit attestation!
                if !pipe.blocked && !pipe.had_parse && pipe.exec_count > 0 {
                    let ev = SecurityEvent {
                        domain: EventDomain::WireProtocol,
                        client_ip: peer_ip.to_string(),
                        method: "POSTGRES".to_string(),
                        path: "/postgres/execute/prepared".to_string(),
                        headers: format!("Postgres-Op: execute\nPostgres-ReadOnly: {readonly}"),
                        body: format!(
                            "postgres execute prepared database_telemetry_readonly ops={}",
                            pipe.exec_count
                        ),
                        is_unauth_udp: false,
                        verified_binary_wire: true,
                    };
                    if pool.inspect_with_override(&ev, None, None).action == VerdictAction::Block {
                        pipe.blocked = true;
                    }
                }
                if pipe.blocked && !is_shadow {
                    let sqlstate = pipe.block_sqlstate;
                    let already_sent = pipe.error_sent;
                    pipe.reset();
                    // P1-1: If a prior `Flush` already sent frames upstream, send a real `Sync`
                    // upstream and drain until `ReadyForQuery` instead of swallowing `Sync`!
                    if flushed_to_upstream {
                        if write_all_eintr(&mut up, &raw_frame).is_err() {
                            return;
                        }
                        if drain_backend_until_ready(
                            &mut up,
                            pool,
                            peer_ip,
                            &pg_opts,
                            &mut last_tx_status,
                        )
                        .is_err()
                        {
                            return;
                        }
                        flushed_to_upstream = false;
                        dlp_window.clear();
                        if last_tx_status == b'I' {
                            approved_portals.clear();
                            approved_maint_portals.clear();
                        }
                    }
                    if !already_sent {
                        let err = build_pg_error_response(
                            sqlstate,
                            "Nullplane Firewall: extended query blocked",
                        );
                        if write_all_eintr(&mut client, &err).is_err() {
                            return;
                        }
                    }
                    if write_all_eintr(&mut client, &build_pg_ready_for_query(last_tx_status)).is_err()
                    {
                        return;
                    }
                    continue;
                }
                for f in &pipe.frames {
                    if write_all_eintr(&mut up, f).is_err() {
                        return;
                    }
                }
                if write_all_eintr(&mut up, &raw_frame).is_err() {
                    return;
                }
                let Ok(saw_err) = relay_backend_until_ready(
                    &mut up,
                    &mut client,
                    pool,
                    peer_ip,
                    &pg_opts,
                    &mut last_tx_status,
                    &mut dlp_window,
                ) else {
                    return;
                };
                flushed_to_upstream = false;
                // Commit staged statement/portal allowlists ONLY after clean Sync without backend `'E'`!
                if pipe.active && !saw_err {
                    approved_stmts = std::mem::take(&mut pipe.staged_stmts);
                    approved_portals = std::mem::take(&mut pipe.staged_portals);
                    approved_maint_stmts = std::mem::take(&mut pipe.staged_maint_stmts);
                    approved_maint_portals = std::mem::take(&mut pipe.staged_maint_portals);
                    for msql in &pipe.executed_maint_sqls {
                        sync_deallocate_or_discard_state(
                            msql,
                            &pg_opts,
                            &mut approved_stmts,
                            &mut approved_portals,
                        );
                    }
                    approved_maint_stmts.retain(|k, _| approved_stmts.contains(k));
                    approved_maint_portals.retain(|k, _| approved_portals.contains(k));
                }
                // P1-1: PostgreSQL destroys all portals when transaction ends (`ReadyForQuery('I')`)!
                if last_tx_status == b'I' {
                    approved_portals.clear();
                    approved_maint_portals.clear();
                }
                pipe.reset();
            }
            PgFrontendMsg::Terminate => {
                let _ = write_all_eintr(&mut up, &raw_frame);
                return;
            }
            PgFrontendMsg::Disallowed { msg_type } => {
                let ev = SecurityEvent {
                    domain: EventDomain::WireProtocol,
                    client_ip: peer_ip.to_string(),
                    method: "POSTGRES".to_string(),
                    path: format!("/postgres/disallowed/0x{msg_type:02x}"),
                    headers: format!("Postgres-ReadOnly: {readonly}"),
                    body: format!("postgres disallowed_wire_message_0x{msg_type:02x} unauthorized_protocol"),
                    is_unauth_udp: false,
            verified_binary_wire: true,
                };
                let verdict = pool.inspect_with_override(&ev, None, Some("pg_disallowed_wire_message_blocked"));
                if verdict.action == VerdictAction::Block {
                    let err = build_pg_error_response("42501", "Nullplane Firewall: protocol message disallowed");
                    let _ = write_all_eintr(&mut client, &err);
                    return;
                }
                if write_all_eintr(&mut up, &raw_frame).is_err() {
                    return;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_startup(pairs: &[(&str, &str)]) -> Vec<u8> {
        let mut body = Vec::new();
        for (k, v) in pairs {
            body.extend_from_slice(k.as_bytes());
            body.push(0);
            body.extend_from_slice(v.as_bytes());
            body.push(0);
        }
        body.push(0);
        let len = (8 + body.len()) as u32;
        let mut out = Vec::new();
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&PG_PROTO_V3.to_be_bytes());
        out.extend_from_slice(&body);
        out
    }

    fn mk_query(sql: &str) -> Vec<u8> {
        let mut body = sql.as_bytes().to_vec();
        body.push(0);
        let len = (4 + body.len()) as u32;
        let mut out = vec![b'Q'];
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&body);
        out
    }

    #[test]
    fn test_pg_startup_query_rce_writable_cte_nested_comments_and_extended_bind() {
        // 1. Valid Startup v3, SSLRequest, & C5/M1 hardening!
        assert_eq!(
            parse_pg_startup(&[0, 0, 0, 8, 0x04, 0xD2, 0x16, 0x2F]).unwrap(),
            PgStartupPacket::SslRequest
        );
        let st = mk_startup(&[
            ("user", "ehr_reader"),
            ("database", "hospital_db"),
            ("client_encoding", "UTF8"),
            ("standard_conforming_strings", "on"),
        ]);
        match parse_pg_startup(&st).unwrap() {
            PgStartupPacket::StartupV3 { user, database, has_disallowed_guc, has_embedded_threat, .. } => {
                assert_eq!(user, "ehr_reader");
                assert_eq!(database, "hospital_db");
                assert!(!has_disallowed_guc);
                assert!(!has_embedded_threat);
            }
            _ => panic!("expected StartupV3"),
        }
        // C5: standard_conforming_strings=off, SQL_ASCII, options, search_path MUST ALL set has_disallowed_guc!
        for (k, v) in [
            ("standard_conforming_strings", "off"),
            ("client_encoding", "SQL_ASCII"),
            ("options", "-c role=postgres"),
            ("search_path", "evil_schema"),
            ("default_transaction_read_only", "off"),
        ] {
            let bad = mk_startup(&[("user", "ehr_reader"), (k, v)]);
            assert!(
                matches!(parse_pg_startup(&bad).unwrap(), PgStartupPacket::StartupV3 { has_disallowed_guc: true, .. }),
                "startup GUC {k}={v} MUST be flagged disallowed!"
            );
        }
        // M1: Missing final list-terminating NUL (`user\0alice\0` without `\0\0`) MUST fail closed!
        let mut no_term = Vec::new();
        let b_no_term = b"user\0alice\0";
        no_term.extend_from_slice(&((8 + b_no_term.len()) as u32).to_be_bytes());
        no_term.extend_from_slice(&PG_PROTO_V3.to_be_bytes());
        no_term.extend_from_slice(b_no_term);
        assert!(parse_pg_startup(&no_term).is_err());

        // Backend ParameterStatus enforcement (`C5`/`H1`)
        assert!(validate_backend_parameter_status(b"standard_conforming_strings\0on\0").is_ok());
        assert!(validate_backend_parameter_status(b"standard_conforming_strings\0off\0").is_err());
        assert!(validate_backend_parameter_status(b"client_encoding\0SQL_ASCII\0").is_err());

        // 2. Benign SELECT with schema + JOIN + nested comments + scalar EXTRACT/TRIM (`M2`)!
        let ok = analyze_pg_sql("/* outer /* nested */ */ SELECT EXTRACT(YEAR FROM created_at), TRIM(BOTH ' ' FROM status) FROM public.grid_sensors p JOIN substations s ON p.sid = s.id WHERE p.status = 'online'").unwrap();
        assert!(ok.is_readonly_safe);
        assert!(!ok.has_rce_or_file_abuse);
        assert!(!ok.has_multi_statement);
        assert_eq!(ok.tables, vec!["public.grid_sensors".to_string(), "substations".to_string()]);

        // 3. C1: Multi-byte UTF-8 inside `E'\é'` MUST NOT panic!
        let utf8_e = analyze_pg_sql("SELECT E'\\é'").unwrap();
        assert!(utf8_e.is_readonly_safe);

        // 4. C2: Bare CR (`\r`) terminating `--` comment MUST NOT swallow smuggled DELETE/RCE!
        let cr_smug = analyze_pg_sql("SELECT 1 -- ok\r; DELETE FROM patients").unwrap();
        assert!(cr_smug.has_multi_statement && !cr_smug.is_readonly_safe);

        // 5. C3 & C4: Non-ASCII dollar tag `$é$`, bare `$`, `U&"..."`, `UESCAPE` MUST fail closed!
        assert!(analyze_pg_sql("SELECT $é$'$é$; DELETE FROM patients; --'").is_err());
        assert!(analyze_pg_sql("SELECT U&\"pg_\\0072ead_file\"('/etc/hostname')").is_err());
        assert!(analyze_pg_sql("SELECT * FROM über_tbl").is_err());
        assert!(analyze_pg_sql("SELECT * FROM \"public.grid_sensors\"").is_err());

        // 6. C6: ALL 7 `pg_allow_tables` evasion vectors MUST extract `pg_shadow`!
        for q in [
            "WITH x AS (SELECT 1) SELECT * FROM pg_shadow AS s",
            "WITH pg_shadow AS (SELECT * FROM pg_shadow) SELECT * FROM pg_shadow",
            "WITH x AS (TABLE pg_shadow) SELECT * FROM x",
            "SELECT * FROM (SELECT 1) sub, pg_shadow",
            "SELECT * FROM clinical_telemetry \"t\", pg_shadow",
            "SELECT * FROM clinical_telemetry AS t(id), pg_shadow",
            "SELECT * FROM generate_series(1,1) g, pg_shadow",
            "SELECT * FROM clinical_telemetry JOIN clinical_telemetry b ON true, pg_shadow",
            "SELECT * FROM clinical_telemetry TABLESAMPLE SYSTEM(100), pg_shadow",
            "SELECT * FROM ONLY (pg_shadow)",
            "SELECT * FROM (pg_shadow)",
        ] {
            let a = analyze_pg_sql(q).unwrap();
            assert!(a.tables.iter().any(|t| t == "pg_shadow"), "C6 bypass FAILED to extract pg_shadow from: {q} -> {:?}", a.tables);
        }
        // Quoted keyword table `"order"` MUST be extracted!
        let qk = analyze_pg_sql("SELECT * FROM \"order\"").unwrap();
        assert_eq!(qk.tables, vec!["order".to_string()]);

        // 7. C7 + H3 + H4: RCE/XML/file/LO/British-ANALYSE/LANGUAGE-'c'/COPY-file/DO/SHOW-ALL!
        for q in [
            "COPY (SELECT '') TO PROGRAM 'id > /tmp/pwn'",
            "COPY tbl TO '/var/www/shell.php'",
            "SELECT query_to_xml_and_xmlschema('DELETE FROM patients', true, false, '')",
            "SELECT lo_get(12345)",
            "SELECT pg_file_write('/tmp/x', 'y', false)",
            "SELECT pg_notify('ch', 'payload')",
            "SELECT nextval('seq_id')",
            "SELECT current_setting('data_directory')",
            "CREATE FUNCTION pwn() RETURNS void LANGUAGE 'c' AS '/tmp/pwn.so'",
            "DO $$ BEGIN PERFORM 1; END $$",
        ] {
            let a = analyze_pg_sql(q).unwrap();
            assert!(a.has_rce_or_file_abuse && !a.is_readonly_safe, "RCE/exfil MUST be blocked: {q}");
        }
        assert!(!analyze_pg_sql("EXPLAIN ANALYSE SELECT 1").unwrap().is_readonly_safe);
        assert!(!analyze_pg_sql("VALUES (1) UNION SELECT 1 INTO hacked").unwrap().is_readonly_safe);
        assert!(analyze_pg_sql("SHOW config_file").unwrap().is_show_sensitive);
        assert!(!analyze_pg_sql("SHOW server_version").unwrap().is_show_sensitive);

        // 8. Wire Query & Extended Bind parameter injection + M5 format count check!
        let qf = mk_query("SELECT id FROM grid_sensors");
        assert_eq!(parse_pg_frontend_msg(&qf).unwrap(), PgFrontendMsg::Query { sql: "SELECT id FROM grid_sensors".into() });
        let mut bbody = Vec::new();
        bbody.extend_from_slice(b"\0s1\0");
        bbody.extend_from_slice(&0u16.to_be_bytes());
        bbody.extend_from_slice(&1u16.to_be_bytes());
        let evil = b"leaked AKIAIOSFODNN7EXAMPLE secret";
        bbody.extend_from_slice(&(evil.len() as i32).to_be_bytes());
        bbody.extend_from_slice(evil);
        bbody.extend_from_slice(&0u16.to_be_bytes());
        let mut bf = vec![b'B'];
        bf.extend_from_slice(&((4 + bbody.len()) as u32).to_be_bytes());
        bf.extend_from_slice(&bbody);
        assert!(matches!(parse_pg_frontend_msg(&bf).unwrap(), PgFrontendMsg::Bind { has_param_threat: true, .. }));
        // Parameterized Bind values containing benign prose/SQL-like text MUST NOT false-positive!
        let mut ok_bbody = Vec::new();
        ok_bbody.extend_from_slice(b"\0s1\0");
        ok_bbody.extend_from_slice(&0u16.to_be_bytes());
        ok_bbody.extend_from_slice(&1u16.to_be_bytes());
        let benign = b"O'Reilly guide: select from menu or 1=1";
        ok_bbody.extend_from_slice(&(benign.len() as i32).to_be_bytes());
        ok_bbody.extend_from_slice(benign);
        ok_bbody.extend_from_slice(&0u16.to_be_bytes());
        let mut ok_bf = vec![b'B'];
        ok_bf.extend_from_slice(&((4 + ok_bbody.len()) as u32).to_be_bytes());
        ok_bf.extend_from_slice(&ok_bbody);
        assert!(matches!(parse_pg_frontend_msg(&ok_bf).unwrap(), PgFrontendMsg::Bind { has_param_threat: false, .. }));
    }

    #[test]
    fn test_postgres_r2_24_7_persistent_session_over_2048_frames() {
        use std::net::TcpStream;

        assert!(PG_IDLE_TIMEOUT >= Duration::from_secs(60));
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let qf = mk_query("SELECT 1");
        let qf_c = qf.clone();
        let tx = thread::spawn(move || {
            let mut cli = TcpStream::connect(addr).unwrap();
            for _ in 0..2200 {
                cli.write_all(&qf_c).unwrap();
            }
        });
        let (s, _) = l.accept().unwrap();
        let mut gs = GuardStream::Plain(s);
        let mut count = 0usize;
        while let Ok(f) = read_pg_typed_frame(&mut gs, Some(PG_IDLE_TIMEOUT), MAX_FRONTEND_MSG_BYTES) {
            assert_eq!(f, qf);
            count += 1;
        }
        tx.join().unwrap();
        assert_eq!(count, 2200, "24/7 PostgreSQL pooled session must not drop after 2048 frames");
    }

    #[test]
    fn test_v631_pg_rls_set_config_current_setting_advisory_locks_sequences_and_limits() {
        // 1. Default fail-closed `analyze_pg_sql` STILL blocks set_config, current_setting,
        //    pg_advisory_xact_lock, and nextval (100% backward compatible)!
        for q in [
            "SELECT set_config('app.tenant_id', $1, true)",
            "SELECT current_setting('app.tenant_id', true)",
            "SELECT pg_advisory_xact_lock(42)",
            "SELECT nextval('orders_id_seq')",
        ] {
            let a = analyze_pg_sql(q).unwrap();
            assert!(
                a.has_rce_or_file_abuse && !a.is_readonly_safe,
                "default fail-closed policy MUST block: {q}"
            );
        }

        // 2. With `pg_allow_config_prefixes = ["app."]`, transaction-local set_config & current_setting work!
        let rls_opts = PgPolicyOptions {
            allow_config_prefixes: vec!["app.".to_string()],
            allow_xact_advisory_locks: true,
            allow_sequences: true,
            max_prepared_stmts: 256,
            max_frontend_bytes: 262_144,
            max_backend_bytes: 16 * 1024 * 1024,
            ..PgPolicyOptions::default()
        };
        assert_eq!(rls_opts.max_sql_tokens(), 16_384);
        assert_eq!(rls_opts.max_pipeline_bytes(), 524_288);
        assert_eq!(rls_opts.max_backend_msgs_per_query(), 16_384);
        assert_eq!(PgPolicyOptions::default().max_sql_tokens(), 4_096);
        assert_eq!(PgPolicyOptions::default().max_backend_msgs_per_query(), 4_096);

        for ok_rls in [
            "SELECT set_config('app.tenant_id', $1, true)",
            "SELECT set_config('app.tenant_id', 'acme-42', TRUE)",
            "SELECT pg_catalog.set_config('app.user_id', $1, 'true')",
            "SELECT \"set_config\"('app.role_ctx', coalesce($1, ''), 't')",
            "SELECT set_config('APP.TENANT_ID', NULL, 'T')",
            "SELECT current_setting('app.tenant_id')",
            "SELECT current_setting('app.tenant_id', true)",
            "SELECT current_setting('app.tenant_id', false)",
            "SELECT pg_catalog.current_setting('app.tenant_id', 'f')",
            "SELECT current_setting('app.tenant_id', 't')",
        ] {
            let a = analyze_pg_sql_with_policy(ok_rls, &rls_opts).unwrap();
            assert!(
                !a.has_rce_or_file_abuse && a.is_readonly_safe,
                "allowed RLS GUC call MUST stay safe & readonly-safe: {ok_rls} -> {a:?}"
            );
        }

        // 3. Adversarial set_config & current_setting bypasses MUST ALL fail closed!
        for bad_rls in [
            "SELECT set_config('app.tenant_id', $1, false)",
            "SELECT set_config('app.tenant_id', $1, 'false')",
            "SELECT set_config('app.tenant_id', $1, 'f')",
            "SELECT set_config('app.tenant_id', $1, $3)",
            "SELECT set_config('app.tenant_id', $1)",
            "SELECT set_config('app.tenant_id', $1, !true)",
            "SELECT set_config('app.tenant_id', $1, 1=1)",
            "SELECT set_config('app.tenant_id', $1, true::bool)",
            "SELECT set_config('app.tenant_id', $1, true /*cmt*/)",
            "SELECT set_config('app.x' || 'y', $1, true)",
            "SELECT set_config('app.x' + 1, $1, true)",
            "SELECT set_config(1 + 'app.x', $1, true)",
            "SELECT set_config('app.x'::text, $1, true)",
            "SELECT set_config('app..evil', $1, true)",
            "SELECT set_config('app.', $1, true)",
            "SELECT set_config('search_path', 'evil', true)",
            "SELECT set_config('role', 'postgres', true)",
            "SELECT evil_schema.set_config('app.tenant_id', $1, true)",
            "SELECT set_config('app.tenant_id', pg_read_file('/etc/passwd'), true)",
            "SELECT set_config('app.tenant_id', (SELECT passwd FROM pg_shadow), true)",
            "SELECT set_config('app.tenant_id', set_config('search_path', 'evil', true), true)",
            "SELECT set_config('app.tenant_id', '', true), pg_read_file('/etc/hostname')",
            "SELECT current_setting('data_directory')",
            "SELECT current_setting('config_file', true)",
            "SELECT current_setting('is_superuser')",
            "SELECT current_setting('app.tenant_id', $2)",
            "SELECT current_setting('app.x' || 'y', true)",
            "SELECT current_setting('app.x' + 1)",
            "SELECT evil_schema.current_setting('app.tenant_id')",
            "SELECT current_setting('app.')",
        ] {
            let a = analyze_pg_sql_with_policy(bad_rls, &rls_opts).unwrap();
            assert!(
                a.has_rce_or_file_abuse,
                "adversarial GUC bypass MUST be flagged has_rce_or_file_abuse: {bad_rls} -> {a:?}"
            );
        }

        // 4. Transaction-scoped advisory locks allowed in RW ONLY (is_readonly_safe == false),
        //    while ALL session-level advisory locks remain 100% blocked!
        for xact_lock in [
            "SELECT pg_advisory_xact_lock(12345)",
            "SELECT pg_advisory_xact_lock_shared(12345)",
            "SELECT pg_try_advisory_xact_lock(1, 2)",
            "SELECT pg_catalog.pg_try_advisory_xact_lock_shared(1, 2)",
        ] {
            let a = analyze_pg_sql_with_policy(xact_lock, &rls_opts).unwrap();
            assert!(
                !a.has_rce_or_file_abuse && !a.is_readonly_safe,
                "xact advisory lock MUST be RW-allowed and RO-blocked: {xact_lock} -> {a:?}"
            );
        }
        for sess_lock in [
            "SELECT pg_advisory_lock(12345)",
            "SELECT pg_advisory_lock_shared(12345)",
            "SELECT pg_try_advisory_lock(12345)",
            "SELECT pg_advisory_unlock(12345)",
            "SELECT pg_advisory_unlock_all()",
            "SELECT evil_schema.pg_advisory_xact_lock(12345)",
        ] {
            let a = analyze_pg_sql_with_policy(sess_lock, &rls_opts).unwrap();
            assert!(
                a.has_rce_or_file_abuse,
                "session/non-catalog advisory lock MUST stay 100% blocked: {sess_lock}"
            );
        }

        // 5. `nextval` allowed in RW ONLY when `allow_sequences=true`; `setval` ALWAYS blocked!
        let nv = analyze_pg_sql_with_policy("SELECT nextval('orders_id_seq')", &rls_opts).unwrap();
        assert!(!nv.has_rce_or_file_abuse && !nv.is_readonly_safe);
        let sv = analyze_pg_sql_with_policy("SELECT setval('orders_id_seq', 999)", &rls_opts).unwrap();
        assert!(sv.has_rce_or_file_abuse && !sv.is_readonly_safe);
        let evil_nv = analyze_pg_sql_with_policy("SELECT evil_schema.nextval('s')", &rls_opts).unwrap();
        assert!(evil_nv.has_rce_or_file_abuse);

        // 6. Configurable token budget & large frontend frame parsing (> 64 KiB)!
        let big_cols = (0..5000).map(|i| format!("col_metric_{i:04}")).collect::<Vec<_>>().join(",");
        let big_sql = format!("SELECT {big_cols} FROM orders");
        assert!(big_sql.len() > MAX_FRONTEND_MSG_BYTES);
        assert!(analyze_pg_sql(&big_sql).is_err(), "default 4096 token cap must reject >5000 tokens");
        let big_ok = analyze_pg_sql_with_policy(&big_sql, &rls_opts).unwrap();
        assert!(big_ok.is_readonly_safe && big_ok.tables == vec!["orders".to_string()]);
        let big_frame = mk_query(&big_sql);
        assert!(parse_pg_frontend_msg(&big_frame).is_err());
        assert!(parse_pg_frontend_msg_with_limit(&big_frame, rls_opts.max_frontend_bytes).is_ok());
    }

    #[test]
    fn test_v631_live_postgres_rules_only_max_per_ip_rls_large_sql_and_prepared_stmts() {
        use std::net::TcpStream;

        fn mk_parse(stmt_name: &str, sql: &str) -> Vec<u8> {
            let mut body = Vec::new();
            body.extend_from_slice(stmt_name.as_bytes());
            body.push(0);
            body.extend_from_slice(sql.as_bytes());
            body.push(0);
            body.extend_from_slice(&0u16.to_be_bytes());
            let len = (4 + body.len()) as u32;
            let mut out = vec![b'P'];
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(&body);
            out
        }

        fn mk_sync() -> Vec<u8> {
            vec![b'S', 0, 0, 0, 4]
        }

        fn mk_backend_auth_ok_and_ready() -> Vec<u8> {
            let mut out = Vec::new();
            // AuthenticationOk ('R', len=8, code=0)
            out.extend_from_slice(&[b'R', 0, 0, 0, 8, 0, 0, 0, 0]);
            // ParameterStatus standard_conforming_strings=on
            let pbody = b"standard_conforming_strings\0on\0";
            out.push(b'S');
            out.extend_from_slice(&((4 + pbody.len()) as u32).to_be_bytes());
            out.extend_from_slice(pbody);
            // ReadyForQuery ('Z', len=5, 'I')
            out.extend_from_slice(&build_pg_ready_for_query(b'I'));
            out
        }

        fn mk_command_complete_and_ready(tag: &str) -> Vec<u8> {
            let mut out = Vec::new();
            out.push(b'C');
            out.extend_from_slice(&((4 + tag.len() + 1) as u32).to_be_bytes());
            out.extend_from_slice(tag.as_bytes());
            out.push(0);
            out.extend_from_slice(&build_pg_ready_for_query(b'I'));
            out
        }

        fn read_pg_resp_until_ready(stream: &mut TcpStream) -> Vec<(u8, Vec<u8>)> {
            let mut msgs = Vec::new();
            loop {
                let mut hdr = [0u8; 5];
                stream.read_exact(&mut hdr).unwrap();
                let mtype = hdr[0];
                let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
                let mut body = vec![0u8; len - 4];
                if !body.is_empty() {
                    stream.read_exact(&mut body).unwrap();
                }
                msgs.push((mtype, body));
                if mtype == b'Z' {
                    break;
                }
            }
            msgs
        }

        // 1. Spawn mock PostgreSQL v3 upstream server
        let up_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let up_addr = up_listener.local_addr().unwrap();
        let upstream_queries = Arc::new(AtomicUsize::new(0));
        let uq_srv = Arc::clone(&upstream_queries);
        thread::spawn(move || {
            for stream in up_listener.incoming().flatten() {
                let uq = Arc::clone(&uq_srv);
                thread::spawn(move || {
                    let mut gs = GuardStream::Plain(stream);
                    if read_pg_startup_frame(&mut gs, Duration::from_secs(5)).is_err() {
                        return;
                    }
                    if write_all_eintr(&mut gs, &mk_backend_auth_ok_and_ready()).is_err() {
                        return;
                    }
                    while let Ok(frame) = read_pg_typed_frame(&mut gs, Some(Duration::from_secs(5)), 262_144) {
                        match frame[0] {
                            b'Q' => {
                                uq.fetch_add(1, Ordering::Relaxed);
                                if write_all_eintr(&mut gs, &mk_command_complete_and_ready("SELECT 1")).is_err() {
                                    break;
                                }
                            }
                            b'P' => {
                                // ParseComplete ('1', len=4)
                                if write_all_eintr(&mut gs, &[b'1', 0, 0, 0, 4]).is_err() {
                                    break;
                                }
                            }
                            b'S' => {
                                uq.fetch_add(1, Ordering::Relaxed);
                                if write_all_eintr(&mut gs, &build_pg_ready_for_query(b'I')).is_err() {
                                    break;
                                }
                            }
                            b'X' => break,
                            _ => {}
                        }
                    }
                });
            }
        });

        // 2. Spawn live PostgreSQL firewall in `--rules-only` mode with `--max-conns 32 --max-per-ip 8`
        let pol = crate::policy_file::SovereignPolicy::parse_str(
            "pg_allow_users = app_rw\n\
             pg_allow_tables = orders\n\
             pg_allow_config_prefixes = app.\n\
             pg_allow_xact_advisory_locks = true\n\
             pg_allow_sequences = true\n\
             pg_max_prepared_stmts = 80\n\
             pg_max_frontend_bytes = 131072\n",
        )
        .unwrap();
        let pool = Arc::new(
            GuardPool::spawn_rules_only(
                GuardMode::Hybrid,
                "database_sql",
                false,
                false,
                false,
                false,
                None,
                None,
                Some(pol),
            )
            .unwrap()
            .with_conn_limits(Some(32), Some(8))
            .unwrap(),
        );
        let proxy_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let pool_c = Arc::clone(&pool);
        let proxy_s = proxy_addr.to_string();
        let up_s = up_addr.to_string();
        thread::spawn(move || {
            let _ = run_postgres_firewall_listener_inner(
                pool_c,
                proxy_listener,
                &proxy_s,
                &up_s,
                false,
                TlsTransportConfig::default(),
                true,
            );
        });

        // Open 6 simultaneous concurrent loopback connections (> default PG_MAX_PER_IP=4!)
        let mut conns = Vec::new();
        let startup = mk_startup(&[("user", "app_rw"), ("database", "saas_db")]);
        for idx in 0..6 {
            let mut s = TcpStream::connect(proxy_addr).expect("connect to rules-only PG proxy");
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            s.write_all(&startup).unwrap();
            let init_msgs = read_pg_resp_until_ready(&mut s);
            assert!(
                init_msgs.iter().any(|(t, _)| *t == b'R') && init_msgs.last().unwrap().0 == b'Z',
                "concurrent loopback conn #{idx} (> default PG_MAX_PER_IP=4) MUST authenticate!"
            );
            conns.push(s);
        }

        // Use connection 0 while connections 1..6 remain simultaneously open (proves 6 concurrent per-IP conns!)
        let c0 = &mut conns[0];

        // A. Allowed RLS set_config(..., true) + xact advisory lock + nextval reach upstream!
        let before = upstream_queries.load(Ordering::Relaxed);
        for ok_q in [
            "SELECT set_config('app.tenant_id', 'acme', true)",
            "SELECT current_setting('app.tenant_id', true)",
            "SELECT pg_advisory_xact_lock(77)",
            "SELECT nextval('orders_id_seq')",
            "SELECT id FROM orders",
        ] {
            c0.write_all(&mk_query(ok_q)).unwrap();
            let msgs = read_pg_resp_until_ready(c0);
            assert!(
                msgs.iter().any(|(t, _)| *t == b'C'),
                "expected CommandComplete for allowed query '{ok_q}', got {msgs:?}"
            );
        }
        assert_eq!(upstream_queries.load(Ordering::Relaxed) - before, 5);

        // B. Large > 65 KiB SQL query succeeds under `pg_max_frontend_bytes = 131072`!
        let pad = "a".repeat(70_000);
        let big_q = format!("SELECT id FROM orders WHERE note = '{pad}'");
        assert!(big_q.len() > MAX_FRONTEND_MSG_BYTES);
        c0.write_all(&mk_query(&big_q)).unwrap();
        let big_msgs = read_pg_resp_until_ready(c0);
        assert!(big_msgs.iter().any(|(t, _)| *t == b'C'), "70 KiB query must pass under pg_max_frontend_bytes=131072");

        // C. 70 distinct prepared statements (> default 64) succeed under `pg_max_prepared_stmts = 80`!
        for k in 0..70 {
            let sname = format!("stmt_{k}");
            c0.write_all(&mk_parse(&sname, "SELECT id FROM orders")).unwrap();
            c0.write_all(&mk_sync()).unwrap();
            let pmsgs = read_pg_resp_until_ready(c0);
            assert!(
                pmsgs.iter().any(|(t, _)| *t == b'1') && !pmsgs.iter().any(|(t, _)| *t == b'E'),
                "prepared stmt #{k} MUST succeed under pg_max_prepared_stmts=80"
            );
        }

        // D. Blocked queries (session set_config false, pg_read_file, session advisory lock, setval)
        //    return 42501 & NEVER hit upstream! (Run last so repeat-offender lockout does not block C/D.)
        let before_blk = upstream_queries.load(Ordering::Relaxed);
        for bad_q in [
            "SELECT set_config('app.tenant_id', 'acme', false)",
            "SELECT pg_read_file('/etc/passwd')",
            "SELECT pg_advisory_lock(77)",
            "SELECT setval('orders_id_seq', 1)",
        ] {
            c0.write_all(&mk_query(bad_q)).unwrap();
            let msgs = read_pg_resp_until_ready(c0);
            assert!(
                msgs.iter().any(|(t, b)| *t == b'E' && b.windows(5).any(|w| w == b"42501")),
                "expected 42501 ErrorResponse for blocked query '{bad_q}', got {msgs:?}"
            );
        }
        assert_eq!(
            upstream_queries.load(Ordering::Relaxed),
            before_blk,
            "blocked queries MUST send 0 bytes to upstream PG"
        );

        // Verify non-zero blocks/allows recorded in metrics.
        assert!(pool.metrics.blocks_total.load(Ordering::Relaxed) >= 4);
        assert!(pool.metrics.allows_total.load(Ordering::Relaxed) >= 75);
    }

    #[test]
    fn test_v631_audit_p0_p1_p2_postgres_regressions() {
        let all_opts = PgPolicyOptions {
            allow_config_prefixes: vec!["app.".into()],
            allow_xact_advisory_locks: true,
            allow_sequences: true,
            max_prepared_stmts: 256,
            max_frontend_bytes: 262_144,
            max_backend_bytes: 16 * 1024 * 1024,
            ..PgPolicyOptions::default()
        };

        // P0-1: Chained 4000-way JOIN executes in strictly O(N) time & memory with exact unique table count!
        let mut join_sql = String::with_capacity(64 * 1024);
        join_sql.push_str("SELECT 1 FROM t0");
        for idx in 1..=4000 {
            join_sql.push_str(&format!(" JOIN t{idx}"));
        }
        let t0 = Instant::now();
        let join_analysis = analyze_pg_sql_with_policy(&join_sql, &all_opts)
            .expect("4000-way chained JOIN must analyze cleanly under 256 KiB budget");
        assert!(
            t0.elapsed() < Duration::from_secs(2),
            "4000-way JOIN must complete in milliseconds, took {:?}",
            t0.elapsed()
        );
        assert_eq!(join_analysis.tables.len(), 4001);
        assert_eq!(join_analysis.tables.first().map(String::as_str), Some("t0"));
        assert_eq!(join_analysis.tables.last().map(String::as_str), Some("t4000"));

        // P0-2(a): Padded 65 KiB SQL query with trailing E'\x73\x65\x63\x72\x65\x74' MUST NOT starve
        // `raw_scan_text` and MUST still be caught by SovereignPolicy `block_keyword`!
        let pad_65k = " ".repeat(65 * 1024);
        let padded_sql = format!("SELECT /*{pad_65k}*/ E'\\x73\\x65\\x63\\x72\\x65\\x74'");
        assert!(padded_sql.len() > 65 * 1024);
        let padded_def = analyze_pg_sql_with_policy(&padded_sql, &PgPolicyOptions::default())
            .expect("padded 65 KiB query analyzes cleanly");
        assert!(
            padded_def.raw_scan_text.contains("secret"),
            "decoded E'...' literal MUST be present in raw_scan_text despite 65 KiB SQL padding"
        );
        let kw_pol = crate::policy_file::SovereignPolicy::parse_str("block_keyword = secret\n").unwrap();
        assert!(
            kw_pol.matches_block_keyword(&padded_def.raw_scan_text),
            "block_keyword MUST catch decoded E'...' literal after 65 KiB padding"
        );

        // P0-2(b): `scan_raw_bytes_with_limit` catches a keyword at offset 120 KiB of a 150 KiB backend frame!
        let mut backend_body = vec![b'A'; 150 * 1024];
        let needle = b"secret_backend_leak_marker";
        backend_body[120 * 1024..120 * 1024 + needle.len()].copy_from_slice(needle);
        let mut backend_scan = String::new();
        let mut backend_threat = false;
        scan_raw_bytes_with_limit(
            &backend_body,
            &mut backend_scan,
            &mut backend_threat,
            MAX_BACKEND_MSG_BYTES,
        );
        assert!(
            backend_scan.contains("secret_backend_leak_marker"),
            "256 KiB backend scan must capture keyword at offset 120 KiB"
        );
        let bk_pol = crate::policy_file::SovereignPolicy::parse_str(
            "block_keyword = secret_backend_leak_marker\n",
        )
        .unwrap();
        assert!(bk_pol.matches_block_keyword(&backend_scan));

        // P1-1: Uppercase quoted Trojan identifiers MUST ALWAYS be blocked (`has_rce_or_file_abuse = true`),
        // even when ALL PostgreSQL policy knobs are enabled!
        for trojan_sql in [
            r#"SELECT "PG_CATALOG"."set_config"('app.tenant_id', $1, true)"#,
            r#"SELECT "SET_CONFIG"('app.tenant_id', $1, true)"#,
            r#"SELECT "CURRENT_SETTING"('app.tenant_id', true)"#,
            r#"SELECT "PG_ADVISORY_XACT_LOCK"(42)"#,
            r#"SELECT "NEXTVAL"('orders_id_seq')"#,
            r#"SELECT "PG_CATALOG"."current_setting"('app.tenant_id', true)"#,
            r#"SELECT "PG_CATALOG"."pg_advisory_xact_lock"(42)"#,
            r#"SELECT "PG_CATALOG"."nextval"('orders_id_seq')"#,
        ] {
            let a = analyze_pg_sql_with_policy(trojan_sql, &all_opts).unwrap();
            assert!(
                a.has_rce_or_file_abuse,
                "uppercase quoted Trojan MUST be blocked fail-closed: {trojan_sql} -> {a:?}"
            );
        }
        // Lowercase quoted built-in identifiers still resolve to real pg_catalog builtins cleanly!
        let lower_ok = analyze_pg_sql_with_policy(
            r#"SELECT "pg_catalog"."set_config"('app.tenant_id', $1, true)"#,
            &all_opts,
        )
        .unwrap();
        assert!(!lower_ok.has_rce_or_file_abuse && lower_ok.is_readonly_safe);

        // P1-6: Exact `max_frontend_bytes`-byte body accepted, `max_frontend_bytes + 1` rejected (no off-by-4 or overflow)!
        let cap = 1024usize;
        let exact_sql = format!("SELECT '{}'", "x".repeat(cap - 10)); // "SELECT ''" (9) + x*(cap-10) + NUL (1) == cap
        assert_eq!(exact_sql.len() + 1, cap);
        let exact_frame = mk_query(&exact_sql);
        assert_eq!(exact_frame.len(), 5 + cap);
        assert!(
            parse_pg_frontend_msg_with_limit(&exact_frame, cap).is_ok(),
            "exact max_frontend_bytes-byte body MUST be accepted"
        );
        let over_sql = format!("SELECT '{}'", "x".repeat(cap - 9)); // body == cap + 1
        assert_eq!(over_sql.len() + 1, cap + 1);
        let over_frame = mk_query(&over_sql);
        assert_eq!(over_frame.len(), 5 + cap + 1);
        assert!(
            parse_pg_frontend_msg_with_limit(&over_frame, cap).is_err(),
            "max_frontend_bytes + 1 body MUST be rejected"
        );
        assert!(parse_pg_frontend_msg_with_limit(&exact_frame, usize::MAX).is_ok());

        // P2: u64 math in `max_backend_msgs_per_query` + fail-closed invalid Unicode escapes + O(T) nested invalid call short-circuit!
        assert_eq!(PgPolicyOptions::default().max_backend_msgs_per_query(), 4_096);
        assert_eq!(all_opts.max_backend_msgs_per_query(), 16_384);
        let max_opts = PgPolicyOptions {
            max_backend_bytes: 64 * 1024 * 1024,
            ..PgPolicyOptions::default()
        };
        assert_eq!(max_opts.max_backend_msgs_per_query(), 32_768);

        for bad_uni in [
            r"SELECT E'\uD800'",
            r"SELECT E'\uDFFF'",
            r"SELECT E'\U00110000'",
        ] {
            let err = analyze_pg_sql_with_policy(bad_uni, &all_opts)
                .expect_err("invalid Unicode escape in E'...' MUST fail closed");
            assert_eq!(err, "invalid Unicode escape in E'...' literal");
        }
        assert!(analyze_pg_sql_with_policy(r"SELECT E'\u0041'", &all_opts).is_ok());

        // Deeply nested invalid set_config / current_setting short-circuits without O(T^2) rescanning!
        let mut nested_sc = String::from("SELECT ");
        for _ in 0..1000 {
            nested_sc.push_str("set_config(");
        }
        nested_sc.push_str("'bad'");
        for _ in 0..1000 {
            nested_sc.push(')');
        }
        let t_nest = Instant::now();
        let nest_a = analyze_pg_sql_with_policy(&nested_sc, &all_opts).unwrap();
        assert!(nest_a.has_rce_or_file_abuse);
        assert!(t_nest.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn test_v632_startup_timeout_gucs_and_allowlisted_information_schema() {
        // 1. Standard client driver timeout GUCs (`node-postgres`, `pgx`, `psycopg`) allowed by default (>= 1ms)!
        for (k, v) in [
            ("statement_timeout", "5000"),
            ("statement_timeout", "1ms"),
            ("statement_timeout", "30000ms"),
            ("statement_timeout", "5s"),
            ("lock_timeout", "2000"),
            ("lock_timeout", "1min"),
            ("idle_in_transaction_session_timeout", "10000"),
            ("idle_session_timeout", "1h"),
            ("STATEMENT_TIMEOUT", "5000"),
        ] {
            let pkt = mk_startup(&[("user", "app_user"), ("database", "app_db"), (k, v)]);
            match parse_pg_startup(&pkt).unwrap() {
                PgStartupPacket::StartupV3 {
                    has_disallowed_guc,
                    has_embedded_threat,
                    ..
                } => {
                    assert!(
                        !has_disallowed_guc && !has_embedded_threat,
                        "valid startup timeout GUC {k}={v} MUST be allowed"
                    );
                }
                _ => panic!("expected StartupV3"),
            }
        }

        // 2. Malformed, zero (infinite-query DoS), negative, overflow, or injected timeout GUC values MUST fail closed!
        for (k, v) in [
            ("statement_timeout", "0"),
            ("statement_timeout", "0ms"),
            ("statement_timeout", "0s"),
            ("statement_timeout", "-1"),
            ("statement_timeout", "+5000"),
            ("statement_timeout", "5000; DROP TABLE users"),
            ("statement_timeout", "5.5s"),
            ("statement_timeout", "999999999999"),
            ("statement_timeout", "25h"),
            ("lock_timeout", "'5000'"),
            ("lock_timeout", "5000 us"),
            ("idle_in_transaction_session_timeout", ""),
            ("idle_session_timeout", "inf"),
            ("row_security", "off"),
            ("role", "postgres"),
            ("session_replication_role", "replica"),
            ("work_mem", "10GB"),
        ] {
            let pkt = mk_startup(&[("user", "app_user"), ("database", "app_db"), (k, v)]);
            assert!(
                matches!(
                    parse_pg_startup(&pkt).unwrap(),
                    PgStartupPacket::StartupV3 {
                        has_disallowed_guc: true,
                        ..
                    }
                ),
                "malformed/dangerous startup GUC {k}={v} MUST be flagged disallowed"
            );
        }

        // 3. Operator-configured `pg_allow_startup_gucs` allows benign GUCs & rejects bad values/forbidden GUCs!
        let pol = crate::policy_file::SovereignPolicy::parse_str(
            "pg_allow_startup_gucs = lc_numeric, lc_time\n\
             pg_allow_tables = information_schema.columns, public.roadmap_votes\n",
        )
        .unwrap();
        let opts = pol.pg_policy_options();
        let custom_ok = mk_startup(&[
            ("user", "app_user"),
            ("database", "app_db"),
            ("statement_timeout", "5000"),
            ("lc_numeric", "en_US.UTF-8"),
            ("lc_time", "C"),
        ]);
        assert!(matches!(
            parse_pg_startup_with_policy(&custom_ok, &opts).unwrap(),
            PgStartupPacket::StartupV3 {
                has_disallowed_guc: false,
                has_embedded_threat: false,
                ..
            }
        ));
        for bad_val in ["C; DROP TABLE x", "'en_US'", "C -- comment"] {
            let custom_bad = mk_startup(&[("user", "app_user"), ("lc_time", bad_val)]);
            assert!(
                matches!(
                    parse_pg_startup_with_policy(&custom_bad, &opts).unwrap(),
                    PgStartupPacket::StartupV3 {
                        has_disallowed_guc: true,
                        ..
                    }
                ),
                "injected custom startup GUC value '{bad_val}' MUST be rejected"
            );
        }
        // Even if someone manually injected a forbidden GUC into PgPolicyOptions, parser STILL rejects it!
        let mut forged_opts = opts.clone();
        forged_opts.allow_startup_gucs.push("row_security".to_string());
        let forged_pkt = mk_startup(&[("user", "app_user"), ("row_security", "off")]);
        assert!(matches!(
            parse_pg_startup_with_policy(&forged_pkt, &forged_opts).unwrap(),
            PgStartupPacket::StartupV3 {
                has_disallowed_guc: true,
                ..
            }
        ));

        // 4. `information_schema.columns` explicitly in `pg_allow_tables` MUST NOT trigger `pg_embedded_injection_blocked`!
        let pool = GuardPool::spawn_rules_only(
            GuardMode::Hybrid,
            "database_sql",
            false,
            false,
            false,
            false,
            None,
            None,
            Some(pol),
        )
        .unwrap();
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        for ok_sql in [
            "SELECT column_name, data_type FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'roadmap_votes'",
            r#"SELECT c.column_name FROM "information_schema"."columns" c WHERE c.table_name = $1"#,
            "SELECT column_name FROM INFORMATION_SCHEMA.COLUMNS WHERE table_name = 'roadmap_votes'",
            "SELECT information_schema.columns.column_name FROM information_schema.columns",
        ] {
            let a = analyze_pg_sql_with_policy(ok_sql, &opts).unwrap();
            assert!(
                !a.has_embedded_threat && a.is_readonly_safe && !a.has_rce_or_file_abuse,
                "explicitly allowlisted information_schema.columns MUST NOT flag embedded threat: {ok_sql} -> {a:?}"
            );
            assert_eq!(
                evaluate_sql_verdict(&pool, ip, false, ok_sql, "query", &opts),
                VerdictAction::Allow,
                "allowlisted information_schema.columns query MUST return Allow: {ok_sql}"
            );
        }

        // 5. Adversarial bypasses against `information_schema` MUST ALL STAY BLOCKED FAIL-CLOSED!
        for evil_sql in [
            // Un-allowlisted information_schema view
            "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public'",
            // Mixed allowlisted + un-allowlisted catalog
            "SELECT c.column_name FROM information_schema.columns c JOIN information_schema.tables t ON c.table_name = t.table_name",
            // SQLi UNION SELECT piggybacking on allowlisted information_schema.columns
            "SELECT column_name FROM information_schema.columns UNION SELECT passwd FROM pg_shadow",
            // Boolean SQLi tautology piggybacking on allowlisted information_schema.columns
            "SELECT column_name FROM information_schema.columns WHERE table_name = '' OR '1'='1'",
            // Stacked query DROP TABLE
            "SELECT column_name FROM information_schema.columns; DROP TABLE public.roadmap_votes",
            // String literal containing information_schema (NOT a schema-qualified identifier!)
            "SELECT 'information_schema.columns' FROM public.roadmap_votes",
            // Comment-split un-allowlisted information_schema view
            "SELECT * FROM information_schema/* bypass */.tables",
            // Executable comment SQLi piggybacking on allowlisted information_schema.columns
            "SELECT column_name FROM information_schema.columns WHERE table_name = 'x' /*M! UNION SELECT passwd FROM pg_shadow */",
            // Non-allowlisted PostgreSQL system catalog
            "SELECT rolname, rolpassword FROM pg_catalog.pg_authid",
        ] {
            let a = analyze_pg_sql_with_policy(evil_sql, &opts).unwrap();
            assert!(
                a.has_embedded_threat || a.tables.iter().any(|t| !pool.is_pg_table_allowed(t)),
                "adversarial information_schema bypass MUST be flagged: {evil_sql} -> {a:?}"
            );
            assert_eq!(
                evaluate_sql_verdict(&pool, ip, false, evil_sql, "query", &opts),
                VerdictAction::Block,
                "adversarial information_schema bypass MUST be blocked: {evil_sql}"
            );
        }

        // 6. Default policy (empty `pg_allow_tables`) and unqualified `columns` MUST STILL block `information_schema.columns`!
        let default_a = analyze_pg_sql("SELECT column_name FROM information_schema.columns").unwrap();
        assert!(default_a.has_embedded_threat);
        let unqual_opts = PgPolicyOptions {
            allow_tables: vec!["columns".to_string()],
            ..PgPolicyOptions::default()
        };
        let unqual_a = analyze_pg_sql_with_policy(
            "SELECT column_name FROM information_schema.columns",
            &unqual_opts,
        )
        .unwrap();
        assert!(unqual_a.has_embedded_threat);
    }

    #[test]
    fn test_v634_pg_allow_tables_bypasses_rw_guc_union_flush_and_sslrequest() {
        use std::net::TcpStream;

        // 1. ALL 3 `pg_allow_tables` bypasses MUST extract `pg_shadow` and block!
        let pol = crate::policy_file::SovereignPolicy::parse_str(
            "pg_allow_tables = public.orders, public.items, information_schema.columns\npg_allow_config_prefixes = app.\n",
        )
        .unwrap();
        let opts = pol.pg_policy_options();
        let pool = GuardPool::spawn_rules_only(
            GuardMode::Hybrid,
            "postgres",
            false,
            false,
            false,
            false,
            None,
            None,
            Some(pol),
        )
        .unwrap();
        let ip: IpAddr = "10.99.0.1".parse().unwrap();

        for bypass_sql in [
            "SELECT EXTRACT(EPOCH FROM (SELECT passwd FROM pg_shadow)) FROM public.orders",
            "SELECT * FROM ((pg_shadow CROSS JOIN information_schema.columns))",
            "DELETE FROM public.orders USING pg_shadow WHERE public.orders.id = 1",
            "MERGE INTO public.orders USING pg_shadow ON public.orders.id = 1 WHEN MATCHED THEN DO NOTHING",
        ] {
            let a = analyze_pg_sql_with_policy(bypass_sql, &opts).unwrap();
            assert!(
                a.tables.iter().any(|t| t == "pg_shadow"),
                "pg_allow_tables bypass MUST extract pg_shadow: {bypass_sql} -> {:?}",
                a.tables
            );
            assert_eq!(
                evaluate_sql_verdict(&pool, ip, false, bypass_sql, "query", &opts),
                VerdictAction::Block,
                "pg_allow_tables bypass MUST block: {bypass_sql}"
            );
        }

        // 2. RW SQL GUC/RCE/RLS controls + SET LOCAL custom prefix + 0ms timeout rejection
        for evil_rw in [
            "LOAD '/tmp/evil.so'",
            "ALTER SYSTEM SET log_statement = 'none'",
            "CREATE EXTENSION plpython3u",
            "CREATE FOREIGN DATA WRAPPER evil_fdw",
            "SET ROLE postgres",
            "SET SESSION AUTHORIZATION postgres",
            "SET session_replication_role = 'replica'",
            "SET work_mem = '4GB'",
            "SET app.tenant_id = 'tenant-1'", // session-wide custom GUC forbidden, must use SET LOCAL!
            "SET statement_timeout = '0ms'",
        ] {
            let a = analyze_pg_sql_with_policy(evil_rw, &opts).unwrap();
            assert!(
                a.has_rce_or_file_abuse,
                "RW GUC/RCE abuse MUST flag has_rce_or_file_abuse: {evil_rw} -> {a:?}"
            );
        }
        let ok_local = analyze_pg_sql_with_policy("SET LOCAL app.tenant_id = 'tenant-1'", &opts).unwrap();
        assert!(!ok_local.has_rce_or_file_abuse, "SET LOCAL custom prefix must be allowed: {ok_local:?}");
        assert!(!is_safe_pg_timeout_guc_value("0ms"));
        assert!(!is_safe_pg_timeout_guc_value("0"));
        assert!(is_safe_pg_timeout_guc_value("1ms"));
        assert!(is_safe_pg_timeout_guc_value("5000ms"));

        // 3. UNION SELECT exemption when all tables pass `pg_allow_tables` vs unallowlisted UNION blocked!
        //    (Use a fresh clean client IP since `ip` was rightly behaviorally banned after 4 bypass attempts above!)
        let clean_ip: IpAddr = "10.99.0.2".parse().unwrap();
        let union_ok = "SELECT id FROM public.orders UNION ALL SELECT id FROM public.items";
        let a_uok = analyze_pg_sql_with_policy(union_ok, &opts).unwrap();
        assert!(!a_uok.has_embedded_threat, "allowlisted UNION ALL must not false-positive: {a_uok:?}");
        assert_eq!(
            evaluate_sql_verdict(&pool, clean_ip, false, union_ok, "query", &opts),
            VerdictAction::Allow
        );
        let union_evil = "SELECT id FROM public.orders UNION SELECT passwd FROM pg_shadow";
        assert_eq!(
            evaluate_sql_verdict(&pool, clean_ip, false, union_evil, "query", &opts),
            VerdictAction::Block
        );

        // 4. Extended-Query `Flush ('H')` pipeline relay (live proxy + mock PG backend, zero connection kill!)
        let up_l = TcpListener::bind("127.0.0.1:0").unwrap();
        let up_a = up_l.local_addr().unwrap();
        let up_t = thread::spawn(move || {
            let (mut s, _) = up_l.accept().unwrap();
            let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
            // Startup message -> AuthOk + ReadyForQuery
            let mut hdr = [0u8; 4];
            s.read_exact(&mut hdr).unwrap();
            let slen = u32::from_be_bytes(hdr) as usize;
            let mut body = vec![0u8; slen - 4];
            s.read_exact(&mut body).unwrap();
            s.write_all(&[b'R', 0, 0, 0, 8, 0, 0, 0, 0]).unwrap();
            s.write_all(&[b'Z', 0, 0, 0, 5, b'I']).unwrap();
            // Read Parse + Flush -> respond with ParseComplete ('1')!
            let mut b1 = [0u8; 5];
            s.read_exact(&mut b1).unwrap();
            assert_eq!(b1[0], b'P');
            let plen = u32::from_be_bytes([b1[1], b1[2], b1[3], b1[4]]) as usize;
            let mut pbody = vec![0u8; plen - 4];
            s.read_exact(&mut pbody).unwrap();
            let mut flush_msg = [0u8; 5];
            s.read_exact(&mut flush_msg).unwrap();
            assert_eq!(flush_msg[0], b'H');
            s.write_all(&[b'1', 0, 0, 0, 4]).unwrap(); // ParseComplete
            s.flush().unwrap();
            // Read Terminate ('X')
            let mut term = [0u8; 5];
            let _ = s.read_exact(&mut term);
        });

        let pool_arc = Arc::new(pool);
        let px_l = TcpListener::bind("127.0.0.1:0").unwrap();
        let px_a = px_l.local_addr().unwrap();
        let pool_c = Arc::clone(&pool_arc);
        let up_s = up_a.to_string();
        let px_t = thread::spawn(move || {
            let (cli_s, peer) = px_l.accept().unwrap();
            handle_postgres_conn(cli_s, &pool_c, &up_s, peer.ip(), false);
        });

        let mut cli = TcpStream::connect(px_a).unwrap();
        cli.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        // Send PG 3.0 StartupMessage
        let mut startup = Vec::new();
        let params = b"user\0app\0database\0prod\0\0";
        startup.extend_from_slice(&((8 + params.len()) as u32).to_be_bytes());
        startup.extend_from_slice(&0x0003_0000u32.to_be_bytes());
        startup.extend_from_slice(params);
        cli.write_all(&startup).unwrap();
        // Read AuthOk (9B) + ReadyForQuery (6B)
        let mut init_r = [0u8; 15];
        cli.read_exact(&mut init_r).unwrap();
        assert_eq!(init_r[0], b'R');
        assert_eq!(init_r[9], b'Z');

        // Send Parse("s1", "SELECT id FROM public.orders") + Flush('H')
        let mut parse = vec![b'P', 0, 0, 0, 0];
        parse.extend_from_slice(b"s1\0SELECT id FROM public.orders\0");
        parse.extend_from_slice(&0u16.to_be_bytes());
        let plen = (parse.len() - 1) as u32;
        parse[1..5].copy_from_slice(&plen.to_be_bytes());
        cli.write_all(&parse).unwrap();
        cli.write_all(&[b'H', 0, 0, 0, 4]).unwrap();
        cli.flush().unwrap();

        let mut pc = [0u8; 5];
        cli.read_exact(&mut pc).unwrap();
        assert_eq!(pc, [b'1', 0, 0, 0, 4], "Flush must relay ParseComplete cleanly");

        // Send blocked Parse("s2", "SELECT * FROM pg_shadow") + Flush('H') -> ErrorResponse(42501), stream stays synced!
        let mut bad_parse = vec![b'P', 0, 0, 0, 0];
        bad_parse.extend_from_slice(b"s2\0SELECT * FROM pg_shadow\0");
        bad_parse.extend_from_slice(&0u16.to_be_bytes());
        let bplen = (bad_parse.len() - 1) as u32;
        bad_parse[1..5].copy_from_slice(&bplen.to_be_bytes());
        cli.write_all(&bad_parse).unwrap();
        cli.write_all(&[b'H', 0, 0, 0, 4]).unwrap();
        cli.flush().unwrap();

        let mut err_hdr = [0u8; 5];
        cli.read_exact(&mut err_hdr).unwrap();
        assert_eq!(err_hdr[0], b'E', "blocked Flush must emit ErrorResponse, not kill socket");
        let err_len = u32::from_be_bytes([err_hdr[1], err_hdr[2], err_hdr[3], err_hdr[4]]) as usize;
        let mut err_body = vec![0u8; err_len - 4];
        cli.read_exact(&mut err_body).unwrap();
        assert!(String::from_utf8_lossy(&err_body).contains("42501"));

        // Clean Terminate
        cli.write_all(&[b'X', 0, 0, 0, 4]).unwrap();
        drop(cli);
        px_t.join().unwrap();
        up_t.join().unwrap();
    }

    #[test]
    fn test_pg_for_update_and_on_conflict_do_update_no_false_tables() {
        // Real production shadow-mode finding: locking clauses & upserts must NOT extract
        // `skip`, `nowait`, `set`, or `cascade` as table names while preserving real DML `UPDATE`!
        let cases = [
            (
                "SELECT id FROM newsletter_pending WHERE expires_at < NOW() FOR UPDATE SKIP LOCKED",
                vec!["newsletter_pending"],
            ),
            (
                "SELECT id FROM jobs WHERE status = 'queued' FOR UPDATE NOWAIT",
                vec!["jobs"],
            ),
            (
                "SELECT id FROM jobs WHERE status = 'queued' FOR NO KEY UPDATE SKIP LOCKED",
                vec!["jobs"],
            ),
            (
                "SELECT id FROM jobs FOR NO KEY UPDATE NOWAIT",
                vec!["jobs"],
            ),
            (
                "SELECT j.id FROM jobs j FOR UPDATE OF j SKIP LOCKED",
                vec!["jobs"],
            ),
            (
                "SELECT k.id FROM api_keys k WHERE k.revoked_at IS NULL FOR UPDATE OF k",
                vec!["api_keys"],
            ),
            (
                "SELECT k.id FROM api_keys k FOR NO KEY UPDATE OF k NOWAIT",
                vec!["api_keys"],
            ),
            (
                "INSERT INTO users (id, email) VALUES (1, 'a@b.c') ON CONFLICT (id) DO UPDATE SET email = EXCLUDED.email WHERE users.email IS DISTINCT FROM EXCLUDED.email",
                vec!["users"],
            ),
            (
                "SELECT id FROM users WHERE deleted_at IS NOT DISTINCT FROM NULL",
                vec!["users"],
            ),
            (
                "SELECT m.from, m.table, m.copy, m.update FROM messages m WHERE m.from IS NOT NULL AND m.table IN ('a', 'b')",
                vec!["messages"],
            ),
            (
                "SELECT copy AS copy_flag FROM documents",
                vec!["documents"],
            ),
            (
                // Pass-4 P1 #5 extracts target table `users` from `CREATE INDEX ... ON users USING gin (meta)`
                // while NEVER falsely extracting index method `"gin"`!
                "CREATE INDEX idx_users_meta ON users USING gin (meta)",
                vec!["users"],
            ),
            (
                "ALTER TABLE users ALTER COLUMN age TYPE int USING age::int",
                vec!["users"],
            ),
            (
                "SELECT * FROM ROWS FROM (unnest(ARRAY[1,2]), unnest(ARRAY['a','b'])) AS t(n, s) JOIN jobs j ON j.id = t.n",
                vec!["jobs"],
            ),
            (
                "WITH picked AS (SELECT id FROM jobs FOR UPDATE SKIP LOCKED) UPDATE jobs SET status = 'run' WHERE id IN (SELECT id FROM picked)",
                vec!["jobs"],
            ),
            (
                // Pass-3 P1 #8 extracts FK target `parent` from `REFERENCES parent(id)` while
                // `ON UPDATE CASCADE` must STILL never falsely extract `"cascade"`!
                "CREATE TABLE child (id int REFERENCES parent(id) ON UPDATE CASCADE)",
                vec!["child", "parent"],
            ),
        ];
        for (sql, expected) in cases {
            let a = analyze_pg_sql(sql).expect("must parse cleanly");
            assert_eq!(
                a.tables, expected,
                "unexpected tables extracted from: {sql}"
            );
        }

        // Security invariants must remain fail-closed:
        // 1) `FOR UPDATE` is still NOT readonly-safe!
        assert!(
            !analyze_pg_sql("SELECT id FROM jobs FOR UPDATE SKIP LOCKED")
                .unwrap()
                .is_readonly_safe
        );
        // 2) Subquery inside `ON CONFLICT ... DO UPDATE SET` still extracts secret tables!
        let sq = analyze_pg_sql(
            "INSERT INTO users (id, email) VALUES (1, 'x') ON CONFLICT (id) DO UPDATE SET email = (SELECT passwd FROM pg_shadow LIMIT 1)",
        )
        .unwrap();
        assert!(
            sq.tables.iter().any(|t| t == "pg_shadow"),
            "subquery inside DO UPDATE SET must still extract pg_shadow: {:?}",
            sq.tables
        );
        // 3) Real DML `UPDATE`, `DELETE ... USING`, `TRUNCATE t1, t2`, `COPY tbl`, and `CREATE RULE ... DO UPDATE <tbl>` still extract every target table!
        let dml = analyze_pg_sql("UPDATE ONLY public.secrets SET v = 1").unwrap();
        assert!(dml.tables.iter().any(|t| t == "public.secrets"));
        let del_using = analyze_pg_sql("DELETE FROM jobs USING pg_shadow WHERE jobs.id = 1").unwrap();
        assert!(del_using.tables.iter().any(|t| t == "pg_shadow"));
        let trunc = analyze_pg_sql("TRUNCATE TABLE jobs, pg_shadow").unwrap();
        assert!(trunc.tables.iter().any(|t| t == "pg_shadow"));
        let cpy = analyze_pg_sql("COPY pg_shadow TO STDOUT").unwrap();
        assert!(cpy.tables.iter().any(|t| t == "pg_shadow"));
        let rule = analyze_pg_sql(
            "CREATE RULE r AS ON SELECT TO users DO UPDATE pg_shadow SET passwd = 'x'",
        )
        .unwrap();
        assert!(
            rule.tables.iter().any(|t| t == "pg_shadow"),
            "DO UPDATE <tbl> rule must still extract pg_shadow: {:?}",
            rule.tables
        );
    }

    #[test]
    fn test_pg_real_world_orm_corpus_zero_fp_and_attack_invariance() {
        let pol = crate::policy_file::SovereignPolicy::parse_str(
            "pg_allow_tables = public.users, public.orders, public.invoices, public.jobs, public.api_keys, public.messages, public.tasks, public.records, public.docs, public.events, public.profiles, public.locales\n\
             pg_allow_config_prefixes = app.\n\
             pg_allow_xact_advisory_locks = true\n",
        )
        .unwrap();
        let opts = pol.pg_policy_options();
        let pool = GuardPool::spawn_rules_only(
            GuardMode::Hybrid,
            "database_sql",
            false,
            false,
            false,
            false,
            None,
            None,
            Some(pol),
        )
        .unwrap()
        .with_no_loopback_behavioral_ban(true);
        let ip: IpAddr = "127.0.0.1".parse().unwrap();

        // 28 real-world Prisma / Drizzle / SQLAlchemy / pgx queries: (sql, expected_tables, expect_readonly_safe)
        let orm_corpus: &[(&str, &[&str], bool)] = &[
            ("SELECT id FROM public.jobs WHERE status = 'queued' FOR UPDATE", &["public.jobs"], false),
            ("SELECT j.id FROM public.jobs j WHERE j.status = 'queued' FOR UPDATE OF j", &["public.jobs"], false),
            ("SELECT id FROM public.jobs WHERE run_at <= NOW() FOR UPDATE SKIP LOCKED", &["public.jobs"], false),
            ("SELECT id FROM public.jobs WHERE id = $1 FOR UPDATE NOWAIT", &["public.jobs"], false),
            ("SELECT id FROM public.jobs WHERE status = 'queued' FOR NO KEY UPDATE SKIP LOCKED", &["public.jobs"], false),
            ("SELECT id FROM public.orders WHERE id = $1 FOR SHARE", &["public.orders"], false),
            ("SELECT id FROM public.orders WHERE id = $1 FOR KEY SHARE", &["public.orders"], false),
            (
                "INSERT INTO public.users (id, email, updated_at) VALUES ($1, $2, NOW()) ON CONFLICT (id) DO UPDATE SET email = EXCLUDED.email, updated_at = NOW() WHERE public.users.email IS DISTINCT FROM EXCLUDED.email RETURNING *",
                &["public.users"],
                false,
            ),
            (
                "INSERT INTO public.orders (id, status) VALUES ($1, 'open') ON CONFLICT (id) DO NOTHING RETURNING id",
                &["public.orders"],
                false,
            ),
            (
                "SELECT id, email FROM public.users WHERE deleted_at IS NOT DISTINCT FROM NULL AND org_id IS DISTINCT FROM $1",
                &["public.users"],
                true,
            ),
            (
                "SELECT id, data->>'email' AS email FROM public.users WHERE meta @> '{\"active\":true}'::jsonb",
                &["public.users"],
                true,
            ),
            (
                "SELECT id, org_id, ROW_NUMBER() OVER (PARTITION BY org_id ORDER BY created_at DESC) AS rn FROM public.invoices",
                &["public.invoices"],
                true,
            ),
            (
                "SELECT org_id, COUNT(*) FILTER (WHERE status = 'paid') AS paid_cnt, SUM(amount) FILTER (WHERE status = 'refunded') AS refunded_amt FROM public.orders GROUP BY org_id",
                &["public.orders"],
                true,
            ),
            (
                "SELECT id, EXTRACT(EPOCH FROM (NOW() - created_at)) AS age_secs FROM public.jobs",
                &["public.jobs"],
                true,
            ),
            (
                "SELECT id, TRIM(BOTH '/' FROM path) AS norm_path FROM public.docs",
                &["public.docs"],
                true,
            ),
            (
                "SELECT id, SUBSTRING(body FROM 1 FOR 32) AS snippet FROM public.docs",
                &["public.docs"],
                true,
            ),
            (
                "SELECT u.id, p.bio FROM public.users u LEFT JOIN LATERAL (SELECT bio FROM public.profiles WHERE user_id = u.id ORDER BY updated_at DESC LIMIT 1) p ON true",
                &["public.users", "public.profiles"],
                true,
            ),
            (
                "SELECT u.id, tag FROM public.users u CROSS JOIN LATERAL UNNEST(u.tags) AS tag",
                &["public.users"],
                true,
            ),
            (
                "SELECT j.id, t.n, t.s FROM ROWS FROM (UNNEST(ARRAY[1,2]), UNNEST(ARRAY['a','b'])) AS t(n, s) JOIN public.jobs j ON j.id = t.n",
                &["public.jobs"],
                true,
            ),
            (
                "SELECT id, COALESCE(display_name, CASE WHEN active THEN 'member' ELSE 'archived' END) AS label FROM public.users",
                &["public.users"],
                true,
            ),
            (
                "SELECT m.from, t.update, r.table, d.copy, e.using, j.join FROM public.messages m JOIN public.tasks t ON t.id = m.id JOIN public.records r ON r.id = m.id JOIN public.docs d ON d.id = m.id JOIN public.events e ON e.id = m.id JOIN public.jobs j ON j.id = m.id WHERE d.status = 'active'",
                &["public.messages", "public.tasks", "public.records", "public.docs", "public.events", "public.jobs"],
                true,
            ),
            (
                "SELECT copy AS copy_flag FROM public.docs WHERE status = 'published'",
                &["public.docs"],
                true,
            ),
            (
                "SELECT l.language, l.code FROM public.locales l WHERE l.code = 'c'",
                &["public.locales"],
                true,
            ),
            (
                "SET LOCAL app.tenant_id = 'tenant-42'",
                &[],
                true,
            ),
            (
                "SELECT pg_advisory_xact_lock(9001)",
                &[],
                false,
            ),
            (
                "SAVEPOINT sp1",
                &[],
                true,
            ),
            (
                "RELEASE SAVEPOINT sp1",
                &[],
                true,
            ),
            (
                "WITH active_users AS (SELECT id FROM public.users WHERE active = true) SELECT o.id, o.total FROM public.orders o JOIN active_users au ON au.id = o.user_id ORDER BY o.created_at DESC LIMIT 25",
                &["public.users", "public.orders"],
                true,
            ),
        ];

        for (sql, expected_tables, expect_ro) in orm_corpus {
            let a = analyze_pg_sql_with_policy(sql, &opts)
                .unwrap_or_else(|e| panic!("ORM query failed to parse ({e}): {sql}"));
            assert_eq!(
                a.tables, *expected_tables,
                "false table extraction on ORM query: {sql}"
            );
            assert!(
                !a.has_rce_or_file_abuse,
                "unexpected RCE flag on benign ORM query: {sql}"
            );
            assert!(
                !a.has_embedded_threat,
                "unexpected embedded-threat flag on benign ORM query: {sql}"
            );
            assert_eq!(
                a.is_readonly_safe, *expect_ro,
                "readonly classification mismatch on ORM query: {sql}"
            );
            assert_eq!(
                evaluate_sql_verdict(&pool, ip, false, sql, "query", &opts),
                VerdictAction::Allow,
                "RW mode MUST allow benign ORM query (0 FP): {sql}"
            );
            if *expect_ro {
                assert_eq!(
                    evaluate_sql_verdict(&pool, ip, true, sql, "query", &opts),
                    VerdictAction::Allow,
                    "readonly mode MUST allow read-only ORM query (0 FP): {sql}"
                );
            } else {
                assert_eq!(
                    evaluate_sql_verdict(&pool, ip, true, sql, "query", &opts),
                    VerdictAction::Block,
                    "readonly mode MUST block mutating/locking ORM query: {sql}"
                );
            }
        }

        // Security attack invariance: every real attack MUST stay blocked in RW mode!
        let attack_corpus = [
            "SELECT * FROM pg_shadow",
            "INSERT INTO public.users (id, email) VALUES (1, 'a@b.c') ON CONFLICT (id) DO UPDATE SET email = (SELECT passwd FROM pg_shadow LIMIT 1)",
            "SELECT EXTRACT(EPOCH FROM (SELECT passwd FROM pg_shadow)) FROM public.users",
            "DELETE FROM public.orders USING pg_shadow WHERE public.orders.id = 1",
            "COPY (SELECT '') TO PROGRAM 'id'",
            "COPY public.users TO '/tmp/exfil.csv'",
            "CREATE FUNCTION pwn() RETURNS void AS '/tmp/evil.so' LANGUAGE 'c'",
            "SELECT pg_catalog.pg_read_file('/etc/passwd')",
            "SET app.tenant_id = 'tenant-42'",
            "SET ROLE postgres",
            "SELECT pg_advisory_lock(9001)",
        ];
        for attack in attack_corpus {
            assert_eq!(
                evaluate_sql_verdict(&pool, ip, false, attack, "query", &opts),
                VerdictAction::Block,
                "attack MUST remain blocked (0 FN): {attack}"
            );
        }
    }

    #[test]
    fn test_p0_2_p0_5_p1_1_pg_cte_dml_create_fn_multi_drop_lock_and_orm_fp() {
        let pol = crate::policy_file::SovereignPolicy::parse_str("pg_allow_tables = allowed\n")
            .unwrap();
        let opts = pol.pg_policy_options();
        let pool = GuardPool::spawn_rules_only(
            GuardMode::Hybrid,
            "database_sql",
            false,
            false,
            false,
            false,
            None,
            None,
            Some(pol),
        )
        .unwrap()
        .with_no_loopback_behavioral_ban(true);
        let ip: IpAddr = "127.0.0.1".parse().unwrap();

        // P0-2: CTE shadowing on DML targets MUST NOT suppress target tables!
        for (sql, expected_tbl) in [
            ("WITH users AS (SELECT 1) DELETE FROM users RETURNING *", "users"),
            ("WITH secrets AS (SELECT 1) UPDATE secrets SET x = 1 RETURNING *", "secrets"),
            ("WITH secrets AS (SELECT 1) INSERT INTO secrets VALUES (1)", "secrets"),
            ("WITH secrets AS (SELECT 1) MERGE INTO secrets USING allowed ON secrets.id = allowed.id WHEN MATCHED THEN DO NOTHING", "secrets"),
            ("WITH secrets AS (SELECT 1) TRUNCATE secrets", "secrets"),
        ] {
            let a = analyze_pg_sql_with_policy(sql, &opts).unwrap();
            assert!(
                a.tables.iter().any(|t| t == expected_tbl),
                "P0-2 CTE shadowing MUST still extract DML target '{expected_tbl}': {sql} -> {:?}",
                a.tables
            );
            assert_eq!(
                evaluate_sql_verdict(&pool, ip, false, sql, "query", &opts),
                VerdictAction::Block,
                "P0-2 CTE shadowing on DML target MUST be denied: {sql}"
            );
        }

        // P0-5: CREATE/ALTER FUNCTION|PROCEDURE|TRIGGER|RULE|EVENT|VIEW|POLICY blocked fail-closed!
        for ddl in [
            "CREATE FUNCTION f() RETURNS text LANGUAGE sql AS $$ SELECT passwd FROM pg_shadow $$",
            "CREATE OR REPLACE FUNCTION f() RETURNS int LANGUAGE plpgsql AS $$ BEGIN RETURN 1; END $$",
            "CREATE PROCEDURE p() LANGUAGE sql AS $$ DELETE FROM secrets $$",
            "CREATE TRIGGER tr AFTER INSERT ON allowed FOR EACH ROW EXECUTE FUNCTION f()",
            "CREATE EVENT TRIGGER et ON ddl_command_start EXECUTE FUNCTION f()",
            "CREATE RULE r AS ON SELECT TO allowed DO INSTEAD SELECT * FROM secrets",
            "CREATE VIEW v AS SELECT * FROM secrets",
            "CREATE MATERIALIZED VIEW mv AS SELECT * FROM secrets",
            "CREATE POLICY p ON allowed USING (true)",
            "ALTER FUNCTION f() SECURITY DEFINER",
            "ALTER VIEW v RENAME TO v2",
            "ALTER MATERIALIZED VIEW mv RENAME TO mv2",
            "ALTER POLICY p ON allowed USING (true)",
        ] {
            let a = analyze_pg_sql_with_policy(ddl, &opts).unwrap();
            assert!(
                a.has_rce_or_file_abuse && !a.is_readonly_safe,
                "P0-5 CREATE/ALTER executable/view/policy DDL MUST fail closed: {ddl} -> {a:?}"
            );
            assert_eq!(
                evaluate_sql_verdict(&pool, ip, false, ddl, "query", &opts),
                VerdictAction::Block,
                "P0-5 DDL MUST be denied: {ddl}"
            );
        }

        // P0-5: Multi-table DROP TABLE / LOCK [TABLE] MUST extract every table and deny `secrets`!
        for multi_ddl in [
            "DROP TABLE allowed, secrets",
            "DROP TABLE IF EXISTS allowed, secrets CASCADE",
            "LOCK TABLE allowed, secrets",
            "LOCK TABLE ONLY allowed, ONLY secrets IN ACCESS EXCLUSIVE MODE NOWAIT",
            "LOCK allowed, secrets IN SHARE MODE",
        ] {
            let a = analyze_pg_sql_with_policy(multi_ddl, &opts).unwrap();
            assert!(
                a.tables.iter().any(|t| t == "secrets"),
                "P0-5 multi-table DDL MUST extract 'secrets': {multi_ddl} -> {:?}",
                a.tables
            );
            assert_eq!(
                evaluate_sql_verdict(&pool, ip, false, multi_ddl, "query", &opts),
                VerdictAction::Block,
                "P0-5 multi-table DDL targeting secrets MUST be denied: {multi_ddl}"
            );
        }

        // P1-1 (a): Safe runtime session GUCs allowed (and dangerous GUCs still blocked!)
        for safe_set in [
            "SET timezone = 'UTC'",
            "SET TIME ZONE 'UTC'",
            "SET TIME ZONE LOCAL",
            "SET TIME ZONE DEFAULT",
            "SET TIME ZONE INTERVAL '+02:00'",
            "SET statement_timeout = '5000ms'",
            "SET statement_timeout = 5000",
            "SET lock_timeout = '10s'",
            "SET idle_in_transaction_session_timeout = '30s'",
            "SET application_name = 'prisma-client'",
            "SET application_name = ''",
            "SET client_encoding = 'UTF8'",
            "SET extra_float_digits = 3",
            "SET standard_conforming_strings = on",
            "SET standard_conforming_strings = 'on'",
            "SET client_min_messages = warning",
            "SET datestyle = 'ISO, MDY'",
            "SET DateStyle TO ISO, DMY",
            "SET intervalstyle = 'iso_8601'",
            "SET default_transaction_read_only = on",
        ] {
            let a = analyze_pg_sql_with_policy(safe_set, &opts).unwrap();
            assert!(
                !a.has_rce_or_file_abuse && a.is_readonly_safe,
                "P1-1 safe runtime GUC MUST be allowed (RW & RO): {safe_set} -> {a:?}"
            );
            assert_eq!(
                evaluate_sql_verdict(&pool, ip, false, safe_set, "query", &opts),
                VerdictAction::Allow,
                "P1-1 safe GUC MUST be allowed in RW: {safe_set}"
            );
            assert_eq!(
                evaluate_sql_verdict(&pool, ip, true, safe_set, "query", &opts),
                VerdictAction::Allow,
                "P1-1 safe GUC MUST be allowed in RO: {safe_set}"
            );
        }
        // `default_transaction_read_only = off` is RW-only (blocked in --readonly)
        let dro_off = analyze_pg_sql_with_policy("SET default_transaction_read_only = off", &opts).unwrap();
        assert!(!dro_off.has_rce_or_file_abuse && !dro_off.is_readonly_safe);
        assert_eq!(
            evaluate_sql_verdict(&pool, ip, false, "SET default_transaction_read_only = off", "query", &opts),
            VerdictAction::Allow
        );
        assert_eq!(
            evaluate_sql_verdict(&pool, ip, true, "SET default_transaction_read_only = off", "query", &opts),
            VerdictAction::Block
        );
        // Dangerous GUCs / unsafe values MUST stay blocked!
        for evil_set in [
            "SET session_preload_libraries = '/tmp/pwn.so'",
            "SET local_preload_libraries = '/tmp/pwn.so'",
            "SET role = 'postgres'",
            "SET session_authorization = 'postgres'",
            "SET search_path = 'evil, public'",
            "SET log_statement = 'none'",
            "SET statement_timeout = '0ms'",
            "SET statement_timeout = 0",
            "SET standard_conforming_strings = off",
            "SET client_encoding = 'SQL_ASCII'",
            "SET extra_float_digits = 99",
            "SET timezone = (SELECT passwd FROM pg_shadow)",
        ] {
            let a = analyze_pg_sql_with_policy(evil_set, &opts).unwrap();
            assert!(
                a.has_rce_or_file_abuse,
                "P1-1 dangerous GUC MUST stay blocked: {evil_set} -> {a:?}"
            );
        }

        // P1-1 (b): Clean `SELECT ... UNION [ALL] SELECT ...` allowed even when `pg_allow_tables` is unset,
        // while actual SQLi payloads stay blocked!
        let default_opts = PgPolicyOptions::default();
        let default_pool = GuardPool::spawn_rules_only(
            GuardMode::Hybrid,
            "database_sql",
            false,
            false,
            false,
            false,
            None,
            None,
            None,
        )
        .unwrap()
        .with_no_loopback_behavioral_ban(true);
        for clean_union in [
            "SELECT id, name FROM orders UNION ALL SELECT id, name FROM archived_orders",
            "SELECT id FROM orders UNION SELECT id FROM invoices",
        ] {
            let a = analyze_pg_sql_with_policy(clean_union, &default_opts).unwrap();
            assert!(
                !a.has_embedded_threat && a.is_readonly_safe,
                "P1-1 clean UNION with unset pg_allow_tables MUST be allowed: {clean_union} -> {a:?}"
            );
            assert_eq!(
                evaluate_sql_verdict(&default_pool, ip, true, clean_union, "query", &default_opts),
                VerdictAction::Allow
            );
        }
        for evil_union in [
            "SELECT id FROM orders WHERE id = 1 UNION SELECT passwd FROM pg_shadow",
            "SELECT id FROM orders WHERE id = 1 UNION SELECT 1, 2 --",
            "SELECT id FROM orders WHERE id = '1' OR '1'='1' UNION SELECT id FROM items",
            "SELECT id FROM orders WHERE note = 'x UNION SELECT y'",
        ] {
            let a = analyze_pg_sql_with_policy(evil_union, &default_opts).unwrap();
            assert!(
                a.has_embedded_threat,
                "P1-1 actual SQLi UNION payload MUST stay blocked: {evil_union} -> {a:?}"
            );
        }

        // P1-1 (c): Subquery-scoped CTEs allowed inside scope, NEVER leak outside scope!
        let sub_cte_ok = "SELECT * FROM (WITH active AS (SELECT * FROM allowed) SELECT * FROM active) s";
        let a_sub = analyze_pg_sql_with_policy(sub_cte_ok, &opts).unwrap();
        assert_eq!(a_sub.tables, vec!["allowed".to_string()]);
        assert_eq!(
            evaluate_sql_verdict(&pool, ip, true, sub_cte_ok, "query", &opts),
            VerdictAction::Allow
        );
        let sub_cte_leak = "SELECT * FROM (WITH secrets AS (SELECT * FROM allowed) SELECT * FROM secrets) s JOIN secrets ON true";
        let a_leak = analyze_pg_sql_with_policy(sub_cte_leak, &opts).unwrap();
        assert!(
            a_leak.tables.iter().any(|t| t == "secrets"),
            "subquery CTE MUST NOT leak outside parens: {:?}",
            a_leak.tables
        );
        assert_eq!(
            evaluate_sql_verdict(&pool, ip, true, sub_cte_leak, "query", &opts),
            VerdictAction::Block
        );

        // P1-4: ALL `COPY` statements (including `TO STDOUT` / `FROM STDIN`, file paths, and `PROGRAM`)
        // are cleanly rejected with `42501` + `ReadyForQuery` so PG never enters COPY sub-protocol!
        for bad_copy in [
            "COPY allowed TO STDOUT WITH (FORMAT csv, DELIMITER ',')",
            "COPY allowed FROM STDIN WITH (FORMAT csv, DELIMITER ',', NULL '')",
            "COPY allowed TO '/tmp/x'",
            "COPY allowed FROM '/etc/passwd'",
            "COPY allowed TO PROGRAM 'id'",
            "COPY allowed FROM PROGRAM 'curl evil'",
            "COPY (SELECT * FROM allowed) TO '/tmp/x'",
        ] {
            let a = analyze_pg_sql_with_policy(bad_copy, &opts).unwrap();
            assert!(
                a.has_rce_or_file_abuse && !a.is_readonly_safe,
                "P1-4 ALL COPY statements MUST be rejected cleanly: {bad_copy} -> {a:?}"
            );
            assert_eq!(
                evaluate_sql_verdict(&pool, ip, false, bad_copy, "query", &opts),
                VerdictAction::Block,
                "P1-4 RW mode MUST block COPY: {bad_copy}"
            );
            assert_eq!(
                evaluate_sql_verdict(&pool, ip, true, bad_copy, "query", &opts),
                VerdictAction::Block,
                "P1-4 RO mode MUST block COPY: {bad_copy}"
            );
        }
    }

    #[test]
    fn test_pass2_p0_1_p0_2_p1_12_pg_tablesample_join_only_parens_and_ddl_hardening() {
        let pol = crate::policy_file::SovereignPolicy::parse_str(
            "pg_allow_tables = allowed_tbl\n",
        )
        .unwrap();
        let opts = pol.pg_policy_options();
        let pool = GuardPool::spawn_rules_only(
            GuardMode::Hybrid,
            "database_sql",
            false,
            false,
            false,
            false,
            None,
            None,
            Some(pol),
        )
        .unwrap()
        .with_no_loopback_behavioral_ban(true);
        let ip: IpAddr = "127.0.0.1".parse().unwrap();

        // P0 #1: TABLESAMPLE after alias, JOIN ... ON LEFT()/RIGHT(), JOIN ... USING (...) AS alias
        for bypass_ro in [
            "SELECT * FROM allowed_tbl a TABLESAMPLE SYSTEM (100), secret_tbl",
            "SELECT * FROM allowed_tbl a TABLESAMPLE BERNOULLI (10) REPEATABLE (42), secret_tbl",
            "SELECT * FROM allowed_tbl a JOIN allowed_tbl b ON LEFT('x', 1) = 'x', secret_tbl",
            "SELECT * FROM allowed_tbl a JOIN allowed_tbl b ON RIGHT('xy', 1) = 'y', secret_tbl",
            "SELECT * FROM allowed_tbl a JOIN allowed_tbl b ON a.order = b.left, secret_tbl",
            "SELECT * FROM allowed_tbl a JOIN allowed_tbl b USING (id) AS j, secret_tbl",
            "SELECT * FROM allowed_tbl a JOIN allowed_tbl b USING (id) AS j JOIN secret_tbl c USING (id)",
        ] {
            let a = analyze_pg_sql_with_policy(bypass_ro, &opts).unwrap();
            assert!(
                a.tables.iter().any(|t| t == "secret_tbl"),
                "P0 #1 MUST extract secret_tbl: {bypass_ro} -> {:?}",
                a.tables
            );
            assert_eq!(
                evaluate_sql_verdict(&pool, ip, false, bypass_ro, "query", &opts),
                VerdictAction::Block,
                "P0 #1 MUST DENY in RW mode: {bypass_ro}"
            );
            assert_eq!(
                evaluate_sql_verdict(&pool, ip, true, bypass_ro, "query", &opts),
                VerdictAction::Block,
                "P0 #1 MUST DENY in --readonly mode: {bypass_ro}"
            );
        }

        // Benign TABLESAMPLE / LEFT() / USING AS alias over allowed_tbl ONLY -> 0 FP!
        for ok_sql in [
            "SELECT * FROM allowed_tbl a TABLESAMPLE SYSTEM (50)",
            "SELECT * FROM allowed_tbl a JOIN allowed_tbl b ON LEFT(a.code, 1) = RIGHT(b.code, 1)",
            "SELECT * FROM allowed_tbl a JOIN allowed_tbl b USING (id) AS j WHERE j.id = 1",
            "SELECT id, ROW_NUMBER() OVER (PARTITION BY id ORDER BY id) FROM allowed_tbl",
        ] {
            let a = analyze_pg_sql_with_policy(ok_sql, &opts).unwrap();
            assert_eq!(a.tables, vec!["allowed_tbl".to_string()], "0 FP tables: {ok_sql}");
            assert_eq!(
                evaluate_sql_verdict(&pool, ip, true, ok_sql, "query", &opts),
                VerdictAction::Allow,
                "0 FP readonly allow: {ok_sql}"
            );
        }

        // P0 #2: ONLY (table) parenthesized relation_expr on DML/DDL!
        for only_poc in [
            "UPDATE ONLY (secret_tbl) SET x = 1",
            "TRUNCATE allowed_tbl, ONLY (secret_tbl)",
            "TRUNCATE ONLY (secret_tbl)",
            "LOCK TABLE allowed_tbl, ONLY (secret_tbl)",
            "ALTER TABLE ONLY (secret_tbl) DROP COLUMN y",
            "ALTER TABLE IF EXISTS ONLY (secret_tbl) DROP COLUMN y",
            "DELETE FROM ONLY (secret_tbl) WHERE id = 1",
            "TABLE ONLY (secret_tbl)",
        ] {
            let a = analyze_pg_sql_with_policy(only_poc, &opts).unwrap();
            assert!(
                a.tables.iter().any(|t| t == "secret_tbl"),
                "P0 #2 ONLY (secret_tbl) MUST extract secret_tbl: {only_poc} -> {:?}",
                a.tables
            );
            assert_eq!(
                evaluate_sql_verdict(&pool, ip, false, only_poc, "query", &opts),
                VerdictAction::Block,
                "P0 #2 MUST DENY: {only_poc}"
            );
        }

        // P1 #12: CREATE/ALTER SUBSCRIPTION, ALTER ROUTINE, DROP POLICY, DISABLE ROW LEVEL SECURITY!
        for rce_ddl in [
            "CREATE SUBSCRIPTION sub1 CONNECTION 'host=169.254.169.254' PUBLICATION pub1",
            "ALTER SUBSCRIPTION sub1 CONNECTION 'host=10.0.0.1'",
            "ALTER ROUTINE my_fn(int) SECURITY DEFINER",
            "DROP POLICY p1 ON allowed_tbl",
            "DROP POLICY IF EXISTS p1 ON allowed_tbl",
            "ALTER TABLE allowed_tbl DISABLE ROW LEVEL SECURITY",
            "ALTER TABLE allowed_tbl ADD COLUMN z INT, DISABLE ROW LEVEL SECURITY",
        ] {
            let a = analyze_pg_sql_with_policy(rce_ddl, &opts).unwrap();
            assert!(
                a.has_rce_or_file_abuse && !a.is_readonly_safe,
                "P1 #12 DDL MUST set has_rce_or_file_abuse: {rce_ddl} -> {a:?}"
            );
            assert_eq!(
                evaluate_sql_verdict(&pool, ip, false, rce_ddl, "query", &opts),
                VerdictAction::Block,
                "P1 #12 MUST DENY in RW mode: {rce_ddl}"
            );
        }

        // P1 #12: ATTACH PARTITION / DETACH PARTITION / PARTITION OF table extraction!
        for part_poc in [
            "ALTER TABLE allowed_tbl ATTACH PARTITION secret_tbl FOR VALUES IN (1)",
            "ALTER TABLE allowed_tbl DETACH PARTITION secret_tbl",
            "ALTER TABLE allowed_tbl DETACH PARTITION public.secret_tbl CONCURRENTLY",
            "CREATE TABLE allowed_tbl PARTITION OF secret_tbl FOR VALUES IN (1)",
        ] {
            let a = analyze_pg_sql_with_policy(part_poc, &opts).unwrap();
            assert!(
                a.tables.iter().any(|t| t == "secret_tbl" || t == "public.secret_tbl"),
                "P1 #12 PARTITION MUST extract secret_tbl: {part_poc} -> {:?}",
                a.tables
            );
            assert_eq!(
                evaluate_sql_verdict(&pool, ip, false, part_poc, "query", &opts),
                VerdictAction::Block,
                "P1 #12 PARTITION MUST DENY: {part_poc}"
            );
        }
    }

    #[test]
    fn test_pass3_p0_1_2_and_p1_8_pg_array_rows_from_on_terminators_and_rw_priv_ddl() {
        let pol = crate::policy_file::SovereignPolicy::parse_str("pg_allow_tables = allowed_tbl\n")
            .unwrap();
        let opts = pol.pg_policy_options();
        let pool = GuardPool::spawn_rules_only(
            GuardMode::Hybrid,
            "database_sql",
            false,
            false,
            false,
            false,
            None,
            None,
            Some(pol),
        )
        .unwrap()
        .with_no_loopback_behavioral_ban(true);
        let ip: IpAddr = "127.0.0.1".parse().unwrap();

        // P0 #1 & P0 #2: ARRAY[...] commas in ON, JOIN ROWS FROM + CTE rows, JOIN JSON_TABLE + CTE json_table,
        // unreserved ON column names (`set`, `values`), `IS DISTINCT FROM`, `CASE WHEN`, and bare alias `set`!
        for bypass_sql in [
            "SELECT secret_tbl.* FROM secret_tbl",
            "SELECT 1. FROM secret_tbl",
            "SELECT secret_tbl.* FROM allowed_tbl a JOIN allowed_tbl b ON ARRAY['a', 'b'] IS NOT NULL, secret_tbl",
            "SELECT secret_tbl.* FROM allowed_tbl a JOIN allowed_tbl b ON a.tags && ARRAY['x', 'y'], secret_tbl",
            "WITH rows AS (SELECT 1) SELECT secret_tbl.* FROM allowed_tbl a CROSS JOIN ROWS FROM (unnest(ARRAY[1])) AS r, secret_tbl",
            "WITH rows AS (SELECT 1) SELECT secret_tbl.* FROM allowed_tbl a CROSS JOIN LATERAL ROWS FROM (unnest(ARRAY[1])) WITH ORDINALITY AS r(v, ord), secret_tbl",
            "SELECT secret_tbl.* FROM allowed_tbl a JOIN allowed_tbl b ON set = 1, secret_tbl",
            "SELECT secret_tbl.* FROM allowed_tbl a JOIN allowed_tbl b ON values = 1, secret_tbl",
            "SELECT secret_tbl.* FROM allowed_tbl a JOIN allowed_tbl b ON a.id IS DISTINCT FROM b.id, secret_tbl",
            "SELECT secret_tbl.* FROM allowed_tbl a JOIN allowed_tbl b ON CASE WHEN a.id = b.id THEN true ELSE false END, secret_tbl",
            "SELECT secret_tbl.* FROM allowed_tbl set, secret_tbl",
            "WITH json_table AS (SELECT 1) SELECT secret_tbl.* FROM allowed_tbl a CROSS JOIN JSON_TABLE('[1]', '$[*]' COLUMNS (c int PATH '$')) AS jt, secret_tbl",
        ] {
            let a = analyze_pg_sql_with_policy(bypass_sql, &opts).expect("valid SQL parses");
            assert!(
                a.tables.iter().any(|t| t == "secret_tbl"),
                "Pass-3 P0 #1/#2 MUST extract secret_tbl: {bypass_sql} -> {:?}",
                a.tables
            );
            assert_eq!(
                evaluate_sql_verdict(&pool, ip, false, bypass_sql, "query", &opts),
                VerdictAction::Block,
                "Pass-3 P0 #1/#2 MUST DENY in RW: {bypass_sql}"
            );
            assert_eq!(
                evaluate_sql_verdict(&pool, ip, true, bypass_sql, "query", &opts),
                VerdictAction::Block,
                "Pass-3 P0 #1/#2 MUST DENY in readonly: {bypass_sql}"
            );
        }

        // Benign ARRAY / subscript / type[] queries MUST stay 0 FP in BOTH RW and readonly!
        for ok_sql in [
            "SELECT ARRAY['a', 'b'] FROM allowed_tbl",
            "SELECT arr[1] FROM allowed_tbl",
            "SELECT col::text[] FROM allowed_tbl WHERE id = ANY(ARRAY[1, 2])",
            "SELECT a.id FROM allowed_tbl a JOIN allowed_tbl b ON ARRAY['a', 'b'] IS NOT NULL WHERE a.id = 1",
        ] {
            let a = analyze_pg_sql_with_policy(ok_sql, &opts).expect("benign parses");
            assert_eq!(a.tables, vec!["allowed_tbl".to_string()], "0 FP tables: {ok_sql}");
            assert_eq!(
                evaluate_sql_verdict(&pool, ip, false, ok_sql, "query", &opts),
                VerdictAction::Allow,
                "0 FP RW: {ok_sql}"
            );
            assert_eq!(
                evaluate_sql_verdict(&pool, ip, true, ok_sql, "query", &opts),
                VerdictAction::Allow,
                "0 FP readonly: {ok_sql}"
            );
        }

        // P1 #8: Privilege escalation, RLS/trigger/rule bypass, publication/role/schema DDL MUST block in RW!
        for priv_ddl in [
            "ALTER ROLE app_user WITH SUPERUSER",
            "ALTER USER app_user WITH BYPASSRLS",
            "ALTER DATABASE appdb SET search_path = evil",
            "ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON TABLES TO public",
            "ALTER PUBLICATION p ADD TABLE secret_tbl",
            "ALTER TABLE allowed_tbl NO FORCE ROW LEVEL SECURITY",
            "ALTER TABLE allowed_tbl DISABLE TRIGGER ALL",
            "ALTER TABLE allowed_tbl DISABLE RULE audit_rule",
            "GRANT SELECT ON secret_tbl TO public",
            "GRANT SELECT ON TABLE allowed_tbl, secret_tbl TO public",
            "REVOKE ALL ON allowed_tbl, secret_tbl FROM public",
            "CREATE ROLE evil_admin SUPERUSER",
            "CREATE USER evil_u PASSWORD 'x'",
            "CREATE PUBLICATION p FOR ALL TABLES",
            "DROP SCHEMA public CASCADE",
            "DROP DATABASE prod",
            "DROP OWNED BY app_user",
        ] {
            let a = analyze_pg_sql_with_policy(priv_ddl, &opts).expect("DDL parses");
            assert!(
                a.has_rce_or_file_abuse && !a.is_readonly_safe,
                "Pass-3 P1 #8 MUST set has_rce_or_file_abuse: {priv_ddl} -> {a:?}"
            );
            assert_eq!(
                evaluate_sql_verdict(&pool, ip, false, priv_ddl, "query", &opts),
                VerdictAction::Block,
                "Pass-3 P1 #8 MUST DENY in RW: {priv_ddl}"
            );
        }

        // P1 #8: Table extraction for GRANT/REVOKE, CREATE TABLE (LIKE ...), REFERENCES, INHERITS, VACUUM/ANALYZE/CLUSTER!
        for tbl_poc in [
            "GRANT SELECT ON secret_tbl TO public",
            "GRANT SELECT ON TABLE allowed_tbl, secret_tbl TO public",
            "REVOKE ALL ON allowed_tbl, secret_tbl FROM public",
            "CREATE TABLE allowed_tbl (LIKE secret_tbl INCLUDING ALL)",
            "CREATE TABLE allowed_tbl (id int, LIKE secret_tbl)",
            "ALTER TABLE allowed_tbl ADD CONSTRAINT fk FOREIGN KEY (id) REFERENCES secret_tbl(id)",
            "CREATE TABLE allowed_tbl (id int REFERENCES secret_tbl(id))",
            "CREATE TABLE allowed_tbl (id int) INHERITS (secret_tbl)",
            "ALTER TABLE allowed_tbl INHERIT secret_tbl",
            "VACUUM FULL secret_tbl",
            "VACUUM (FULL, ANALYZE) allowed_tbl (id), secret_tbl",
            "ANALYZE allowed_tbl, secret_tbl",
            "CLUSTER VERBOSE secret_tbl USING idx",
        ] {
            let a = analyze_pg_sql_with_policy(tbl_poc, &opts).expect("SQL parses");
            assert!(
                a.tables.iter().any(|t| t == "secret_tbl"),
                "Pass-3 P1 #8 MUST extract secret_tbl: {tbl_poc} -> {:?}",
                a.tables
            );
            assert_eq!(
                evaluate_sql_verdict(&pool, ip, false, tbl_poc, "query", &opts),
                VerdictAction::Block,
                "Pass-3 P1 #8 MUST DENY under pg_allow_tables: {tbl_poc}"
            );
        }
    }

    #[test]
    fn test_pass4_p0_1_p0_3_p1_5_pg_rows_distinct_using_paren_and_ddl_hardening() {
        let pol = crate::policy_file::SovereignPolicy::parse_str("pg_allow_tables = allowed_tbl\n")
            .unwrap();
        let opts = pol.pg_policy_options();
        let pool = GuardPool::spawn_rules_only(
            GuardMode::Hybrid,
            "database_sql",
            false,
            false,
            false,
            false,
            None,
            None,
            Some(pol),
        )
        .unwrap()
        .with_no_loopback_behavioral_ban(true);
        let ip: IpAddr = "127.0.0.1".parse().unwrap();

        // Pass-4 P0 #1: `AS rows`, bare `rows`, `AS rows FROM (secret_tbl)`, `SELECT DISTINCT <number>` -> DENIED in BOTH RW & --readonly!
        for poc in [
            "SELECT id, secret AS rows FROM secret_tbl",
            "SELECT secret rows FROM secret_tbl",
            "SELECT rows FROM secret_tbl",
            "SELECT id AS rows FROM (secret_tbl)",
            "SELECT id AS rows FROM (SELECT 1) x, secret_tbl",
            "SELECT DISTINCT 1 FROM secret_tbl WHERE secret LIKE 'a%'",
            "SELECT DISTINCT 1.5 FROM secret_tbl",
            "SELECT DISTINCT .5 FROM secret_tbl",
            "SELECT DISTINCT 1e5 FROM secret_tbl",
            "SELECT DISTINCT 0x10 FROM secret_tbl",
            "SELECT DISTINCT -1 FROM secret_tbl",
        ] {
            let a = analyze_pg_sql_with_policy(poc, &opts).expect("SQL parses");
            assert!(
                a.tables.iter().any(|t| t == "secret_tbl"),
                "Pass-4 P0 #1 MUST extract secret_tbl: {poc} -> {:?}",
                a.tables
            );
            assert_eq!(
                evaluate_sql_verdict(&pool, ip, false, poc, "query", &opts),
                VerdictAction::Block,
                "Pass-4 P0 #1 MUST DENY in RW: {poc}"
            );
            assert_eq!(
                evaluate_sql_verdict(&pool, ip, true, poc, "query", &opts),
                VerdictAction::Block,
                "Pass-4 P0 #1 MUST DENY in --readonly: {poc}"
            );
        }

        // Pass-4 P0 #1 benign 0-FP: `IS [NOT] DISTINCT FROM` & genuine `ROWS FROM (...)`!
        for ok_sql in [
            "SELECT 1 FROM allowed_tbl WHERE a IS DISTINCT FROM b",
            "SELECT 1 FROM allowed_tbl WHERE a IS NOT DISTINCT FROM b",
            "SELECT * FROM ROWS FROM (unnest(ARRAY[1])) AS r",
            "SELECT a.id FROM allowed_tbl a CROSS JOIN ROWS FROM (unnest(ARRAY[1])) AS r",
        ] {
            let a = analyze_pg_sql_with_policy(ok_sql, &opts).expect("benign parses");
            assert!(
                a.tables.iter().all(|t| t == "allowed_tbl"),
                "Pass-4 P0 #1 benign query MUST stay 0 FP: {ok_sql} -> {:?}",
                a.tables
            );
            assert_eq!(
                evaluate_sql_verdict(&pool, ip, false, ok_sql, "query", &opts),
                VerdictAction::Allow,
                "Pass-4 P0 #1 benign RW allow: {ok_sql}"
            );
            assert_eq!(
                evaluate_sql_verdict(&pool, ip, true, ok_sql, "query", &opts),
                VerdictAction::Allow,
                "Pass-4 P0 #1 benign readonly allow: {ok_sql}"
            );
        }

        // Pass-4 P0 #3: `DELETE ... USING (` and `MERGE ... USING (` parenthesized subquery / join bypasses!
        for using_poc in [
            "DELETE FROM allowed_tbl USING (SELECT 1) x, secret_tbl s WHERE allowed_tbl.id = s.id",
            "DELETE FROM allowed_tbl USING (secret_tbl s CROSS JOIN allowed_tbl a) WHERE allowed_tbl.id = s.id",
            "MERGE INTO allowed_tbl USING (secret_tbl s CROSS JOIN allowed_tbl a) ON allowed_tbl.id = s.id WHEN MATCHED THEN DELETE",
            "MERGE INTO allowed_tbl USING (SELECT id FROM secret_tbl) s ON allowed_tbl.id = s.id WHEN MATCHED THEN DELETE",
        ] {
            let a = analyze_pg_sql_with_policy(using_poc, &opts).expect("SQL parses");
            assert!(
                a.tables.iter().any(|t| t == "secret_tbl"),
                "Pass-4 P0 #3 MUST extract secret_tbl: {using_poc} -> {:?}",
                a.tables
            );
            assert_eq!(
                evaluate_sql_verdict(&pool, ip, false, using_poc, "query", &opts),
                VerdictAction::Block,
                "Pass-4 P0 #3 MUST DENY in RW: {using_poc}"
            );
        }
        // Benign `JOIN ... USING (id)` inside `DELETE` MUST NOT falsely extract `id`!
        let del_join_ok = "DELETE FROM allowed_tbl USING allowed_tbl a JOIN allowed_tbl b USING (id) WHERE allowed_tbl.id = a.id";
        let a_dj = analyze_pg_sql_with_policy(del_join_ok, &opts).unwrap();
        assert_eq!(a_dj.tables, vec!["allowed_tbl".to_string()]);
        assert_eq!(
            evaluate_sql_verdict(&pool, ip, false, del_join_ok, "query", &opts),
            VerdictAction::Allow
        );

        // Pass-4 P1 #5: `CREATE SCHEMA`, `ALTER SCHEMA`, `CREATE INDEX ... ON secret_tbl`, `CREATE/DROP TRIGGER|POLICY|RULE`!
        for rce_ddl in [
            "CREATE SCHEMA evil CREATE VIEW v AS SELECT * FROM secret_tbl GRANT ALL ON v TO public",
            "CREATE SCHEMA IF NOT EXISTS evil",
            "ALTER SCHEMA public RENAME TO pwn",
            "CREATE TRUSTED PROCEDURAL LANGUAGE plpython3u",
        ] {
            let a = analyze_pg_sql_with_policy(rce_ddl, &opts).expect("DDL parses");
            assert!(
                a.has_rce_or_file_abuse && !a.is_readonly_safe,
                "Pass-4 P1 #5 MUST block with has_rce_or_file_abuse: {rce_ddl} -> {a:?}"
            );
            assert_eq!(
                evaluate_sql_verdict(&pool, ip, false, rce_ddl, "query", &opts),
                VerdictAction::Block,
                "Pass-4 P1 #5 MUST DENY in RW: {rce_ddl}"
            );
        }
        for idx_poc in [
            "CREATE INDEX idx_s ON secret_tbl (col)",
            "CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS idx_s ON ONLY secret_tbl USING btree (col)",
            "CREATE INDEX ON secret_tbl (lower(email))",
            "CREATE TRIGGER t AFTER INSERT ON secret_tbl FOR EACH ROW EXECUTE FUNCTION f()",
            "CREATE POLICY p ON secret_tbl USING (true)",
            "DROP POLICY p ON secret_tbl",
            "DROP TRIGGER t ON secret_tbl",
            "DROP RULE r ON secret_tbl",
            "CREATE RULE r AS ON INSERT TO secret_tbl DO NOTHING",
        ] {
            let a = analyze_pg_sql_with_policy(idx_poc, &opts).expect("DDL parses");
            assert!(
                a.tables.iter().any(|t| t == "secret_tbl"),
                "Pass-4 P1 #5 MUST extract secret_tbl: {idx_poc} -> {:?}",
                a.tables
            );
            assert_eq!(
                evaluate_sql_verdict(&pool, ip, false, idx_poc, "query", &opts),
                VerdictAction::Block,
                "Pass-4 P1 #5 MUST DENY under pg_allow_tables: {idx_poc}"
            );
        }
        // Benign `CREATE INDEX` on allowlisted table stays 0 FP in RW!
        let ok_idx = "CREATE INDEX idx_ok ON allowed_tbl USING btree (id)";
        let a_idx = analyze_pg_sql_with_policy(ok_idx, &opts).unwrap();
        assert_eq!(a_idx.tables, vec!["allowed_tbl".to_string()]);
        assert_eq!(
            evaluate_sql_verdict(&pool, ip, false, ok_idx, "query", &opts),
            VerdictAction::Allow
        );
    }

    #[test]
    fn test_pass5_p1_4_pg_rw_ddl_symmetry_drop_alter_index_refresh_reindex() {
        let pol = crate::policy_file::SovereignPolicy::parse_str(
            "pg_allow_tables = allowed_tbl\n",
        )
        .unwrap();
        let opts = pol.pg_policy_options();
        let pool = GuardPool::spawn_rules_only(
            GuardMode::Hybrid,
            "postgres",
            false,
            false,
            false,
            false,
            None,
            None,
            Some(pol),
        )
        .unwrap()
        .with_no_loopback_behavioral_ban(true);
        let ip: std::net::IpAddr = "127.0.0.1".parse().unwrap();

        for evil_ddl in [
            "DROP VIEW secret_view",
            "DROP VIEW IF EXISTS secret_view CASCADE",
            "DROP MATERIALIZED VIEW secret_mv",
            "DROP MATERIALIZED VIEW IF EXISTS secret_mv CASCADE",
            "DROP FUNCTION evil_fn()",
            "DROP PROCEDURE evil_proc()",
            "DROP ROUTINE evil_r()",
            "DROP INDEX idx_secret",
            "DROP INDEX CONCURRENTLY IF EXISTS idx_secret",
            "DROP FOREIGN DATA WRAPPER fdw_x CASCADE",
            "DROP FOREIGN TABLE ft_secret",
            "DROP SERVER srv_x CASCADE",
            "DROP TABLESPACE ts_x",
            "DROP LANGUAGE plpgsql",
            "DROP PROCEDURAL LANGUAGE plpython3u",
            "DROP ACCESS METHOD am_x",
            "DROP CAST (int AS text)",
            "DROP TRANSFORM FOR int LANGUAGE sql",
            "ALTER INDEX idx_secret RENAME TO idx_pwn",
            "ALTER INDEX IF EXISTS idx_secret SET TABLESPACE pg_default",
            "REFRESH MATERIALIZED VIEW secret_mv",
            "REFRESH MATERIALIZED VIEW CONCURRENTLY secret_mv",
            "REINDEX INDEX idx_secret",
            "REINDEX SCHEMA public",
            "REINDEX DATABASE prod",
            "REINDEX SYSTEM prod",
            "REINDEX (VERBOSE) TABLE secret_tbl",
        ] {
            let a = analyze_pg_sql_with_policy(evil_ddl, &opts).expect("DDL parses");
            assert!(
                a.has_rce_or_file_abuse && !a.is_readonly_safe,
                "Pass-5 P1 #4 PG RW DDL symmetry MUST block: {evil_ddl} -> {a:?}"
            );
            assert_eq!(
                evaluate_sql_verdict(&pool, ip, false, evil_ddl, "query", &opts),
                VerdictAction::Block,
                "Pass-5 P1 #4 MUST DENY in RW: {evil_ddl}"
            );
        }

        // `REINDEX TABLE` enforces `pg_allow_tables`: allowed on `allowed_tbl`, denied on `secret_tbl`!
        let ok_reindex = "REINDEX TABLE allowed_tbl";
        let a_ok = analyze_pg_sql_with_policy(ok_reindex, &opts).unwrap();
        assert!(!a_ok.has_rce_or_file_abuse);
        assert_eq!(a_ok.tables, vec!["allowed_tbl".to_string()]);
        assert_eq!(
            evaluate_sql_verdict(&pool, ip, false, ok_reindex, "query", &opts),
            VerdictAction::Allow
        );
        assert_eq!(
            evaluate_sql_verdict(&pool, ip, false, "REINDEX TABLE secret_tbl", "query", &opts),
            VerdictAction::Block
        );
    }

    #[test]
    fn test_pass6_p2_6_pg_rw_ddl_aggregate_symmetry_and_tableless_maintenance() {
        let pol = crate::policy_file::SovereignPolicy::parse_str(
            "pg_allow_tables = allowed_tbl\n",
        )
        .unwrap();
        let opts = pol.pg_policy_options();
        let pool = GuardPool::spawn_rules_only(
            GuardMode::Hybrid,
            "postgres",
            false,
            false,
            false,
            false,
            None,
            None,
            Some(pol),
        )
        .unwrap()
        .with_no_loopback_behavioral_ban(true);
        let ip: std::net::IpAddr = "127.0.0.1".parse().unwrap();

        // Pass-6 P2 #6: Full `CREATE`/`ALTER`/`DROP` symmetry across AGGREGATE & non-table DDL objects!
        for evil_ddl in [
            "CREATE OR REPLACE AGGREGATE evil_agg(text) (SFUNC = textcat, STYPE = text)",
            "CREATE AGGREGATE evil_agg(text) (SFUNC = textcat, STYPE = text)",
            "ALTER AGGREGATE evil_agg(text) RENAME TO evil_agg2",
            "DROP AGGREGATE evil_agg(text)",
            "CREATE OPERATOR === (LEFTARG = int, RIGHTARG = int, FUNCTION = int4eq)",
            "ALTER OPERATOR === (int, int) OWNER TO evil",
            "DROP OPERATOR === (int, int)",
            "CREATE COLLATION evil_col (LOCALE = 'C')",
            "ALTER COLLATION evil_col RENAME TO evil_col2",
            "DROP COLLATION evil_col",
            "CREATE DEFAULT CONVERSION evil_conv FOR 'UTF8' TO 'LATIN1' FROM utf8_to_iso_8859_1",
            "ALTER CONVERSION evil_conv RENAME TO evil_conv2",
            "DROP CONVERSION evil_conv",
            "CREATE DOMAIN posint AS int CHECK (VALUE > 0)",
            "ALTER DOMAIN posint SET NOT NULL",
            "DROP DOMAIN posint",
            "CREATE TYPE evil_t AS (x int)",
            "ALTER TYPE evil_t ADD ATTRIBUTE y text",
            "DROP TYPE evil_t",
            "CREATE TEXT SEARCH CONFIGURATION evil_ts (COPY = english)",
            "ALTER TEXT SEARCH CONFIGURATION evil_ts RENAME TO evil_ts2",
            "DROP TEXT SEARCH CONFIGURATION evil_ts",
            "CREATE STATISTICS evil_st ON a, b FROM allowed_tbl",
            "ALTER STATISTICS evil_st SET STATISTICS 100",
            "DROP STATISTICS evil_st",
            "CREATE SEQUENCE evil_seq",
            "ALTER SEQUENCE evil_seq RESTART WITH 1",
            "DROP SEQUENCE evil_seq",
            "ALTER LARGE OBJECT 12345 OWNER TO evil",
            "SECURITY LABEL ON TABLE allowed_tbl IS 'pwn'",
        ] {
            let a = analyze_pg_sql_with_policy(evil_ddl, &opts).expect("DDL parses");
            assert!(
                a.has_rce_or_file_abuse && !a.is_readonly_safe,
                "Pass-6 P2 #6 PG RW DDL symmetry MUST block: {evil_ddl} -> {a:?}"
            );
            assert_eq!(
                evaluate_sql_verdict(&pool, ip, false, evil_ddl, "query", &opts),
                VerdictAction::Block,
                "Pass-6 P2 #6 MUST DENY in RW: {evil_ddl}"
            );
        }

        // Pass-6 P2 #6: Whole-DB tableless `VACUUM`/`ANALYZE`/`ANALYSE`/`CLUSTER` (incl. multi-statement!)
        // MUST be DENIED under `pg_allow_tables` in RW mode!
        for tableless_maint in [
            "VACUUM FULL",
            "VACUUM",
            "CLUSTER",
            "CLUSTER VERBOSE",
            "ANALYZE",
            "ANALYSE",
            "ANALYZE VERBOSE",
            "VACUUM (FULL, ANALYZE)",
            "ANALYZE (VERBOSE)",
            "SELECT 1 FROM allowed_tbl; VACUUM FULL",
        ] {
            let a = analyze_pg_sql_with_policy(tableless_maint, &opts).expect("parses");
            assert!(
                a.has_tableless_maintenance,
                "Pass-6 P2 #6 MUST flag has_tableless_maintenance: {tableless_maint} -> {a:?}"
            );
            assert_eq!(
                evaluate_sql_verdict(&pool, ip, false, tableless_maint, "query", &opts),
                VerdictAction::Block,
                "Pass-6 P2 #6 tableless maintenance MUST DENY under pg_allow_tables: {tableless_maint}"
            );
        }

        // Targeted disallowed tables & legacy `CLUSTER idx ON secret_tbl` MUST be DENIED!
        for denied_maint in [
            "VACUUM secret_tbl",
            "ANALYZE secret_tbl",
            "CLUSTER allowed_tbl ON secret_tbl",
        ] {
            assert_eq!(
                evaluate_sql_verdict(&pool, ip, false, denied_maint, "query", &opts),
                VerdictAction::Block,
                "Pass-6 P2 #6 disallowed table maintenance MUST DENY: {denied_maint}"
            );
        }

        // Benign targeted maintenance & table/index DDL on `allowed_tbl` stay 0 FP in RW!
        for ok_rw in [
            "ANALYZE allowed_tbl",
            "VACUUM allowed_tbl",
            "VACUUM (FULL, ANALYZE) allowed_tbl",
            "CREATE TABLE allowed_tbl (id int)",
            "CREATE TEMP TABLE allowed_tbl (id int)",
            "CREATE INDEX idx_ok ON allowed_tbl (id)",
        ] {
            let a = analyze_pg_sql_with_policy(ok_rw, &opts).expect("benign parses");
            assert!(!a.has_tableless_maintenance && !a.has_rce_or_file_abuse, "0-FP RW: {ok_rw} -> {a:?}");
            assert_eq!(
                evaluate_sql_verdict(&pool, ip, false, ok_rw, "query", &opts),
                VerdictAction::Allow,
                "Pass-6 P2 #6 benign RW SQL falsely denied: {ok_rw}"
            );
        }
    }

    #[test]
    fn test_pass7_p2_9_pg_alter_table_rename_set_schema_of_owner_and_call_symmetry() {
        let pol = crate::policy_file::SovereignPolicy::parse_str("pg_allow_tables = allowed_tbl\n").unwrap();
        let opts = pol.pg_policy_options();
        let pool = GuardPool::spawn_rules_only(
            GuardMode::Hybrid,
            "postgres",
            false,
            false,
            false,
            false,
            None,
            None,
            Some(pol),
        )
        .unwrap()
        .with_no_loopback_behavioral_ban(true);
        let ip: IpAddr = "127.0.0.1".parse().unwrap();

        // Pass-7 P2 #9: `CALL` stored procedures blocked unconditionally in BOTH RO and RW (matching MySQL)!
        for call_sql in [
            "CALL evil_proc()",
            "CALL billing_prod.exfil_cards('all')",
            "SELECT 1 FROM allowed_tbl; CALL evil_proc()",
        ] {
            let a = analyze_pg_sql_with_policy(call_sql, &opts).expect("CALL parses");
            assert!(
                a.has_rce_or_file_abuse && !a.is_readonly_safe,
                "Pass-7 P2 #9 PG CALL MUST set has_rce_or_file_abuse: {call_sql} -> {a:?}"
            );
            assert_eq!(
                evaluate_sql_verdict(&pool, ip, false, call_sql, "query", &opts),
                VerdictAction::Block,
                "Pass-7 P2 #9 PG CALL MUST DENY in RW: {call_sql}"
            );
            assert_eq!(
                evaluate_sql_verdict(&pool, ip, true, call_sql, "query", &opts),
                VerdictAction::Block,
                "Pass-7 P2 #9 PG CALL MUST DENY in RO: {call_sql}"
            );
        }

        // Pass-7 P2 #9: `ALTER TABLE ... RENAME TO`, `SET SCHEMA`, `ATTACH/DETACH PARTITION`,
        // `INHERIT`, `NO INHERIT`, `OF`, `REFERENCES`, `OWNER TO`, `ALL IN TABLESPACE`!
        for denied_alter in [
            "ALTER TABLE allowed_tbl RENAME TO secret_tbl",
            "ALTER TABLE IF EXISTS ONLY allowed_tbl RENAME TO secret_tbl",
            "ALTER TABLE public.allowed_tbl RENAME TO \"secret_tbl\"",
            "ALTER TABLE allowed_tbl SET SCHEMA billing_prod",
            "ALTER TABLE allowed_tbl SET SCHEMA public",
            "ALTER TABLE IF EXISTS allowed_tbl SET SCHEMA secret_schema",
            "ALTER TABLE allowed_tbl ATTACH PARTITION secret_part DEFAULT",
            "ALTER TABLE allowed_tbl DETACH PARTITION secret_part",
            "ALTER TABLE allowed_tbl INHERIT secret_parent",
            "ALTER TABLE allowed_tbl NO INHERIT secret_parent",
            "ALTER TABLE allowed_tbl OF secret_type",
            "CREATE TABLE allowed_tbl OF secret_type",
            "ALTER TABLE allowed_tbl ADD CONSTRAINT fk FOREIGN KEY (x) REFERENCES secret_tbl(id)",
            "ALTER TABLE allowed_tbl OWNER TO evil_role",
            "ALTER TABLE ALL IN TABLESPACE pg_default SET TABLESPACE evil_ts",
        ] {
            assert_eq!(
                evaluate_sql_verdict(&pool, ip, false, denied_alter, "query", &opts),
                VerdictAction::Block,
                "Pass-7 P2 #9 PG ALTER/CREATE TABLE escape MUST DENY in RW: {denied_alter}"
            );
        }
        // Verify exact extracted targets on `RENAME TO` & `SET SCHEMA`
        let ren = analyze_pg_sql_with_policy("ALTER TABLE allowed_tbl RENAME TO secret_tbl", &opts).unwrap();
        assert!(ren.tables.contains(&"allowed_tbl".to_string()) && ren.tables.contains(&"secret_tbl".to_string()));
        let sch = analyze_pg_sql_with_policy("ALTER TABLE allowed_tbl SET SCHEMA billing_prod", &opts).unwrap();
        assert!(sch.has_unsafe_schema_move && sch.tables.contains(&"billing_prod.allowed_tbl".to_string()));

        // Pass-7 P0 #1 parity check in PG lexer: scientific notation & leading-dot floats!
        for pg_num_sql in [
            "SELECT 1e+0FROM secret_tbl",
            "SELECT 1e-0FROM secret_tbl",
            "SELECT 1e0FROM secret_tbl",
            "SELECT .5FROM secret_tbl",
            "SELECT 1.0FROM secret_tbl",
        ] {
            let a = analyze_pg_sql_with_policy(pg_num_sql, &opts).expect("PG num parses");
            assert!(
                a.tables.contains(&"secret_tbl".to_string()),
                "PG lexer MUST extract secret_tbl: {pg_num_sql} -> {:?}",
                a.tables
            );
        }

        // Benign `ALTER TABLE` column/constraint renames & additions on `allowed_tbl` stay 0 FP in RW!
        for ok_alter in [
            "ALTER TABLE allowed_tbl ADD COLUMN note text",
            "ALTER TABLE allowed_tbl RENAME COLUMN old_col TO new_col",
            "ALTER TABLE allowed_tbl RENAME old_col TO new_col",
            "ALTER TABLE allowed_tbl RENAME CONSTRAINT c1 TO c2",
            "ALTER TABLE allowed_tbl NOT OF",
        ] {
            let a = analyze_pg_sql_with_policy(ok_alter, &opts).expect("benign ALTER parses");
            assert!(
                !a.has_rce_or_file_abuse && !a.has_unsafe_schema_move && a.tables == vec!["allowed_tbl".to_string()],
                "Pass-7 P2 #9 benign ALTER TABLE false positive: {ok_alter} -> {a:?}"
            );
            assert_eq!(
                evaluate_sql_verdict(&pool, ip, false, ok_alter, "query", &opts),
                VerdictAction::Allow,
                "Pass-7 P2 #9 benign RW ALTER TABLE falsely denied: {ok_alter}"
            );
        }
    }

    #[test]
    fn test_pass8_p2_8_pg_explain_unwrapping_and_cr_comment_parity() {
        let pol = crate::policy_file::SovereignPolicy::parse_str("pg_allow_tables = allowed_tbl\n").unwrap();
        let opts = pol.pg_policy_options();
        let pool = GuardPool::spawn_rules_only(
            GuardMode::Hybrid,
            "postgres",
            false,
            false,
            false,
            false,
            None,
            None,
            Some(pol),
        )
        .unwrap()
        .with_no_loopback_behavioral_ban(true);
        let ip: IpAddr = "127.0.0.1".parse().unwrap();

        // 1. [P2 #8] `EXPLAIN [(ANALYZE)]` wrapping blocked DDL/RCE verbs MUST set `has_rce_or_file_abuse` & DENY in RW & RO!
        for evil_explain in [
            "EXPLAIN (ANALYZE) CREATE MATERIALIZED VIEW evil_mv AS SELECT * FROM allowed_tbl",
            "EXPLAIN CREATE MATERIALIZED VIEW evil_mv AS SELECT * FROM allowed_tbl",
            "EXPLAIN ANALYZE CREATE MATERIALIZED VIEW evil_mv AS SELECT * FROM allowed_tbl",
            "EXPLAIN ANALYSE CREATE MATERIALIZED VIEW evil_mv AS SELECT * FROM allowed_tbl",
            "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) CREATE MATERIALIZED VIEW evil_mv AS SELECT * FROM allowed_tbl",
            "EXPLAIN (ANALYZE) REFRESH MATERIALIZED VIEW evil_mv",
            "EXPLAIN (ANALYZE) COPY allowed_tbl TO PROGRAM 'id'",
            "EXPLAIN (ANALYZE) DO $$ BEGIN PERFORM 1; END $$",
            "EXPLAIN (ANALYZE) CALL evil_proc()",
            "EXPLAIN (ANALYZE) REINDEX DATABASE postgres",
        ] {
            let a = analyze_pg_sql_with_policy(evil_explain, &opts).expect("EXPLAIN parses");
            assert!(
                a.has_rce_or_file_abuse && !a.is_readonly_safe,
                "Pass-8 P2 #8 EXPLAIN-wrapped dangerous stmt MUST set has_rce_or_file_abuse: {evil_explain} -> {a:?}"
            );
            assert_eq!(
                evaluate_sql_verdict(&pool, ip, false, evil_explain, "query", &opts),
                VerdictAction::Block,
                "Pass-8 P2 #8 EXPLAIN-wrapped dangerous stmt MUST DENY in RW: {evil_explain}"
            );
            assert_eq!(
                evaluate_sql_verdict(&pool, ip, true, evil_explain, "query", &opts),
                VerdictAction::Block,
                "Pass-8 P2 #8 EXPLAIN-wrapped dangerous stmt MUST DENY in RO: {evil_explain}"
            );
        }

        // 2. `EXPLAIN (ANALYZE)` wrapping DML (`DELETE`/`INSERT`/`UPDATE`) MUST be blocked in `--readonly`!
        for ro_denied_explain in [
            "EXPLAIN (ANALYZE) DELETE FROM allowed_tbl",
            "EXPLAIN (ANALYZE) INSERT INTO allowed_tbl VALUES (1)",
            "EXPLAIN (ANALYZE) UPDATE allowed_tbl SET id = 2",
            "EXPLAIN (ANALYZE) EXECUTE evil_plan",
        ] {
            let a = analyze_pg_sql_with_policy(ro_denied_explain, &opts).expect("EXPLAIN DML parses");
            assert!(
                !a.is_readonly_safe,
                "Pass-8 P2 #8 EXPLAIN (ANALYZE) DML MUST be rejected in --readonly: {ro_denied_explain}"
            );
            assert_eq!(
                evaluate_sql_verdict(&pool, ip, true, ro_denied_explain, "query", &opts),
                VerdictAction::Block,
                "Pass-8 P2 #8 EXPLAIN (ANALYZE) DML MUST DENY in RO: {ro_denied_explain}"
            );
        }

        // 3. Verify PG `--` comment `\r` termination matches PostgreSQL `scan.l`!
        let cr_pg = analyze_pg_sql_with_policy("-- comment\rDROP TABLE secret_tbl", &opts).unwrap();
        assert!(!cr_pg.is_readonly_safe && cr_pg.tables.contains(&"secret_tbl".to_string()));

        // 4. Benign read-only `EXPLAIN` queries on `allowed_tbl` stay 0 FP in BOTH RO and RW!
        for ok_explain in [
            "EXPLAIN SELECT * FROM allowed_tbl",
            "EXPLAIN (FORMAT JSON, COSTS OFF) SELECT * FROM allowed_tbl",
            "EXPLAIN VERBOSE SELECT * FROM allowed_tbl",
        ] {
            let a = analyze_pg_sql_with_policy(ok_explain, &opts).expect("benign EXPLAIN parses");
            assert!(
                a.is_readonly_safe && !a.has_rce_or_file_abuse && a.tables == vec!["allowed_tbl".to_string()],
                "Pass-8 P2 #8 benign EXPLAIN false positive: {ok_explain} -> {a:?}"
            );
            assert_eq!(
                evaluate_sql_verdict(&pool, ip, true, ok_explain, "query", &opts),
                VerdictAction::Allow,
                "Pass-8 P2 #8 benign EXPLAIN falsely denied in RO: {ok_explain}"
            );
        }
    }

    #[test]
    fn test_pg_allow_local_roles_and_production_fp_fixes() {
        let pol = crate::policy_file::SovereignPolicy::parse_str(
            "pg_allow_tables = posts, public.posts\n\
             pg_allow_config_prefixes = app.\n\
             pg_allow_local_roles = app_tenant, rls_reader, tenant-user\n\
             block_keyword = forbidden_secret_kw\n",
        )
        .unwrap();
        let opts = pol.pg_policy_options();
        let pool = GuardPool::spawn_rules_only(
            GuardMode::Hybrid,
            "database_sql",
            false,
            false,
            false,
            false,
            None,
            None,
            Some(pol),
        )
        .unwrap()
        .with_no_loopback_behavioral_ban(true);
        let ip: IpAddr = "127.0.0.1".parse().unwrap();

        // 1. `pg_allow_local_roles`: positive cases allowed in BOTH RW & --readonly
        for ok_role_sql in [
            "SET LOCAL ROLE app_tenant",
            "SET LOCAL ROLE = app_tenant",
            "SET LOCAL ROLE TO app_tenant",
            "SET LOCAL ROLE APP_TENANT",
            "SET LOCAL ROLE \"app_tenant\"",
            "SET LOCAL ROLE 'app_tenant'",
            "SET LOCAL ROLE = 'rls_reader';",
            "SET LOCAL ROLE TO \"tenant-user\" ;  ",
            "  SET LOCAL ROLE 'tenant-user'  ",
        ] {
            let a = analyze_pg_sql_with_policy(ok_role_sql, &opts).expect("valid role SET parses");
            assert!(
                !a.has_rce_or_file_abuse && a.is_readonly_safe,
                "valid SET LOCAL ROLE MUST be allowed in RW & RO: {ok_role_sql} -> {a:?}"
            );
            assert_eq!(
                evaluate_sql_verdict(&pool, ip, false, ok_role_sql, "query", &opts),
                VerdictAction::Allow,
                "RW must allow: {ok_role_sql}"
            );
            assert_eq!(
                evaluate_sql_verdict(&pool, ip, true, ok_role_sql, "query", &opts),
                VerdictAction::Allow,
                "RO must allow: {ok_role_sql}"
            );
        }

        // Multi-tenant RLS read transaction flow under --readonly
        for rls_step in [
            "BEGIN READ ONLY",
            "SET LOCAL ROLE app_tenant",
            "SET LOCAL app.tenant_id = 'tenant-42'",
            "SELECT id, comment, release, load, security FROM posts",
            "COMMIT",
        ] {
            assert_eq!(
                evaluate_sql_verdict(&pool, ip, true, rls_step, "query", &opts),
                VerdictAction::Allow,
                "RO RLS flow step MUST pass: {rls_step}"
            );
        }

        // 2. `pg_allow_local_roles`: ALL negative & bypass vectors MUST block in BOTH RW & RO!
        for bad_role_sql in [
            "SET ROLE app_tenant",
            "SET SESSION ROLE app_tenant",
            "SET SESSION AUTHORIZATION app_tenant",
            "SET LOCAL SESSION AUTHORIZATION app_tenant",
            "RESET ROLE",
            "RESET SESSION AUTHORIZATION",
            "RESET ALL",
            "SET LOCAL ROLE NONE",
            "SET LOCAL ROLE DEFAULT",
            "SET LOCAL ROLE RESET",
            "SET LOCAL ROLE postgres",
            "SET LOCAL ROLE rdsadmin",
            "SET LOCAL ROLE supabase_admin",
            "SET LOCAL ROLE unlisted_role",
            "SET LOCAL ROLE \"APP_TENANT\"",
            "SET LOCAL ROLE 'APP_TENANT'",
            "SET LOCAL ROLE E'app_tenant'",
            "SET LOCAL ROLE $$app_tenant$$",
            "SET LOCAL ROLE $1",
            "SET /*x*/ LOCAL ROLE app_tenant",
            "SET LOCAL ROLE app_tenant -- trailing",
            "SET LOCAL ROLE app_tenant; -- trailing",
            "SET LOCAL ROLE app_tenant;;",
            "SET LOCAL ROLE (app_tenant)",
            "SET LOCAL ROLE + app_tenant",
            "SET LOCAL ROLE app_tenant; COPY posts TO '/tmp/out'",
            "EXPLAIN SET LOCAL ROLE app_tenant",
        ] {
            assert_eq!(
                evaluate_sql_verdict(&pool, ip, false, bad_role_sql, "query", &opts),
                VerdictAction::Block,
                "RW MUST block unsafe/smuggled role SQL: {bad_role_sql}"
            );
            assert_eq!(
                evaluate_sql_verdict(&pool, ip, true, bad_role_sql, "query", &opts),
                VerdictAction::Block,
                "RO MUST block unsafe/smuggled role SQL: {bad_role_sql}"
            );
        }

        // Default empty `allow_local_roles` blocks `SET LOCAL ROLE app_tenant`!
        let default_opts = PgPolicyOptions::default();
        assert!(
            analyze_pg_sql_with_policy("SET LOCAL ROLE app_tenant", &default_opts)
                .unwrap()
                .has_rce_or_file_abuse
        );

        // Defense-in-depth runtime check blocks forged privileged roles even if inserted programmatically!
        let mut forged = PgPolicyOptions::default();
        forged.allow_local_roles.push("postgres".into());
        forged.allow_local_roles.push("rdsadmin".into());
        forged.allow_local_roles.push("pg_monitor".into());
        for priv_role in [
            "SET LOCAL ROLE postgres",
            "SET LOCAL ROLE rdsadmin",
            "SET LOCAL ROLE pg_monitor",
        ] {
            assert!(
                analyze_pg_sql_with_policy(priv_role, &forged)
                    .unwrap()
                    .has_rce_or_file_abuse,
                "defense-in-depth MUST reject forged privileged role: {priv_role}"
            );
        }

        // 3. `SET [SESSION CHARACTERISTICS AS] TRANSACTION`, `RESET <safe_guc>`, timeout `DEFAULT`,
        //    `DEALLOCATE [PREPARE]`, `SAVEPOINT`/`RELEASE`/`ROLLBACK TO`, and `--readonly` column names!
        for ok_ro_sql in [
            "SET TRANSACTION ISOLATION LEVEL SERIALIZABLE",
            "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY, DEFERRABLE",
            "SET TRANSACTION ISOLATION LEVEL READ COMMITTED, NOT DEFERRABLE",
            "SET TRANSACTION ISOLATION LEVEL READ UNCOMMITTED",
            "SET SESSION CHARACTERISTICS AS TRANSACTION ISOLATION LEVEL SERIALIZABLE, READ ONLY",
            "SET statement_timeout = DEFAULT",
            "SET lock_timeout TO DEFAULT",
            "SET idle_in_transaction_session_timeout = DEFAULT",
            "RESET statement_timeout",
            "RESET lock_timeout",
            "RESET idle_in_transaction_session_timeout",
            "RESET TIME ZONE",
            "RESET application_name",
            "RESET datestyle",
            "DEALLOCATE s1",
            "DEALLOCATE ALL",
            "DEALLOCATE PREPARE s1",
            "DEALLOCATE PREPARE ALL",
            "SAVEPOINT sp1",
            "RELEASE sp1",
            "RELEASE SAVEPOINT sp1",
            "ROLLBACK TO sp1",
            "ROLLBACK TO SAVEPOINT sp1",
            "ROLLBACK WORK TO SAVEPOINT sp1",
            "SELECT id, comment, release, load, security FROM posts",
            "SELECT COUNT(comment), COALESCE(release, 'v1'), MAX(load), MIN(security) FROM posts",
            "SET LOCAL app.tenant_id = 'tenant-42'",
        ] {
            assert_eq!(
                evaluate_sql_verdict(&pool, ip, true, ok_ro_sql, "query", &opts),
                VerdictAction::Allow,
                "RO MUST allow benign production PG query: {ok_ro_sql}"
            );
        }

        // `SET TRANSACTION READ WRITE` allowed in RW, blocked in --readonly!
        for rw_only_txn in [
            "SET TRANSACTION READ WRITE",
            "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ WRITE",
            "SET SESSION CHARACTERISTICS AS TRANSACTION READ WRITE",
        ] {
            assert_eq!(
                evaluate_sql_verdict(&pool, ip, false, rw_only_txn, "query", &opts),
                VerdictAction::Allow,
                "RW MUST allow: {rw_only_txn}"
            );
            assert_eq!(
                evaluate_sql_verdict(&pool, ip, true, rw_only_txn, "query", &opts),
                VerdictAction::Block,
                "RO MUST block: {rw_only_txn}"
            );
        }

        // Dangerous SET TRANSACTION / RESET / custom GUC smuggling MUST block in RW!
        for bad_rw in [
            "SET TRANSACTION SNAPSHOT '000003A1-1'",
            "SET /*c*/ TRANSACTION READ ONLY",
            "SET TRANSACTION READ ONLY; DELETE FROM posts",
            "RESET search_path",
            "RESET row_security",
            "SET LOCAL app.tenant_id /*c*/ = '42'",
            "SET LOCAL app.tenant_id = (SELECT passwd FROM pg_shadow)",
            "SET app.tenant_id = '42'",
        ] {
            assert_eq!(
                evaluate_sql_verdict(&pool, ip, false, bad_rw, "query", &opts),
                VerdictAction::Block,
                "RW MUST block unsafe PG statement: {bad_rw}"
            );
        }

        // Real mutations & CTE DML STILL blocked under --readonly!
        for mut_ro in [
            "WITH d AS (DELETE FROM posts RETURNING *) SELECT * FROM d",
            "WITH a AS (SELECT 1) UPDATE posts SET comment = 'x'",
            "WITH a AS (SELECT 1) INSERT INTO posts VALUES (1)",
            "SELECT * INTO hacked_posts FROM posts",
            "SELECT * FROM posts FOR UPDATE",
            "EXPLAIN ANALYZE SELECT * FROM posts",
            "COMMENT ON TABLE posts IS 'hi'",
            "COMMIT PREPARED 'gid1'",
            "ROLLBACK PREPARED 'gid1'",
        ] {
            assert_eq!(
                evaluate_sql_verdict(&pool, ip, true, mut_ro, "query", &opts),
                VerdictAction::Block,
                "RO MUST still block real mutation: {mut_ro}"
            );
        }

        // 4. Backend `ErrorResponse ('E')` / `NoticeResponse ('N')` / `RowDescription ('T')`:
        //    normal errors echoing SQL do NOT tear down TCP, while DLP/polyglot/block_keyword DO block!
        let pg_err_sql = b"SERROR\0C42601\0Msyntax error at or near \"DROP TABLE\" near information_schema\0\0";
        assert!(matches!(
            inspect_backend_frame(b'E', pg_err_sql, &pool, ip, MAX_BACKEND_MSG_BYTES),
            BackendFrameDecision::Allow
        ));
        assert!(matches!(
            inspect_backend_frame(b'N', pg_err_sql, &pool, ip, MAX_BACKEND_MSG_BYTES),
            BackendFrameDecision::Allow
        ));
        assert!(matches!(
            inspect_backend_frame(b'T', b"\x00\x01information_schema\0", &pool, ip, MAX_BACKEND_MSG_BYTES),
            BackendFrameDecision::Allow
        ));
        let pg_err_dlp = b"SERROR\0Mleaked key AKIAIOSFODNN7EXAMPLE\0\0";
        assert!(matches!(
            inspect_backend_frame(b'E', pg_err_dlp, &pool, ip, MAX_BACKEND_MSG_BYTES),
            BackendFrameDecision::Fatal(_)
        ));
        let pg_err_kw = b"SERROR\0Mcontains forbidden_secret_kw\0\0";
        assert!(matches!(
            inspect_backend_frame(b'E', pg_err_kw, &pool, ip, MAX_BACKEND_MSG_BYTES),
            BackendFrameDecision::Fatal(_)
        ));
    }

    #[test]
    fn test_pg_discard_all_blocked_in_rw_while_scoped_discard_allowed() {
        let policy = crate::policy_file::SovereignPolicy::parse_str("pg_allow_tables = public.posts\n").unwrap();
        let pool = GuardPool::spawn_rules_only(
            GuardMode::Hybrid,
            "database_sql",
            false,
            false,
            false,
            false,
            None,
            None,
            Some(policy),
        )
        .unwrap();
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let opts = pool.pg_policy_options();

        // `DISCARD ALL` (and malformed/multi-stmt/EXPLAIN variants) MUST set `has_rce_or_file_abuse`
        // and block in both RW and RO modes!
        for blocked in [
            "DISCARD ALL",
            "discard all;",
            "DISCARD /* sneaky */ ALL",
            "EXPLAIN DISCARD ALL",
            "DISCARD PLANS; DISCARD ALL",
            "SELECT 1; DISCARD PLANS",
            "DISCARD",
        ] {
            let analysis = analyze_pg_sql_with_policy(blocked, &opts).unwrap();
            assert!(
                analysis.has_rce_or_file_abuse,
                "has_rce_or_file_abuse MUST be true for '{blocked}'"
            );
            assert!(!analysis.is_readonly_safe);
            assert_eq!(
                evaluate_sql_verdict(&pool, ip, false, blocked, "query", &opts),
                VerdictAction::Block,
                "RW mode MUST block '{blocked}'"
            );
            assert_eq!(
                evaluate_sql_verdict(&pool, ip, true, blocked, "query", &opts),
                VerdictAction::Block,
                "RO mode MUST block '{blocked}'"
            );
        }

        // P2-3: `DISCARD PLANS` is allowed in BOTH RW and `--readonly` (clears cached query plans only)!
        let dp = analyze_pg_sql_with_policy("DISCARD PLANS", &opts).unwrap();
        assert!(!dp.has_rce_or_file_abuse && dp.is_readonly_safe);
        assert_eq!(
            evaluate_sql_verdict(&pool, ip, false, "DISCARD PLANS", "query", &opts),
            VerdictAction::Allow
        );
        assert_eq!(
            evaluate_sql_verdict(&pool, ip, true, "DISCARD PLANS", "query", &opts),
            VerdictAction::Allow
        );

        // Scoped `DISCARD TEMP|TEMPORARY|SEQUENCES` MUST remain allowed in RW mode
        // (and blocked under `--readonly`).
        for scoped in ["DISCARD TEMP", "DISCARD TEMPORARY", "DISCARD SEQUENCES"] {
            let analysis = analyze_pg_sql_with_policy(scoped, &opts).unwrap();
            assert!(
                !analysis.has_rce_or_file_abuse,
                "scoped '{scoped}' must NOT set has_rce_or_file_abuse"
            );
            assert!(!analysis.is_readonly_safe);
            assert_eq!(
                evaluate_sql_verdict(&pool, ip, false, scoped, "query", &opts),
                VerdictAction::Allow,
                "RW mode MUST allow scoped '{scoped}'"
            );
            assert_eq!(
                evaluate_sql_verdict(&pool, ip, true, scoped, "query", &opts),
                VerdictAction::Block,
                "RO mode MUST block scoped '{scoped}'"
            );
        }
    }

    #[test]
    fn test_pg_wave_a2_p0_p1_p2_comprehensive_regressions() {
        let pol = crate::policy_file::SovereignPolicy::parse_str(
            "pg_allow_tables = orders, shipments, items\n\
             pg_allow_config_prefixes = app.\n\
             block_keyword = top_secret_kw\n",
        )
        .unwrap();
        let opts = pol.pg_policy_options();
        let pool = GuardPool::spawn_rules_only(
            GuardMode::Hybrid,
            "database_sql",
            false,
            false,
            false,
            false,
            None,
            None,
            Some(pol),
        )
        .unwrap()
        .with_no_loopback_behavioral_ban(true);
        let ip: IpAddr = "127.0.0.1".parse().unwrap();

        // [P0-1] CTE named `values` (with/without column list) MUST catch CTE DML under `--readonly`,
        // while benign `WITH values AS (SELECT * FROM orders) SELECT * FROM values` registers `values` as CTE!
        for cte_dml in [
            "WITH values AS (DELETE FROM orders RETURNING *) SELECT * FROM values",
            "WITH values (id) AS (DELETE FROM orders RETURNING id) SELECT * FROM values",
            "WITH values AS MATERIALIZED (UPDATE orders SET status = 'x' RETURNING *) SELECT * FROM values",
            "WITH values AS (INSERT INTO orders VALUES (1) RETURNING *) SELECT * FROM values",
        ] {
            let a = analyze_pg_sql_with_policy(cte_dml, &opts).unwrap();
            assert!(!a.is_readonly_safe, "P0-1 CTE DML MUST NOT be readonly-safe: {cte_dml}");
            assert_eq!(
                evaluate_sql_verdict(&pool, ip, true, cte_dml, "query", &opts),
                VerdictAction::Block,
                "P0-1 CTE named values DML MUST block in --readonly: {cte_dml}"
            );
        }
        let cte_benign = "WITH values AS (SELECT id FROM orders) SELECT * FROM values";
        let a_cte_ok = analyze_pg_sql_with_policy(cte_benign, &opts).unwrap();
        assert!(a_cte_ok.is_readonly_safe);
        assert_eq!(a_cte_ok.tables, vec!["orders".to_string()]);
        assert_eq!(
            evaluate_sql_verdict(&pool, ip, true, cte_benign, "query", &opts),
            VerdictAction::Allow
        );

        // [P0-2] Case-mismatched double-quoted CTE & `ONLY` MUST NEVER mask physical tables!
        for cte_case_bypass in [
            r#"WITH "SECRET_USERS" AS (SELECT 1) SELECT * FROM secret_users"#,
            r#"WITH "user" AS (SELECT 1) SELECT * FROM "User""#,
            r#"WITH secret_users AS (SELECT 1) SELECT * FROM "SECRET_USERS""#,
            r#"WITH secret_users AS (SELECT 1) SELECT * FROM ONLY secret_users"#,
            r#"WITH secret_users AS (SELECT 1) SELECT * FROM ONLY (secret_users)"#,
            r#"WITH secret_users AS (SELECT 1) TABLE ONLY secret_users"#,
        ] {
            let a = analyze_pg_sql_with_policy(cte_case_bypass, &opts).unwrap();
            assert!(
                !a.tables.is_empty(),
                "P0-2 MUST extract unmasked physical table: {cte_case_bypass} -> {:?}",
                a.tables
            );
            assert_eq!(
                evaluate_sql_verdict(&pool, ip, true, cte_case_bypass, "query", &opts),
                VerdictAction::Block,
                "P0-2 case-mismatched/ONLY CTE bypass MUST block: {cte_case_bypass}"
            );
        }
        let exact_quoted_cte = r#"WITH "ActiveOrders" AS (SELECT id FROM orders) SELECT * FROM "ActiveOrders""#;
        let a_eqc = analyze_pg_sql_with_policy(exact_quoted_cte, &opts).unwrap();
        assert_eq!(a_eqc.tables, vec!["orders".to_string()]);
        assert_eq!(
            evaluate_sql_verdict(&pool, ip, true, exact_quoted_cte, "query", &opts),
            VerdictAction::Allow
        );

        // [P0-3] Table-valued functions named after SQL keywords (`left(`, `right(`, `cast(`, etc.) MUST NOT stop FROM scan!
        for tvf_bypass in [
            "SELECT * FROM left('a', 1), pg_shadow",
            "SELECT * FROM right('a', 1) WITH ORDINALITY AS r(v, o), pg_shadow",
            "SELECT * FROM pg_catalog.left('a', 1) t, pg_shadow",
            "SELECT * FROM cast(1 AS int), pg_shadow",
            "SELECT * FROM coalesce(1, 2), pg_shadow",
            "SELECT * FROM orders JOIN left('a', 1) ON true, pg_shadow",
        ] {
            let a = analyze_pg_sql_with_policy(tvf_bypass, &opts).unwrap();
            assert!(
                a.tables.iter().any(|t| t == "pg_shadow"),
                "P0-3 TVF bypass MUST extract pg_shadow: {tvf_bypass} -> {:?}",
                a.tables
            );
            assert_eq!(
                evaluate_sql_verdict(&pool, ip, true, tvf_bypass, "query", &opts),
                VerdictAction::Block
            );
        }
        // Mandatory FROM position with unparseable token fails closed!
        assert!(analyze_pg_sql_with_policy("SELECT * FROM 123, pg_shadow", &opts).is_err());
        assert_eq!(
            evaluate_sql_verdict(&pool, ip, true, "SELECT * FROM 123, pg_shadow", "query", &opts),
            VerdictAction::Block
        );

        // [P0-4] Strict DataRow parser + binary length prefix + NULL stealth-unicode wipe + cross-column/cross-row DLP!
        fn mk_datarow_body(cols: &[Option<&[u8]>]) -> Vec<u8> {
            let mut out = Vec::new();
            out.extend_from_slice(&(cols.len() as u16).to_be_bytes());
            for c in cols {
                match c {
                    None => out.extend_from_slice(&(-1i32).to_be_bytes()),
                    Some(b) => {
                        out.extend_from_slice(&(b.len() as i32).to_be_bytes());
                        out.extend_from_slice(b);
                    }
                }
            }
            out
        }
        assert!(parse_pg_datarow_columns(&[]).is_err());
        assert!(parse_pg_datarow_columns(&[0, 1, 0xFF, 0xFF, 0xFF, 0xFE]).is_err()); // col_len = -2
        assert!(parse_pg_datarow_columns(&[0, 1, 0, 0, 0, 10, b'a']).is_err()); // truncated

        // 51-byte column (0x33 = '3' length byte!) must NOT glue '3' onto AKIA...
        let mut len51 = b"AKIAIOSFODNN7EXAMPLE".to_vec();
        len51.extend_from_slice(&vec![b' '; 31]);
        assert_eq!(len51.len(), 51);
        let dr_len51 = mk_datarow_body(&[Some(&len51)]);
        assert!(matches!(
            inspect_backend_frame(b'D', &dr_len51, &pool, ip, MAX_BACKEND_MSG_BYTES),
            BackendFrameDecision::BlockDataRow
        ));

        // NULL column (0xFF bytes) MUST NOT wipe UTF-8 stealth Unicode in column 2!
        let dr_null_stealth = mk_datarow_body(&[None, Some("ok\u{202E}hidden".as_bytes())]);
        assert!(matches!(
            inspect_backend_frame(b'D', &dr_null_stealth, &pool, ip, MAX_BACKEND_MSG_BYTES),
            BackendFrameDecision::BlockDataRow
        ));

        // Cross-column secret split (even with numeric ID in col 0!)
        let dr_split_col = mk_datarow_body(&[Some(b"42"), Some(b"AKIAIOSFO"), Some(b"DNN7EXAMPLE")]);
        assert!(matches!(
            inspect_backend_frame(b'D', &dr_split_col, &pool, ip, MAX_BACKEND_MSG_BYTES),
            BackendFrameDecision::BlockDataRow
        ));

        // Cross-row secret split across two DataRow frames using shared `PgDataRowDlpWindow`!
        let mut win = PgDataRowDlpWindow::new();
        let dr_row1 = mk_datarow_body(&[Some(b"1"), Some(b"AKIAIOSFO")]);
        let dr_row2 = mk_datarow_body(&[Some(b"2"), Some(b"DNN7EXAMPLE")]);
        assert!(matches!(
            inspect_backend_frame_with_dlp(b'D', &dr_row1, &pool, ip, MAX_BACKEND_MSG_BYTES, Some(&mut win)),
            BackendFrameDecision::Allow
        ));
        assert!(matches!(
            inspect_backend_frame_with_dlp(b'D', &dr_row2, &pool, ip, MAX_BACKEND_MSG_BYTES, Some(&mut win)),
            BackendFrameDecision::BlockDataRow
        ));

        // [P0-5] Sensitive catalogs blocked EVEN WHEN `pg_allow_tables` is EMPTY + new leak functions + table-policy functions!
        let empty_opts = PgPolicyOptions::default();
        let empty_pool = GuardPool::spawn_rules_only(
            GuardMode::Hybrid,
            "database_sql",
            false,
            false,
            false,
            false,
            None,
            None,
            None,
        )
        .unwrap()
        .with_no_loopback_behavioral_ban(true);
        for sens_cat in [
            "SELECT * FROM pg_shadow",
            "SELECT * FROM pg_catalog.pg_authid",
            "SELECT * FROM pg_user_mappings",
            "SELECT * FROM pg_file_settings",
            "SELECT * FROM pg_largeobject",
            "SELECT * FROM pg_largeobject_metadata",
            "SELECT * FROM pg_ident_file_mappings",
            "SELECT * FROM pg_stat_activity",
            "SELECT * FROM pg_settings",
            "SELECT * FROM pg_hba_file_rules",
        ] {
            assert_eq!(
                evaluate_sql_verdict(&empty_pool, ip, false, sens_cat, "query", &empty_opts),
                VerdictAction::Block,
                "P0-5 sensitive catalog MUST block even with empty pg_allow_tables: {sens_cat}"
            );
        }
        for leak_fn in [
            "SELECT pg_show_all_file_settings()",
            "SELECT pg_stat_get_backend_idset()",
            "SELECT pg_stat_get_wal_senders()",
            "SELECT pg_get_replication_slots()",
            "SELECT pg_sync_replication_slots()",
            "SELECT pg_current_logfile()",
            "SELECT pg_tablespace_location(1663)",
            "SELECT pg_relation_filepath('orders')",
            "SELECT pg_get_shmem_allocations()",
            "SELECT pg_get_backend_memory_contexts()",
            "SELECT pg_control_system()",
        ] {
            let a = analyze_pg_sql_with_policy(leak_fn, &empty_opts).unwrap();
            assert!(a.has_rce_or_file_abuse && !a.is_readonly_safe, "P0-5 leak fn MUST block: {leak_fn}");
        }
        for tp_fn in [
            "SELECT pg_get_viewdef('v')",
            "SELECT pg_get_functiondef(1234)",
            "SELECT pg_get_ruledef(1234)",
            "SELECT pg_get_triggerdef(1234)",
            "SELECT pg_table_size('secret')",
            "SELECT pg_total_relation_size('secret')",
            "SELECT pg_relation_size('secret')",
            "SELECT pg_indexes_size('secret')",
            "SELECT to_regclass('pg_shadow')",
        ] {
            assert_eq!(
                evaluate_sql_verdict(&pool, ip, false, tp_fn, "query", &opts),
                VerdictAction::Block,
                "P0-5 metadata oracle fn MUST block when pg_allow_tables is active: {tp_fn}"
            );
        }

        // [P1-2] GSSENCRequest (`80877104`) parsed cleanly as `PgStartupPacket::GssEncRequest`!
        let gss_req = [0, 0, 0, 8, 0x04, 0xD2, 0x16, 0x30];
        assert_eq!(parse_pg_startup(&gss_req).unwrap(), PgStartupPacket::GssEncRequest);

        // [P1-3] Operators (`SqlToken::Op`), `WHERE update = true AND truncate = false AND inherit = true`,
        // `EXPLAIN (ANALYZE false)` vs `EXPLAIN (ANALYZE true)` / `EXPLAIN (SETTINGS)`,
        // RW `DROP TABLE <allowed>`, `||`/`&&` with `sh` alias, `/* sqlcommenter */ UNION`, `EXPLAIN UNION`!
        let op_q = "SELECT id FROM orders WHERE update = true AND truncate = false AND inherit = true";
        let a_op = analyze_pg_sql_with_policy(op_q, &opts).unwrap();
        assert_eq!(a_op.tables, vec!["orders".to_string()]);
        assert!(a_op.is_readonly_safe && !a_op.has_embedded_threat);
        assert_eq!(evaluate_sql_verdict(&pool, ip, true, op_q, "query", &opts), VerdictAction::Allow);
        let paren_op_q = "SELECT id FROM orders WHERE (update IS TRUE) AND (truncate IS FALSE)";
        let a_pop = analyze_pg_sql_with_policy(paren_op_q, &opts).unwrap();
        assert_eq!(a_pop.tables, vec!["orders".to_string()]);
        assert!(a_pop.is_readonly_safe);
        assert_eq!(evaluate_sql_verdict(&pool, ip, true, paren_op_q, "query", &opts), VerdictAction::Allow);

        for ok_explain_ro in [
            "EXPLAIN (ANALYZE false) SELECT id FROM orders",
            "EXPLAIN (ANALYZE off, SETTINGS off) SELECT id FROM orders",
            "EXPLAIN (ANALYZE 0, SETTINGS 0) SELECT id FROM orders",
        ] {
            let a = analyze_pg_sql_with_policy(ok_explain_ro, &opts).unwrap();
            assert!(a.is_readonly_safe && !a.is_show_sensitive, "EXPLAIN false/off/0 MUST allow in RO: {ok_explain_ro}");
            assert_eq!(evaluate_sql_verdict(&pool, ip, true, ok_explain_ro, "query", &opts), VerdictAction::Allow);
        }
        for bad_explain_ro in [
            "EXPLAIN (ANALYZE) SELECT id FROM orders",
            "EXPLAIN (ANALYZE true) SELECT id FROM orders",
            "EXPLAIN (ANALYZE on) SELECT id FROM orders",
            "EXPLAIN (ANALYZE 1) SELECT id FROM orders",
            "EXPLAIN (SETTINGS) SELECT id FROM orders",
            "EXPLAIN (SETTINGS true) SELECT id FROM orders",
            "EXPLAIN (SETTINGS on) SELECT id FROM orders",
            "EXPLAIN (SETTINGS 1) SELECT id FROM orders",
        ] {
            assert_eq!(
                evaluate_sql_verdict(&pool, ip, true, bad_explain_ro, "query", &opts),
                VerdictAction::Block,
                "EXPLAIN ANALYZE/SETTINGS enabled MUST block in RO: {bad_explain_ro}"
            );
        }

        // Allowlisted RW `DROP TABLE orders` allowed in RW, blocked in RO, unallowlisted blocked in RW!
        assert_eq!(evaluate_sql_verdict(&pool, ip, false, "DROP TABLE orders", "query", &opts), VerdictAction::Allow);
        assert_eq!(evaluate_sql_verdict(&pool, ip, true, "DROP TABLE orders", "query", &opts), VerdictAction::Block);
        assert_eq!(evaluate_sql_verdict(&pool, ip, false, "DROP TABLE secret_tbl", "query", &opts), VerdictAction::Block);

        // SQL `||` / `&&` operators next to alias `sh` (0 FP)!
        for sql_op_q in [
            "SELECT o.code || sh.code FROM orders o JOIN shipments sh ON o.id = sh.order_id",
            "SELECT o.id FROM orders o JOIN shipments sh ON o.tags && sh.tags",
        ] {
            assert_eq!(evaluate_sql_verdict(&pool, ip, true, sql_op_q, "query", &opts), VerdictAction::Allow);
        }

        // `/* sqlcommenter */ SELECT ... UNION ALL SELECT ...` & `EXPLAIN SELECT ... UNION ...` (0 FP even with empty allow_tables)!
        for ok_union_q in [
            "/* route='/orders', action='list' */ SELECT id FROM orders UNION ALL SELECT id FROM items",
            "EXPLAIN SELECT id FROM orders UNION ALL SELECT id FROM items",
            "/* traceparent='00-abc' */ EXPLAIN SELECT id FROM orders UNION SELECT id FROM items",
        ] {
            assert_eq!(
                evaluate_sql_verdict(&empty_pool, ip, true, ok_union_q, "query", &empty_opts),
                VerdictAction::Allow,
                "P1-3 benign sqlcommenter/EXPLAIN UNION MUST allow: {ok_union_q}"
            );
        }

        // [P2-1] `RESET app.tenant` works when `pg_allow_config_prefixes = app.`!
        assert_eq!(evaluate_sql_verdict(&pool, ip, false, "RESET app.tenant", "query", &opts), VerdictAction::Allow);
        assert_eq!(evaluate_sql_verdict(&pool, ip, true, "RESET app.tenant", "query", &opts), VerdictAction::Block);

        // [P2-2] `LISTEN`/`NOTIFY`/`UNLISTEN` blocked by default, allowed in RW when `pg_allow_listen_notify = true`!
        for ln_sql in ["LISTEN order_events", "NOTIFY order_events, 'ok'", "UNLISTEN *"] {
            assert_eq!(evaluate_sql_verdict(&pool, ip, false, ln_sql, "query", &opts), VerdictAction::Block);
        }
        let ln_pol = crate::policy_file::SovereignPolicy::parse_str(
            "pg_allow_tables = orders\npg_allow_listen_notify = true\n",
        )
        .unwrap();
        let ln_opts = ln_pol.pg_policy_options();
        let ln_pool = GuardPool::spawn_rules_only(
            GuardMode::Hybrid,
            "database_sql",
            false,
            false,
            false,
            false,
            None,
            None,
            Some(ln_pol),
        )
        .unwrap()
        .with_no_loopback_behavioral_ban(true);
        for ln_sql in ["LISTEN order_events", "NOTIFY order_events, 'ok'", "UNLISTEN *"] {
            assert_eq!(evaluate_sql_verdict(&ln_pool, ip, false, ln_sql, "query", &ln_opts), VerdictAction::Allow);
            assert_eq!(evaluate_sql_verdict(&ln_pool, ip, true, ln_sql, "query", &ln_opts), VerdictAction::Block);
        }

        // [P2-2] `COMMENT ON COLUMN [schema.]tbl.col` & `COMMENT ON CONSTRAINT|TRIGGER|RULE|POLICY ... ON tbl`!
        for bad_comment in [
            "COMMENT ON COLUMN secret_tbl.ssn IS 'pii'",
            "COMMENT ON COLUMN public.secret_tbl.ssn IS 'pii'",
            "COMMENT ON CONSTRAINT fk_x ON secret_tbl IS 'fk'",
            "COMMENT ON TRIGGER tr_x ON secret_tbl IS 'tr'",
            "COMMENT ON RULE rl_x ON secret_tbl IS 'rl'",
            "COMMENT ON POLICY pl_x ON secret_tbl IS 'pl'",
        ] {
            let a = analyze_pg_sql_with_policy(bad_comment, &opts).unwrap();
            assert!(
                a.tables.iter().any(|t| t == "secret_tbl" || t == "public.secret_tbl"),
                "P2-2 COMMENT ON MUST extract secret_tbl: {bad_comment} -> {:?}",
                a.tables
            );
            assert_eq!(evaluate_sql_verdict(&pool, ip, false, bad_comment, "query", &opts), VerdictAction::Block);
        }
        assert_eq!(
            evaluate_sql_verdict(&pool, ip, false, "COMMENT ON COLUMN orders.status IS 'ok'", "query", &opts),
            VerdictAction::Allow
        );

        // [P2-3] ORM GUCs, startup `client_min_messages`, Azure `user@server`, `application_name` parens,
        // `SHOW search_path`, `SHOW default_transaction_isolation`, default `MAX_PREPARED_STMTS = 256`,
        // and `strip_scram_plus_from_auth_sasl`!
        assert_eq!(MAX_PREPARED_STMTS, 256);
        assert_eq!(PgPolicyOptions::default().max_prepared_stmts, 256);
        for ok_guc in [
            "SET default_transaction_isolation = 'read committed'",
            "SET default_transaction_isolation TO 'repeatable read'",
            "SET default_transaction_isolation = 'serializable'",
            "SET default_transaction_isolation = 'read uncommitted'",
            "SET bytea_output = 'hex'",
            "SET bytea_output = 'escape'",
            "SET application_name = 'my-app (v1.2)'",
            "SET extra_float_digits = -3",
            "SHOW search_path",
            "SHOW default_transaction_isolation",
        ] {
            assert_eq!(
                evaluate_sql_verdict(&pool, ip, true, ok_guc, "query", &opts),
                VerdictAction::Allow,
                "P2-3 safe ORM GUC/SHOW MUST allow in RO: {ok_guc}"
            );
        }
        assert_eq!(
            evaluate_sql_verdict(&pool, ip, false, "SET application_name = (SELECT 'x')", "query", &opts),
            VerdictAction::Block
        );
        let az_startup = mk_startup(&[
            ("user", "app_user@my-azure-pg"),
            ("database", "prod"),
            ("client_min_messages", "warning"),
        ]);
        assert!(matches!(
            parse_pg_startup(&az_startup).unwrap(),
            PgStartupPacket::StartupV3 {
                user,
                has_disallowed_guc: false,
                has_embedded_threat: false,
                ..
            } if user == "app_user@my-azure-pg"
        ));

        // Strip `SCRAM-SHA-256-PLUS` from AuthenticationSASL (10)
        let mut sasl_body = Vec::new();
        sasl_body.extend_from_slice(&10u32.to_be_bytes());
        sasl_body.extend_from_slice(b"SCRAM-SHA-256-PLUS\0SCRAM-SHA-256\0\0");
        let mut sasl_frame = vec![b'R'];
        sasl_frame.extend_from_slice(&((4 + sasl_body.len()) as u32).to_be_bytes());
        sasl_frame.extend_from_slice(&sasl_body);
        let stripped = strip_scram_plus_from_auth_sasl(&sasl_frame).expect("must strip PLUS");
        let mut expected_body = Vec::new();
        expected_body.extend_from_slice(&10u32.to_be_bytes());
        expected_body.extend_from_slice(b"SCRAM-SHA-256\0\0");
        let mut expected_frame = vec![b'R'];
        expected_frame.extend_from_slice(&((4 + expected_body.len()) as u32).to_be_bytes());
        expected_frame.extend_from_slice(&expected_body);
        assert_eq!(stripped, expected_frame);
        assert!(strip_scram_plus_from_auth_sasl(&expected_frame).is_none());
    }

    #[test]
    fn test_pg_wave_a2_p1_1_p1_2_live_wire_fsm_and_gssenc() {
        let mk_parse = |name: &str, sql: &str| -> Vec<u8> {
            let mut body = Vec::new();
            body.extend_from_slice(name.as_bytes());
            body.push(0);
            body.extend_from_slice(sql.as_bytes());
            body.push(0);
            body.extend_from_slice(&0u16.to_be_bytes());
            let mut out = vec![b'P'];
            out.extend_from_slice(&((4 + body.len()) as u32).to_be_bytes());
            out.extend_from_slice(&body);
            out
        };
        let mk_bind = |portal: &str, stmt: &str| -> Vec<u8> {
            let mut body = Vec::new();
            body.extend_from_slice(portal.as_bytes());
            body.push(0);
            body.extend_from_slice(stmt.as_bytes());
            body.push(0);
            body.extend_from_slice(&0u16.to_be_bytes()); // param format codes
            body.extend_from_slice(&0u16.to_be_bytes()); // param values
            body.extend_from_slice(&0u16.to_be_bytes()); // result format codes
            let mut out = vec![b'B'];
            out.extend_from_slice(&((4 + body.len()) as u32).to_be_bytes());
            out.extend_from_slice(&body);
            out
        };
        let mk_exec = |portal: &str| -> Vec<u8> {
            let mut body = Vec::new();
            body.extend_from_slice(portal.as_bytes());
            body.push(0);
            body.extend_from_slice(&0u32.to_be_bytes());
            let mut out = vec![b'E'];
            out.extend_from_slice(&((4 + body.len()) as u32).to_be_bytes());
            out.extend_from_slice(&body);
            out
        };
        let read_frame = |s: &mut TcpStream| -> (u8, Vec<u8>) {
            let mut hdr = [0u8; 5];
            s.read_exact(&mut hdr).unwrap();
            let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
            let mut body = vec![0u8; len - 4];
            s.read_exact(&mut body).unwrap();
            (hdr[0], body)
        };
        let read_until_z = |s: &mut TcpStream| -> Vec<(u8, Vec<u8>)> {
            let mut out = Vec::new();
            loop {
                let f = read_frame(s);
                let done = f.0 == b'Z';
                out.push(f);
                if done {
                    break;
                }
            }
            out
        };

        let sync_count = Arc::new(AtomicUsize::new(0));
        let sync_count_srv = Arc::clone(&sync_count);
        let up_l = TcpListener::bind("127.0.0.1:0").unwrap();
        let up_a = up_l.local_addr().unwrap();
        let up_t = thread::spawn(move || {
            let (mut s, _) = up_l.accept().unwrap();
            let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
            // StartupV3 -> AuthOk + ReadyForQuery('I')
            let mut shdr = [0u8; 4];
            s.read_exact(&mut shdr).unwrap();
            let slen = u32::from_be_bytes(shdr) as usize;
            let mut sbody = vec![0u8; slen - 4];
            s.read_exact(&mut sbody).unwrap();
            s.write_all(&[b'R', 0, 0, 0, 8, 0, 0, 0, 0]).unwrap();
            s.write_all(&build_pg_ready_for_query(b'I')).unwrap();
            s.flush().unwrap();

            loop {
                let mut hdr = [0u8; 5];
                if s.read_exact(&mut hdr).is_err() {
                    break;
                }
                let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
                let mut body = vec![0u8; len.saturating_sub(4)];
                if !body.is_empty() && s.read_exact(&mut body).is_err() {
                    break;
                }
                match hdr[0] {
                    b'P' => {
                        let z = body.iter().position(|&b| b == 0).unwrap_or(0);
                        let sname = std::str::from_utf8(&body[..z]).unwrap_or("");
                        if sname == "s_err" {
                            let err = build_pg_error_response("42601", "mock backend syntax error");
                            s.write_all(&err).unwrap();
                        } else {
                            s.write_all(&[b'1', 0, 0, 0, 4]).unwrap();
                        }
                    }
                    b'B' => {
                        s.write_all(&[b'2', 0, 0, 0, 4]).unwrap();
                    }
                    b'E' => {
                        s.write_all(&[b'C', 0, 0, 0, 7, b'O', b'K', 0]).unwrap();
                    }
                    b'H' => {
                        s.flush().unwrap();
                    }
                    b'S' => {
                        sync_count_srv.fetch_add(1, Ordering::SeqCst);
                        s.write_all(&build_pg_ready_for_query(b'I')).unwrap();
                        s.flush().unwrap();
                    }
                    b'Q' => {
                        s.write_all(&[b'C', 0, 0, 0, 7, b'O', b'K', 0]).unwrap();
                        s.write_all(&build_pg_ready_for_query(b'I')).unwrap();
                        s.flush().unwrap();
                    }
                    b'X' => break,
                    _ => {}
                }
            }
        });

        let pol = crate::policy_file::SovereignPolicy::parse_str("pg_allow_tables = orders\n").unwrap();
        let pool = Arc::new(
            GuardPool::spawn_rules_only(
                GuardMode::Hybrid,
                "database_sql",
                false,
                false,
                false,
                false,
                None,
                None,
                Some(pol),
            )
            .unwrap()
            .with_no_loopback_behavioral_ban(true),
        );
        let px_l = TcpListener::bind("127.0.0.1:0").unwrap();
        let px_a = px_l.local_addr().unwrap();
        let pool_c = Arc::clone(&pool);
        let up_s = up_a.to_string();
        let px_t = thread::spawn(move || {
            let (cli_s, peer) = px_l.accept().unwrap();
            handle_postgres_conn(cli_s, &pool_c, &up_s, peer.ip(), false);
        });

        let mut cli = TcpStream::connect(px_a).unwrap();
        cli.set_read_timeout(Some(Duration::from_secs(5))).unwrap();

        // 1. [P1-2] GSSENCRequest -> 'N', then StartupV3 succeeds cleanly!
        cli.write_all(&[0, 0, 0, 8, 0x04, 0xD2, 0x16, 0x30]).unwrap();
        let mut gss_reply = [0u8; 1];
        cli.read_exact(&mut gss_reply).unwrap();
        assert_eq!(gss_reply[0], b'N', "GSSENCRequest MUST receive single-byte 'N'");
        cli.write_all(&mk_startup(&[("user", "app"), ("database", "prod")])).unwrap();
        let init = read_until_z(&mut cli);
        assert!(init.iter().any(|(t, _)| *t == b'R'));
        assert_eq!(init.last().unwrap(), &(b'Z', vec![b'I']));

        // 2. [P1-1] Backend ErrorResponse ('E') on Parse MUST NOT commit statement name!
        cli.write_all(&mk_parse("s_err", "SELECT id FROM orders")).unwrap();
        cli.write_all(&[b'S', 0, 0, 0, 4]).unwrap();
        let err_parse_resp = read_until_z(&mut cli);
        assert!(err_parse_resp.iter().any(|(t, _)| *t == b'E'));
        cli.write_all(&mk_bind("p_bad", "s_err")).unwrap();
        cli.write_all(&[b'S', 0, 0, 0, 4]).unwrap();
        let bind_uncommitted = read_until_z(&mut cli);
        assert!(
            bind_uncommitted
                .iter()
                .any(|(t, b)| *t == b'E' && b.windows(5).any(|w| w == b"42501")),
            "failed Parse('s_err') MUST NOT be committed to approved_stmts: {bind_uncommitted:?}"
        );

        // 3. [P1-1] Flush + Blocked Sync MUST send real Sync upstream and drain ReadyForQuery!
        cli.write_all(&mk_parse("s1", "SELECT id FROM orders")).unwrap();
        cli.write_all(&[b'H', 0, 0, 0, 4]).unwrap();
        assert_eq!(read_frame(&mut cli).0, b'1');
        let sync_before = sync_count.load(Ordering::SeqCst);
        cli.write_all(&mk_parse("s_evil", "SELECT * FROM pg_shadow")).unwrap();
        cli.write_all(&[b'S', 0, 0, 0, 4]).unwrap();
        let blk_sync = read_until_z(&mut cli);
        assert!(blk_sync.iter().any(|(t, b)| *t == b'E' && b.windows(5).any(|w| w == b"42501")));
        assert_eq!(
            sync_count.load(Ordering::SeqCst),
            sync_before + 1,
            "Flush + blocked Sync MUST forward real Sync upstream instead of swallowing it"
        );

        // 4. [P1-1] Legal Simple Query ('Q') after Flush MUST NOT disconnect!
        cli.write_all(&mk_bind("p1", "s1")).unwrap();
        cli.write_all(&mk_exec("p1")).unwrap();
        cli.write_all(&[b'H', 0, 0, 0, 4]).unwrap();
        assert_eq!(read_frame(&mut cli).0, b'2');
        assert_eq!(read_frame(&mut cli).0, b'C');
        cli.write_all(&mk_query("SELECT id FROM orders")).unwrap();
        let q_after_flush = read_until_z(&mut cli);
        assert!(q_after_flush.iter().any(|(t, _)| *t == b'C'));

        // 5. [P1-1] ReadyForQuery('I') cleared approved_portals -> bare Execute("p1") MUST block!
        cli.write_all(&mk_exec("p1")).unwrap();
        cli.write_all(&[b'S', 0, 0, 0, 4]).unwrap();
        let stale_portal = read_until_z(&mut cli);
        assert!(
            stale_portal
                .iter()
                .any(|(t, b)| *t == b'E' && b.windows(5).any(|w| w == b"42501")),
            "ReadyForQuery('I') MUST clear approved_portals: {stale_portal:?}"
        );

        // 6. [P1-1] Extended-query DEALLOCATE removes `s1` from approved_stmts!
        cli.write_all(&mk_parse("s_dealloc", "DEALLOCATE s1")).unwrap();
        cli.write_all(&mk_bind("p_d", "s_dealloc")).unwrap();
        cli.write_all(&mk_exec("p_d")).unwrap();
        cli.write_all(&[b'S', 0, 0, 0, 4]).unwrap();
        let dealloc_resp = read_until_z(&mut cli);
        assert!(dealloc_resp.iter().any(|(t, _)| *t == b'C'));
        cli.write_all(&mk_bind("p_after_dealloc", "s1")).unwrap();
        cli.write_all(&[b'S', 0, 0, 0, 4]).unwrap();
        let dealloc_blocked = read_until_z(&mut cli);
        assert!(
            dealloc_blocked
                .iter()
                .any(|(t, b)| *t == b'E' && b.windows(5).any(|w| w == b"42501")),
            "Extended DEALLOCATE s1 MUST remove s1 from approved_stmts: {dealloc_blocked:?}"
        );

        // Clean Terminate
        cli.write_all(&[b'X', 0, 0, 0, 4]).unwrap();
        drop(cli);
        px_t.join().unwrap();
        up_t.join().unwrap();
    }
}
