//! Append-Only Hardware TPM 2.0 PCR 16 Cryptographic Audit Ledger & Offline Chain Verifier.
//!
//! Dual cryptographic binding per enclave boot epoch:
//! 1. **Hardware TPM 2.0 PCR 16 Chain:** Every Zero-OS Ring-0 enclave boot extends Hardware TPM 2.0
//!    PCR 16 with `model_sha256` (`PCR_0 = SHA256(0^32 || model_sha256)`), and every subsequent
//!    security verdict extends PCR 16 with its deterministic `receipt_sha256`
//!    (`PCR_k = SHA256(PCR_{k-1} || receipt_k)`).
//! 2. **Full-Metadata Record Hash Chain (`prev_entry_sha256 -> entry_sha256`):** Every field of every
//!    JSONL audit entry (`kind`, `ts_ms`, `enclave_id`, `boot_epoch`, `seq`, `domain`, `method`,
//!    `path`, `action`, `threat`, `severity`, `receipt_sha256`, `tpm2_pcr16`) is length-prefixed
//!    and SHA-256 chained, so modifying ANY metadata field (e.g. changing `BLOCK` to `ALLOW` or
//!    altering timestamps/paths) breaks the cryptographic chain fail-closed.
//!
//! Security Invariants:
//! - Opens the audit file with `O_NOFOLLOW` + `0o600` permissions + verifies regular file + `sync_data()`.
//! - Strict RFC 8259 flat-object parser rejects duplicate keys, unknown keys, trailing garbage, and
//!   malformed JSON escapes fail-closed.
//! - Recovers highest existing `boot_epoch` per `enclave_id` on restart so appending across restarts
//!   never collides with earlier boot geneses.
//! - Supports optional external hardware anchors (`--expected-model-sha256`, `--expected-pcr16`).

use crate::platform;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Durability policy for `AuditLedger` writes (`--audit-sync-mode every|batch-ms`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditSyncMode {
    /// Call `sync_data()` after every single audit record (strictest durability; default).
    Every,
    /// Batch `sync_data()` on hot-path records up to `ms` milliseconds (default 100 ms for `batch-ms`),
    /// while still syncing immediately on `boot`, `cert`, `governance`, `rollover`, and `Drop`.
    BatchMs(u64),
}

impl Default for AuditSyncMode {
    fn default() -> Self {
        Self::Every
    }
}

impl AuditSyncMode {
    pub fn parse_cli(s: &str) -> Result<Self, String> {
        let low = s.trim().to_ascii_lowercase();
        if low == "every" {
            return Ok(Self::Every);
        }
        if low == "batch-ms" {
            return Ok(Self::BatchMs(100));
        }
        if let Some(rest) = low.strip_prefix("batch-ms:").or_else(|| low.strip_prefix("batch-ms=")) {
            let ms: u64 = rest
                .parse()
                .map_err(|_| format!("invalid --audit-sync-mode '{s}' (expected every | batch-ms | batch-ms:<1..=60000>)"))?;
            if !(1..=60_000).contains(&ms) {
                return Err(format!("--audit-sync-mode batch-ms interval {ms} out of range 1..=60000"));
            }
            return Ok(Self::BatchMs(ms));
        }
        Err(format!("invalid --audit-sync-mode '{s}' (expected every|batch-ms)"))
    }
}

/// Startup verification depth when reopening an existing `AuditLedger` (`--audit-reopen-verify full|tail`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditReopenVerify {
    /// Verify the entire contiguous sealed + active segment chain on startup (default).
    Full,
    /// Fast O(1) tail validation of the active (or latest sealed) segment for large multi-GiB ledgers.
    Tail,
}

impl Default for AuditReopenVerify {
    fn default() -> Self {
        Self::Full
    }
}

impl AuditReopenVerify {
    pub fn parse_cli(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "full" => Ok(Self::Full),
            "tail" => Ok(Self::Tail),
            _ => Err(format!("invalid --audit-reopen-verify '{s}' (expected full|tail)")),
        }
    }
}

/// Explicit attestation backing recorded in `boot` genesis entries so compliance reports distinguish
/// genuine hardware TPM 2.0 quotes from unquoted enclave PCR16 chains and software-only hash chains.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttestationMode {
    HardwareTpm2Quoted,
    EnclavePcr16Unquoted,
    SoftwareHashChainOnly,
}

impl AttestationMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HardwareTpm2Quoted => "hardware_tpm2_quoted",
            Self::EnclavePcr16Unquoted => "enclave_pcr16_unquoted",
            Self::SoftwareHashChainOnly => "software_hash_chain_only",
        }
    }

    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "hardware_tpm2_quoted" => Some(Self::HardwareTpm2Quoted),
            "enclave_pcr16_unquoted" => Some(Self::EnclavePcr16Unquoted),
            "software_hash_chain_only" => Some(Self::SoftwareHashChainOnly),
            _ => None,
        }
    }
}

#[cfg(unix)]
#[allow(unused_imports)]
pub(crate) use crate::platform::{O_NOFOLLOW, O_NONBLOCK};

/// Pre-open anti-FIFO/anti-symlink guard: uses `lstat` (`symlink_metadata`) so opening a FIFO
/// named pipe can never hang `open(O_WRONLY)` or `open(O_RDONLY)` indefinitely.
pub(crate) fn reject_non_regular_if_exists(path: &Path, label: &str) -> Result<(), String> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.file_type().is_file() {
                return Err(format!(
                    "{label} {} is not a regular file (symlink/FIFO/directory/special rejected)",
                    path.display()
                ));
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("lstat {label} {}: {e}", path.display())),
    }
}

const ZERO_SHA256_HEX: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Default tamper-evident audit-log segment rotation threshold (`64 MiB`).
/// Prevents unbounded `/var/lib/nullplane/audit` growth (`ENOSPC` DoS) while preserving
/// cryptographic continuity via genesis rollover records across `<path>.<epoch_ms>.sealed` segments.
pub const DEFAULT_MAX_AUDIT_FILE_BYTES: u64 = 64 * 1024 * 1024;

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// Constant-memory streaming FIPS 180-4 SHA-256 hasher (zero external crates, 100% safe Rust).
struct StreamingSha256 {
    h: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_bytes: u64,
}

impl StreamingSha256 {
    fn new() -> Self {
        Self {
            h: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total_bytes: 0,
        }
    }

    fn compress(&mut self, chunk: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = self.h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        self.h[0] = self.h[0].wrapping_add(a);
        self.h[1] = self.h[1].wrapping_add(b);
        self.h[2] = self.h[2].wrapping_add(c);
        self.h[3] = self.h[3].wrapping_add(d);
        self.h[4] = self.h[4].wrapping_add(e);
        self.h[5] = self.h[5].wrapping_add(f);
        self.h[6] = self.h[6].wrapping_add(g);
        self.h[7] = self.h[7].wrapping_add(hh);
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_bytes = self.total_bytes.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let need = 64 - self.buf_len;
            if data.len() < need {
                self.buf[self.buf_len..self.buf_len + data.len()].copy_from_slice(data);
                self.buf_len += data.len();
                return;
            }
            self.buf[self.buf_len..64].copy_from_slice(&data[..need]);
            let blk = self.buf;
            self.compress(&blk);
            self.buf_len = 0;
            data = &data[need..];
        }
        while data.len() >= 64 {
            let mut blk = [0u8; 64];
            blk.copy_from_slice(&data[..64]);
            self.compress(&blk);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_bytes.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            for b in &mut self.buf[self.buf_len..64] {
                *b = 0;
            }
            let blk = self.buf;
            self.compress(&blk);
            self.buf = [0u8; 64];
            self.buf_len = 0;
        }
        for b in &mut self.buf[self.buf_len..56] {
            *b = 0;
        }
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let blk = self.buf;
        self.compress(&blk);

        let mut out = [0u8; 32];
        for (i, word) in self.h.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

/// Single-pass `Read` wrapper that computes the exact SHA-256 of every raw byte read from a file.
struct HashingReader<R> {
    inner: R,
    hasher: StreamingSha256,
}

impl<R: Read> HashingReader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            hasher: StreamingSha256::new(),
        }
    }

    fn finalize(self) -> [u8; 32] {
        self.hasher.finalize()
    }
}

impl<R: Read> Read for HashingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 {
            self.hasher.update(&buf[..n]);
        }
        Ok(n)
    }
}

/// Computes constant-memory streaming SHA-256 of a regular file (checking `(dev, ino)` matches on Unix).
fn streaming_sha256_file_matching_inode(
    path: &Path,
    expected_id: Option<(u64, u64)>,
) -> Result<[u8; 32], String> {
    reject_non_regular_if_exists(path, "audit log")?;
    let mut f = platform::open_read_nofollow_nonblock(path)
        .map_err(|e| format!("open {} for segment hash: {e}", path.display()))?;
    let meta = f
        .metadata()
        .map_err(|e| format!("stat {} for segment hash: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("audit log {} is not a regular file", path.display()));
    }
    if let (Some(exp), Some(actual)) = (expected_id, platform::file_identity(&meta)) {
        if actual != exp {
            return Err(format!(
                "audit log {} inode changed unexpectedly before rotation (possible concurrent tamper)",
                path.display()
            ));
        }
    }
    let mut hasher = StreamingSha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f
            .read(&mut buf)
            .map_err(|e| format!("read {} for segment hash: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize())
}

/// Clean-room FIPS 180-4 SHA-256 (zero external crates, 100% safe Rust).
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = StreamingSha256::new();
    h.update(data);
    h.finalize()
}

/// Computes exact TCG TPM 2.0 SHA-256 PCR extension: `SHA256(prev_pcr || digest)`.
pub fn tpm2_pcr_extend(prev_pcr: &[u8; 32], digest: &[u8; 32]) -> [u8; 32] {
    let mut buf = [0u8; 64];
    buf[..32].copy_from_slice(prev_pcr);
    buf[32..].copy_from_slice(digest);
    sha256(&buf)
}

pub fn decode_sha256_hex(hex: &str) -> Result<[u8; 32], String> {
    let b = hex.as_bytes();
    if b.len() != 64 {
        return Err(format!("expected 64 hex chars, got {}", b.len()));
    }
    let val = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    };
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = val(b[i * 2]).ok_or("invalid hex char")?;
        let lo = val(b[i * 2 + 1]).ok_or("invalid hex char")?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

pub fn encode_sha256_hex(d: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(64);
    for &b in d {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0xF) as usize] as char);
    }
    s
}

/// Canonical length-prefixed SHA-256 hash over ALL fields of an audit entry (prevents metadata tampering).
fn hash_fields(fields: &[&str]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(256);
    buf.extend_from_slice(b"NULLPLANE_AUDIT_V2|");
    for f in fields {
        buf.extend_from_slice(&(f.len() as u64).to_be_bytes());
        buf.extend_from_slice(f.as_bytes());
    }
    sha256(&buf)
}

/// Deterministic event hash for LoRA load/unload transitions
/// (`SHA256("NULLPLANE-LORA-EVENT-v1" || action_byte || adapter_id[32])`).
pub fn lora_event_hash(action_load: bool, adapter_id: &[u8; 32]) -> [u8; 32] {
    let mut buf = [0u8; 56];
    buf[0..23].copy_from_slice(b"NULLPLANE-LORA-EVENT-v1");
    buf[23] = if action_load { 1 } else { 0 };
    buf[24..56].copy_from_slice(adapter_id);
    sha256(&buf)
}

/// Deterministic event hash for Knowledge Vault load/unload transitions
/// (`SHA256("NULLPLANE-VAULT-EVENT-v1" || action_byte || vault_id[32])`).
pub fn vault_event_hash(action_load: bool, vault_id: &[u8; 32]) -> [u8; 32] {
    let mut buf = [0u8; 57];
    buf[0..24].copy_from_slice(b"NULLPLANE-VAULT-EVENT-v1");
    buf[24] = if action_load { 1 } else { 0 };
    buf[25..57].copy_from_slice(vault_id);
    sha256(&buf)
}

#[allow(clippy::too_many_arguments)]
fn compute_boot_entry_hash(
    ts_ms: u128,
    enclave_id: usize,
    boot_epoch: u64,
    prev_entry_hex: &str,
    model_sha256: &str,
    pcr16_boot: &str,
    policy_sha256: Option<&str>,
    lora_sha256: Option<&str>,
    vault_sha256: Option<&str>,
    attestation_mode: Option<&str>,
) -> String {
    let ts_s = ts_ms.to_string();
    let eid_s = enclave_id.to_string();
    let ep_s = boot_epoch.to_string();
    let mut fields: Vec<&str> = Vec::with_capacity(15);
    fields.push("boot");
    fields.push(&ts_s);
    fields.push(&eid_s);
    fields.push(&ep_s);
    fields.push("0");
    fields.push(prev_entry_hex);
    fields.push(model_sha256);
    fields.push(pcr16_boot);
    if let Some(pol) = policy_sha256 {
        fields.push(pol);
    }
    if let Some(lora) = lora_sha256 {
        fields.push("lora");
        fields.push(lora);
    }
    if let Some(vault) = vault_sha256 {
        fields.push("vault");
        fields.push(vault);
    }
    if let Some(mode) = attestation_mode {
        fields.push("attestation_mode");
        fields.push(mode);
    }
    let d = hash_fields(&fields);
    encode_sha256_hex(&d)
}

#[allow(clippy::too_many_arguments)]
fn compute_verdict_entry_hash(
    ts_ms: u128,
    enclave_id: usize,
    boot_epoch: u64,
    seq: u64,
    prev_entry_hex: &str,
    domain: &str,
    method: &str,
    path: &str,
    action: &str,
    threat: &str,
    severity: u8,
    receipt_sha256: &str,
    tpm2_pcr16: &str,
    early_exit_layer: Option<usize>,
) -> String {
    let ts_s = ts_ms.to_string();
    let eid_s = enclave_id.to_string();
    let ep_s = boot_epoch.to_string();
    let seq_s = seq.to_string();
    let sev_s = severity.to_string();
    let ee_s = early_exit_layer.map(|l| l.to_string());
    let mut fields: Vec<&str> = vec![
        "verdict",
        &ts_s,
        &eid_s,
        &ep_s,
        &seq_s,
        prev_entry_hex,
        domain,
        method,
        path,
        action,
        threat,
        &sev_s,
        receipt_sha256,
        tpm2_pcr16,
    ];
    if let Some(ref ee) = ee_s {
        fields.push("early_exit_layer");
        fields.push(ee.as_str());
    }
    let d = hash_fields(&fields);
    encode_sha256_hex(&d)
}

#[allow(clippy::too_many_arguments)]
fn compute_camel_violation_entry_hash(
    ts_ms: u128,
    enclave_id: usize,
    boot_epoch: u64,
    seq: u64,
    prev_entry_hex: &str,
    action: &str,
    threat: &str,
    origin: &str,
    sink_class: &str,
    source_tool: &str,
    sink_tool: &str,
    value_match: bool,
    provenance_sha256: &str,
    tpm2_pcr16: &str,
) -> String {
    let ts_s = ts_ms.to_string();
    let eid_s = enclave_id.to_string();
    let ep_s = boot_epoch.to_string();
    let seq_s = seq.to_string();
    let vm_s = if value_match { "true" } else { "false" };
    let d = hash_fields(&[
        "camel_violation",
        &ts_s,
        &eid_s,
        &ep_s,
        &seq_s,
        prev_entry_hex,
        action,
        threat,
        origin,
        sink_class,
        source_tool,
        sink_tool,
        vm_s,
        provenance_sha256,
        tpm2_pcr16,
    ]);
    encode_sha256_hex(&d)
}

#[allow(clippy::too_many_arguments)]
fn compute_cert_entry_hash(
    ts_ms: u128,
    enclave_id: usize,
    boot_epoch: u64,
    seq: u64,
    prev_entry_hex: &str,
    cert_id: u64,
    cert_kind: &str,
    cert_file: &str,
    cert_sha256: &str,
    domain: &str,
    action: &str,
    threat: &str,
    severity: u8,
    tpm2_pcr16: &str,
) -> String {
    let ts_s = ts_ms.to_string();
    let eid_s = enclave_id.to_string();
    let ep_s = boot_epoch.to_string();
    let seq_s = seq.to_string();
    let cid_s = cert_id.to_string();
    let sev_s = severity.to_string();
    let d = hash_fields(&[
        "cert",
        &ts_s,
        &eid_s,
        &ep_s,
        &seq_s,
        prev_entry_hex,
        &cid_s,
        cert_kind,
        cert_file,
        cert_sha256,
        domain,
        action,
        threat,
        &sev_s,
        tpm2_pcr16,
    ]);
    encode_sha256_hex(&d)
}

#[allow(dead_code, clippy::too_many_arguments)]
fn compute_governance_entry_hash(
    ts_ms: u128,
    enclave_id: usize,
    boot_epoch: u64,
    seq: u64,
    prev_entry_hex: &str,
    event: &str,
    rollout_id: &str,
    admin_pk: &str,
    command_sha256: &str,
    signature: &str,
    cmd_action: &str,
    cmd_nonce: &str,
    cmd_fleet_id: &str,
    cmd_slot_id: &str,
    cmd_target_model: &str,
    cmd_target_lora: &str,
    cmd_target_vault: &str,
    cmd_allow_reboot: &str,
    cmd_binding_sha256: &str,
    artifact_sha256: &str,
    tpm2_pcr16: &str,
) -> String {
    let ts_s = ts_ms.to_string();
    let eid_s = enclave_id.to_string();
    let ep_s = boot_epoch.to_string();
    let seq_s = seq.to_string();
    let d = hash_fields(&[
        "governance",
        &ts_s,
        &eid_s,
        &ep_s,
        &seq_s,
        prev_entry_hex,
        event,
        rollout_id,
        admin_pk,
        command_sha256,
        signature,
        cmd_action,
        cmd_nonce,
        cmd_fleet_id,
        cmd_slot_id,
        cmd_target_model,
        cmd_target_lora,
        cmd_target_vault,
        cmd_allow_reboot,
        cmd_binding_sha256,
        artifact_sha256,
        tpm2_pcr16,
    ]);
    encode_sha256_hex(&d)
}

#[allow(clippy::too_many_arguments)]
fn compute_posture_entry_hash(
    ts_ms: u128,
    enclave_id: usize,
    boot_epoch: u64,
    seq: u64,
    prev_entry_hex: &str,
    snapshot_seq: u64,
    status: &str,
    finding: &str,
    fleet_sha256: &str,
    tpm_clock: u64,
    reset_count: u32,
    restart_count: u32,
    tpm2_pcr16: &str,
) -> String {
    let ts_s = ts_ms.to_string();
    let eid_s = enclave_id.to_string();
    let ep_s = boot_epoch.to_string();
    let seq_s = seq.to_string();
    let sseq_s = snapshot_seq.to_string();
    let clk_s = tpm_clock.to_string();
    let rst_s = reset_count.to_string();
    let rsr_s = restart_count.to_string();
    let d = hash_fields(&[
        "posture",
        &ts_s,
        &eid_s,
        &ep_s,
        &seq_s,
        prev_entry_hex,
        &sseq_s,
        status,
        finding,
        fleet_sha256,
        &clk_s,
        &rst_s,
        &rsr_s,
        tpm2_pcr16,
    ]);
    encode_sha256_hex(&d)
}

#[allow(clippy::too_many_arguments)]
fn compute_safety_bypass_entry_hash(
    ts_ms: u128,
    enclave_id: usize,
    boot_epoch: u64,
    seq: u64,
    prev_entry_hex: &str,
    domain: &str,
    method: &str,
    path: &str,
    reason: &str,
    tpm2_pcr16: &str,
) -> String {
    let ts_s = ts_ms.to_string();
    let eid_s = enclave_id.to_string();
    let ep_s = boot_epoch.to_string();
    let seq_s = seq.to_string();
    let d = hash_fields(&[
        "safety_bypass",
        &ts_s,
        &eid_s,
        &ep_s,
        &seq_s,
        prev_entry_hex,
        domain,
        method,
        path,
        reason,
        tpm2_pcr16,
    ]);
    encode_sha256_hex(&d)
}

#[allow(clippy::too_many_arguments)]
fn compute_deterministic_block_entry_hash(
    ts_ms: u128,
    enclave_id: usize,
    boot_epoch: u64,
    seq: u64,
    prev_entry_hex: &str,
    domain: &str,
    method: &str,
    path: &str,
    action: &str,
    threat: &str,
    severity: u8,
    tpm2_pcr16: &str,
) -> String {
    let ts_s = ts_ms.to_string();
    let eid_s = enclave_id.to_string();
    let ep_s = boot_epoch.to_string();
    let seq_s = seq.to_string();
    let sev_s = severity.to_string();
    let d = hash_fields(&[
        "deterministic_block",
        &ts_s,
        &eid_s,
        &ep_s,
        &seq_s,
        prev_entry_hex,
        domain,
        method,
        path,
        action,
        threat,
        &sev_s,
        tpm2_pcr16,
    ]);
    encode_sha256_hex(&d)
}

#[allow(clippy::too_many_arguments)]
fn compute_rollover_entry_hash(
    ts_ms: u128,
    enclave_id: usize,
    boot_epoch: u64,
    seq: u64,
    prev_entry_hex: &str,
    segment_seq: u64,
    prev_segment_file: &str,
    prev_segment_sha256: &str,
    prev_chain_hash: &str,
    prior_verdicts: u64,
    prior_max_cert_id: u64,
    model_sha256: &str,
    tpm2_pcr16: &str,
    policy_sha256: Option<&str>,
    lora_sha256: Option<&str>,
    vault_sha256: Option<&str>,
    attestation_mode: Option<&str>,
) -> String {
    let ts_s = ts_ms.to_string();
    let eid_s = enclave_id.to_string();
    let ep_s = boot_epoch.to_string();
    let seq_s = seq.to_string();
    let seg_s = segment_seq.to_string();
    let pv_s = prior_verdicts.to_string();
    let pcid_s = prior_max_cert_id.to_string();
    let mut fields: Vec<&str> = Vec::with_capacity(22);
    fields.push("rollover");
    fields.push(&ts_s);
    fields.push(&eid_s);
    fields.push(&ep_s);
    fields.push(&seq_s);
    fields.push(prev_entry_hex);
    fields.push(&seg_s);
    fields.push(prev_segment_file);
    fields.push(prev_segment_sha256);
    fields.push(prev_chain_hash);
    fields.push(&pv_s);
    fields.push(&pcid_s);
    fields.push(model_sha256);
    fields.push(tpm2_pcr16);
    if let Some(pol) = policy_sha256 {
        fields.push("policy");
        fields.push(pol);
    }
    if let Some(lora) = lora_sha256 {
        fields.push("lora");
        fields.push(lora);
    }
    if let Some(vault) = vault_sha256 {
        fields.push("vault");
        fields.push(vault);
    }
    if let Some(mode) = attestation_mode {
        fields.push("attestation_mode");
        fields.push(mode);
    }
    encode_sha256_hex(&hash_fields(&fields))
}

fn validate_segment_filename(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains("..")
        && name
            .bytes()
            .all(|b| (0x21..=0x7E).contains(&b) && b != b'"' && b != b'\'')
}

/// Validates exact canonical silicon certificate archive filename:
/// `cert-NNNNNNNN-HHHHHHHHHHHHHHHH.json` (35 ASCII bytes, non-zero 8-digit ID, 16 lowercase hex chars).
pub fn validate_cert_filename(name: &str) -> bool {
    let b = name.as_bytes();
    if b.len() != 35 {
        return false;
    }
    if &b[0..5] != b"cert-" || b[13] != b'-' || &b[30..35] != b".json" {
        return false;
    }
    if !b[5..13].iter().all(u8::is_ascii_digit) || &b[5..13] == b"00000000" {
        return false;
    }
    b[14..30]
        .iter()
        .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

#[allow(dead_code)]
fn is_stale_cert_tmp_name(name: &str) -> bool {
    let b = name.as_bytes();
    b.len() == 42
        && &b[0..10] == b".cert.tmp."
        && b[10..42]
            .iter()
            .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

/// R38-HIGH-3: Strip trailing `/` separators (preserving root `/`) so Linux `lstat` / `O_NOFOLLOW`
/// can NEVER follow a symlink hidden behind a trailing slash (e.g. `--cert-dir /tmp/certs-link/`)!
fn normalize_dir_path_no_trailing_slash(dir: &Path) -> PathBuf {
    platform::strip_trailing_separators(dir)
}

#[allow(dead_code)]
fn verify_cert_dir_safe(dir: &Path, require_strict_0700: bool) -> Result<PathBuf, String> {
    let norm = normalize_dir_path_no_trailing_slash(dir);
    let meta = std::fs::symlink_metadata(&norm)
        .map_err(|e| format!("lstat cert-dir {}: {e}", norm.display()))?;
    if !meta.file_type().is_dir() {
        return Err(format!(
            "cert-dir {} must be a real directory (symlink/file/special rejected)",
            norm.display()
        ));
    }
    if let Some(mode) = platform::metadata_mode(&meta) {
        if (mode & 0o6000) != 0 {
            return Err(format!(
                "cert-dir {} must not have SUID/SGID bits set (mode {:04o})",
                norm.display(),
                mode & 0o7777
            ));
        }
        if (mode & 0o022) != 0 {
            return Err(format!(
                "cert-dir {} must not be group- or world-writable (mode {:04o})",
                norm.display(),
                mode & 0o7777
            ));
        }
        if require_strict_0700 {
            if (mode & 0o077) != 0 {
                return Err(format!(
                    "live cert-dir {} must be strict mode 0700 (got {:04o})",
                    norm.display(),
                    mode & 0o7777
                ));
            }
            if let (Some(dir_uid), Some(self_uid)) =
                (platform::metadata_uid(&meta), platform::current_process_euid()?)
            {
                if dir_uid != self_uid {
                    return Err(format!(
                        "live cert-dir {} owner uid {} does not match process euid {}",
                        norm.display(),
                        dir_uid,
                        self_uid
                    ));
                }
            }
        }
    }
    Ok(norm)
}

/// World First #19 (`v4.8.0` + `R38-HIGH-3` + `R38-MED-1` + `R38-MED-3`):
/// Prepares or validates a strict `0700` tamper-evident silicon certificate vault directory.
/// Rejects symlinks (even with trailing `/`), group/world perms, wrong owner, hardlinks (`nlink != 1`),
/// non-regular entries, and unrecognized files fail-closed; safely cleans stale crash `.cert.tmp.*` files.
/// Returns `(next_cert_id, existing_cert_filenames)`.
#[allow(dead_code)]
pub fn prepare_cert_dir_with_files(dir: &Path) -> Result<(u64, HashSet<String>), String> {
    let norm = normalize_dir_path_no_trailing_slash(dir);
    match std::fs::symlink_metadata(&norm) {
        Ok(_) => {
            verify_cert_dir_safe(&norm, true)?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            platform::create_dir_0700(&norm)
                .map_err(|ce| format!("create 0700 cert-dir {}: {ce}", norm.display()))?;
            verify_cert_dir_safe(&norm, true)?;
        }
        Err(e) => return Err(format!("lstat cert-dir {}: {e}", norm.display())),
    }

    let mut max_id = 0u64;
    let mut existing_files: HashSet<String> = HashSet::new();
    let mut cleaned_stale = false;
    let rd = std::fs::read_dir(&norm)
        .map_err(|e| format!("read cert-dir {}: {e}", norm.display()))?;
    for entry_res in rd {
        let entry = entry_res.map_err(|e| format!("read cert-dir entry: {e}"))?;
        let ep = entry.path();
        let meta = std::fs::symlink_metadata(&ep)
            .map_err(|e| format!("lstat {}: {e}", ep.display()))?;
        if !meta.file_type().is_file() {
            return Err(format!(
                "cert-dir {} contains non-regular entry {} (symlink/dir/FIFO rejected)",
                norm.display(),
                ep.display()
            ));
        }
        if let Some(nlink) = platform::metadata_nlink(&meta) {
            if nlink != 1 {
                return Err(format!(
                    "cert-dir {} contains hard-linked entry {} (nlink={}, expected 1)",
                    norm.display(),
                    ep.display(),
                    nlink
                ));
            }
        }
        let name_os = entry.file_name();
        let name = name_os.to_str().ok_or_else(|| {
            format!("cert-dir {} contains non-UTF-8 filename", norm.display())
        })?;
        // R38-MED-1: Clean up stale `.cert.tmp.<32-hex>` leftovers from prior SIGKILL/power-loss!
        let stale_mode_ok = platform::metadata_mode(&meta)
            .map(|m| (m & 0o777) == 0o600)
            .unwrap_or(true);
        if is_stale_cert_tmp_name(name) && stale_mode_ok {
            std::fs::remove_file(&ep)
                .map_err(|e| format!("remove stale crash temp cert {}: {e}", ep.display()))?;
            eprintln!("[NULLPLANE CERT] Cleaned stale crash temp file {}", ep.display());
            cleaned_stale = true;
            continue;
        }
        if !validate_cert_filename(name) {
            return Err(format!(
                "cert-dir {} contains unrecognized file '{}' (expected cert-NNNNNNNN-HHHHHHHHHHHHHHHH.json)",
                norm.display(),
                name
            ));
        }
        let id: u64 = name[5..13]
            .parse()
            .map_err(|_| format!("invalid cert_id in filename '{name}'"))?;
        if id > max_id {
            max_id = id;
        }
        existing_files.insert(name.to_string());
    }
    if cleaned_stale {
        platform::sync_dir(&norm)
            .map_err(|e| format!("fsync cert-dir {}: {e}", norm.display()))?;
    }
    let next_id = max_id
        .checked_add(1)
        .ok_or_else(|| "cert_id overflow in cert-dir".to_string())?;
    Ok((next_id, existing_files))
}

#[cfg(test)]
pub fn prepare_cert_dir(dir: &Path) -> Result<u64, String> {
    prepare_cert_dir_with_files(dir).map(|(next, _)| next)
}

/// Atomically persists a verified signed `NULLPLANE-CERT-v2`/`NULLPLANE-QUORUM-v1` JSON
/// certificate into `cert_dir` (`0600`, `O_NOFOLLOW`, `fsync`, atomic no-clobber `hard_link` + parent dir `fsync`).
/// Returns `(filename, full_64_hex_sha256)`.
#[allow(dead_code)]
pub fn write_verdict_cert_file_atomic(
    cert_dir: &Path,
    cert_id: u64,
    cert_json: &str,
) -> Result<(String, String), String> {
    if cert_id == 0 || cert_id > 99_999_999 {
        return Err(format!("cert_id {cert_id} out of range 1..=99999999"));
    }
    let norm_dir = verify_cert_dir_safe(cert_dir, true)?;
    let cert_sha = sha256(cert_json.as_bytes());
    let cert_sha_hex = encode_sha256_hex(&cert_sha);
    let filename = format!("cert-{cert_id:08}-{}.json", &cert_sha_hex[..16]);
    debug_assert!(validate_cert_filename(&filename));
    let dst_path = norm_dir.join(&filename);

    let mut rand_bytes = [0u8; 16];
    platform::fill_os_random(&mut rand_bytes)
        .map_err(|e| format!("read OS CSPRNG for cert temp file: {e}"))?;
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut rnd_hex = String::with_capacity(32);
    for &b in &rand_bytes {
        rnd_hex.push(HEX[(b >> 4) as usize] as char);
        rnd_hex.push(HEX[(b & 0xF) as usize] as char);
    }
    let tmp_path = norm_dir.join(format!(".cert.tmp.{rnd_hex}"));

    let mut linked = false;
    let write_res: Result<(), String> = (|| {
        let mut f = platform::create_new_file_with_mode(&tmp_path, 0o600, false)
            .map_err(|e| format!("create temp cert file {}: {e}", tmp_path.display()))?;
        platform::set_file_mode(&f, 0o600)
            .map_err(|e| format!("chmod 0600 temp cert {}: {e}", tmp_path.display()))?;
        f.write_all(cert_json.as_bytes())
            .and_then(|_| f.flush())
            .and_then(|_| f.sync_data())
            .map_err(|e| format!("write/sync temp cert {}: {e}", tmp_path.display()))?;
        drop(f);
        verify_cert_dir_safe(&norm_dir, true)?;
        // Atomic no-clobber link(2) guarantees we NEVER overwrite an existing archived certificate!
        std::fs::hard_link(&tmp_path, &dst_path)
            .map_err(|e| format!("atomic link cert {} -> {}: {e}", tmp_path.display(), dst_path.display()))?;
        linked = true;
        // R38-MED-1: Propagate temp unlink errors so `.cert.tmp.*` can never silently remain!
        std::fs::remove_file(&tmp_path)
            .map_err(|e| format!("remove temp cert {}: {e}", tmp_path.display()))?;
        // Durably sync parent directory inode so the new cert entry survives power loss!
        platform::sync_dir(&norm_dir)
            .map_err(|e| format!("fsync cert-dir {}: {e}", norm_dir.display()))
    })();

    if write_res.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
        // R38-MED-1: If dir open/fsync failed AFTER hard_link, clean up dst_path so no orphan remains!
        if linked {
            let _ = std::fs::remove_file(&dst_path);
        }
    }
    write_res?;
    Ok((filename, cert_sha_hex))
}

/// Best-effort durable unlink + parent directory fsync when rolling back an archived cert file.
pub fn remove_verdict_cert_file_and_sync(cert_dir: &Path, filename: &str) {
    let norm_dir = normalize_dir_path_no_trailing_slash(cert_dir);
    let _ = std::fs::remove_file(norm_dir.join(filename));
    let _ = platform::sync_dir(&norm_dir);
}

struct ChainTip {
    last_seq: u64,
    verdict_count: u64,
    last_ts_ms: u128,
    last_entry_hex: String,
    last_pcr_hex: String,
    model_sha256: String,
    policy_sha256: Option<String>,
    lora_sha256: Option<String>,
    vault_sha256: Option<String>,
    attestation_mode: Option<AttestationMode>,
}

/// Maximum single JSONL audit record line length (`64 KiB`) enforced fail-closed during reads (#8 LOW-3).
const MAX_AUDIT_LINE_BYTES: usize = 65_536;

/// Discovers all existing sibling sealed audit segments `<base_name>.<digits>.sealed` in the same
/// parent directory as `active_path`, returning them sorted ascending by numeric timestamp.
fn discover_sealed_segments(active_path: &Path) -> Result<Vec<(u128, PathBuf)>, String> {
    let parent = active_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let Some(base_name) = active_path.file_name().and_then(|n| n.to_str()) else {
        return Ok(Vec::new());
    };
    if !validate_segment_filename(base_name) {
        return Ok(Vec::new());
    }
    let Ok(rd) = std::fs::read_dir(parent) else {
        return Ok(Vec::new());
    };
    let prefix = format!("{base_name}.");
    let suffix = ".sealed";
    let mut sealed: Vec<(u128, PathBuf)> = Vec::new();
    for entry in rd.flatten() {
        let name_os = entry.file_name();
        let Some(name) = name_os.to_str() else {
            continue;
        };
        let Some(mid) = name
            .strip_prefix(&prefix)
            .and_then(|s| s.strip_suffix(suffix))
        else {
            continue;
        };
        if mid.is_empty() || !mid.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(ts) = mid.parse::<u128>() else {
            continue;
        };
        let ep = entry.path();
        let meta = std::fs::symlink_metadata(&ep)
            .map_err(|e| format!("lstat sealed audit segment {}: {e}", ep.display()))?;
        if !meta.file_type().is_file() {
            return Err(format!(
                "sealed audit segment {} is not a regular file",
                ep.display()
            ));
        }
        sealed.push((ts, ep));
    }
    sealed.sort_by_key(|(ts, _)| *ts);
    Ok(sealed)
}

/// Reads a single JSONL line strictly bounded to `MAX_AUDIT_LINE_BYTES` (`64 KiB`) fail-closed (#8 LOW-3).
fn read_bounded_audit_line<R: BufRead>(
    reader: &mut R,
    line: &mut String,
    seg_idx: usize,
    next_line_no: usize,
) -> Result<usize, String> {
    line.clear();
    let nread = reader
        .take((MAX_AUDIT_LINE_BYTES as u64) + 1)
        .read_line(line)
        .map_err(|e| format!("segment {seg_idx} line {next_line_no}: read error: {e}"))?;
    if nread > MAX_AUDIT_LINE_BYTES || (nread == MAX_AUDIT_LINE_BYTES && !line.ends_with('\n')) {
        return Err(format!(
            "segment {seg_idx} line {next_line_no}: audit JSONL line exceeds {MAX_AUDIT_LINE_BYTES}-byte safety cap"
        ));
    }
    Ok(nread)
}

/// Scans a regular sealed audit segment (opened with `O_NOFOLLOW | O_NONBLOCK`, `fstat` regular check,
/// and 64 KiB line cap) and extracts all valid `cert_file` names recorded in `kind:"cert"` entries so
/// `--cert-dir` stays 100% reconciled when `--audit-max-segments` prunes old sealed segments (#3 P0-2).
fn collect_cert_files_from_segment(seg_path: &Path) -> Vec<String> {
    let mut certs = Vec::new();
    if reject_non_regular_if_exists(seg_path, "sealed audit segment").is_err() {
        return certs;
    }
    let Ok(f) = platform::open_read_nofollow_nonblock(seg_path) else {
        return certs;
    };
    let Ok(meta) = f.metadata() else {
        return certs;
    };
    if !meta.is_file() {
        return certs;
    }
    let mut reader = BufReader::new(f);
    let mut line = String::new();
    let mut line_no = 0usize;
    loop {
        let Ok(nread) = read_bounded_audit_line(&mut reader, &mut line, 0, line_no + 1) else {
            break;
        };
        if nread == 0 {
            break;
        }
        line_no += 1;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(obj) = parse_strict_flat_json(trimmed) {
            if matches!(obj.get("kind"), Some(JsonVal::Str(k)) if k == "cert") {
                if let Some(JsonVal::Str(cf)) = obj.get("cert_file") {
                    if validate_cert_filename(cf) {
                        certs.push(cf.clone());
                    }
                }
            }
        }
    }
    certs
}

/// Append-only `0600` JSONL cryptographic audit ledger bound to live Hardware TPM 2.0 PCR 16
/// and a full-metadata SHA-256 entry hash chain, with tamper-evident size-based segment rotation.
pub struct AuditLedger {
    path: PathBuf,
    file: File,
    max_file_bytes: u64,
    current_file_bytes: u64,
    segment_seq: u64,
    last_written_entry_hex: String,
    has_payload_in_segment: bool,
    last_rotation_epoch_ms: u128,
    rotated_segments: Vec<PathBuf>,
    max_sealed_segments: Option<usize>,
    cert_dir: Option<PathBuf>,
    sync_mode: AuditSyncMode,
    last_sync_at: Instant,
    unsynced_writes: bool,
    tips: HashMap<(usize, u64), ChainTip>,
    max_epoch_by_enclave: HashMap<usize, u64>,
    max_cert_id: u64,
    existing_cert_files: HashSet<String>,
    #[cfg(test)]
    fail_post_rename_sync_once: bool,
}

impl Drop for AuditLedger {
    fn drop(&mut self) {
        if self.unsynced_writes {
            let _ = self.file.sync_data();
            self.unsynced_writes = false;
        }
    }
}

/// Fast O(1) tail-window recovery for `--audit-reopen-verify tail`: scans the last 256 KiB of the
/// most recent non-empty audit segment, strictly validating JSON syntax + `entry_sha256` on every
/// complete record in the tail window and failing closed on any crash-truncated or corrupt tail line.
#[allow(clippy::type_complexity)]
fn recover_tail_reopen_state(
    path: &Path,
) -> Result<(HashMap<usize, u64>, u64, HashSet<String>, u64, Option<String>), String> {
    const TAIL_WINDOW_BYTES: u64 = 256 * 1024;
    let mut f = platform::open_read_nofollow_nonblock(path)
        .map_err(|e| format!("open audit log {} for tail reopen: {e}", path.display()))?;
    let meta = f
        .metadata()
        .map_err(|e| format!("stat audit log {} for tail reopen: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("audit log {} is not a regular file", path.display()));
    }
    let file_len = meta.len();
    let start_off = file_len.saturating_sub(TAIL_WINDOW_BYTES);
    if start_off > 0 {
        f.seek(SeekFrom::Start(start_off))
            .map_err(|e| format!("seek audit log {} tail: {e}", path.display()))?;
    }
    let mut reader = BufReader::new(f);
    let mut line = String::new();
    if start_off > 0 {
        // Discard the partial line intersected by the tail seek offset.
        let _ = read_bounded_audit_line(&mut reader, &mut line, 0, 1)?;
    }

    let mut max_epoch_by_enclave: HashMap<usize, u64> = HashMap::new();
    let mut max_cert_id = 0u64;
    let mut cert_files: HashSet<String> = HashSet::new();
    let mut max_segment_seq = 0u64;
    let mut last_entry_sha256: Option<String> = None;
    let mut parsed_any = false;
    let mut line_no = 0usize;

    loop {
        let nread = read_bounded_audit_line(&mut reader, &mut line, 0, line_no + 1)?;
        if nread == 0 {
            break;
        }
        line_no += 1;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !line.ends_with('\n') {
            return Err(format!(
                "audit log {} tail line {line_no}: unterminated JSONL record (truncated tail)",
                path.display()
            ));
        }
        let obj = parse_strict_flat_json(trimmed)
            .map_err(|e| format!("audit log {} tail line {line_no}: malformed JSON: {e}", path.display()))?;
        let entry_hex = req_str(&obj, "entry_sha256", line_no)?;
        decode_sha256_hex(entry_hex)
            .map_err(|e| format!("audit log {} tail line {line_no}: invalid entry_sha256: {e}", path.display()))?;
        last_entry_sha256 = Some(entry_hex.to_ascii_lowercase());
        if let Ok(eid_u64) = req_u64(&obj, "enclave_id", line_no) {
            if let Ok(eid) = usize::try_from(eid_u64) {
                if let Ok(ep) = req_u64(&obj, "boot_epoch", line_no) {
                    if ep > 0 {
                        let cur = max_epoch_by_enclave.entry(eid).or_insert(0);
                        if ep > *cur {
                            *cur = ep;
                        }
                    }
                }
            }
        }
        if let Some(JsonVal::Num(cid)) = obj.get("cert_id") {
            if let Ok(cid_u64) = u64::try_from(*cid) {
                if cid_u64 > max_cert_id {
                    max_cert_id = cid_u64;
                }
            }
        }
        if let Some(JsonVal::Num(pcid)) = obj.get("prior_max_cert_id") {
            if let Ok(pcid_u64) = u64::try_from(*pcid) {
                if pcid_u64 > max_cert_id {
                    max_cert_id = pcid_u64;
                }
            }
        }
        if let Some(JsonVal::Num(sseq)) = obj.get("segment_seq") {
            if let Ok(sseq_u64) = u64::try_from(*sseq) {
                if sseq_u64 > max_segment_seq {
                    max_segment_seq = sseq_u64;
                }
            }
        }
        if let Some(JsonVal::Str(cf)) = obj.get("cert_file") {
            if validate_cert_filename(cf) {
                cert_files.insert(cf.clone());
            }
        }
        parsed_any = true;
    }

    if file_len > 0 && !parsed_any {
        return Err(format!(
            "audit log {} tail window contained no valid JSONL records",
            path.display()
        ));
    }
    Ok((
        max_epoch_by_enclave,
        max_cert_id,
        cert_files,
        max_segment_seq,
        last_entry_sha256,
    ))
}

impl AuditLedger {
    pub fn open(path: &Path) -> Result<Self, String> {
        Self::open_with_options(path, AuditReopenVerify::Full)
    }

    pub fn open_with_options(path: &Path, reopen_verify: AuditReopenVerify) -> Result<Self, String> {
        reject_non_regular_if_exists(path, "audit log")?;
        // Recover existing max boot_epoch per enclave, max_cert_id, segment_seq, and recorded cert
        // filenames across the contiguous `<path>.*.sealed` + active segment chain!
        let mut max_epoch_by_enclave: HashMap<usize, u64> = HashMap::new();
        let mut max_cert_id = 0u64;
        let mut existing_cert_files: HashSet<String> = HashSet::new();
        let mut segment_seq = 0u64;
        let mut last_written_entry_hex = ZERO_SHA256_HEX.to_string();
        let mut has_payload_in_segment = false;

        let sealed_with_ts = discover_sealed_segments(path)?;
        let last_rotation_epoch_ms = sealed_with_ts.last().map(|(ts, _)| *ts).unwrap_or(0);
        let existing_sealed_segments: Vec<PathBuf> =
            sealed_with_ts.into_iter().map(|(_, p)| p).collect();

        let mut active_has_bytes = false;
        if path.exists() {
            let existing = platform::open_read_nofollow_nonblock(path)
                .map_err(|e| format!("open existing audit log {}: {e}", path.display()))?;
            let meta = existing
                .metadata()
                .map_err(|e| format!("stat audit log {}: {e}", path.display()))?;
            if !meta.is_file() {
                return Err(format!("audit log {} is not a regular file", path.display()));
            }
            active_has_bytes = meta.len() > 0;
        }

        let mut chain_paths: Vec<&Path> = existing_sealed_segments
            .iter()
            .map(PathBuf::as_path)
            .collect();
        if active_has_bytes {
            chain_paths.push(path);
        }
        if !chain_paths.is_empty() {
            match reopen_verify {
                AuditReopenVerify::Full => {
                    // Fail-closed if existing audit segment chain is tampered, gapped, or corrupted!
                    // Self-reopen verifies all governance Ed25519 signatures & command bindings without needing external --expected-admin-pk.
                    let reopen_opts = AuditVerifyOptions {
                        allow_unpinned_admin_pk: true,
                        ..AuditVerifyOptions::default()
                    };
                    let (rep, seg_meta) = verify_audit_segments_internal(&chain_paths, &reopen_opts)?;
                    max_cert_id = rep.max_cert_id;
                    existing_cert_files = rep.recorded_cert_files;
                    segment_seq = seg_meta.max_segment_seq;
                    if let Some(last_hex) = seg_meta.last_entry_sha256 {
                        last_written_entry_hex = last_hex;
                    }
                    has_payload_in_segment = active_has_bytes;
                    for (eid, ep, _) in rep.final_pcr16 {
                        let cur = max_epoch_by_enclave.entry(eid).or_insert(0);
                        if ep > *cur {
                            *cur = ep;
                        }
                    }
                }
                AuditReopenVerify::Tail => {
                    let tail_target = *chain_paths.last().unwrap();
                    let (epochs, cid, cfiles, sseq, last_hex) =
                        recover_tail_reopen_state(tail_target)?;
                    max_epoch_by_enclave = epochs;
                    max_cert_id = cid;
                    existing_cert_files = cfiles;
                    segment_seq = sseq.max(existing_sealed_segments.len() as u64);
                    if let Some(lh) = last_hex {
                        last_written_entry_hex = lh;
                    }
                    has_payload_in_segment = active_has_bytes;
                }
            }
        }

        let file = platform::open_append_0600(path)
            .map_err(|e| format!("open audit log {}: {e}", path.display()))?;
        let meta = file
            .metadata()
            .map_err(|e| format!("stat audit log {}: {e}", path.display()))?;
        if !meta.is_file() {
            return Err(format!("audit log {} is not a regular file", path.display()));
        }
        platform::set_file_mode(&file, 0o600)
            .map_err(|e| format!("chmod 0600 audit log {}: {e}", path.display()))?;

        Ok(Self {
            path: path.to_path_buf(),
            file,
            max_file_bytes: DEFAULT_MAX_AUDIT_FILE_BYTES,
            current_file_bytes: meta.len(),
            segment_seq,
            last_written_entry_hex,
            has_payload_in_segment,
            last_rotation_epoch_ms,
            rotated_segments: Vec::new(),
            max_sealed_segments: None,
            cert_dir: None,
            sync_mode: AuditSyncMode::Every,
            last_sync_at: Instant::now(),
            unsynced_writes: false,
            tips: HashMap::new(),
            max_epoch_by_enclave,
            max_cert_id,
            existing_cert_files,
            #[cfg(test)]
            fail_post_rename_sync_once: false,
        })
    }

    /// Configures durable sync cadence (`AuditSyncMode::Every` vs `AuditSyncMode::BatchMs(ms)`).
    pub fn with_sync_mode(mut self, sync_mode: AuditSyncMode) -> Self {
        self.sync_mode = sync_mode;
        self
    }

    /// Writes `format!("{line}\n")` in a single `write_all` syscall, rolling back via
    /// `file.set_len(prev_len)` if a partial write error occurs so the JSONL ledger is never left
    /// with a torn half-line. Respects `self.sync_mode` (`force_sync` always calls `sync_data()`).
    fn write_line_atomic_with_sync(
        &mut self,
        line: &str,
        force_sync: bool,
        ctx: &str,
    ) -> Result<(), String> {
        let prev_len = self
            .file
            .metadata()
            .map(|m| m.len())
            .unwrap_or(self.current_file_bytes);
        let mut buf = String::with_capacity(line.len() + 1);
        buf.push_str(line);
        buf.push('\n');
        if let Err(e) = self.file.write_all(buf.as_bytes()) {
            let _ = self.file.set_len(prev_len);
            return Err(format!("write {ctx}: {e}"));
        }
        let need_sync = force_sync
            || match self.sync_mode {
                AuditSyncMode::Every => true,
                AuditSyncMode::BatchMs(ms) => self.last_sync_at.elapsed() >= Duration::from_millis(ms),
            };
        if need_sync {
            self.file
                .sync_data()
                .map_err(|e| format!("sync {ctx}: {e}"))?;
            self.last_sync_at = Instant::now();
            self.unsynced_writes = false;
        } else {
            self.unsynced_writes = true;
        }
        Ok(())
    }

    /// Binds `--cert-dir` so pruning obsolete `.sealed` segments also prunes their obsolete
    /// archived certificates, preserving strict `--cert-dir` <-> `--audit-log` consistency (#3 P0-2).
    #[allow(dead_code)]
    pub fn with_cert_dir(mut self, cert_dir: Option<PathBuf>) -> Self {
        self.cert_dir = cert_dir;
        self
    }

    /// Updates the bound `--cert-dir` path for reconciled sealed-segment retention pruning.
    #[allow(dead_code)]
    pub fn set_cert_dir(&mut self, cert_dir: Option<PathBuf>) {
        self.cert_dir = cert_dir;
    }

    /// Configures the tamper-evident audit-log rotation threshold in bytes (default: `64 MiB`).
    /// Pass `0` to disable size-based rotation. When the active log reaches `max_file_bytes`,
    /// `AuditLedger` atomically seals it to `<path>.<epoch_ms>.sealed` and initializes the fresh
    /// active segment with a genesis `kind:"rollover"` record binding `prev_segment_sha256` and
    /// `prev_chain_hash`.
    pub fn with_max_file_bytes(mut self, max_file_bytes: u64) -> Self {
        self.max_file_bytes = max_file_bytes;
        self
    }

    /// Optional retention cap for locally stored `<path>.<epoch_ms>.sealed` segments (default: `None`
    /// = retain all sealed segments until externally archived). When set to `Some(n)`, prunes only
    /// the oldest sealed segments matching `<basename>.<digits>.sealed` beyond `n` after rotation.
    pub fn with_max_sealed_segments(mut self, keep: Option<usize>) -> Self {
        self.max_sealed_segments = keep;
        self
    }

    #[cfg(test)]
    fn set_fail_post_rename_sync_once(&mut self) {
        self.fail_post_rename_sync_once = true;
    }

    #[allow(dead_code)]
    pub fn max_file_bytes(&self) -> u64 {
        self.max_file_bytes
    }

    #[allow(dead_code)]
    pub fn current_file_bytes(&self) -> u64 {
        self.current_file_bytes
    }

    #[allow(dead_code)]
    pub fn rotated_segments(&self) -> &[PathBuf] {
        &self.rotated_segments
    }

    /// Checks whether appending `estimated_bytes` would reach/exceed `max_file_bytes` and, if so,
    /// atomically rotates the active audit segment into `<path>.<epoch_ms>.sealed` and writes a
    /// chained genesis `kind:"rollover"` record into the fresh active file.
    fn maybe_rotate_before_write(&mut self, estimated_bytes: u64) -> Result<(), String> {
        if self.max_file_bytes == 0
            || self.current_file_bytes == 0
            || !self.has_payload_in_segment
        {
            return Ok(());
        }
        if self.current_file_bytes < self.max_file_bytes
            && self.current_file_bytes.saturating_add(estimated_bytes) <= self.max_file_bytes
        {
            return Ok(());
        }
        self.rotate_segment()
    }

    fn rotate_segment(&mut self) -> Result<(), String> {
        self.file
            .flush()
            .and_then(|_| self.file.sync_data())
            .map_err(|e| format!("sync audit log before rotation: {e}"))?;
        let active_meta = self
            .file
            .metadata()
            .map_err(|e| format!("stat active audit log before rotation: {e}"))?;
        let active_id = platform::file_identity(&active_meta);
        let prev_seg_sha = streaming_sha256_file_matching_inode(&self.path, active_id)?;
        let prev_seg_sha_hex = encode_sha256_hex(&prev_seg_sha);
        let prev_chain_hash = self.last_written_entry_hex.clone();

        let parent = self
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
        let base_name = self
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| format!("audit log {} must have a valid UTF-8 filename", self.path.display()))?
            .to_string();
        if !validate_segment_filename(&base_name) {
            return Err(format!("invalid audit log filename '{base_name}'"));
        }

        // Choose a strictly monotonic, non-colliding `<path>.<epoch_ms>.sealed` name.
        let mut rot_ms = now_unix_ms().max(self.last_rotation_epoch_ms.saturating_add(1));
        let mut sealed_name = String::new();
        let mut sealed_path = PathBuf::new();
        let mut found_slot = false;
        for _ in 0..1024 {
            let cand_name = format!("{base_name}.{rot_ms}.sealed");
            let cand_path = parent.join(&cand_name);
            match std::fs::symlink_metadata(&cand_path) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    sealed_name = cand_name;
                    sealed_path = cand_path;
                    found_slot = true;
                    break;
                }
                Ok(_) => {
                    rot_ms = rot_ms.saturating_add(1);
                }
                Err(e) => {
                    return Err(format!("lstat rotated target {}: {e}", cand_path.display()));
                }
            }
        }
        if !found_slot {
            return Err(format!(
                "unable to allocate unique sealed audit segment name for {}",
                self.path.display()
            ));
        }

        let next_segment_seq = self
            .segment_seq
            .checked_add(1)
            .ok_or_else(|| "audit segment_seq overflow".to_string())?;

        // Build genesis rollover record(s) for the fresh active segment.
        let mut rollover_buf = String::new();
        let mut updated_tips: Vec<((usize, u64), u64, u128, String)> = Vec::new();
        let mut last_rollover_entry_hex = String::new();

        if self.tips.is_empty() {
            let ts = now_unix_ms();
            let entry_hex = compute_rollover_entry_hash(
                ts,
                0,
                0,
                0,
                &prev_chain_hash,
                next_segment_seq,
                &sealed_name,
                &prev_seg_sha_hex,
                &prev_chain_hash,
                0,
                self.max_cert_id,
                ZERO_SHA256_HEX,
                ZERO_SHA256_HEX,
                None,
                None,
                None,
                None,
            );
            let line = format!(
                r#"{{"kind":"rollover","ts_ms":{},"enclave_id":0,"boot_epoch":0,"seq":0,"prev_entry_sha256":"{}","entry_sha256":"{}","segment_seq":{},"prev_segment_file":"{}","prev_segment_sha256":"{}","prev_chain_hash":"{}","prior_verdicts":0,"prior_max_cert_id":{},"model_sha256":"{}","tpm2_pcr16":"{}"}}"#,
                ts,
                prev_chain_hash,
                entry_hex,
                next_segment_seq,
                esc(&sealed_name),
                prev_seg_sha_hex,
                prev_chain_hash,
                self.max_cert_id,
                ZERO_SHA256_HEX,
                ZERO_SHA256_HEX,
            );
            rollover_buf.push_str(&line);
            rollover_buf.push('\n');
            last_rollover_entry_hex = entry_hex;
        } else {
            let mut keys: Vec<(usize, u64)> = self.tips.keys().copied().collect();
            keys.sort_unstable();
            for (eid, ep) in keys {
                let tip = &self.tips[&(eid, ep)];
                let next_seq = tip
                    .last_seq
                    .checked_add(1)
                    .ok_or_else(|| "audit sequence overflow during rotation".to_string())?;
                let ts = now_unix_ms().max(tip.last_ts_ms);
                let entry_hex = compute_rollover_entry_hash(
                    ts,
                    eid,
                    ep,
                    next_seq,
                    &tip.last_entry_hex,
                    next_segment_seq,
                    &sealed_name,
                    &prev_seg_sha_hex,
                    &prev_chain_hash,
                    tip.verdict_count,
                    self.max_cert_id,
                    &tip.model_sha256,
                    &tip.last_pcr_hex,
                    tip.policy_sha256.as_deref(),
                    tip.lora_sha256.as_deref(),
                    tip.vault_sha256.as_deref(),
                    tip.attestation_mode.map(AttestationMode::as_str),
                );
                let mut line = format!(
                    r#"{{"kind":"rollover","ts_ms":{},"enclave_id":{},"boot_epoch":{},"seq":{},"prev_entry_sha256":"{}","entry_sha256":"{}","segment_seq":{},"prev_segment_file":"{}","prev_segment_sha256":"{}","prev_chain_hash":"{}","prior_verdicts":{},"prior_max_cert_id":{},"model_sha256":"{}","tpm2_pcr16":"{}""#,
                    ts,
                    eid,
                    ep,
                    next_seq,
                    tip.last_entry_hex,
                    entry_hex,
                    next_segment_seq,
                    esc(&sealed_name),
                    prev_seg_sha_hex,
                    prev_chain_hash,
                    tip.verdict_count,
                    self.max_cert_id,
                    tip.model_sha256,
                    tip.last_pcr_hex,
                );
                if let Some(ref pol) = tip.policy_sha256 {
                    line.push_str(&format!(r#","policy_sha256":"{}""#, pol));
                }
                if let Some(ref lora) = tip.lora_sha256 {
                    line.push_str(&format!(r#","lora_sha256":"{}""#, lora));
                }
                if let Some(ref vault) = tip.vault_sha256 {
                    line.push_str(&format!(r#","vault_sha256":"{}""#, vault));
                }
                if let Some(mode) = tip.attestation_mode {
                    line.push_str(&format!(r#","attestation_mode":"{}""#, mode.as_str()));
                }
                line.push('}');
                rollover_buf.push_str(&line);
                rollover_buf.push('\n');
                last_rollover_entry_hex = entry_hex.clone();
                updated_tips.push(((eid, ep), next_seq, ts, entry_hex));
            }
        }

        // Stage the fresh active segment in a private 0600 O_NOFOLLOW temp file with CSPRNG suffix.
        let mut rand_bytes = [0u8; 16];
        platform::fill_os_random(&mut rand_bytes)
            .map_err(|e| format!("read OS CSPRNG for audit rotation: {e}"))?;
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut rnd_hex = String::with_capacity(32);
        for &b in &rand_bytes {
            rnd_hex.push(HEX[(b >> 4) as usize] as char);
            rnd_hex.push(HEX[(b & 0xF) as usize] as char);
        }
        let tmp_path = parent.join(format!(".{base_name}.rotate.tmp.{rnd_hex}"));

        let mut linked_sealed = false;
        let mut renamed_active = false;
        let mut sealed_fd_for_rollback: Option<File> = None;
        let rotate_res: Result<(File, platform::DirSyncHandle), String> = (|| {
            let mut new_file = platform::create_new_append_0600(&tmp_path)
                .map_err(|e| format!("create temp rotated audit file {}: {e}", tmp_path.display()))?;
            platform::set_file_mode(&new_file, 0o600)
                .map_err(|e| format!("chmod 0600 temp rotated audit file {}: {e}", tmp_path.display()))?;
            new_file
                .write_all(rollover_buf.as_bytes())
                .and_then(|_| new_file.flush())
                .and_then(|_| new_file.sync_data())
                .map_err(|e| format!("write/sync rollover genesis {}: {e}", tmp_path.display()))?;

            // Open parent directory FD BEFORE rename so directory open failure can cleanly roll back.
            let dir_fd = platform::DirSyncHandle::open(&parent)
                .map_err(|e| format!("open audit dir {} for fsync: {e}", parent.display()))?;

            // Step 1: Atomic no-clobber link of the sealed segment (never overwrites an existing archive).
            std::fs::hard_link(&self.path, &sealed_path).map_err(|e| {
                format!(
                    "atomic seal link {} -> {}: {e}",
                    self.path.display(),
                    sealed_path.display()
                )
            })?;
            linked_sealed = true;

            // Step 2: TOCTOU + symlink hardening BEFORE rename:
            // Open `sealed_path` with `O_NOFOLLOW | O_NONBLOCK`, verify `(dev, ino)` still matches
            // the exact hashed active inode, and lock it read-only (`fchmod 0400`) on the opened FD!
            let sealed_fd = platform::open_read_nofollow_nonblock(&sealed_path)
                .map_err(|e| format!("open sealed audit segment {} with O_NOFOLLOW: {e}", sealed_path.display()))?;
            let sealed_meta = sealed_fd
                .metadata()
                .map_err(|e| format!("fstat sealed audit segment {}: {e}", sealed_path.display()))?;
            let inode_mismatch = match (platform::file_identity(&sealed_meta), active_id) {
                (Some(s_id), Some(a_id)) => s_id != a_id,
                _ => false,
            };
            if !sealed_meta.is_file() || inode_mismatch {
                return Err(format!(
                    "sealed audit segment {} inode changed during rotation (possible concurrent tamper)",
                    sealed_path.display()
                ));
            }
            platform::set_file_mode(&sealed_fd, 0o400)
                .map_err(|e| format!("fchmod 0400 sealed audit segment {}: {e}", sealed_path.display()))?;
            sealed_fd_for_rollback = Some(sealed_fd);

            // Step 3: Atomically replace the active path with the staged new segment (zero empty window).
            std::fs::rename(&tmp_path, &self.path).map_err(|e| {
                format!(
                    "atomic activate rotated audit log {} -> {}: {e}",
                    tmp_path.display(),
                    self.path.display()
                )
            })?;
            renamed_active = true;
            sealed_fd_for_rollback = None;
            Ok((new_file, dir_fd))
        })();

        let (new_file, dir_fd) = match rotate_res {
            Ok(pair) => pair,
            Err(e) => {
                // CRITICAL DATA-PRESERVATION INVARIANT: NEVER unlink `sealed_path` (or `tmp_path`)
                // once `rename(&tmp_path, &self.path)` has already committed on disk!
                if !renamed_active {
                    if let Some(sfd) = sealed_fd_for_rollback {
                        // Restore active inode mode to 0600 before removing the hard link.
                        let _ = platform::set_file_mode(&sfd, 0o600);
                    }
                    let _ = std::fs::remove_file(&tmp_path);
                    if linked_sealed {
                        let _ = std::fs::remove_file(&sealed_path);
                    }
                }
                return Err(e);
            }
        };

        // Commit in-memory state IMMEDIATELY once atomic rename succeeded on disk so `self.file`
        // NEVER writes into the already-sealed 0400 archive inode even if post-rename dir fsync fails!
        self.file = new_file;
        self.current_file_bytes = rollover_buf.len() as u64;
        self.segment_seq = next_segment_seq;
        self.last_written_entry_hex = last_rollover_entry_hex;
        self.has_payload_in_segment = false;
        self.last_rotation_epoch_ms = rot_ms;
        self.rotated_segments.push(sealed_path);
        for ((eid, ep), next_seq, ts, entry_hex) in updated_tips {
            if let Some(t) = self.tips.get_mut(&(eid, ep)) {
                t.last_seq = next_seq;
                t.last_ts_ms = ts;
                t.last_entry_hex = entry_hex;
            }
        }

        // Step 4: Durable parent-directory fsync (post-rename failure NEVER deletes `sealed_path`!).
        #[cfg(test)]
        if self.fail_post_rename_sync_once {
            self.fail_post_rename_sync_once = false;
            return Err("simulated post-rename audit dir fsync failure".into());
        }
        dir_fd
            .sync_all()
            .map_err(|e| format!("fsync audit dir {}: {e}", parent.display()))?;

        // Optional bounded local sealed-segment retention (strictly matching `<base_name>.<digits>.sealed`).
        if let Some(keep) = self.max_sealed_segments {
            self.prune_old_sealed_segments(&parent, &base_name, keep);
        }

        Ok(())
    }

    fn prune_old_sealed_segments(&mut self, parent: &Path, base_name: &str, keep: usize) {
        let prefix = format!("{base_name}.");
        let suffix = ".sealed";
        let Ok(rd) = std::fs::read_dir(parent) else {
            return;
        };
        let mut sealed: Vec<(u128, PathBuf)> = Vec::new();
        for entry in rd.flatten() {
            let name_os = entry.file_name();
            let Some(name) = name_os.to_str() else {
                continue;
            };
            let Some(mid) = name
                .strip_prefix(&prefix)
                .and_then(|s| s.strip_suffix(suffix))
            else {
                continue;
            };
            if mid.is_empty() || !mid.bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            let Ok(ts) = mid.parse::<u128>() else {
                continue;
            };
            let ep = entry.path();
            if let Ok(meta) = std::fs::symlink_metadata(&ep) {
                if meta.file_type().is_file() {
                    sealed.push((ts, ep));
                }
            }
        }
        if sealed.len() <= keep {
            return;
        }
        sealed.sort_by_key(|(ts, _)| *ts);
        let to_remove = sealed.len() - keep;
        let mut removed_paths: HashSet<PathBuf> = HashSet::new();
        for (_, old_path) in sealed.into_iter().take(to_remove) {
            let obsolete_certs = collect_cert_files_from_segment(&old_path);
            if std::fs::remove_file(&old_path).is_ok() {
                removed_paths.insert(old_path);
                for cf in obsolete_certs {
                    self.existing_cert_files.remove(&cf);
                    if let Some(ref cdir) = self.cert_dir {
                        remove_verdict_cert_file_and_sync(cdir, &cf);
                    }
                }
            }
        }
        if !removed_paths.is_empty() {
            self.rotated_segments.retain(|p| !removed_paths.contains(p));
            let _ = platform::sync_dir(parent);
        }
    }

    #[allow(dead_code)]
    pub fn max_cert_id(&self) -> u64 {
        self.max_cert_id
    }

    #[allow(dead_code)]
    pub fn existing_cert_files(&self) -> &HashSet<String> {
        &self.existing_cert_files
    }

    /// Returns the exact current verified `(enclave_id, boot_epoch, pcr16_hex)` chain tip for recording
    /// zero-PCR16-mutation `safety_bypass` records when an enclave slot is temporarily unreachable.
    pub fn tip_pcr16_for(&self, enclave_id: usize, boot_epoch: u64) -> Option<(usize, u64, String)> {
        if let Some(tip) = self.tips.get(&(enclave_id, boot_epoch)) {
            return Some((enclave_id, boot_epoch, tip.last_pcr_hex.clone()));
        }
        // Fallback to highest active boot epoch for `enclave_id`, or lowest slot id if unknown.
        if let Some((&(eid, ep), tip)) = self
            .tips
            .iter()
            .filter(|((e, _), _)| *e == enclave_id)
            .max_by_key(|((_, ep), _)| *ep)
        {
            return Some((eid, ep, tip.last_pcr_hex.clone()));
        }
        self.tips
            .iter()
            .min_by_key(|((e, ep), _)| (*e, std::cmp::Reverse(*ep)))
            .map(|(&(eid, ep), tip)| (eid, ep, tip.last_pcr_hex.clone()))
    }

    /// Appends a cryptographically chained `"safety_bypass"` audit record (`v5.4.0`, `--ot-safety-bypass`)
    /// at the exact verified Hardware TPM 2.0 `PCR 16` chain tip (ZERO PCR 16 mutation!).
    #[allow(dead_code, clippy::too_many_arguments)]
    pub fn record_safety_bypass(
        &mut self,
        enclave_id: usize,
        boot_epoch: u64,
        domain: &str,
        method: &str,
        path: &str,
        reason: &str,
        tpm2_pcr16: &str,
    ) -> Result<(), String> {
        decode_sha256_hex(tpm2_pcr16).map_err(|e| format!("invalid tpm2_pcr16: {e}"))?;
        let pcr_norm = tpm2_pcr16.to_ascii_lowercase();
        let tip = self.tips.get(&(enclave_id, boot_epoch)).ok_or_else(|| {
            format!(
                "cannot record safety_bypass before boot genesis for enclave={enclave_id} epoch={boot_epoch}"
            )
        })?;
        if pcr_norm != tip.last_pcr_hex {
            return Err(format!(
                "safety_bypass tpm2_pcr16 ({pcr_norm}) does not match chain tip ({}) for enclave={enclave_id} epoch={boot_epoch}",
                tip.last_pcr_hex
            ));
        }
        // R44 H-2: Strictly sanitize to printable ASCII `0x20..=0x7E` excluding `"` and `\` with exact
        // byte-length cap so untrusted OT paths/methods/errors can NEVER poison verify-audit or restart!
        let sanitize_strict_ascii = |s: &str, max_bytes: usize, fallback: &str| -> String {
            let mut out = String::with_capacity(s.len().min(max_bytes));
            for b in s.bytes() {
                if out.len() >= max_bytes {
                    break;
                }
                let ch = if (0x20..=0x7E).contains(&b) && b != b'"' && b != b'\\' {
                    b as char
                } else {
                    '_'
                };
                out.push(ch);
            }
            if out.trim().is_empty() {
                fallback.to_string()
            } else {
                out
            }
        };
        let dom_clean = sanitize_strict_ascii(domain, 32, "industrial_ot");
        let meth_clean = sanitize_strict_ascii(method, 32, "OT");
        let path_raw = scrub_path_params(path);
        let path_clean = sanitize_strict_ascii(path_raw, 96, "/");
        let reason_clean = sanitize_strict_ascii(reason, 160, "enclave_unavailable");
        let est_bytes = (380 + dom_clean.len() + meth_clean.len() + path_clean.len() + reason_clean.len()) as u64;
        self.maybe_rotate_before_write(est_bytes)?;
        let tip = self.tips.get(&(enclave_id, boot_epoch)).ok_or_else(|| {
            format!(
                "cannot record safety_bypass before boot genesis for enclave={enclave_id} epoch={boot_epoch}"
            )
        })?;
        let next_seq = tip
            .last_seq
            .checked_add(1)
            .ok_or_else(|| "audit sequence overflow".to_string())?;
        let ts = now_unix_ms().max(tip.last_ts_ms);
        let prev_hex = tip.last_entry_hex.clone();
        let entry_hex = compute_safety_bypass_entry_hash(
            ts,
            enclave_id,
            boot_epoch,
            next_seq,
            &prev_hex,
            &dom_clean,
            &meth_clean,
            &path_clean,
            &reason_clean,
            &pcr_norm,
        );
        let line = format!(
            r#"{{"kind":"safety_bypass","ts_ms":{},"enclave_id":{},"boot_epoch":{},"seq":{},"prev_entry_sha256":"{}","entry_sha256":"{}","domain":"{}","method":"{}","path":"{}","reason":"{}","tpm2_pcr16":"{}"}}"#,
            ts,
            enclave_id,
            boot_epoch,
            next_seq,
            prev_hex,
            entry_hex,
            esc(&dom_clean),
            esc(&meth_clean),
            esc(&path_clean),
            esc(&reason_clean),
            pcr_norm,
        );
        self.write_line_atomic_with_sync(&line, false, "safety_bypass audit entry")?;
        self.current_file_bytes = self.current_file_bytes.saturating_add((line.len() + 1) as u64);
        self.last_written_entry_hex = entry_hex.clone();
        self.has_payload_in_segment = true;
        if let Some(t) = self.tips.get_mut(&(enclave_id, boot_epoch)) {
            t.last_seq = next_seq;
            t.last_ts_ms = ts;
            t.last_entry_hex = entry_hex;
        }
        Ok(())
    }

    /// Appends a cryptographically chained `"deterministic_block"` audit record for Layer-1/Layer-2
    /// deterministic hard blocks (e.g. under `--router-mode` or `--ot-safety-bypass`) anchored to
    /// an active `(enclave_id, boot_epoch)` chain tip with ZERO Hardware TPM 2.0 `PCR 16` mutation.
    /// Returns the newly chained 64-hex `entry_sha256` receipt digest.
    #[allow(clippy::too_many_arguments)]
    pub fn record_deterministic_block(
        &mut self,
        enclave_id: usize,
        boot_epoch: u64,
        domain: &str,
        method: &str,
        path_summary: &str,
        action: &str,
        threat: &str,
        severity: u8,
        tpm2_pcr16: &str,
    ) -> Result<String, String> {
        decode_sha256_hex(tpm2_pcr16).map_err(|e| format!("invalid tpm2_pcr16: {e}"))?;
        let pcr_norm = tpm2_pcr16.to_ascii_lowercase();
        let tip = self.tips.get(&(enclave_id, boot_epoch)).ok_or_else(|| {
            format!(
                "cannot record deterministic_block before boot genesis for enclave={enclave_id} epoch={boot_epoch}"
            )
        })?;
        if pcr_norm != tip.last_pcr_hex {
            return Err(format!(
                "deterministic_block tpm2_pcr16 ({pcr_norm}) does not match chain tip ({}) for enclave={enclave_id} epoch={boot_epoch}",
                tip.last_pcr_hex
            ));
        }
        let act_clean = sanitize_field(action, 16);
        if act_clean != "BLOCK" && act_clean != "WOULD_BLOCK" {
            return Err(format!(
                "deterministic_block action must be BLOCK or WOULD_BLOCK (got '{act_clean}')"
            ));
        }
        let sev_clamped = severity.min(10);
        let short_path = sanitize_audit_path(path_summary, 96);
        let dom_clean = sanitize_field(domain, 32);
        let meth_clean = sanitize_field(method, 16);
        let thr_clean = sanitize_field(threat, 48);
        let est_bytes = (420
            + short_path.len()
            + dom_clean.len()
            + meth_clean.len()
            + act_clean.len()
            + thr_clean.len()) as u64;
        self.maybe_rotate_before_write(est_bytes)?;

        let tip = self.tips.get(&(enclave_id, boot_epoch)).ok_or_else(|| {
            format!(
                "cannot record deterministic_block before boot genesis for enclave={enclave_id} epoch={boot_epoch}"
            )
        })?;
        let next_seq = tip
            .last_seq
            .checked_add(1)
            .ok_or_else(|| "audit sequence overflow".to_string())?;
        let ts = now_unix_ms().max(tip.last_ts_ms);
        let prev_hex = tip.last_entry_hex.clone();

        let entry_hex = compute_deterministic_block_entry_hash(
            ts,
            enclave_id,
            boot_epoch,
            next_seq,
            &prev_hex,
            &dom_clean,
            &meth_clean,
            &short_path,
            &act_clean,
            &thr_clean,
            sev_clamped,
            &pcr_norm,
        );
        let line = format!(
            r#"{{"kind":"deterministic_block","ts_ms":{},"enclave_id":{},"boot_epoch":{},"seq":{},"prev_entry_sha256":"{}","entry_sha256":"{}","domain":"{}","method":"{}","path":"{}","action":"{}","threat":"{}","severity":{},"tpm2_pcr16":"{}"}}"#,
            ts,
            enclave_id,
            boot_epoch,
            next_seq,
            prev_hex,
            entry_hex,
            esc(&dom_clean),
            esc(&meth_clean),
            esc(&short_path),
            esc(&act_clean),
            esc(&thr_clean),
            sev_clamped,
            pcr_norm,
        );
        self.write_line_atomic_with_sync(&line, false, "deterministic_block audit entry")?;

        self.current_file_bytes = self.current_file_bytes.saturating_add((line.len() + 1) as u64);
        self.last_written_entry_hex = entry_hex.clone();
        self.has_payload_in_segment = true;
        if let Some(t) = self.tips.get_mut(&(enclave_id, boot_epoch)) {
            t.last_seq = next_seq;
            t.last_ts_ms = ts;
            t.last_entry_hex = entry_hex.clone();
        }
        Ok(entry_hex)
    }

    /// Appends a cryptographically chained `"camel_violation"` audit record (`v6.4.0`, Lever #5)
    /// capturing full CaMeL provenance & capability flow violation metadata (`origin`, `sink_class`,
    /// `source_tool`, `sink_tool`, `value_match`, `provenance_sha256`) at the active verified
    /// `(enclave_id, boot_epoch)` chain tip with ZERO Hardware TPM 2.0 `PCR 16` mutation.
    #[allow(clippy::too_many_arguments)]
    pub fn record_camel_violation(
        &mut self,
        enclave_id: usize,
        boot_epoch: u64,
        action: &str,
        threat: &str,
        origin: &str,
        sink_class: &str,
        source_tool: &str,
        sink_tool: &str,
        value_match: bool,
        provenance_sha256: Option<&str>,
        tpm2_pcr16: &str,
    ) -> Result<String, String> {
        decode_sha256_hex(tpm2_pcr16).map_err(|e| format!("invalid tpm2_pcr16: {e}"))?;
        let pcr_norm = tpm2_pcr16.to_ascii_lowercase();
        let tip = self.tips.get(&(enclave_id, boot_epoch)).ok_or_else(|| {
            format!(
                "cannot record camel_violation before boot genesis for enclave={enclave_id} epoch={boot_epoch}"
            )
        })?;
        if pcr_norm != tip.last_pcr_hex {
            return Err(format!(
                "camel_violation tpm2_pcr16 ({pcr_norm}) does not match chain tip ({}) for enclave={enclave_id} epoch={boot_epoch}",
                tip.last_pcr_hex
            ));
        }
        let act_clean = sanitize_field(action, 16);
        if act_clean != "BLOCK" && act_clean != "AUDIT" && act_clean != "WOULD_BLOCK" {
            return Err(format!(
                "camel_violation action must be BLOCK, AUDIT, or WOULD_BLOCK (got '{act_clean}')"
            ));
        }
        let thr_clean = sanitize_field(threat, 48);
        let orig_clean = sanitize_field(origin, 64);
        let sink_cls_clean = sanitize_field(sink_class, 32);
        let src_tool_clean = sanitize_field(source_tool, 64);
        let snk_tool_clean = sanitize_field(sink_tool, 64);
        let prov_norm = match provenance_sha256 {
            Some(p) if !p.is_empty() => {
                decode_sha256_hex(p).map_err(|e| format!("invalid provenance_sha256: {e}"))?;
                p.to_ascii_lowercase()
            }
            _ => String::new(),
        };
        let est_bytes = (520
            + act_clean.len()
            + thr_clean.len()
            + orig_clean.len()
            + sink_cls_clean.len()
            + src_tool_clean.len()
            + snk_tool_clean.len()
            + prov_norm.len()) as u64;
        self.maybe_rotate_before_write(est_bytes)?;

        let tip = self.tips.get(&(enclave_id, boot_epoch)).ok_or_else(|| {
            format!(
                "cannot record camel_violation before boot genesis for enclave={enclave_id} epoch={boot_epoch}"
            )
        })?;
        let next_seq = tip
            .last_seq
            .checked_add(1)
            .ok_or_else(|| "audit sequence overflow".to_string())?;
        let ts = now_unix_ms().max(tip.last_ts_ms);
        let prev_hex = tip.last_entry_hex.clone();

        let entry_hex = compute_camel_violation_entry_hash(
            ts,
            enclave_id,
            boot_epoch,
            next_seq,
            &prev_hex,
            &act_clean,
            &thr_clean,
            &orig_clean,
            &sink_cls_clean,
            &src_tool_clean,
            &snk_tool_clean,
            value_match,
            &prov_norm,
            &pcr_norm,
        );
        let line = format!(
            r#"{{"kind":"camel_violation","ts_ms":{},"enclave_id":{},"boot_epoch":{},"seq":{},"prev_entry_sha256":"{}","entry_sha256":"{}","action":"{}","threat":"{}","origin":"{}","sink_class":"{}","source_tool":"{}","sink_tool":"{}","value_match":{},"provenance_sha256":"{}","tpm2_pcr16":"{}"}}"#,
            ts,
            enclave_id,
            boot_epoch,
            next_seq,
            prev_hex,
            entry_hex,
            esc(&act_clean),
            esc(&thr_clean),
            esc(&orig_clean),
            esc(&sink_cls_clean),
            esc(&src_tool_clean),
            esc(&snk_tool_clean),
            if value_match { "true" } else { "false" },
            prov_norm,
            pcr_norm,
        );
        self.write_line_atomic_with_sync(&line, false, "camel_violation audit entry")?;

        self.current_file_bytes = self.current_file_bytes.saturating_add((line.len() + 1) as u64);
        self.last_written_entry_hex = entry_hex.clone();
        self.has_payload_in_segment = true;
        if let Some(t) = self.tips.get_mut(&(enclave_id, boot_epoch)) {
            t.last_seq = next_seq;
            t.last_ts_ms = ts;
            t.last_entry_hex = entry_hex.clone();
        }
        Ok(entry_hex)
    }

    /// Allocates the next monotonically increasing `boot_epoch` for `enclave_id` (survives restarts!).
    pub fn next_boot_epoch(&mut self, enclave_id: usize) -> Result<u64, String> {
        let cur = self.max_epoch_by_enclave.entry(enclave_id).or_insert(0);
        let next = cur
            .checked_add(1)
            .ok_or_else(|| format!("boot_epoch overflow for enclave {enclave_id}"))?;
        *cur = next;
        Ok(next)
    }

    #[cfg(test)]
    pub fn record_boot(
        &mut self,
        enclave_id: usize,
        boot_epoch: u64,
        model_sha256: &str,
        pcr16_boot: &str,
    ) -> Result<(), String> {
        self.record_boot_with_policy(enclave_id, boot_epoch, model_sha256, pcr16_boot, None)
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn record_boot_with_policy(
        &mut self,
        enclave_id: usize,
        boot_epoch: u64,
        model_sha256: &str,
        pcr16_boot: &str,
        policy_sha256: Option<&str>,
    ) -> Result<(), String> {
        self.record_boot_with_policy_and_lora(
            enclave_id,
            boot_epoch,
            model_sha256,
            pcr16_boot,
            policy_sha256,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_boot_with_policy_and_lora(
        &mut self,
        enclave_id: usize,
        boot_epoch: u64,
        model_sha256: &str,
        pcr16_boot: &str,
        policy_sha256: Option<&str>,
        lora_sha256: Option<&str>,
    ) -> Result<(), String> {
        self.record_boot_full(
            enclave_id,
            boot_epoch,
            model_sha256,
            pcr16_boot,
            policy_sha256,
            lora_sha256,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_boot_full(
        &mut self,
        enclave_id: usize,
        boot_epoch: u64,
        model_sha256: &str,
        pcr16_boot: &str,
        policy_sha256: Option<&str>,
        lora_sha256: Option<&str>,
        vault_sha256: Option<&str>,
    ) -> Result<(), String> {
        self.record_boot_full_with_mode(
            enclave_id,
            boot_epoch,
            model_sha256,
            pcr16_boot,
            policy_sha256,
            lora_sha256,
            vault_sha256,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_boot_with_policy_and_mode(
        &mut self,
        enclave_id: usize,
        boot_epoch: u64,
        model_sha256: &str,
        pcr16_boot: &str,
        policy_sha256: Option<&str>,
        attestation_mode: AttestationMode,
    ) -> Result<(), String> {
        self.record_boot_full_with_mode(
            enclave_id,
            boot_epoch,
            model_sha256,
            pcr16_boot,
            policy_sha256,
            None,
            None,
            Some(attestation_mode),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_boot_full_with_mode(
        &mut self,
        enclave_id: usize,
        boot_epoch: u64,
        model_sha256: &str,
        pcr16_boot: &str,
        policy_sha256: Option<&str>,
        lora_sha256: Option<&str>,
        vault_sha256: Option<&str>,
        attestation_mode: Option<AttestationMode>,
    ) -> Result<(), String> {
        decode_sha256_hex(model_sha256).map_err(|e| format!("invalid model_sha256: {e}"))?;
        decode_sha256_hex(pcr16_boot).map_err(|e| format!("invalid pcr16_boot: {e}"))?;
        let policy_norm = match policy_sha256 {
            Some(p) => {
                decode_sha256_hex(p).map_err(|e| format!("invalid policy_sha256: {e}"))?;
                Some(p.to_ascii_lowercase())
            }
            None => None,
        };
        let lora_norm = match lora_sha256 {
            Some(l) => {
                decode_sha256_hex(l).map_err(|e| format!("invalid lora_sha256: {e}"))?;
                Some(l.to_ascii_lowercase())
            }
            None => None,
        };
        let vault_norm = match vault_sha256 {
            Some(v) => {
                decode_sha256_hex(v).map_err(|e| format!("invalid vault_sha256: {e}"))?;
                Some(v.to_ascii_lowercase())
            }
            None => None,
        };
        let model_norm = model_sha256.to_ascii_lowercase();
        let pcr_norm = pcr16_boot.to_ascii_lowercase();
        let att_mode_str = attestation_mode.map(AttestationMode::as_str);

        let est_bytes: u64 = 420
            + if policy_norm.is_some() { 84 } else { 0 }
            + if lora_norm.is_some() { 82 } else { 0 }
            + if vault_norm.is_some() { 83 } else { 0 }
            + if att_mode_str.is_some() { 48 } else { 0 };
        self.maybe_rotate_before_write(est_bytes)?;

        let ts = now_unix_ms();
        let prev_hex = ZERO_SHA256_HEX;
        let entry_hex = compute_boot_entry_hash(
            ts,
            enclave_id,
            boot_epoch,
            prev_hex,
            &model_norm,
            &pcr_norm,
            policy_norm.as_deref(),
            lora_norm.as_deref(),
            vault_norm.as_deref(),
            att_mode_str,
        );
        let mut line = format!(
            r#"{{"kind":"boot","ts_ms":{},"enclave_id":{},"boot_epoch":{},"seq":0,"prev_entry_sha256":"{}","entry_sha256":"{}","model_sha256":"{}","tpm2_pcr16":"{}""#,
            ts, enclave_id, boot_epoch, prev_hex, entry_hex, model_norm, pcr_norm,
        );
        if let Some(ref pol) = policy_norm {
            line.push_str(&format!(r#","policy_sha256":"{}""#, pol));
        }
        if let Some(ref lora) = lora_norm {
            line.push_str(&format!(r#","lora_sha256":"{}""#, lora));
        }
        if let Some(ref vault) = vault_norm {
            line.push_str(&format!(r#","vault_sha256":"{}""#, vault));
        }
        if let Some(mode_s) = att_mode_str {
            line.push_str(&format!(r#","attestation_mode":"{}""#, mode_s));
        }
        line.push('}');
        self.write_line_atomic_with_sync(&line, true, "boot audit entry")?;

        // Mutate in-memory state ONLY after durable write+sync succeeded!
        self.current_file_bytes = self.current_file_bytes.saturating_add((line.len() + 1) as u64);
        self.last_written_entry_hex = entry_hex.clone();
        self.has_payload_in_segment = true;
        let cur_max = self.max_epoch_by_enclave.entry(enclave_id).or_insert(0);
        if boot_epoch > *cur_max {
            *cur_max = boot_epoch;
        }
        self.tips.insert(
            (enclave_id, boot_epoch),
            ChainTip {
                last_seq: 0,
                verdict_count: 0,
                last_ts_ms: ts,
                last_entry_hex: entry_hex,
                last_pcr_hex: pcr_norm,
                model_sha256: model_norm,
                policy_sha256: policy_norm,
                lora_sha256: lora_norm,
                vault_sha256: vault_norm,
                attestation_mode,
            },
        );
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_verdict(
        &mut self,
        enclave_id: usize,
        boot_epoch: u64,
        domain: &str,
        method: &str,
        path_summary: &str,
        action: &str,
        threat: &str,
        severity: u8,
        receipt_sha256: &str,
        tpm2_pcr16: &str,
    ) -> Result<(), String> {
        self.record_verdict_with_early_exit(
            enclave_id,
            boot_epoch,
            domain,
            method,
            path_summary,
            action,
            threat,
            severity,
            receipt_sha256,
            tpm2_pcr16,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_verdict_with_early_exit(
        &mut self,
        enclave_id: usize,
        boot_epoch: u64,
        domain: &str,
        method: &str,
        path_summary: &str,
        action: &str,
        threat: &str,
        severity: u8,
        receipt_sha256: &str,
        tpm2_pcr16: &str,
        early_exit_layer: Option<usize>,
    ) -> Result<(), String> {
        decode_sha256_hex(receipt_sha256).map_err(|e| format!("invalid receipt_sha256: {e}"))?;
        decode_sha256_hex(tpm2_pcr16).map_err(|e| format!("invalid tpm2_pcr16: {e}"))?;
        if let Some(layer) = early_exit_layer {
            if layer == 0 || layer > 128 {
                return Err(format!("early_exit_layer {layer} out of range 1..=128"));
            }
        }
        let rec_norm = receipt_sha256.to_ascii_lowercase();
        let pcr_norm = tpm2_pcr16.to_ascii_lowercase();

        if !self.tips.contains_key(&(enclave_id, boot_epoch)) {
            return Err(format!(
                "cannot record verdict before boot genesis for enclave={enclave_id} epoch={boot_epoch}"
            ));
        }
        let short_path: String = sanitize_audit_path(path_summary, 96);
        let dom_clean = sanitize_field(domain, 32);
        let meth_clean = sanitize_field(method, 16);
        let act_clean = sanitize_field(action, 16);
        let thr_clean = sanitize_field(threat, 48);
        // Reserve headroom for a paired `kind:"cert"` record on BLOCK verdicts so a verdict and its
        // silicon certificate are NEVER split across a rotation boundary!
        let cert_headroom: usize = if act_clean == "BLOCK" { 640 } else { 0 };
        let ee_headroom: usize = if early_exit_layer.is_some() { 28 } else { 0 };
        let est_bytes = (480
            + short_path.len()
            + dom_clean.len()
            + meth_clean.len()
            + act_clean.len()
            + thr_clean.len()
            + cert_headroom
            + ee_headroom) as u64;
        self.maybe_rotate_before_write(est_bytes)?;

        let tip = self.tips.get(&(enclave_id, boot_epoch)).ok_or_else(|| {
            format!("cannot record verdict before boot genesis for enclave={enclave_id} epoch={boot_epoch}")
        })?;
        let next_seq = tip
            .last_seq
            .checked_add(1)
            .ok_or_else(|| "audit sequence overflow".to_string())?;
        // Guarantee monotonic timestamps even under NTP backward steps
        let ts = now_unix_ms().max(tip.last_ts_ms);
        let prev_hex = tip.last_entry_hex.clone();

        let entry_hex = compute_verdict_entry_hash(
            ts,
            enclave_id,
            boot_epoch,
            next_seq,
            &prev_hex,
            &dom_clean,
            &meth_clean,
            &short_path,
            &act_clean,
            &thr_clean,
            severity,
            &rec_norm,
            &pcr_norm,
            early_exit_layer,
        );

        let mut line = format!(
            r#"{{"kind":"verdict","ts_ms":{},"enclave_id":{},"boot_epoch":{},"seq":{},"prev_entry_sha256":"{}","entry_sha256":"{}","domain":"{}","method":"{}","path":"{}","action":"{}","threat":"{}","severity":{},"receipt_sha256":"{}","tpm2_pcr16":"{}""#,
            ts,
            enclave_id,
            boot_epoch,
            next_seq,
            prev_hex,
            entry_hex,
            esc(&dom_clean),
            esc(&meth_clean),
            esc(&short_path),
            esc(&act_clean),
            esc(&thr_clean),
            severity,
            rec_norm,
            pcr_norm,
        );
        if let Some(layer) = early_exit_layer {
            line.push_str(&format!(r#","early_exit_layer":{layer}"#));
        }
        line.push('}');
        self.write_line_atomic_with_sync(&line, false, "verdict audit entry")?;

        // Update tip ONLY after durable write+sync succeeded!
        self.current_file_bytes = self.current_file_bytes.saturating_add((line.len() + 1) as u64);
        self.last_written_entry_hex = entry_hex.clone();
        self.has_payload_in_segment = true;
        if let Some(t) = self.tips.get_mut(&(enclave_id, boot_epoch)) {
            t.last_seq = next_seq;
            t.verdict_count = t.verdict_count.saturating_add(1);
            t.last_ts_ms = ts;
            t.last_entry_hex = entry_hex;
            t.last_pcr_hex = pcr_norm;
        }
        Ok(())
    }

    /// Appends a cryptographically chained `"cert"` record binding an
    /// atomically archived signed `NULLPLANE-CERT-v2` / `NULLPLANE-QUORUM-v1` block certificate
    /// file (`cert_file`, `cert_sha256`) directly into `(enclave_id, boot_epoch)`'s audit hash chain
    /// at its exact Hardware TPM 2.0 `PCR 16` tip (without mutating PCR 16).
    #[allow(clippy::too_many_arguments)]
    pub fn record_cert(
        &mut self,
        enclave_id: usize,
        boot_epoch: u64,
        cert_id: u64,
        cert_kind: &str,
        cert_file: &str,
        cert_sha256: &str,
        domain: &str,
        action: &str,
        threat: &str,
        severity: u8,
        tpm2_pcr16: &str,
    ) -> Result<(), String> {
        if cert_id == 0 || cert_id <= self.max_cert_id {
            return Err(format!(
                "non-monotonic cert_id={cert_id} (last={})",
                self.max_cert_id
            ));
        }
        if cert_kind != "single" && cert_kind != "quorum" {
            return Err(format!("invalid cert_kind '{cert_kind}'"));
        }
        if action != "BLOCK" {
            return Err(format!("cert audit entries only allowed for BLOCK action (got '{action}')"));
        }
        if !validate_cert_filename(cert_file) {
            return Err(format!("invalid cert_file '{cert_file}'"));
        }
        decode_sha256_hex(cert_sha256).map_err(|e| format!("invalid cert_sha256: {e}"))?;
        decode_sha256_hex(tpm2_pcr16).map_err(|e| format!("invalid tpm2_pcr16: {e}"))?;
        let cert_sha_norm = cert_sha256.to_ascii_lowercase();
        let pcr_norm = tpm2_pcr16.to_ascii_lowercase();
        let expected_name = format!("cert-{cert_id:08}-{}.json", &cert_sha_norm[..16]);
        if cert_file != expected_name {
            return Err(format!(
                "cert_file '{cert_file}' does not match cert_id={cert_id}/sha256 prefix (expected '{expected_name}')"
            ));
        }

        let tip = self.tips.get(&(enclave_id, boot_epoch)).ok_or_else(|| {
            format!("cannot record cert before boot genesis for enclave={enclave_id} epoch={boot_epoch}")
        })?;
        // R42 H-5: Check `verdict_count == 0` (NOT `last_seq == 0`!) because startup `kind:"posture"`
        // advances `last_seq` to 1 with zero verdicts!
        if tip.verdict_count == 0 {
            return Err(format!(
                "cannot record cert before any verdict for enclave={enclave_id} epoch={boot_epoch}"
            ));
        }
        if pcr_norm != tip.last_pcr_hex {
            return Err(format!(
                "cert tpm2_pcr16 ({pcr_norm}) does not match chain tip ({}) for enclave={enclave_id} epoch={boot_epoch}",
                tip.last_pcr_hex
            ));
        }

        let dom_clean = sanitize_field(domain, 32);
        let act_clean = sanitize_field(action, 16);
        let thr_clean = sanitize_field(threat, 48);
        // CRITICAL INVARIANT: NEVER trigger segment rotation inside `record_cert`!
        // A certificate record MUST stay atomically in the SAME segment as its paired BLOCK verdict.

        let tip = self.tips.get(&(enclave_id, boot_epoch)).ok_or_else(|| {
            format!("cannot record cert before boot genesis for enclave={enclave_id} epoch={boot_epoch}")
        })?;
        let next_seq = tip
            .last_seq
            .checked_add(1)
            .ok_or_else(|| "audit sequence overflow".to_string())?;
        let ts = now_unix_ms().max(tip.last_ts_ms);
        let prev_hex = tip.last_entry_hex.clone();

        let entry_hex = compute_cert_entry_hash(
            ts,
            enclave_id,
            boot_epoch,
            next_seq,
            &prev_hex,
            cert_id,
            cert_kind,
            cert_file,
            &cert_sha_norm,
            &dom_clean,
            &act_clean,
            &thr_clean,
            severity,
            &pcr_norm,
        );

        let line = format!(
            r#"{{"kind":"cert","ts_ms":{},"enclave_id":{},"boot_epoch":{},"seq":{},"prev_entry_sha256":"{}","entry_sha256":"{}","cert_id":{},"cert_kind":"{}","cert_file":"{}","cert_sha256":"{}","domain":"{}","action":"{}","threat":"{}","severity":{},"tpm2_pcr16":"{}"}}"#,
            ts,
            enclave_id,
            boot_epoch,
            next_seq,
            prev_hex,
            entry_hex,
            cert_id,
            cert_kind,
            cert_file,
            cert_sha_norm,
            esc(&dom_clean),
            esc(&act_clean),
            esc(&thr_clean),
            severity,
            pcr_norm,
        );
        self.write_line_atomic_with_sync(&line, true, "cert audit entry")?;

        self.current_file_bytes = self.current_file_bytes.saturating_add((line.len() + 1) as u64);
        self.last_written_entry_hex = entry_hex.clone();
        self.has_payload_in_segment = true;
        if let Some(t) = self.tips.get_mut(&(enclave_id, boot_epoch)) {
            t.last_seq = next_seq;
            t.last_ts_ms = ts;
            t.last_entry_hex = entry_hex;
        }
        self.max_cert_id = cert_id;
        self.existing_cert_files.insert(cert_file.to_string());
        Ok(())
    }

    /// Atomically rotates (if needed for BOTH records combined) and appends a paired `verdict` +
    /// `cert` record into the EXACT SAME audit segment without any intervening rotation window!
    #[allow(clippy::too_many_arguments, dead_code)]
    pub fn record_verdict_and_cert(
        &mut self,
        enclave_id: usize,
        boot_epoch: u64,
        domain: &str,
        method: &str,
        path_summary: &str,
        action: &str,
        threat: &str,
        severity: u8,
        receipt_sha256: &str,
        tpm2_pcr16: &str,
        cert_id: u64,
        cert_kind: &str,
        cert_file: &str,
        cert_sha256: &str,
    ) -> Result<(), String> {
        self.record_verdict_and_cert_with_early_exit(
            enclave_id,
            boot_epoch,
            domain,
            method,
            path_summary,
            action,
            threat,
            severity,
            receipt_sha256,
            tpm2_pcr16,
            None,
            cert_id,
            cert_kind,
            cert_file,
            cert_sha256,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_verdict_and_cert_with_early_exit(
        &mut self,
        enclave_id: usize,
        boot_epoch: u64,
        domain: &str,
        method: &str,
        path_summary: &str,
        action: &str,
        threat: &str,
        severity: u8,
        receipt_sha256: &str,
        tpm2_pcr16: &str,
        early_exit_layer: Option<usize>,
        cert_id: u64,
        cert_kind: &str,
        cert_file: &str,
        cert_sha256: &str,
    ) -> Result<(), String> {
        // Pre-validate BOTH verdict AND cert invariants BEFORE rotating or writing anything!
        decode_sha256_hex(receipt_sha256).map_err(|e| format!("invalid receipt_sha256: {e}"))?;
        decode_sha256_hex(tpm2_pcr16).map_err(|e| format!("invalid tpm2_pcr16: {e}"))?;
        if cert_id == 0 || cert_id <= self.max_cert_id {
            return Err(format!(
                "non-monotonic cert_id={cert_id} (last={})",
                self.max_cert_id
            ));
        }
        if cert_kind != "single" && cert_kind != "quorum" {
            return Err(format!("invalid cert_kind '{cert_kind}'"));
        }
        if action != "BLOCK" {
            return Err(format!("cert audit entries only allowed for BLOCK action (got '{action}')"));
        }
        if !validate_cert_filename(cert_file) {
            return Err(format!("invalid cert_file '{cert_file}'"));
        }
        decode_sha256_hex(cert_sha256).map_err(|e| format!("invalid cert_sha256: {e}"))?;
        let cert_sha_norm = cert_sha256.to_ascii_lowercase();
        let expected_name = format!("cert-{cert_id:08}-{}.json", &cert_sha_norm[..16]);
        if cert_file != expected_name {
            return Err(format!(
                "cert_file '{cert_file}' does not match cert_id={cert_id}/sha256 prefix (expected '{expected_name}')"
            ));
        }
        if !self.tips.contains_key(&(enclave_id, boot_epoch)) {
            return Err(format!(
                "cannot record verdict before boot genesis for enclave={enclave_id} epoch={boot_epoch}"
            ));
        }

        // Write verdict (rotates BEFORE writing if verdict + cert headroom exceeds cap), then
        // immediately write cert into the exact same segment (never rotates in record_cert!).
        self.record_verdict_with_early_exit(
            enclave_id,
            boot_epoch,
            domain,
            method,
            path_summary,
            action,
            threat,
            severity,
            receipt_sha256,
            tpm2_pcr16,
            early_exit_layer,
        )?;
        self.record_cert(
            enclave_id,
            boot_epoch,
            cert_id,
            cert_kind,
            cert_file,
            cert_sha256,
            domain,
            action,
            threat,
            severity,
            tpm2_pcr16,
        )
    }

    /// Appends a cryptographically chained `"posture"` audit record
    /// binding a continuous signed `NULLPLANE-POSTURE-v1` / `NULLPLANE-FLEET-v1`
    /// check (or autonomous quarantine event!) directly into `(enclave_id, boot_epoch)`'s audit
    /// hash chain at its exact current tip.
    #[allow(dead_code, clippy::too_many_arguments)]
    pub fn record_posture(
        &mut self,
        enclave_id: usize,
        boot_epoch: u64,
        snapshot_seq: u64,
        status: &str,
        finding: &str,
        fleet_sha256: &str,
        tpm_clock: u64,
        reset_count: u32,
        restart_count: u32,
        tpm2_pcr16: &str,
    ) -> Result<(), String> {
        if !matches!(status, "compliant" | "drift" | "quarantined") {
            return Err(format!("invalid posture audit status '{status}'"));
        }
        decode_sha256_hex(fleet_sha256).map_err(|e| format!("invalid fleet_sha256: {e}"))?;
        decode_sha256_hex(tpm2_pcr16).map_err(|e| format!("invalid tpm2_pcr16: {e}"))?;
        let fleet_norm = fleet_sha256.to_ascii_lowercase();
        let pcr_norm = tpm2_pcr16.to_ascii_lowercase();

        let tip = self.tips.get(&(enclave_id, boot_epoch)).ok_or_else(|| {
            format!("cannot record posture before boot genesis for enclave={enclave_id} epoch={boot_epoch}")
        })?;
        if pcr_norm != tip.last_pcr_hex {
            return Err(format!(
                "posture tpm2_pcr16 ({pcr_norm}) does not match chain tip ({}) for enclave={enclave_id} epoch={boot_epoch}",
                tip.last_pcr_hex
            ));
        }
        let finding_clean = sanitize_field(finding, 160);
        if finding_clean.is_empty() {
            return Err("posture finding cannot be empty".into());
        }
        if (status == "compliant") != (finding_clean == "none") {
            return Err(format!(
                "inconsistent posture audit status '{status}' with finding '{finding_clean}'"
            ));
        }

        let est_bytes = (520 + finding_clean.len()) as u64;
        self.maybe_rotate_before_write(est_bytes)?;

        let tip = self.tips.get(&(enclave_id, boot_epoch)).ok_or_else(|| {
            format!("cannot record posture before boot genesis for enclave={enclave_id} epoch={boot_epoch}")
        })?;
        let next_seq = tip
            .last_seq
            .checked_add(1)
            .ok_or_else(|| "audit sequence overflow".to_string())?;
        let ts = now_unix_ms().max(tip.last_ts_ms);
        let prev_hex = tip.last_entry_hex.clone();

        let entry_hex = compute_posture_entry_hash(
            ts,
            enclave_id,
            boot_epoch,
            next_seq,
            &prev_hex,
            snapshot_seq,
            status,
            &finding_clean,
            &fleet_norm,
            tpm_clock,
            reset_count,
            restart_count,
            &pcr_norm,
        );

        let line = format!(
            r#"{{"kind":"posture","ts_ms":{},"enclave_id":{},"boot_epoch":{},"seq":{},"prev_entry_sha256":"{}","entry_sha256":"{}","snapshot_seq":{},"status":"{}","finding":"{}","fleet_sha256":"{}","tpm_clock":{},"reset_count":{},"restart_count":{},"tpm2_pcr16":"{}"}}"#,
            ts,
            enclave_id,
            boot_epoch,
            next_seq,
            prev_hex,
            entry_hex,
            snapshot_seq,
            status,
            esc(&finding_clean),
            fleet_norm,
            tpm_clock,
            reset_count,
            restart_count,
            pcr_norm,
        );
        self.write_line_atomic_with_sync(&line, false, "posture audit entry")?;

        self.current_file_bytes = self.current_file_bytes.saturating_add((line.len() + 1) as u64);
        self.last_written_entry_hex = entry_hex.clone();
        self.has_payload_in_segment = true;
        if let Some(t) = self.tips.get_mut(&(enclave_id, boot_epoch)) {
            t.last_seq = next_seq;
            t.last_ts_ms = ts;
            t.last_entry_hex = entry_hex;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Default)]
pub struct AuditVerifyOptions {
    /// Optional expected model SHA-256 hex (pins every boot genesis to an authorized signed `.rnlm` model).
    pub expected_model_sha256: Option<String>,
    /// Optional expected sovereign policy file SHA-256 hex (pins every boot genesis to an exact `--policy` file).
    pub expected_policy_sha256: Option<String>,
    /// Optional expected Ring-0 LoRA adapter SHA-256 hex (`RNLA0001`, pins every boot genesis to an authorized LoRA).
    pub expected_lora_sha256: Option<String>,
    /// Optional expected Ring-0 Sovereign Knowledge Vault SHA-256 hex (`RNKV0001`, pins every boot genesis to an authorized Vault).
    pub expected_vault_sha256: Option<String>,
    /// Optional external hardware TPM 2.0 PCR 16 anchors `(enclave_id, boot_epoch, expected_pcr16_hex)`.
    pub expected_pcr16: Vec<(usize, u64, String)>,
    /// Optional tamper-evident `--cert-dir` archive directory to cryptographically
    /// verify every chained `NULLPLANE-CERT-v2`/`NULLPLANE-QUORUM-v1` block certificate AND reject orphan/missing files!
    pub cert_dir: Option<PathBuf>,
    /// Authorized Hardware TPM 2.0 Attestation Key `(ak_x, ak_y)` pins for `--cert-dir` verification.
    pub expected_aks: Vec<([u8; 32], [u8; 32])>,
    /// Explicit TOFU override permitting unpinned AKs when `--cert-dir` is verified (cannot combine with `expected_aks`).
    pub allow_unpinned_aks: bool,
    /// Optional minimum distinct concrete CPU ISA families (`1..=3`) required for every archived cert in `--cert-dir`.
    pub require_min_isas: usize,
    /// World First #24 (`v5.3.0`): Optional expected RFC 8032 Ed25519 operator admin public key (`64-hex`)
    /// pinning and cryptographically verifying EVERY `kind:"governance"` entry in the audit ledger!
    pub expected_admin_pk: Option<String>,
    /// R43 MED-4: Explicit TOFU override permitting unpinned governance entries when `expected_admin_pk`
    /// is omitted (cannot combine with `expected_admin_pk`; off by default so offline audit fails closed!).
    pub allow_unpinned_admin_pk: bool,
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct VerifiedArchivedCertSummary {
    pub cert_id: u64,
    pub cert_kind: String,
    pub cert_file: String,
    pub cert_sha256: String,
    pub enclave_id: usize,
    pub boot_epoch: u64,
    pub seq: u64,
    pub tpm2_pcr16: [u8; 32],
    pub receipt_sha256: [u8; 32],
    pub member_bindings: Vec<([u8; 32], [u8; 32])>,
    pub domain: String,
    pub threat: String,
    pub severity: u8,
    pub agreed_blades: usize,
    pub total_blades: usize,
    pub distinct_isa_families: usize,
    pub isa_families: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct EnclaveEpochSummary {
    pub enclave_id: usize,
    pub boot_epoch: u64,
    pub verdicts: u64,
    pub model_sha256: String,
    pub policy_sha256: Option<String>,
    pub lora_sha256: Option<String>,
    pub vault_sha256: Option<String>,
    pub attestation_mode: Option<String>,
    pub final_pcr16: String,
    pub final_entry_sha256: String,
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct VerifiedLedgerVerdict {
    pub ts_ms: u128,
    pub enclave_id: usize,
    pub boot_epoch: u64,
    pub seq: u64,
    pub domain: String,
    pub method: String,
    pub path: String,
    pub action: String,
    pub threat: String,
    pub severity: u8,
    pub receipt_sha256: [u8; 32],
    pub tpm2_pcr16: [u8; 32],
}

#[derive(Debug)]
pub struct AuditVerifyReport {
    pub total_boots: usize,
    pub total_verdicts: usize,
    pub attested_verdicts: usize,
    pub software_chained_verdicts: usize,
    pub total_certs: usize,
    pub total_posture_checks: usize,
    pub total_posture_quarantines: usize,
    pub total_governance_events: usize,
    pub total_rollouts_committed: usize,
    pub total_blades_readmitted: usize,
    pub total_safety_bypasses: usize,
    pub max_cert_id: u64,
    pub recorded_cert_files: HashSet<String>,
    pub verified_single_certs: usize,
    pub verified_quorum_certs: usize,
    pub verified_cert_isa_families: Vec<String>,
    pub verified_certs: Vec<VerifiedArchivedCertSummary>,
    pub verified_verdicts: Vec<VerifiedLedgerVerdict>,
    pub first_ts_ms: Option<u128>,
    pub last_ts_ms: Option<u128>,
    pub verdicts_by_action: BTreeMap<String, usize>,
    pub verdicts_by_domain: BTreeMap<String, usize>,
    pub verdicts_by_threat: BTreeMap<String, usize>,
    pub attested_models_sha256: Vec<String>,
    pub attested_policies_sha256: Vec<String>,
    pub attested_loras_sha256: Vec<String>,
    pub attested_vaults_sha256: Vec<String>,
    pub verified_segments: Vec<String>,
    pub final_pcr16: Vec<(usize, u64, String)>,
    pub enclave_epochs: Vec<EnclaveEpochSummary>,
}

struct InternalSegmentMeta {
    max_segment_seq: u64,
    last_entry_sha256: Option<String>,
}

#[cfg_attr(not(test), allow(dead_code))]
pub fn verify_audit_file(path: &Path) -> Result<AuditVerifyReport, String> {
    verify_audit_file_with_options(path, &AuditVerifyOptions::default())
}

/// Independently replays BOTH the Hardware TPM 2.0 SHA-256 PCR 16 chain AND the full-metadata
/// `prev_entry_sha256 -> entry_sha256` hash chain across all enclaves/epochs.
/// Fails closed on ANY 1-bit tamper in ANY field, deletion, insertion, reordering, or malformed JSON!
pub fn verify_audit_file_with_options(
    path: &Path,
    opts: &AuditVerifyOptions,
) -> Result<AuditVerifyReport, String> {
    verify_audit_segments_internal(&[path], opts).map(|(rep, _)| rep)
}

/// Verifies an ordered sequence of rotated tamper-evident audit segments (`[seg0.sealed, ..., active.jsonl]`),
/// enforcing cryptographic `prev_segment_sha256` + `prev_chain_hash` + `segment_seq` + TPM 2.0 `PCR 16`
/// continuity across EVERY segment boundary fail-closed!
pub fn verify_audit_chain(
    paths: &[&Path],
    opts: &AuditVerifyOptions,
) -> Result<AuditVerifyReport, String> {
    if paths.is_empty() {
        return Err("verify_audit_chain requires at least one audit segment path".into());
    }
    verify_audit_segments_internal(paths, opts).map(|(rep, _)| rep)
}

fn verify_audit_segments_internal(
    paths: &[&Path],
    opts: &AuditVerifyOptions,
) -> Result<(AuditVerifyReport, InternalSegmentMeta), String> {
    let expected_model = match &opts.expected_model_sha256 {
        Some(h) => {
            decode_sha256_hex(h).map_err(|e| format!("invalid --expected-model-sha256: {e}"))?;
            Some(h.to_ascii_lowercase())
        }
        None => None,
    };
    let expected_policy = match &opts.expected_policy_sha256 {
        Some(h) => {
            decode_sha256_hex(h).map_err(|e| format!("invalid --expected-policy-sha256: {e}"))?;
            Some(h.to_ascii_lowercase())
        }
        None => None,
    };
    let expected_lora = match &opts.expected_lora_sha256 {
        Some(h) => {
            decode_sha256_hex(h).map_err(|e| format!("invalid --expected-lora-sha256: {e}"))?;
            Some(h.to_ascii_lowercase())
        }
        None => None,
    };
    let expected_vault = match &opts.expected_vault_sha256 {
        Some(h) => {
            decode_sha256_hex(h).map_err(|e| format!("invalid --expected-vault-sha256: {e}"))?;
            Some(h.to_ascii_lowercase())
        }
        None => None,
    };
    let expected_admin_pk = match &opts.expected_admin_pk {
        Some(h) => {
            if opts.allow_unpinned_admin_pk {
                return Err("cannot combine --expected-admin-pk with --allow-unpinned-admin-pk".into());
            }
            let pk = decode_sha256_hex(h)
                .map_err(|e| format!("invalid --expected-admin-pk: {e}"))?;
            if pk.iter().all(|&b| b == 0) {
                return Err("invalid --expected-admin-pk: all-zero key rejected".into());
            }
            Some(pk)
        }
        None => None,
    };
    for &(eid, ep, ref h) in &opts.expected_pcr16 {
        decode_sha256_hex(h)
            .map_err(|e| format!("invalid --expected-pcr16 for enclave={eid} epoch={ep}: {e}"))?;
    }

    // World First #19 (`v4.8.0`): Fail-closed upfront validation of `--cert-dir` & AK pin flags!
    if opts.cert_dir.is_none() {
        if !opts.expected_aks.is_empty() || opts.allow_unpinned_aks || opts.require_min_isas > 0 {
            return Err(
                "--expected-aks, --expected-ak-x/y, --allow-unpinned-aks, and --require-min-isas require --cert-dir".into(),
            );
        }
    } else {
        if opts.expected_aks.is_empty() && !opts.allow_unpinned_aks {
            return Err(
                "refusing unpinned --cert-dir verification (pass --expected-aks / --expected-ak-x/y, or --allow-unpinned-aks)".into(),
            );
        }
        if !opts.expected_aks.is_empty() && opts.allow_unpinned_aks {
            return Err(
                "cannot combine --expected-aks / --expected-ak-x/y with --allow-unpinned-aks".into(),
            );
        }
        if opts.require_min_isas > 3 {
            return Err(format!(
                "--require-min-isas must be in 0..=3 (got {})",
                opts.require_min_isas
            ));
        }
        for i in 0..opts.expected_aks.len() {
            for j in (i + 1)..opts.expected_aks.len() {
                if crate::hash::ct_eq_32(&opts.expected_aks[i].0, &opts.expected_aks[j].0)
                    && crate::hash::ct_eq_32(&opts.expected_aks[i].1, &opts.expected_aks[j].1)
                {
                    return Err("duplicate Hardware TPM 2.0 AK in --expected-aks".into());
                }
            }
        }
    }

    #[allow(dead_code)]
    struct LedgerVerdictBinding {
        enclave_id: usize,
        boot_epoch: u64,
        seq: u64,
        action: String,
        domain: String,
        threat: String,
        severity: u8,
        /// R43 HIGH-5: Exact LoRA & Vault active at the moment this verdict was recorded
        /// (survives zero-reboot hot-swap inside the same boot epoch!).
        active_lora: Option<String>,
        active_vault: Option<String>,
    }

    #[allow(dead_code)]
    struct RecordedCertEntry {
        line_no: usize,
        enclave_id: usize,
        boot_epoch: u64,
        seq: u64,
        tpm2_pcr16: [u8; 32],
        cert_id: u64,
        cert_kind: String,
        cert_file: String,
        cert_sha256: [u8; 32],
        cert_sha256_hex: String,
        domain: String,
        threat: String,
        severity: u8,
    }

    // State per `(enclave_id, boot_epoch)`:
    // `(current_pcr16, last_seq, verdict_count, last_ts_ms, last_entry_hex, model_sha256, policy_sha256, lora_sha256, vault_sha256)`
    #[allow(clippy::type_complexity)]
    let mut chains: HashMap<(usize, u64), ([u8; 32], u64, u64, u128, String, String, Option<String>, Option<String>, Option<String>)> = HashMap::new();
    let mut chain_attestation_modes: HashMap<(usize, u64), AttestationMode> = HashMap::new();
    let mut attested_verdicts = 0usize;
    let mut software_chained_verdicts = 0usize;
    // R38-CRIT-1 + R38-HIGH-1: Multi-map per `(pcr16, receipt_sha256)` preserves homogeneous multi-blade
    // verdicts AND binds exact `(enclave_id, boot_epoch, seq, action, domain, threat, severity)`!
    let mut seen_verdict_bindings: HashMap<([u8; 32], [u8; 32]), Vec<LedgerVerdictBinding>> = HashMap::new();
    let mut verified_verdicts: Vec<VerifiedLedgerVerdict> = Vec::new();
    let mut recorded_certs: Vec<RecordedCertEntry> = Vec::new();
    let mut seen_cert_files: HashSet<String> = HashSet::new();
    let mut seen_cert_shas: HashSet<[u8; 32]> = HashSet::new();
    let mut total_boots = 0usize;
    let mut total_rollovers = 0usize;
    let mut total_verdicts = 0usize;
    let mut total_certs = 0usize;
    let mut total_posture_checks = 0usize;
    let mut total_posture_quarantines = 0usize;
    let total_governance_events = 0usize;
    let total_rollouts_committed = 0usize;
    let total_blades_readmitted = 0usize;
    let mut total_safety_bypasses = 0usize;
    let mut max_segment_seq = 0u64;
    let mut last_global_entry_hex: Option<String> = None;
    // Previous verified segment state for cross-segment rollover verification:
    // `(prev_basename, prev_file_sha256, prev_last_entry_hex, prev_segment_seq)`
    let mut prev_seg_state: Option<(String, [u8; 32], String, u64)> = None;
    // R42 H-5: Per-`(enclave_id, boot_epoch)` posture continuity state:
    // `(last_snapshot_seq, last_compliant_clock_opt, last_compliant_counters_opt)`
    #[allow(clippy::type_complexity)]
    let mut last_posture_state: HashMap<(usize, u64), (u64, Option<u64>, Option<(u32, u32)>)> = HashMap::new();
    let mut max_cert_id = 0u64;
    let mut first_ts_ms: Option<u128> = None;
    let mut last_ts_ms: Option<u128> = None;
    let mut verdicts_by_action: BTreeMap<String, usize> = BTreeMap::new();
    let mut verdicts_by_domain: BTreeMap<String, usize> = BTreeMap::new();
    let mut verdicts_by_threat: BTreeMap<String, usize> = BTreeMap::new();
    let mut attested_models: BTreeSet<String> = BTreeSet::new();
    let mut attested_policies: BTreeSet<String> = BTreeSet::new();
    let mut attested_loras: BTreeSet<String> = BTreeSet::new();
    let mut attested_vaults: BTreeSet<String> = BTreeSet::new();
    let mut verified_segments: Vec<String> = Vec::with_capacity(paths.len());

    for (seg_idx, &seg_path) in paths.iter().enumerate() {
        reject_non_regular_if_exists(seg_path, "audit log")?;
        let f = platform::open_read_nofollow_nonblock(seg_path)
            .map_err(|e| format!("open {}: {e}", seg_path.display()))?;
        let meta = f
            .metadata()
            .map_err(|e| format!("stat {}: {e}", seg_path.display()))?;
        if !meta.is_file() {
            return Err(format!("audit log {} is not a regular file", seg_path.display()));
        }
        let seg_basename = seg_path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| format!("audit log {} has non-UTF-8 filename", seg_path.display()))?
            .to_string();
        verified_segments.push(seg_basename.clone());

        let mut reader = BufReader::new(HashingReader::new(f));
        let mut line = String::new();
        let mut line_no = 0usize;
        let mut saw_rollover_in_seg = false;
        let mut saw_non_rollover_in_seg = false;
        let mut seg_rollover_seq: Option<u64> = None;
        let mut rolled_keys_in_seg: HashSet<(usize, u64)> = HashSet::new();
        let mut seg_last_entry_hex: Option<String> = None;

        loop {
            let nread = read_bounded_audit_line(&mut reader, &mut line, seg_idx, line_no + 1)?;
            if nread == 0 {
                break;
            }
            line_no += 1;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }

            let obj = parse_strict_flat_json(trimmed)
                .map_err(|e| format!("line {line_no}: malformed JSON object: {e}"))?;

            let kind = req_str(&obj, "kind", line_no)?;
            if kind != "rollover" {
                if seg_idx > 0 && !saw_rollover_in_seg {
                    return Err(format!(
                        "segment {seg_idx} line {line_no}: missing genesis rollover record at start of rotated audit segment '{}'",
                        seg_basename
                    ));
                }
                saw_non_rollover_in_seg = true;
            } else if saw_non_rollover_in_seg {
                return Err(format!(
                    "segment {seg_idx} line {line_no}: rollover record is only permitted at segment genesis"
                ));
            }
            let ts_ms = req_u128(&obj, "ts_ms", line_no)?;
            let enc_id_u64 = req_u64(&obj, "enclave_id", line_no)?;
            let enc_id = usize::try_from(enc_id_u64)
                .map_err(|_| format!("line {line_no}: enclave_id out of range"))?;
            let epoch = req_u64(&obj, "boot_epoch", line_no)?;
            let seq = req_u64(&obj, "seq", line_no)?;
            let prev_entry_hex = req_str(&obj, "prev_entry_sha256", line_no)?;
            let entry_hex = req_str(&obj, "entry_sha256", line_no)?;
            decode_sha256_hex(prev_entry_hex)
                .map_err(|e| format!("line {line_no}: invalid prev_entry_sha256: {e}"))?;
            decode_sha256_hex(entry_hex)
                .map_err(|e| format!("line {line_no}: invalid entry_sha256: {e}"))?;

            let pcr_hex = req_str(&obj, "tpm2_pcr16", line_no)?;
            let recorded_pcr = decode_sha256_hex(pcr_hex)
                .map_err(|e| format!("line {line_no}: invalid tpm2_pcr16: {e}"))?;

            match kind {
                "rollover" => {
                    let has_policy_field = obj.contains_key("policy_sha256");
                    let has_lora_field = obj.contains_key("lora_sha256");
                    let has_vault_field = obj.contains_key("vault_sha256");
                    let has_att_mode_field = obj.contains_key("attestation_mode");
                    let expected_fields = 15
                        + usize::from(has_policy_field)
                        + usize::from(has_lora_field)
                        + usize::from(has_vault_field)
                        + usize::from(has_att_mode_field);
                    if obj.len() != expected_fields {
                        return Err(format!(
                            "line {line_no}: unexpected field count {} in rollover entry",
                            obj.len()
                        ));
                    }
                    let seg_seq = req_u64(&obj, "segment_seq", line_no)?;
                    if seg_seq == 0 {
                        return Err(format!("line {line_no}: rollover segment_seq must be >= 1"));
                    }
                    if let Some(prev_rs) = seg_rollover_seq {
                        if seg_seq != prev_rs {
                            return Err(format!(
                                "line {line_no}: inconsistent segment_seq {seg_seq} within rollover genesis block (expected {prev_rs})"
                            ));
                        }
                    } else {
                        seg_rollover_seq = Some(seg_seq);
                    }
                    let prev_seg_file = req_str(&obj, "prev_segment_file", line_no)?;
                    if !validate_segment_filename(prev_seg_file) {
                        return Err(format!(
                            "line {line_no}: invalid rollover prev_segment_file '{prev_seg_file}'"
                        ));
                    }
                    let prev_seg_sha_hex = req_str(&obj, "prev_segment_sha256", line_no)?;
                    let prev_seg_sha_bytes = decode_sha256_hex(prev_seg_sha_hex)
                        .map_err(|e| format!("line {line_no}: invalid prev_segment_sha256: {e}"))?;
                    let prev_chain_hex = req_str(&obj, "prev_chain_hash", line_no)?;
                    let prev_chain_bytes = decode_sha256_hex(prev_chain_hex)
                        .map_err(|e| format!("line {line_no}: invalid prev_chain_hash: {e}"))?;
                    let prior_verdicts = req_u64(&obj, "prior_verdicts", line_no)?;
                    let prior_max_cert_id = req_u64(&obj, "prior_max_cert_id", line_no)?;
                    let model_hex = req_str(&obj, "model_sha256", line_no)?;
                    decode_sha256_hex(model_hex)
                        .map_err(|e| format!("line {line_no}: invalid rollover model_sha256: {e}"))?;
                    let policy_norm = if has_policy_field {
                        let p = req_str(&obj, "policy_sha256", line_no)?;
                        decode_sha256_hex(p)
                            .map_err(|e| format!("line {line_no}: invalid rollover policy_sha256: {e}"))?;
                        Some(p.to_ascii_lowercase())
                    } else {
                        None
                    };
                    let lora_norm = if has_lora_field {
                        let l = req_str(&obj, "lora_sha256", line_no)?;
                        decode_sha256_hex(l)
                            .map_err(|e| format!("line {line_no}: invalid rollover lora_sha256: {e}"))?;
                        Some(l.to_ascii_lowercase())
                    } else {
                        None
                    };
                    let vault_norm = if has_vault_field {
                        let v = req_str(&obj, "vault_sha256", line_no)?;
                        decode_sha256_hex(v)
                            .map_err(|e| format!("line {line_no}: invalid rollover vault_sha256: {e}"))?;
                        Some(v.to_ascii_lowercase())
                    } else {
                        None
                    };
                    let att_mode_parsed = if has_att_mode_field {
                        let m = req_str(&obj, "attestation_mode", line_no)?;
                        let parsed = AttestationMode::from_str(m).ok_or_else(|| {
                            format!("line {line_no}: invalid rollover attestation_mode '{m}'")
                        })?;
                        Some(parsed)
                    } else {
                        None
                    };

                    let expected_entry = compute_rollover_entry_hash(
                        ts_ms,
                        enc_id,
                        epoch,
                        seq,
                        &prev_entry_hex.to_ascii_lowercase(),
                        seg_seq,
                        prev_seg_file,
                        &prev_seg_sha_hex.to_ascii_lowercase(),
                        &prev_chain_hex.to_ascii_lowercase(),
                        prior_verdicts,
                        prior_max_cert_id,
                        &model_hex.to_ascii_lowercase(),
                        &pcr_hex.to_ascii_lowercase(),
                        policy_norm.as_deref(),
                        lora_norm.as_deref(),
                        vault_norm.as_deref(),
                        att_mode_parsed.map(AttestationMode::as_str),
                    );
                    if !expected_entry.eq_ignore_ascii_case(entry_hex) {
                        return Err(format!(
                            "line {line_no}: METADATA TAMPER DETECTED at rollover (enclave={enc_id}, epoch={epoch}, seq={seq}): expected entry_sha256={expected_entry} got {entry_hex}"
                        ));
                    }

                    if let Some((ref prev_name, ref prev_sha, ref prev_last_entry, prev_sseq)) = prev_seg_state {
                        let exp_seg_seq = prev_sseq
                            .checked_add(1)
                            .ok_or_else(|| format!("line {line_no}: segment_seq overflow"))?;
                        if seg_seq != exp_seg_seq {
                            return Err(format!(
                                "segment {seg_idx} line {line_no}: ROLLOVER SEGMENT_SEQ GAP: expected {exp_seg_seq} got {seg_seq}"
                            ));
                        }
                        if prev_seg_file != prev_name {
                            return Err(format!(
                                "segment {seg_idx} line {line_no}: ROLLOVER PREV_SEGMENT_FILE MISMATCH: expected '{prev_name}' got '{prev_seg_file}'"
                            ));
                        }
                        if !crate::hash::ct_eq_32(&prev_seg_sha_bytes, prev_sha) {
                            return Err(format!(
                                "segment {seg_idx} line {line_no}: ROLLOVER PREV_SEGMENT_SHA256 MISMATCH (tampered or missing prior segment '{}'): expected {} got {}",
                                prev_name,
                                encode_sha256_hex(prev_sha),
                                prev_seg_sha_hex
                            ));
                        }
                        let prev_last_bytes = decode_sha256_hex(prev_last_entry)?;
                        if !crate::hash::ct_eq_32(&prev_chain_bytes, &prev_last_bytes) {
                            return Err(format!(
                                "segment {seg_idx} line {line_no}: ROLLOVER PREV_CHAIN_HASH MISMATCH: expected {prev_last_entry} got {prev_chain_hex}"
                            ));
                        }
                        if prior_max_cert_id != max_cert_id {
                            return Err(format!(
                                "segment {seg_idx} line {line_no}: ROLLOVER PRIOR_MAX_CERT_ID MISMATCH: expected {max_cert_id} got {prior_max_cert_id}"
                            ));
                        }
                    }

                    if epoch == 0 {
                        if enc_id != 0
                            || seq != 0
                            || prior_verdicts != 0
                            || !model_hex.eq_ignore_ascii_case(ZERO_SHA256_HEX)
                            || !pcr_hex.eq_ignore_ascii_case(ZERO_SHA256_HEX)
                            || !prev_entry_hex.eq_ignore_ascii_case(prev_chain_hex)
                        {
                            return Err(format!(
                                "line {line_no}: malformed segment-only rollover anchor (boot_epoch=0)"
                            ));
                        }
                    } else {
                        if !rolled_keys_in_seg.insert((enc_id, epoch)) {
                            return Err(format!(
                                "line {line_no}: duplicate rollover genesis for enclave={enc_id} epoch={epoch}"
                            ));
                        }
                        if let Some(ref exp_m) = expected_model {
                            if !model_hex.eq_ignore_ascii_case(exp_m) {
                                return Err(format!(
                                    "line {line_no}: MODEL PIN MISMATCH at rollover (enclave={enc_id}, epoch={epoch}): expected {exp_m} got {model_hex}"
                                ));
                            }
                        }
                        if let Some(ref exp_p) = expected_policy {
                            match policy_norm.as_deref() {
                                Some(actual_p) if actual_p.eq_ignore_ascii_case(exp_p) => {}
                                Some(actual_p) => {
                                    return Err(format!(
                                        "line {line_no}: POLICY PIN MISMATCH at rollover (enclave={enc_id}, epoch={epoch}): expected {exp_p} got {actual_p}"
                                    ));
                                }
                                None => {
                                    return Err(format!(
                                        "line {line_no}: POLICY PIN MISSING at rollover (enclave={enc_id}, epoch={epoch}): expected {exp_p}"
                                    ));
                                }
                            }
                        }
                        if let Some(ref exp_l) = expected_lora {
                            match lora_norm.as_deref() {
                                Some(actual_l) if actual_l.eq_ignore_ascii_case(exp_l) => {}
                                Some(actual_l) => {
                                    return Err(format!(
                                        "line {line_no}: LORA PIN MISMATCH at rollover (enclave={enc_id}, epoch={epoch}): expected {exp_l} got {actual_l}"
                                    ));
                                }
                                None => {
                                    return Err(format!(
                                        "line {line_no}: LORA PIN MISSING at rollover (enclave={enc_id}, epoch={epoch}): expected {exp_l}"
                                    ));
                                }
                            }
                        }
                        if let Some(ref exp_v) = expected_vault {
                            match vault_norm.as_deref() {
                                Some(actual_v) if actual_v.eq_ignore_ascii_case(exp_v) => {}
                                Some(actual_v) => {
                                    return Err(format!(
                                        "line {line_no}: VAULT PIN MISMATCH at rollover (enclave={enc_id}, epoch={epoch}): expected {exp_v} got {actual_v}"
                                    ));
                                }
                                None => {
                                    return Err(format!(
                                        "line {line_no}: VAULT PIN MISSING at rollover (enclave={enc_id}, epoch={epoch}): expected {exp_v}"
                                    ));
                                }
                            }
                        }
                        let model_norm = model_hex.to_ascii_lowercase();
                        if seg_idx > 0 {
                            let (cur_pcr, last_seq, verdict_count, last_ts, last_entry_hex, c_model, c_pol, c_lora, c_vault) =
                                chains.get_mut(&(enc_id, epoch)).ok_or_else(|| {
                                    format!(
                                        "segment {seg_idx} line {line_no}: rollover references unknown enclave={enc_id} epoch={epoch} absent from prior segment"
                                    )
                                })?;
                            let exp_seq = last_seq
                                .checked_add(1)
                                .ok_or_else(|| format!("line {line_no}: sequence overflow"))?;
                            if seq != exp_seq {
                                return Err(format!(
                                    "segment {seg_idx} line {line_no}: ROLLOVER SEQUENCE GAP (enclave={enc_id}, epoch={epoch}): expected seq={exp_seq} got {seq}"
                                ));
                            }
                            if ts_ms < *last_ts {
                                return Err(format!(
                                    "segment {seg_idx} line {line_no}: NON-MONOTONIC TIMESTAMP at rollover (enclave={enc_id}, epoch={epoch}): {ts_ms} < {last_ts}"
                                ));
                            }
                            if !prev_entry_hex.eq_ignore_ascii_case(last_entry_hex) {
                                return Err(format!(
                                    "segment {seg_idx} line {line_no}: ROLLOVER ENTRY CHAIN BREAK (enclave={enc_id}, epoch={epoch}): expected prev={last_entry_hex} got {prev_entry_hex}"
                                ));
                            }
                            if recorded_pcr != *cur_pcr {
                                return Err(format!(
                                    "segment {seg_idx} line {line_no}: ROLLOVER PCR16 MISMATCH (enclave={enc_id}, epoch={epoch}): expected {} got {}",
                                    encode_sha256_hex(cur_pcr),
                                    pcr_hex
                                ));
                            }
                            if prior_verdicts != *verdict_count {
                                return Err(format!(
                                    "segment {seg_idx} line {line_no}: ROLLOVER PRIOR_VERDICTS MISMATCH: expected {verdict_count} got {prior_verdicts}"
                                ));
                            }
                            if !model_norm.eq_ignore_ascii_case(c_model)
                                || policy_norm != *c_pol
                                || lora_norm != *c_lora
                                || vault_norm != *c_vault
                                || att_mode_parsed != chain_attestation_modes.get(&(enc_id, epoch)).copied()
                            {
                                return Err(format!(
                                    "segment {seg_idx} line {line_no}: ROLLOVER ARTIFACT BINDING DRIFT for enclave={enc_id} epoch={epoch}"
                                ));
                            }
                            *last_seq = seq;
                            *last_ts = ts_ms;
                            *last_entry_hex = expected_entry.clone();
                        } else {
                            if chains.contains_key(&(enc_id, epoch)) {
                                return Err(format!(
                                    "line {line_no}: duplicate rollover genesis for enclave={enc_id} epoch={epoch}"
                                ));
                            }
                            if let Some(ref pol) = policy_norm {
                                attested_policies.insert(pol.clone());
                            }
                            if let Some(ref lora) = lora_norm {
                                attested_loras.insert(lora.clone());
                            }
                            if let Some(ref vault) = vault_norm {
                                attested_vaults.insert(vault.clone());
                            }
                            attested_models.insert(model_norm.clone());
                            chains.insert(
                                (enc_id, epoch),
                                (
                                    recorded_pcr,
                                    seq,
                                    prior_verdicts,
                                    ts_ms,
                                    expected_entry.clone(),
                                    model_norm,
                                    policy_norm,
                                    lora_norm,
                                    vault_norm,
                                ),
                            );
                            if let Some(am) = att_mode_parsed {
                                chain_attestation_modes.insert((enc_id, epoch), am);
                            }
                        }
                    }

                    if seg_idx == 0 && prior_max_cert_id > max_cert_id {
                        max_cert_id = prior_max_cert_id;
                    }
                    saw_rollover_in_seg = true;
                    total_rollovers += 1;
                    if seg_seq > max_segment_seq {
                        max_segment_seq = seg_seq;
                    }
                    first_ts_ms = Some(first_ts_ms.map_or(ts_ms, |v| v.min(ts_ms)));
                    last_ts_ms = Some(last_ts_ms.map_or(ts_ms, |v| v.max(ts_ms)));
                    seg_last_entry_hex = Some(expected_entry);
                }
            "boot" => {
                // Reject unknown keys in boot entries (9 base fields + optional `policy_sha256` + `lora_sha256` + `vault_sha256` + `attestation_mode`)
                let has_policy_field = obj.contains_key("policy_sha256");
                let has_lora_field = obj.contains_key("lora_sha256");
                let has_vault_field = obj.contains_key("vault_sha256");
                let has_att_mode_field = obj.contains_key("attestation_mode");
                let expected_fields = 9
                    + usize::from(has_policy_field)
                    + usize::from(has_lora_field)
                    + usize::from(has_vault_field)
                    + usize::from(has_att_mode_field);
                if obj.len() != expected_fields {
                    return Err(format!("line {line_no}: unexpected field count {} in boot entry", obj.len()));
                }
                if seq != 0 {
                    return Err(format!("line {line_no}: boot entry must have seq=0, got {seq}"));
                }
                if !prev_entry_hex.eq_ignore_ascii_case(ZERO_SHA256_HEX) {
                    return Err(format!("line {line_no}: boot prev_entry_sha256 must be 0^64"));
                }
                if chains.contains_key(&(enc_id, epoch)) {
                    return Err(format!(
                        "line {line_no}: duplicate boot genesis for enclave={enc_id} epoch={epoch}"
                    ));
                }
                let model_hex = req_str(&obj, "model_sha256", line_no)?;
                let model_digest = decode_sha256_hex(model_hex)
                    .map_err(|e| format!("line {line_no}: invalid model_sha256: {e}"))?;
                let (policy_norm, policy_digest) = if has_policy_field {
                    let pol_hex = req_str(&obj, "policy_sha256", line_no)?;
                    let pd = decode_sha256_hex(pol_hex)
                        .map_err(|e| format!("line {line_no}: invalid policy_sha256: {e}"))?;
                    (Some(pol_hex.to_ascii_lowercase()), Some(pd))
                } else {
                    (None, None)
                };
                let (lora_norm, lora_digest) = if has_lora_field {
                    let lora_hex = req_str(&obj, "lora_sha256", line_no)?;
                    let ld = decode_sha256_hex(lora_hex)
                        .map_err(|e| format!("line {line_no}: invalid lora_sha256: {e}"))?;
                    (Some(lora_hex.to_ascii_lowercase()), Some(ld))
                } else {
                    (None, None)
                };
                let (vault_norm, vault_digest) = if has_vault_field {
                    let vault_hex = req_str(&obj, "vault_sha256", line_no)?;
                    let vd = decode_sha256_hex(vault_hex)
                        .map_err(|e| format!("line {line_no}: invalid vault_sha256: {e}"))?;
                    (Some(vault_hex.to_ascii_lowercase()), Some(vd))
                } else {
                    (None, None)
                };
                let att_mode_parsed = if has_att_mode_field {
                    let m = req_str(&obj, "attestation_mode", line_no)?;
                    let parsed = AttestationMode::from_str(m).ok_or_else(|| {
                        format!("line {line_no}: invalid boot attestation_mode '{m}'")
                    })?;
                    Some(parsed)
                } else {
                    None
                };
                if let Some(ref exp_m) = expected_model {
                    if !model_hex.eq_ignore_ascii_case(exp_m) {
                        return Err(format!(
                            "line {line_no}: MODEL PIN MISMATCH (enclave={enc_id}, epoch={epoch}): expected {exp_m} got {model_hex}"
                        ));
                    }
                }
                if let Some(ref exp_p) = expected_policy {
                    match policy_norm.as_deref() {
                        Some(actual_p) if actual_p.eq_ignore_ascii_case(exp_p) => {}
                        Some(actual_p) => {
                            return Err(format!(
                                "line {line_no}: POLICY PIN MISMATCH (enclave={enc_id}, epoch={epoch}): expected {exp_p} got {actual_p}"
                            ));
                        }
                        None => {
                            return Err(format!(
                                "line {line_no}: POLICY PIN MISSING (enclave={enc_id}, epoch={epoch}): expected {exp_p} but boot genesis has no policy_sha256"
                            ));
                        }
                    }
                }
                if let Some(ref exp_l) = expected_lora {
                    match lora_norm.as_deref() {
                        Some(actual_l) if actual_l.eq_ignore_ascii_case(exp_l) => {}
                        Some(actual_l) => {
                            return Err(format!(
                                "line {line_no}: LORA PIN MISMATCH (enclave={enc_id}, epoch={epoch}): expected {exp_l} got {actual_l}"
                            ));
                        }
                        None => {
                            return Err(format!(
                                "line {line_no}: LORA PIN MISSING (enclave={enc_id}, epoch={epoch}): expected {exp_l} but boot genesis has no lora_sha256"
                            ));
                        }
                    }
                }
                if let Some(ref exp_v) = expected_vault {
                    match vault_norm.as_deref() {
                        Some(actual_v) if actual_v.eq_ignore_ascii_case(exp_v) => {}
                        Some(actual_v) => {
                            return Err(format!(
                                "line {line_no}: VAULT PIN MISMATCH (enclave={enc_id}, epoch={epoch}): expected {exp_v} got {actual_v}"
                            ));
                        }
                        None => {
                            return Err(format!(
                                "line {line_no}: VAULT PIN MISSING (enclave={enc_id}, epoch={epoch}): expected {exp_v} but boot genesis has no vault_sha256"
                            ));
                        }
                    }
                }
                // Hardware TPM 2.0 PCR 16 genesis cryptographically binds model_sha256, optional
                // policy_sha256, optional LoRA (`RNLA0001`), AND optional Knowledge Vault (`RNKV0001`)!
                let after_model = tpm2_pcr_extend(&[0u8; 32], &model_digest);
                let after_policy = match policy_digest {
                    Some(pd) => tpm2_pcr_extend(&after_model, &pd),
                    None => after_model,
                };
                let pcr_ok = match (lora_digest, vault_digest) {
                    (None, None) => recorded_pcr == after_policy,
                    (Some(ld), None) => {
                        recorded_pcr == tpm2_pcr_extend(&after_policy, &lora_event_hash(true, &ld))
                    }
                    (None, Some(vd)) => {
                        recorded_pcr == tpm2_pcr_extend(&after_policy, &vault_event_hash(true, &vd))
                    }
                    (Some(ld), Some(vd)) => {
                        let lev = lora_event_hash(true, &ld);
                        let vev = vault_event_hash(true, &vd);
                        let p_lv = tpm2_pcr_extend(&tpm2_pcr_extend(&after_policy, &lev), &vev);
                        let p_vl = tpm2_pcr_extend(&tpm2_pcr_extend(&after_policy, &vev), &lev);
                        recorded_pcr == p_lv || recorded_pcr == p_vl
                    }
                };
                if !pcr_ok {
                    return Err(format!(
                        "line {line_no}: TAMPER DETECTED at boot genesis (enclave={enc_id}, epoch={epoch}): got PCR16={pcr_hex}"
                    ));
                }
                let expected_entry = compute_boot_entry_hash(
                    ts_ms,
                    enc_id,
                    epoch,
                    &prev_entry_hex.to_ascii_lowercase(),
                    &model_hex.to_ascii_lowercase(),
                    &pcr_hex.to_ascii_lowercase(),
                    policy_norm.as_deref(),
                    lora_norm.as_deref(),
                    vault_norm.as_deref(),
                    att_mode_parsed.map(AttestationMode::as_str),
                );
                if !expected_entry.eq_ignore_ascii_case(entry_hex) {
                    return Err(format!(
                        "line {line_no}: METADATA TAMPER DETECTED at boot entry (enclave={enc_id}, epoch={epoch}): expected entry_sha256={expected_entry} got {entry_hex}"
                    ));
                }
                let model_norm = model_hex.to_ascii_lowercase();
                if let Some(ref pol) = policy_norm {
                    attested_policies.insert(pol.clone());
                }
                if let Some(ref lora) = lora_norm {
                    attested_loras.insert(lora.clone());
                }
                if let Some(ref vault) = vault_norm {
                    attested_vaults.insert(vault.clone());
                }
                chains.insert((enc_id, epoch), (recorded_pcr, 0, 0, ts_ms, expected_entry, model_norm.clone(), policy_norm, lora_norm, vault_norm));
                if let Some(am) = att_mode_parsed {
                    chain_attestation_modes.insert((enc_id, epoch), am);
                }
                attested_models.insert(model_norm);
                first_ts_ms = Some(first_ts_ms.map_or(ts_ms, |v| v.min(ts_ms)));
                last_ts_ms = Some(last_ts_ms.map_or(ts_ms, |v| v.max(ts_ms)));
                total_boots += 1;
            }
            "verdict" => {
                // Reject unknown keys in verdict entries (15 base fields + optional `early_exit_layer`)
                let has_early_exit = obj.contains_key("early_exit_layer");
                let expected_fields = 15 + usize::from(has_early_exit);
                if obj.len() != expected_fields {
                    return Err(format!(
                        "line {line_no}: unexpected field count {} in verdict entry",
                        obj.len()
                    ));
                }
                let early_exit_layer = if has_early_exit {
                    let ee_u64 = req_u64(&obj, "early_exit_layer", line_no)?;
                    let ee = usize::try_from(ee_u64)
                        .ok()
                        .filter(|&l| (1..=128).contains(&l))
                        .ok_or_else(|| {
                            format!("line {line_no}: early_exit_layer {ee_u64} out of range 1..=128")
                        })?;
                    Some(ee)
                } else {
                    None
                };
                let (cur_pcr, last_seq, verdict_count, last_ts, last_entry_hex, _, _, active_lora, active_vault) =
                    chains.get_mut(&(enc_id, epoch)).ok_or_else(|| {
                        format!("line {line_no}: verdict without prior boot genesis for enclave={enc_id} epoch={epoch}")
                    })?;
                let expected_seq = last_seq
                    .checked_add(1)
                    .ok_or_else(|| format!("line {line_no}: sequence overflow"))?;
                if seq != expected_seq {
                    return Err(format!(
                        "line {line_no}: SEQUENCE GAP / REORDER DETECTED (enclave={enc_id}, epoch={epoch}): expected seq={expected_seq} got {seq}"
                    ));
                }
                if ts_ms < *last_ts {
                    return Err(format!(
                        "line {line_no}: NON-MONOTONIC TIMESTAMP DETECTED (enclave={enc_id}, epoch={epoch}): {ts_ms} < {last_ts}"
                    ));
                }
                if !prev_entry_hex.eq_ignore_ascii_case(last_entry_hex) {
                    return Err(format!(
                        "line {line_no}: ENTRY CHAIN LINK BREAK (enclave={enc_id}, epoch={epoch}, seq={seq}): expected prev={last_entry_hex} got {prev_entry_hex}"
                    ));
                }

                let domain = req_str(&obj, "domain", line_no)?;
                let method = req_str(&obj, "method", line_no)?;
                let path_s = req_str(&obj, "path", line_no)?;
                let action = req_str(&obj, "action", line_no)?;
                let threat = req_str(&obj, "threat", line_no)?;
                let sev_u64 = req_u64(&obj, "severity", line_no)?;
                let severity = u8::try_from(sev_u64)
                    .ok()
                    .filter(|&v| v <= 10)
                    .ok_or_else(|| format!("line {line_no}: severity {sev_u64} out of range 0..=10"))?;
                let rec_hex = req_str(&obj, "receipt_sha256", line_no)?;
                let rec_digest = decode_sha256_hex(rec_hex)
                    .map_err(|e| format!("line {line_no}: invalid receipt_sha256: {e}"))?;

                let expected_pcr = tpm2_pcr_extend(cur_pcr, &rec_digest);
                if expected_pcr != recorded_pcr {
                    return Err(format!(
                        "line {line_no}: CRYPTOGRAPHIC PCR16 CHAIN BREAK (enclave={enc_id}, epoch={epoch}, seq={seq}): expected {} got {}",
                        encode_sha256_hex(&expected_pcr),
                        pcr_hex
                    ));
                }

                let expected_entry = compute_verdict_entry_hash(
                    ts_ms,
                    enc_id,
                    epoch,
                    seq,
                    last_entry_hex,
                    domain,
                    method,
                    path_s,
                    action,
                    threat,
                    severity,
                    &rec_hex.to_ascii_lowercase(),
                    &pcr_hex.to_ascii_lowercase(),
                    early_exit_layer,
                );
                if !expected_entry.eq_ignore_ascii_case(entry_hex) {
                    return Err(format!(
                        "line {line_no}: METADATA TAMPER DETECTED (enclave={enc_id}, epoch={epoch}, seq={seq}): expected entry_sha256={expected_entry} got {entry_hex}"
                    ));
                }

                *cur_pcr = recorded_pcr;
                *last_seq = seq;
                *verdict_count = verdict_count.saturating_add(1);
                *last_ts = ts_ms;
                *last_entry_hex = expected_entry;
                seen_verdict_bindings
                    .entry((recorded_pcr, rec_digest))
                    .or_default()
                    .push(LedgerVerdictBinding {
                        enclave_id: enc_id,
                        boot_epoch: epoch,
                        seq,
                        action: action.to_string(),
                        domain: domain.to_string(),
                        threat: threat.to_string(),
                        severity,
                        active_lora: active_lora.clone(),
                        active_vault: active_vault.clone(),
                    });
                verified_verdicts.push(VerifiedLedgerVerdict {
                    ts_ms,
                    enclave_id: enc_id,
                    boot_epoch: epoch,
                    seq,
                    domain: domain.to_string(),
                    method: method.to_string(),
                    path: path_s.to_string(),
                    action: action.to_string(),
                    threat: threat.to_string(),
                    severity,
                    receipt_sha256: rec_digest,
                    tpm2_pcr16: recorded_pcr,
                });
                first_ts_ms = Some(first_ts_ms.map_or(ts_ms, |v| v.min(ts_ms)));
                last_ts_ms = Some(last_ts_ms.map_or(ts_ms, |v| v.max(ts_ms)));
                *verdicts_by_action.entry(action.to_string()).or_insert(0) += 1;
                *verdicts_by_domain.entry(domain.to_string()).or_insert(0) += 1;
                *verdicts_by_threat.entry(threat.to_string()).or_insert(0) += 1;
                if chain_attestation_modes.get(&(enc_id, epoch))
                    == Some(&AttestationMode::SoftwareHashChainOnly)
                {
                    software_chained_verdicts += 1;
                } else {
                    attested_verdicts += 1;
                }
                total_verdicts += 1;
            }
            "deterministic_block" => {
                // Chained Layer-1/Layer-2 deterministic hard block (exact 14 fields, 0 PCR 16 mutation).
                if obj.len() != 14 {
                    return Err(format!(
                        "line {line_no}: unexpected field count {} in deterministic_block entry (expected 14)",
                        obj.len()
                    ));
                }
                let (cur_pcr, last_seq, _, last_ts, last_entry_hex, _, _, _, _) =
                    chains.get_mut(&(enc_id, epoch)).ok_or_else(|| {
                        format!("line {line_no}: deterministic_block entry without prior boot genesis for enclave={enc_id} epoch={epoch}")
                    })?;
                let expected_seq = last_seq
                    .checked_add(1)
                    .ok_or_else(|| format!("line {line_no}: sequence overflow"))?;
                if seq != expected_seq {
                    return Err(format!(
                        "line {line_no}: SEQUENCE GAP / REORDER DETECTED at deterministic_block (enclave={enc_id}, epoch={epoch}): expected seq={expected_seq} got {seq}"
                    ));
                }
                if ts_ms < *last_ts {
                    return Err(format!(
                        "line {line_no}: NON-MONOTONIC TIMESTAMP DETECTED at deterministic_block (enclave={enc_id}, epoch={epoch}): {ts_ms} < {last_ts}"
                    ));
                }
                if !prev_entry_hex.eq_ignore_ascii_case(last_entry_hex) {
                    return Err(format!(
                        "line {line_no}: ENTRY CHAIN LINK BREAK at deterministic_block (enclave={enc_id}, epoch={epoch}, seq={seq}): expected prev={last_entry_hex} got {prev_entry_hex}"
                    ));
                }
                if recorded_pcr != *cur_pcr {
                    return Err(format!(
                        "line {line_no}: DETERMINISTIC_BLOCK PCR16 MISMATCH (enclave={enc_id}, epoch={epoch}, seq={seq}): expected tip {} got {}",
                        encode_sha256_hex(cur_pcr),
                        pcr_hex
                    ));
                }
                let domain = req_str(&obj, "domain", line_no)?;
                let method = req_str(&obj, "method", line_no)?;
                let path_s = req_str(&obj, "path", line_no)?;
                let action = req_str(&obj, "action", line_no)?;
                if action != "BLOCK" && action != "WOULD_BLOCK" {
                    return Err(format!(
                        "line {line_no}: invalid deterministic_block action '{action}'"
                    ));
                }
                let threat = req_str(&obj, "threat", line_no)?;
                let sev_u64 = req_u64(&obj, "severity", line_no)?;
                let severity = u8::try_from(sev_u64)
                    .ok()
                    .filter(|&v| v <= 10)
                    .ok_or_else(|| format!("line {line_no}: severity {sev_u64} out of range 0..=10"))?;

                let expected_entry = compute_deterministic_block_entry_hash(
                    ts_ms,
                    enc_id,
                    epoch,
                    seq,
                    last_entry_hex,
                    domain,
                    method,
                    path_s,
                    action,
                    threat,
                    severity,
                    &pcr_hex.to_ascii_lowercase(),
                );
                if !expected_entry.eq_ignore_ascii_case(entry_hex) {
                    return Err(format!(
                        "line {line_no}: METADATA TAMPER DETECTED at deterministic_block (enclave={enc_id}, epoch={epoch}, seq={seq}): expected entry_sha256={expected_entry} got {entry_hex}"
                    ));
                }
                let rec_digest = decode_sha256_hex(&expected_entry)?;

                *last_seq = seq;
                *last_ts = ts_ms;
                *last_entry_hex = expected_entry;
                verified_verdicts.push(VerifiedLedgerVerdict {
                    ts_ms,
                    enclave_id: enc_id,
                    boot_epoch: epoch,
                    seq,
                    domain: domain.to_string(),
                    method: method.to_string(),
                    path: path_s.to_string(),
                    action: action.to_string(),
                    threat: threat.to_string(),
                    severity,
                    receipt_sha256: rec_digest,
                    tpm2_pcr16: recorded_pcr,
                });
                first_ts_ms = Some(first_ts_ms.map_or(ts_ms, |v| v.min(ts_ms)));
                last_ts_ms = Some(last_ts_ms.map_or(ts_ms, |v| v.max(ts_ms)));
                *verdicts_by_action.entry(action.to_string()).or_insert(0) += 1;
                *verdicts_by_domain.entry(domain.to_string()).or_insert(0) += 1;
                *verdicts_by_threat.entry(threat.to_string()).or_insert(0) += 1;
                total_verdicts += 1;
            }
            "camel_violation" => {
                // Chained v6.4.0 Lever #5 CaMeL provenance/capability flow violation (exact 16 fields, 0 PCR 16 mutation).
                if obj.len() != 16 {
                    return Err(format!(
                        "line {line_no}: unexpected field count {} in camel_violation entry (expected 16)",
                        obj.len()
                    ));
                }
                let (cur_pcr, last_seq, _, last_ts, last_entry_hex, _, _, _, _) =
                    chains.get_mut(&(enc_id, epoch)).ok_or_else(|| {
                        format!("line {line_no}: camel_violation entry without prior boot genesis for enclave={enc_id} epoch={epoch}")
                    })?;
                let expected_seq = last_seq
                    .checked_add(1)
                    .ok_or_else(|| format!("line {line_no}: sequence overflow"))?;
                if seq != expected_seq {
                    return Err(format!(
                        "line {line_no}: SEQUENCE GAP / REORDER DETECTED at camel_violation (enclave={enc_id}, epoch={epoch}): expected seq={expected_seq} got {seq}"
                    ));
                }
                if ts_ms < *last_ts {
                    return Err(format!(
                        "line {line_no}: NON-MONOTONIC TIMESTAMP DETECTED at camel_violation (enclave={enc_id}, epoch={epoch}): {ts_ms} < {last_ts}"
                    ));
                }
                if !prev_entry_hex.eq_ignore_ascii_case(last_entry_hex) {
                    return Err(format!(
                        "line {line_no}: ENTRY CHAIN LINK BREAK at camel_violation (enclave={enc_id}, epoch={epoch}, seq={seq}): expected prev={last_entry_hex} got {prev_entry_hex}"
                    ));
                }
                if recorded_pcr != *cur_pcr {
                    return Err(format!(
                        "line {line_no}: CAMEL_VIOLATION PCR16 MISMATCH (enclave={enc_id}, epoch={epoch}, seq={seq}): expected tip {} got {}",
                        encode_sha256_hex(cur_pcr),
                        pcr_hex
                    ));
                }
                let action = req_str(&obj, "action", line_no)?;
                if action != "BLOCK" && action != "AUDIT" && action != "WOULD_BLOCK" {
                    return Err(format!(
                        "line {line_no}: invalid camel_violation action '{action}'"
                    ));
                }
                let threat = req_str(&obj, "threat", line_no)?;
                let origin = req_str(&obj, "origin", line_no)?;
                let sink_class = req_str(&obj, "sink_class", line_no)?;
                let source_tool = req_str(&obj, "source_tool", line_no)?;
                let sink_tool = req_str(&obj, "sink_tool", line_no)?;
                let value_match = req_bool(&obj, "value_match", line_no)?;
                let prov_hex = req_str(&obj, "provenance_sha256", line_no)?;
                if !prov_hex.is_empty() {
                    decode_sha256_hex(prov_hex)
                        .map_err(|e| format!("line {line_no}: invalid provenance_sha256: {e}"))?;
                }
                let prov_norm = prov_hex.to_ascii_lowercase();
                let expected_entry = compute_camel_violation_entry_hash(
                    ts_ms,
                    enc_id,
                    epoch,
                    seq,
                    last_entry_hex,
                    action,
                    threat,
                    origin,
                    sink_class,
                    source_tool,
                    sink_tool,
                    value_match,
                    &prov_norm,
                    &pcr_hex.to_ascii_lowercase(),
                );
                if !expected_entry.eq_ignore_ascii_case(entry_hex) {
                    return Err(format!(
                        "line {line_no}: METADATA TAMPER DETECTED at camel_violation (enclave={enc_id}, epoch={epoch}, seq={seq}): expected entry_sha256={expected_entry} got {entry_hex}"
                    ));
                }
                let rec_digest = decode_sha256_hex(&expected_entry)?;
                *last_seq = seq;
                *last_ts = ts_ms;
                *last_entry_hex = expected_entry;
                verified_verdicts.push(VerifiedLedgerVerdict {
                    ts_ms,
                    enclave_id: enc_id,
                    boot_epoch: epoch,
                    seq,
                    domain: "ai_agent".to_string(),
                    method: "MCP_CAMEL".to_string(),
                    path: format!("/mcp/camel/{source_tool}->{sink_tool}"),
                    action: action.to_string(),
                    threat: threat.to_string(),
                    severity: 10,
                    receipt_sha256: rec_digest,
                    tpm2_pcr16: recorded_pcr,
                });
                first_ts_ms = Some(first_ts_ms.map_or(ts_ms, |v| v.min(ts_ms)));
                last_ts_ms = Some(last_ts_ms.map_or(ts_ms, |v| v.max(ts_ms)));
                *verdicts_by_action.entry(action.to_string()).or_insert(0) += 1;
                *verdicts_by_domain.entry("ai_agent".to_string()).or_insert(0) += 1;
                *verdicts_by_threat.entry(threat.to_string()).or_insert(0) += 1;
                total_verdicts += 1;
            }
            "cert" => {
                // World First #19 (`v4.8.0`): Chained silicon block certificate record (exact 16 fields, no PCR mutation).
                if obj.len() != 16 {
                    return Err(format!(
                        "line {line_no}: unexpected field count {} in cert entry",
                        obj.len()
                    ));
                }
                let (cur_pcr, last_seq, verdict_count, last_ts, last_entry_hex, _, _, _, _) =
                    chains.get_mut(&(enc_id, epoch)).ok_or_else(|| {
                        format!("line {line_no}: cert without prior boot genesis for enclave={enc_id} epoch={epoch}")
                    })?;
                // R38-CRIT-1: A cert entry can NEVER appear before at least one verdict in that `(enclave_id, epoch)`!
                if *verdict_count == 0 {
                    return Err(format!(
                        "line {line_no}: cert entry before any verdict for enclave={enc_id} epoch={epoch}"
                    ));
                }
                let expected_seq = last_seq
                    .checked_add(1)
                    .ok_or_else(|| format!("line {line_no}: sequence overflow"))?;
                if seq != expected_seq {
                    return Err(format!(
                        "line {line_no}: SEQUENCE GAP / REORDER DETECTED at cert (enclave={enc_id}, epoch={epoch}): expected seq={expected_seq} got {seq}"
                    ));
                }
                if ts_ms < *last_ts {
                    return Err(format!(
                        "line {line_no}: NON-MONOTONIC TIMESTAMP DETECTED at cert (enclave={enc_id}, epoch={epoch}): {ts_ms} < {last_ts}"
                    ));
                }
                if !prev_entry_hex.eq_ignore_ascii_case(last_entry_hex) {
                    return Err(format!(
                        "line {line_no}: ENTRY CHAIN LINK BREAK at cert (enclave={enc_id}, epoch={epoch}, seq={seq}): expected prev={last_entry_hex} got {prev_entry_hex}"
                    ));
                }
                if recorded_pcr != *cur_pcr {
                    return Err(format!(
                        "line {line_no}: CERT PCR16 MISMATCH (enclave={enc_id}, epoch={epoch}, seq={seq}): expected tip {} got {}",
                        encode_sha256_hex(cur_pcr),
                        pcr_hex
                    ));
                }
                let cert_id = req_u64(&obj, "cert_id", line_no)?;
                if cert_id == 0 || cert_id > 99_999_999 {
                    return Err(format!("line {line_no}: cert_id {cert_id} out of range 1..=99999999"));
                }
                // R38-MED-2: Enforce strict monotonicity of `cert_id` across the entire ledger (guarantees uniqueness + order)!
                if cert_id <= max_cert_id {
                    return Err(format!(
                        "line {line_no}: non-monotonic or duplicate cert_id {cert_id} (last={max_cert_id})"
                    ));
                }
                let cert_kind = req_str(&obj, "cert_kind", line_no)?;
                if cert_kind != "single" && cert_kind != "quorum" {
                    return Err(format!("line {line_no}: invalid cert_kind '{cert_kind}'"));
                }
                let cert_file = req_str(&obj, "cert_file", line_no)?;
                if !validate_cert_filename(cert_file) {
                    return Err(format!("line {line_no}: invalid cert_file '{cert_file}'"));
                }
                let cert_sha_hex = req_str(&obj, "cert_sha256", line_no)?;
                let cert_sha_digest = decode_sha256_hex(cert_sha_hex)
                    .map_err(|e| format!("line {line_no}: invalid cert_sha256: {e}"))?;
                let cert_sha_norm = cert_sha_hex.to_ascii_lowercase();
                let expected_file = format!("cert-{cert_id:08}-{}.json", &cert_sha_norm[..16]);
                if cert_file != expected_file {
                    return Err(format!(
                        "line {line_no}: cert_file '{cert_file}' mismatches cert_id/cert_sha256 (expected '{expected_file}')"
                    ));
                }
                if !seen_cert_files.insert(cert_file.to_string()) {
                    return Err(format!("line {line_no}: duplicate cert_file '{cert_file}'"));
                }
                if !seen_cert_shas.insert(cert_sha_digest) {
                    return Err(format!("line {line_no}: duplicate cert_sha256 '{cert_sha_norm}'"));
                }
                let domain = req_str(&obj, "domain", line_no)?;
                let action = req_str(&obj, "action", line_no)?;
                if action != "BLOCK" {
                    return Err(format!("line {line_no}: cert entry action must be BLOCK, got '{action}'"));
                }
                let threat = req_str(&obj, "threat", line_no)?;
                let sev_u64 = req_u64(&obj, "severity", line_no)?;
                let severity = u8::try_from(sev_u64)
                    .ok()
                    .filter(|&v| v <= 10)
                    .ok_or_else(|| format!("line {line_no}: severity {sev_u64} out of range 0..=10"))?;

                let expected_entry = compute_cert_entry_hash(
                    ts_ms,
                    enc_id,
                    epoch,
                    seq,
                    last_entry_hex,
                    cert_id,
                    cert_kind,
                    cert_file,
                    &cert_sha_norm,
                    domain,
                    action,
                    threat,
                    severity,
                    &pcr_hex.to_ascii_lowercase(),
                );
                if !expected_entry.eq_ignore_ascii_case(entry_hex) {
                    return Err(format!(
                        "line {line_no}: METADATA TAMPER DETECTED at cert (enclave={enc_id}, epoch={epoch}, seq={seq}): expected entry_sha256={expected_entry} got {entry_hex}"
                    ));
                }

                *last_seq = seq;
                *last_ts = ts_ms;
                *last_entry_hex = expected_entry;
                first_ts_ms = Some(first_ts_ms.map_or(ts_ms, |v| v.min(ts_ms)));
                last_ts_ms = Some(last_ts_ms.map_or(ts_ms, |v| v.max(ts_ms)));
                max_cert_id = cert_id;
                total_certs += 1;
                recorded_certs.push(RecordedCertEntry {
                    line_no,
                    enclave_id: enc_id,
                    boot_epoch: epoch,
                    seq,
                    tpm2_pcr16: recorded_pcr,
                    cert_id,
                    cert_kind: cert_kind.to_string(),
                    cert_file: cert_file.to_string(),
                    cert_sha256: cert_sha_digest,
                    cert_sha256_hex: cert_sha_norm,
                    domain: domain.to_string(),
                    threat: threat.to_string(),
                    severity,
                });
            }
            "posture" => {
                // World First #23 (`v5.2.0`): Chained continuous Hardware-TPM2 posture check / auto-quarantine record (exact 15 fields, 0 PCR 16 mutation).
                if obj.len() != 15 {
                    return Err(format!(
                        "line {line_no}: unexpected field count {} in posture entry",
                        obj.len()
                    ));
                }
                let (cur_pcr, last_seq, _, last_ts, last_entry_hex, _, _, _, _) =
                    chains.get_mut(&(enc_id, epoch)).ok_or_else(|| {
                        format!("line {line_no}: posture entry without prior boot genesis for enclave={enc_id} epoch={epoch}")
                    })?;
                let expected_seq = last_seq
                    .checked_add(1)
                    .ok_or_else(|| format!("line {line_no}: sequence overflow"))?;
                if seq != expected_seq {
                    return Err(format!(
                        "line {line_no}: SEQUENCE GAP / REORDER DETECTED at posture (enclave={enc_id}, epoch={epoch}): expected seq={expected_seq} got {seq}"
                    ));
                }
                if ts_ms < *last_ts {
                    return Err(format!(
                        "line {line_no}: NON-MONOTONIC TIMESTAMP DETECTED at posture (enclave={enc_id}, epoch={epoch}): {ts_ms} < {last_ts}"
                    ));
                }
                if !prev_entry_hex.eq_ignore_ascii_case(last_entry_hex) {
                    return Err(format!(
                        "line {line_no}: ENTRY CHAIN LINK BREAK at posture (enclave={enc_id}, epoch={epoch}, seq={seq}): expected prev={last_entry_hex} got {prev_entry_hex}"
                    ));
                }
                if recorded_pcr != *cur_pcr {
                    return Err(format!(
                        "line {line_no}: POSTURE PCR16 MISMATCH (enclave={enc_id}, epoch={epoch}, seq={seq}): expected tip {} got {}",
                        encode_sha256_hex(cur_pcr),
                        pcr_hex
                    ));
                }
                let snapshot_seq = req_u64(&obj, "snapshot_seq", line_no)?;
                let status = req_str(&obj, "status", line_no)?;
                if !matches!(status, "compliant" | "drift" | "quarantined") {
                    return Err(format!("line {line_no}: invalid posture status '{status}'"));
                }
                let finding = req_str(&obj, "finding", line_no)?;
                if finding.is_empty()
                    || finding.len() > 160
                    || !finding
                        .bytes()
                        .all(|b| (0x20..=0x7E).contains(&b) && b != b'"' && b != b'\\')
                {
                    return Err(format!("line {line_no}: invalid posture finding '{finding}'"));
                }
                // R42 H-5: Enforce strict status <-> finding invariant (`compliant <=> "none"`)!
                if (status == "compliant") != (finding == "none") {
                    return Err(format!(
                        "line {line_no}: inconsistent posture status '{status}' with finding '{finding}'"
                    ));
                }
                let fleet_sha_hex = req_str(&obj, "fleet_sha256", line_no)?;
                decode_sha256_hex(fleet_sha_hex)
                    .map_err(|e| format!("line {line_no}: invalid posture fleet_sha256: {e}"))?;
                let fleet_sha_norm = fleet_sha_hex.to_ascii_lowercase();
                let tpm_clock = req_u64(&obj, "tpm_clock", line_no)?;
                let reset_count = u32::try_from(req_u64(&obj, "reset_count", line_no)?)
                    .map_err(|_| format!("line {line_no}: reset_count out of u32 range"))?;
                let restart_count = u32::try_from(req_u64(&obj, "restart_count", line_no)?)
                    .map_err(|_| format!("line {line_no}: restart_count out of u32 range"))?;
                // R42 H-5: Enforce monotonic `snapshot_seq` and within-epoch compliant TPM2 clock / reset continuity!
                if let Some(&(prev_sseq, prev_clk_opt, prev_cnt_opt)) =
                    last_posture_state.get(&(enc_id, epoch))
                {
                    if snapshot_seq < prev_sseq {
                        return Err(format!(
                            "line {line_no}: NON-MONOTONIC posture snapshot_seq ({snapshot_seq} < {prev_sseq}) for enclave={enc_id} epoch={epoch}"
                        ));
                    }
                    if status == "compliant" {
                        if let Some(prev_clk) = prev_clk_opt {
                            if tpm_clock <= prev_clk {
                                return Err(format!(
                                    "line {line_no}: NON-MONOTONIC compliant posture tpm_clock ({tpm_clock} <= {prev_clk}) for enclave={enc_id} epoch={epoch}"
                                ));
                            }
                        }
                        if let Some((prev_rc, prev_rsc)) = prev_cnt_opt {
                            if reset_count != prev_rc || restart_count != prev_rsc {
                                return Err(format!(
                                    "line {line_no}: COMPLIANT POSTURE COUNTER DRIFT ({reset_count},{restart_count} != {prev_rc},{prev_rsc}) for enclave={enc_id} epoch={epoch}"
                                ));
                            }
                        }
                    }
                }

                let expected_entry = compute_posture_entry_hash(
                    ts_ms,
                    enc_id,
                    epoch,
                    seq,
                    last_entry_hex,
                    snapshot_seq,
                    status,
                    finding,
                    &fleet_sha_norm,
                    tpm_clock,
                    reset_count,
                    restart_count,
                    &pcr_hex.to_ascii_lowercase(),
                );
                if !expected_entry.eq_ignore_ascii_case(entry_hex) {
                    return Err(format!(
                        "line {line_no}: METADATA TAMPER DETECTED at posture (enclave={enc_id}, epoch={epoch}, seq={seq}): expected entry_sha256={expected_entry} got {entry_hex}"
                    ));
                }

                *last_seq = seq;
                *last_ts = ts_ms;
                *last_entry_hex = expected_entry;
                let entry_ps = last_posture_state
                    .entry((enc_id, epoch))
                    .or_insert((snapshot_seq, None, None));
                entry_ps.0 = snapshot_seq;
                if status == "compliant" {
                    entry_ps.1 = Some(tpm_clock);
                    entry_ps.2 = Some((reset_count, restart_count));
                }
                first_ts_ms = Some(first_ts_ms.map_or(ts_ms, |v| v.min(ts_ms)));
                last_ts_ms = Some(last_ts_ms.map_or(ts_ms, |v| v.max(ts_ms)));
                total_posture_checks += 1;
                if status == "quarantined" {
                    total_posture_quarantines += 1;
                }
            }
            "safety_bypass" => {
                // v5.4.0: Chained OT safety-critical fail-open-with-alert circuit-breaker event (exact 12 fields, 0 PCR 16 mutation).
                if obj.len() != 12 {
                    return Err(format!(
                        "line {line_no}: unexpected field count {} in safety_bypass entry (expected 12)",
                        obj.len()
                    ));
                }
                let (cur_pcr, last_seq, _, last_ts, last_entry_hex, _, _, _, _) =
                    chains.get_mut(&(enc_id, epoch)).ok_or_else(|| {
                        format!("line {line_no}: safety_bypass entry without prior boot genesis for enclave={enc_id} epoch={epoch}")
                    })?;
                let expected_seq = last_seq
                    .checked_add(1)
                    .ok_or_else(|| format!("line {line_no}: sequence overflow"))?;
                if seq != expected_seq {
                    return Err(format!(
                        "line {line_no}: SEQUENCE GAP / REORDER DETECTED at safety_bypass (enclave={enc_id}, epoch={epoch}): expected seq={expected_seq} got {seq}"
                    ));
                }
                if ts_ms < *last_ts {
                    return Err(format!(
                        "line {line_no}: NON-MONOTONIC TIMESTAMP DETECTED at safety_bypass (enclave={enc_id}, epoch={epoch}): {ts_ms} < {last_ts}"
                    ));
                }
                if !prev_entry_hex.eq_ignore_ascii_case(last_entry_hex) {
                    return Err(format!(
                        "line {line_no}: ENTRY CHAIN LINK BREAK at safety_bypass (enclave={enc_id}, epoch={epoch}, seq={seq}): expected prev={last_entry_hex} got {prev_entry_hex}"
                    ));
                }
                if recorded_pcr != *cur_pcr {
                    return Err(format!(
                        "line {line_no}: SAFETY_BYPASS PCR16 MISMATCH (enclave={enc_id}, epoch={epoch}, seq={seq}): expected tip {} got {}",
                        encode_sha256_hex(cur_pcr),
                        pcr_hex
                    ));
                }
                let domain = req_str(&obj, "domain", line_no)?;
                let method = req_str(&obj, "method", line_no)?;
                let path = req_str(&obj, "path", line_no)?;
                let reason = req_str(&obj, "reason", line_no)?;
                let valid_ascii = |s: &str, max_len: usize, allow_empty: bool| {
                    (allow_empty || !s.is_empty())
                        && s.len() <= max_len
                        && s.bytes()
                            .all(|b| (0x20..=0x7E).contains(&b) && b != b'"' && b != b'\\')
                };
                if !valid_ascii(domain, 32, false)
                    || !valid_ascii(method, 32, false)
                    || !valid_ascii(path, 96, true)
                    || !valid_ascii(reason, 160, false)
                {
                    return Err(format!(
                        "line {line_no}: invalid field characters/bounds in safety_bypass entry"
                    ));
                }
                let expected_entry = compute_safety_bypass_entry_hash(
                    ts_ms,
                    enc_id,
                    epoch,
                    seq,
                    last_entry_hex,
                    domain,
                    method,
                    path,
                    reason,
                    &pcr_hex.to_ascii_lowercase(),
                );
                if !expected_entry.eq_ignore_ascii_case(entry_hex) {
                    return Err(format!(
                        "line {line_no}: METADATA TAMPER DETECTED at safety_bypass (enclave={enc_id}, epoch={epoch}, seq={seq}): expected entry_sha256={expected_entry} got {entry_hex}"
                    ));
                }
                *last_seq = seq;
                *last_ts = ts_ms;
                *last_entry_hex = expected_entry;
                first_ts_ms = Some(first_ts_ms.map_or(ts_ms, |v| v.min(ts_ms)));
                last_ts_ms = Some(last_ts_ms.map_or(ts_ms, |v| v.max(ts_ms)));
                total_safety_bypasses += 1;
            }
            "governance" => {
                return Err(format!(
                    "line {line_no}: signed fleet governance audit entries require Nullplane Pro/Enterprise"
                ));
            }
                other => return Err(format!("line {line_no}: unknown audit entry kind '{other}'")),
            }
            if kind != "rollover" {
                seg_last_entry_hex = Some(entry_hex.to_ascii_lowercase());
            }
        }

        if seg_idx > 0 && !saw_rollover_in_seg {
            return Err(format!(
                "segment {seg_idx} ('{seg_basename}'): empty or missing genesis rollover record"
            ));
        }
        let actual_seg_sha = reader.into_inner().finalize();
        if let Some(last_hex) = seg_last_entry_hex {
            last_global_entry_hex = Some(last_hex.clone());
            let cur_sseq = seg_rollover_seq.unwrap_or(0);
            prev_seg_state = Some((seg_basename, actual_seg_sha, last_hex, cur_sseq));
        } else {
            return Err(format!(
                "segment {seg_idx} ('{seg_basename}'): empty audit segment"
            ));
        }
    }

    if total_boots == 0 && total_rollovers == 0 {
        return Err("empty audit ledger (zero boot or rollover genesis records)".into());
    }
    // R43 MED-4: Refuse unpinned governance ledgers by default unless `--expected-admin-pk` or `--allow-unpinned-admin-pk`!
    if total_governance_events > 0 && expected_admin_pk.is_none() && !opts.allow_unpinned_admin_pk {
        return Err(
            "UNPINNED_GOVERNANCE_AUDIT: audit ledger contains governance events; pass --expected-admin-pk <64-hex> (or --allow-unpinned-admin-pk for TOFU)".into(),
        );
    }

    // Verify optional external hardware TPM 2.0 PCR 16 anchors (prevents complete log rewrite)
    for &(eid, ep, ref exp_pcr) in &opts.expected_pcr16 {
        let Some((actual_pcr, _, _, _, _, _, _, _, _)) = chains.get(&(eid, ep)) else {
            return Err(format!(
                "EXTERNAL PCR16 ANCHOR MISSING: enclave={eid} epoch={ep} not found in audit ledger"
            ));
        };
        let actual_hex = encode_sha256_hex(actual_pcr);
        if !actual_hex.eq_ignore_ascii_case(exp_pcr) {
            return Err(format!(
                "EXTERNAL HARDWARE PCR16 ANCHOR MISMATCH (enclave={eid}, epoch={ep}): expected {exp_pcr} got {actual_hex}"
            ));
        }
    }

    // World First #19 (`v4.8.0` + `R38-CRIT-1` + `R38-HIGH-1` + `R38-HIGH-3` + `R38-HIGH-4`):
    // Unified Offline Regulator Dossier Verification (`--cert-dir`)!
    let verified_single_certs = 0usize;
    let verified_quorum_certs = 0usize;
    let verified_cert_isa_set: BTreeSet<String> = BTreeSet::new();
    let verified_certs: Vec<VerifiedArchivedCertSummary> = Vec::new();
    if opts.cert_dir.is_some() {
        return Err(
            "hardware silicon certificate verification (--cert-dir) requires Nullplane Pro/Enterprise"
                .into(),
        );
    }

    let mut enclave_epochs: Vec<EnclaveEpochSummary> = chains
        .into_iter()
        .map(|((eid, ep), (pcr, _, vcount, _, last_entry, model_sha, policy_sha, lora_sha, vault_sha))| EnclaveEpochSummary {
            enclave_id: eid,
            boot_epoch: ep,
            verdicts: vcount,
            model_sha256: model_sha,
            policy_sha256: policy_sha,
            lora_sha256: lora_sha,
            vault_sha256: vault_sha,
            attestation_mode: chain_attestation_modes
                .get(&(eid, ep))
                .map(|m| m.as_str().to_string()),
            final_pcr16: encode_sha256_hex(&pcr),
            final_entry_sha256: last_entry,
        })
        .collect();
    enclave_epochs.sort_by_key(|e| (e.enclave_id, e.boot_epoch));

    let final_pcr16: Vec<(usize, u64, String)> = enclave_epochs
        .iter()
        .map(|e| (e.enclave_id, e.boot_epoch, e.final_pcr16.clone()))
        .collect();

    Ok((
        AuditVerifyReport {
            total_boots,
            total_verdicts,
            attested_verdicts,
            software_chained_verdicts,
            total_certs,
            total_posture_checks,
            total_posture_quarantines,
            total_governance_events,
            total_rollouts_committed,
            total_blades_readmitted,
            total_safety_bypasses,
            max_cert_id,
            recorded_cert_files: seen_cert_files,
            verified_single_certs,
            verified_quorum_certs,
            verified_cert_isa_families: verified_cert_isa_set.into_iter().collect(),
            verified_certs,
            verified_verdicts,
            first_ts_ms,
            last_ts_ms,
            verdicts_by_action,
            verdicts_by_domain,
            verdicts_by_threat,
            attested_models_sha256: attested_models.into_iter().collect(),
            attested_policies_sha256: attested_policies.into_iter().collect(),
            attested_loras_sha256: attested_loras.into_iter().collect(),
            attested_vaults_sha256: attested_vaults.into_iter().collect(),
            verified_segments,
            final_pcr16,
            enclave_epochs,
        },
        InternalSegmentMeta {
            max_segment_seq,
            last_entry_sha256: last_global_entry_hex,
        },
    ))
}

#[derive(Debug)]
enum JsonVal {
    Str(String),
    Num(u128),
    Bool(bool),
}

fn req_bool(map: &HashMap<String, JsonVal>, key: &str, line_no: usize) -> Result<bool, String> {
    match map.get(key) {
        Some(JsonVal::Bool(b)) => Ok(*b),
        Some(_) => Err(format!("line {line_no}: field '{key}' must be boolean")),
        None => Err(format!("line {line_no}: missing required field '{key}'")),
    }
}

fn req_str<'a>(map: &'a HashMap<String, JsonVal>, key: &str, line_no: usize) -> Result<&'a str, String> {
    match map.get(key) {
        Some(JsonVal::Str(s)) => Ok(s.as_str()),
        Some(_) => Err(format!("line {line_no}: field '{key}' must be string")),
        None => Err(format!("line {line_no}: missing required field '{key}'")),
    }
}

fn req_u128(map: &HashMap<String, JsonVal>, key: &str, line_no: usize) -> Result<u128, String> {
    match map.get(key) {
        Some(JsonVal::Num(n)) => Ok(*n),
        Some(_) => Err(format!("line {line_no}: field '{key}' must be integer")),
        None => Err(format!("line {line_no}: missing required field '{key}'")),
    }
}

fn req_u64(map: &HashMap<String, JsonVal>, key: &str, line_no: usize) -> Result<u64, String> {
    let n = req_u128(map, key, line_no)?;
    u64::try_from(n).map_err(|_| format!("line {line_no}: field '{key}' exceeds u64"))
}

/// Strict RFC 8259 flat JSON object parser (string & unsigned integer values only).
/// Rejects duplicate keys, trailing garbage, invalid escapes, and unescaped control characters.
fn parse_strict_flat_json(input: &str) -> Result<HashMap<String, JsonVal>, &'static str> {
    let b = input.as_bytes();
    let mut i = 0usize;
    let skip_ws = |pos: &mut usize| {
        while *pos < b.len() && matches!(b[*pos], b' ' | b'\t' | b'\r' | b'\n') {
            *pos += 1;
        }
    };

    skip_ws(&mut i);
    if i >= b.len() || b[i] != b'{' {
        return Err("expected '{'");
    }
    i += 1;
    skip_ws(&mut i);

    let mut out = HashMap::new();
    if i < b.len() && b[i] == b'}' {
        i += 1;
        skip_ws(&mut i);
        if i != b.len() {
            return Err("trailing characters after '}'");
        }
        return Ok(out);
    }

    loop {
        skip_ws(&mut i);
        let key = parse_json_string(input, &mut i)?;
        if out.contains_key(&key) {
            return Err("duplicate JSON key");
        }
        skip_ws(&mut i);
        if i >= b.len() || b[i] != b':' {
            return Err("expected ':'");
        }
        i += 1;
        skip_ws(&mut i);
        if i >= b.len() {
            return Err("unexpected EOF before value");
        }
        let val = if b[i] == b'"' {
            JsonVal::Str(parse_json_string(input, &mut i)?)
        } else if b[i].is_ascii_digit() {
            let start = i;
            if b[i] == b'0' && i + 1 < b.len() && b[i + 1].is_ascii_digit() {
                return Err("leading zero in JSON integer");
            }
            while i < b.len() && b[i].is_ascii_digit() {
                i += 1;
            }
            let n = input[start..i]
                .parse::<u128>()
                .map_err(|_| "integer overflow")?;
            JsonVal::Num(n)
        } else if input[i..].starts_with("true") {
            i += 4;
            JsonVal::Bool(true)
        } else if input[i..].starts_with("false") {
            i += 5;
            JsonVal::Bool(false)
        } else {
            return Err("unsupported JSON value type");
        };
        out.insert(key, val);

        skip_ws(&mut i);
        if i >= b.len() {
            return Err("unterminated JSON object");
        }
        match b[i] {
            b',' => i += 1,
            b'}' => {
                i += 1;
                break;
            }
            _ => return Err("expected ',' or '}'"),
        }
    }

    skip_ws(&mut i);
    if i != b.len() {
        return Err("trailing garbage after JSON object");
    }
    Ok(out)
}

fn parse_json_string(input: &str, pos: &mut usize) -> Result<String, &'static str> {
    let b = input.as_bytes();
    if *pos >= b.len() || b[*pos] != b'"' {
        return Err("expected '\"'");
    }
    *pos += 1;
    let mut out = String::new();
    while *pos < b.len() {
        let byte = b[*pos];
        if byte == b'"' {
            *pos += 1;
            return Ok(out);
        }
        if byte < 0x20 {
            return Err("unescaped control character in JSON string");
        }
        if byte == b'\\' {
            *pos += 1;
            if *pos >= b.len() {
                return Err("truncated escape in JSON string");
            }
            match b[*pos] {
                b'"' => { out.push('"'); *pos += 1; }
                b'\\' => { out.push('\\'); *pos += 1; }
                b'/' => { out.push('/'); *pos += 1; }
                b'b' => { out.push('\u{0008}'); *pos += 1; }
                b'f' => { out.push('\u{000C}'); *pos += 1; }
                b'n' => { out.push('\n'); *pos += 1; }
                b'r' => { out.push('\r'); *pos += 1; }
                b't' => { out.push('\t'); *pos += 1; }
                b'u' => {
                    *pos += 1;
                    if *pos + 4 > b.len() {
                        return Err("truncated \\uXXXX escape");
                    }
                    let hex_bytes = &b[*pos..*pos + 4];
                    // R10-G-L1: Strictly require 4 ASCII hex digits (rejects `\u+041`!)
                    if !hex_bytes.iter().all(u8::is_ascii_hexdigit) {
                        return Err("invalid \\uXXXX hex");
                    }
                    let hex = std::str::from_utf8(hex_bytes).map_err(|_| "invalid \\uXXXX hex")?;
                    let cp = u32::from_str_radix(hex, 16)
                        .map_err(|_| "invalid \\uXXXX hex")?;
                    let ch = char::from_u32(cp).ok_or("invalid Unicode scalar")?;
                    out.push(ch);
                    *pos += 4;
                }
                _ => return Err("invalid JSON escape sequence"),
            }
        } else {
            let ch = input[*pos..].chars().next().ok_or("invalid UTF-8")?;
            out.push(ch);
            *pos += ch.len_utf8();
        }
    }
    Err("unterminated JSON string")
}

fn now_unix_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

/// GDPR Art. 9 / Credential Minimization: strips `?query`, `#fragment`, AND `;matrix` parameters
/// before paths are persisted in immutable audit logs or emitted to SIEM syslog streams.
pub(crate) fn scrub_path_params(path: &str) -> &str {
    path.split(['?', '#', ';']).next().unwrap_or(path)
}

fn sanitize_audit_path(path: &str, max_chars: usize) -> String {
    let base = scrub_path_params(path);
    let effective = if base.is_empty() && !path.is_empty() {
        "/"
    } else {
        base
    };
    sanitize_field(effective, max_chars)
}

fn sanitize_field(s: &str, max_chars: usize) -> String {
    s.chars()
        .filter(|&c| (c as u32) >= 0x20 && c != '\x7f')
        .take(max_chars)
        .collect()
}

fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                // Injective RFC 8259 \u00XX escape prevents distinct keys from colliding!
                let _ = std::fmt::Write::write_fmt(&mut out, format_args!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sha256_nist_fips_180_4_vectors() {
        assert_eq!(
            encode_sha256_hex(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            encode_sha256_hex(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            encode_sha256_hex(&sha256(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn test_tpm2_pcr16_and_full_metadata_chain_verification_and_tamper_detection() {
        let dir = std::env::temp_dir().join(format!("bg-audit-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("audit.jsonl");

        let model_id = sha256(b"signed-nullplane-model-v1");
        let pcr0 = tpm2_pcr_extend(&[0u8; 32], &model_id);
        let r1 = sha256(b"verdict-1");
        let pcr1 = tpm2_pcr_extend(&pcr0, &r1);
        let r2 = sha256(b"verdict-2");
        let pcr2 = tpm2_pcr_extend(&pcr1, &r2);

        {
            let mut ledger = AuditLedger::open(&path).unwrap();
            let ep1 = ledger.next_boot_epoch(0).unwrap();
            assert_eq!(ep1, 1);
            ledger.record_boot(0, ep1, &encode_sha256_hex(&model_id), &encode_sha256_hex(&pcr0)).unwrap();
            ledger.record_verdict(0, ep1, "http_waf", "GET", "/api", "BLOCK", "sqli", 9, &encode_sha256_hex(&r1), &encode_sha256_hex(&pcr1)).unwrap();
            ledger.record_verdict(0, ep1, "ai_agent", "POST", "/v1/chat", "ALLOW", "benign", 0, &encode_sha256_hex(&r2), &encode_sha256_hex(&pcr2)).unwrap();
        }

        // Valid chain MUST verify cleanly (including external hardware anchors!)
        let opts = AuditVerifyOptions {
            expected_model_sha256: Some(encode_sha256_hex(&model_id)),
            expected_pcr16: vec![(0, 1, encode_sha256_hex(&pcr2))],
            ..Default::default()
        };
        let rep = verify_audit_file_with_options(&path, &opts).expect("valid dual chain must verify");
        assert_eq!(rep.total_boots, 1);
        assert_eq!(rep.total_verdicts, 2);
        assert_eq!(rep.final_pcr16[0].2, encode_sha256_hex(&pcr2));

        // C1: Metadata-only tamper (`"action":"BLOCK"` -> `"action":"ALLOW"`) MUST fail closed!
        let meta_tampered = std::fs::read_to_string(&path).unwrap().replacen(
            r#""action":"BLOCK""#,
            r#""action":"ALLOW""#,
            1,
        );
        let p_meta = dir.join("meta-tamper.jsonl");
        std::fs::write(&p_meta, meta_tampered).unwrap();
        assert!(verify_audit_file(&p_meta).is_err());

        // C1: Duplicate JSON key injection MUST fail closed!
        let dup_tampered = std::fs::read_to_string(&path).unwrap().replacen(
            r#""action":"BLOCK""#,
            r#""action":"BLOCK","action":"ALLOW""#,
            1,
        );
        let p_dup = dir.join("dup-key.jsonl");
        std::fs::write(&p_dup, dup_tampered).unwrap();
        assert!(verify_audit_file(&p_dup).is_err());

        // C1: External hardware PCR16 anchor mismatch MUST fail closed!
        let bad_anchor = AuditVerifyOptions {
            expected_pcr16: vec![(0, 1, encode_sha256_hex(&pcr1))],
            ..Default::default()
        };
        assert!(verify_audit_file_with_options(&path, &bad_anchor).is_err());

        // H4: Re-opening existing audit log recovers epoch 1 -> allocates epoch 2 cleanly without collision!
        {
            let mut ledger2 = AuditLedger::open(&path).unwrap();
            let ep2 = ledger2.next_boot_epoch(0).unwrap();
            assert_eq!(ep2, 2);
            ledger2.record_boot(0, ep2, &encode_sha256_hex(&model_id), &encode_sha256_hex(&pcr0)).unwrap();
        }
        let rep2 = verify_audit_file(&path).expect("appended restart epoch 2 must verify cleanly");
        assert_eq!(rep2.total_boots, 2);
        assert_eq!(rep2.total_verdicts, 2);

        // Deleting verdict #1 MUST fail closed!
        let lines: Vec<String> = std::fs::read_to_string(&path).unwrap().lines().map(String::from).collect();
        let p_del = dir.join("deleted.jsonl");
        std::fs::write(&p_del, format!("{}\n{}\n", lines[0], lines[2])).unwrap();
        assert!(verify_audit_file(&p_del).is_err());

        // Reject non-regular FIFO immediately without blocking, and check injective esc()
        #[cfg(unix)]
        {
            let fifo_path = dir.join("test.fifo");
            if std::process::Command::new("mkfifo").arg(&fifo_path).status().is_ok_and(|s| s.success()) {
                assert!(
                    AuditLedger::open(&fifo_path).is_err(),
                    "AuditLedger::open MUST reject FIFOs immediately without blocking"
                );
            }
        }
        assert_ne!(esc("sqli"), esc("sqli\u{0008}"));
        assert_eq!(esc("a\u{0008}b"), r"a\u0008b");

        // Policy SHA-256 Hardware TPM 2.0 PCR 16 pinning & tamper detection test (`R12-H6`)
        let pol_path = dir.join("policy-audit.jsonl");
        let pol_digest = sha256(b"deny_ip = 198.51.100.0/24\n");
        let pol_hex = encode_sha256_hex(&pol_digest);
        let pcr0_with_pol = tpm2_pcr_extend(&pcr0, &pol_digest);
        let other_pol_hex = encode_sha256_hex(&sha256(b"deny_ip = 203.0.113.0/24\n"));
        {
            let mut ledger = AuditLedger::open(&pol_path).unwrap();
            let ep = ledger.next_boot_epoch(0).unwrap();
            ledger
                .record_boot_with_policy(
                    0,
                    ep,
                    &encode_sha256_hex(&model_id),
                    &encode_sha256_hex(&pcr0_with_pol),
                    Some(&pol_hex),
                )
                .unwrap();
        }
        let pol_opts_ok = AuditVerifyOptions {
            expected_model_sha256: Some(encode_sha256_hex(&model_id)),
            expected_policy_sha256: Some(pol_hex.clone()),
            expected_pcr16: vec![(0, 1, encode_sha256_hex(&pcr0_with_pol))],
            ..Default::default()
        };
        let pol_rep = verify_audit_file_with_options(&pol_path, &pol_opts_ok)
            .expect("matching policy_sha256 pin must verify");
        assert_eq!(pol_rep.attested_policies_sha256, vec![pol_hex.clone()]);

        // Wrong policy pin MUST fail closed
        let pol_opts_bad = AuditVerifyOptions {
            expected_policy_sha256: Some(other_pol_hex.clone()),
            ..Default::default()
        };
        assert!(verify_audit_file_with_options(&pol_path, &pol_opts_bad).is_err());

        // Pinning a policy against an audit log WITHOUT policy_sha256 MUST fail closed
        assert!(verify_audit_file_with_options(&path, &pol_opts_bad).is_err());

        // Tampering policy_sha256 in-place MUST break boot entry_sha256 fail-closed!
        let pol_tampered = std::fs::read_to_string(&pol_path)
            .unwrap()
            .replacen(&pol_hex, &other_pol_hex, 1);
        let pol_tampered_path = dir.join("policy-tampered.jsonl");
        std::fs::write(&pol_tampered_path, pol_tampered).unwrap();
        assert!(verify_audit_file(&pol_tampered_path).is_err());

        // v4.3.0: Ring-0 RNLA0001 LoRA genesis PCR 16 binding, compliance report, and tamper rejection!
        let lora_path = dir.join("lora-audit.jsonl");
        let lora_id = sha256(b"clinical-radiology-lora-v4.3");
        let lora_hex = encode_sha256_hex(&lora_id);
        let other_lora_hex = encode_sha256_hex(&sha256(b"other-lora"));
        let pcr0_lora = tpm2_pcr_extend(&pcr0_with_pol, &lora_event_hash(true, &lora_id));
        let pcr1_lora = tpm2_pcr_extend(&pcr0_lora, &r1);
        {
            let mut ledger = AuditLedger::open(&lora_path).unwrap();
            let ep = ledger.next_boot_epoch(0).unwrap();
            ledger
                .record_boot_with_policy_and_lora(
                    0,
                    ep,
                    &encode_sha256_hex(&model_id),
                    &encode_sha256_hex(&pcr0_lora),
                    Some(&pol_hex),
                    Some(&lora_hex),
                )
                .unwrap();
            ledger
                .record_verdict(
                    0,
                    ep,
                    "http_waf",
                    "GET",
                    "/radiology",
                    "BLOCK",
                    "sqli",
                    9,
                    &encode_sha256_hex(&r1),
                    &encode_sha256_hex(&pcr1_lora),
                )
                .unwrap();
        }
        let lora_opts_ok = AuditVerifyOptions {
            expected_model_sha256: Some(encode_sha256_hex(&model_id)),
            expected_policy_sha256: Some(pol_hex.clone()),
            expected_lora_sha256: Some(lora_hex.clone()),
            expected_pcr16: vec![(0, 1, encode_sha256_hex(&pcr1_lora))],
            ..Default::default()
        };
        let lora_rep = verify_audit_file_with_options(&lora_path, &lora_opts_ok)
            .expect("matching LoRA + policy genesis must verify");
        assert_eq!(lora_rep.attested_loras_sha256, vec![lora_hex.clone()]);
        // Wrong LoRA pin & missing LoRA pin MUST fail closed!
        let lora_opts_bad = AuditVerifyOptions {
            expected_lora_sha256: Some(other_lora_hex.clone()),
            ..Default::default()
        };
        assert!(verify_audit_file_with_options(&lora_path, &lora_opts_bad).is_err());
        assert!(verify_audit_file_with_options(&pol_path, &lora_opts_bad).is_err());
        // Tampering lora_sha256 in-place MUST fail closed!
        let lora_tampered = std::fs::read_to_string(&lora_path)
            .unwrap()
            .replacen(&lora_hex, &other_lora_hex, 1);
        let lora_tampered_path = dir.join("lora-tampered.jsonl");
        std::fs::write(&lora_tampered_path, lora_tampered).unwrap();
        assert!(verify_audit_file(&lora_tampered_path).is_err());

        // v4.4.0: Ring-0 RNKV0001 Sovereign Knowledge Vault + combined LoRA+Vault PCR 16 genesis & compliance report!
        let vault_path = dir.join("vault-audit.jsonl");
        let vault_id = sha256(b"iec61850-substation-sops-v4.4");
        let vault_hex = encode_sha256_hex(&vault_id);
        let other_vault_hex = encode_sha256_hex(&sha256(b"other-vault"));
        let pcr0_vault = tpm2_pcr_extend(&pcr0_lora, &vault_event_hash(true, &vault_id));
        let pcr1_vault = tpm2_pcr_extend(&pcr0_vault, &r1);
        {
            let mut ledger = AuditLedger::open(&vault_path).unwrap();
            let ep = ledger.next_boot_epoch(0).unwrap();
            ledger
                .record_boot_full(
                    0,
                    ep,
                    &encode_sha256_hex(&model_id),
                    &encode_sha256_hex(&pcr0_vault),
                    Some(&pol_hex),
                    Some(&lora_hex),
                    Some(&vault_hex),
                )
                .unwrap();
            ledger
                .record_verdict(
                    0,
                    ep,
                    "http_waf",
                    "POST",
                    "/substation",
                    "BLOCK",
                    "sqli",
                    9,
                    &encode_sha256_hex(&r1),
                    &encode_sha256_hex(&pcr1_vault),
                )
                .unwrap();
        }
        let vault_opts_ok = AuditVerifyOptions {
            expected_model_sha256: Some(encode_sha256_hex(&model_id)),
            expected_policy_sha256: Some(pol_hex.clone()),
            expected_lora_sha256: Some(lora_hex.clone()),
            expected_vault_sha256: Some(vault_hex.clone()),
            expected_pcr16: vec![(0, 1, encode_sha256_hex(&pcr1_vault))],
            ..Default::default()
        };
        let vault_rep = verify_audit_file_with_options(&vault_path, &vault_opts_ok)
            .expect("matching Vault + LoRA + policy genesis must verify");
        assert_eq!(vault_rep.attested_vaults_sha256, vec![vault_hex.clone()]);
        let vault_opts_bad = AuditVerifyOptions {
            expected_vault_sha256: Some(other_vault_hex.clone()),
            ..Default::default()
        };
        assert!(verify_audit_file_with_options(&vault_path, &vault_opts_bad).is_err());
        assert!(verify_audit_file_with_options(&lora_path, &vault_opts_bad).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_cert_dir_vault_atomic_chaining_and_adversarial_rejection() {
        let dir = std::env::temp_dir().join(format!("bg-certdir-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cert_dir = dir.join("certs");
        let audit_path = dir.join("audit.jsonl");

        assert_eq!(prepare_cert_dir(&cert_dir).unwrap(), 1);
        assert!(validate_cert_filename("cert-00000001-0123456789abcdef.json"));
        assert!(!validate_cert_filename("cert-00000000-0123456789abcdef.json"));
        assert!(!validate_cert_filename("cert-00000001-0123456789ABCDEF.json"));
        assert!(!validate_cert_filename("../cert-00000001-0123456789abcdef.json"));

        let model_id = sha256(b"nullplane-v4.8-test-model");
        let pcr0 = tpm2_pcr_extend(&[0u8; 32], &model_id);
        let r1 = sha256(b"modbus-fc05-block-receipt");
        let pcr1 = tpm2_pcr_extend(&pcr0, &r1);
        let dummy_cert = r#"{"quorum_version":"NULLPLANE-QUORUM-v1","dummy":true}"#;
        let (fname, fsha) = write_verdict_cert_file_atomic(&cert_dir, 1, dummy_cert).unwrap();
        assert!(validate_cert_filename(&fname));
        // Restarting prepare_cert_dir MUST advance next cert_id to 2 and reject collisions!
        assert_eq!(prepare_cert_dir(&cert_dir).unwrap(), 2);
        assert!(write_verdict_cert_file_atomic(&cert_dir, 1, dummy_cert).is_err());

        {
            let mut ledger = AuditLedger::open(&audit_path).unwrap();
            let ep = ledger.next_boot_epoch(0).unwrap();
            ledger
                .record_boot(0, ep, &encode_sha256_hex(&model_id), &encode_sha256_hex(&pcr0))
                .unwrap();
            ledger
                .record_verdict(
                    0,
                    ep,
                    "industrial_ot",
                    "MODBUS_FC05",
                    "unit=1/coil=0",
                    "BLOCK",
                    "modbus_write_blocked",
                    9,
                    &encode_sha256_hex(&r1),
                    &encode_sha256_hex(&pcr1),
                )
                .unwrap();
            // Wrong PCR16 tip MUST be rejected fail-closed!
            assert!(
                ledger
                    .record_cert(
                        0,
                        ep,
                        1,
                        "quorum",
                        &fname,
                        &fsha,
                        "industrial_ot",
                        "BLOCK",
                        "modbus_write_blocked",
                        9,
                        &encode_sha256_hex(&pcr0),
                    )
                    .is_err()
            );
            // Valid chained cert entry at exact PCR16 tip MUST succeed!
            ledger
                .record_cert(
                    0,
                    ep,
                    1,
                    "quorum",
                    &fname,
                    &fsha,
                    "industrial_ot",
                    "BLOCK",
                    "modbus_write_blocked",
                    9,
                    &encode_sha256_hex(&pcr1),
                )
                .unwrap();
            assert_eq!(ledger.max_cert_id(), 1);
        }

        // Ledger-only verification validates cert chain + preserves exact verdict count (=1, not 2!)
        let rep = verify_audit_file(&audit_path).unwrap();
        assert_eq!(rep.total_boots, 1);
        assert_eq!(rep.total_verdicts, 1);
        assert_eq!(rep.total_certs, 1);
        assert_eq!(rep.max_cert_id, 1);
        assert_eq!(rep.enclave_epochs[0].verdicts, 1);

        // Re-opening AuditLedger MUST recover max_cert_id=1!
        let ledger2 = AuditLedger::open(&audit_path).unwrap();
        assert_eq!(ledger2.max_cert_id(), 1);

        // Unpinned --cert-dir MUST fail closed!
        let unpinned = AuditVerifyOptions {
            cert_dir: Some(cert_dir.clone()),
            ..Default::default()
        };
        assert!(verify_audit_file_with_options(&audit_path, &unpinned).is_err());

        // Dummy cert JSON fails cryptographic verification under --cert-dir --allow-unpinned-aks!
        let dummy_opts = AuditVerifyOptions {
            cert_dir: Some(cert_dir.clone()),
            allow_unpinned_aks: true,
            ..Default::default()
        };
        assert!(verify_audit_file_with_options(&audit_path, &dummy_opts).is_err());

        // Symlink cert_dir MUST fail closed (Unix), including with trailing slash (`R38-HIGH-3`)!
        #[cfg(unix)]
        {
            use std::fs::Permissions;
            use std::os::unix::fs::PermissionsExt;
            let link_dir = dir.join("certs-link");
            std::os::unix::fs::symlink(&cert_dir, &link_dir).unwrap();
            assert!(prepare_cert_dir(&link_dir).is_err());
            let link_slash = PathBuf::from(format!("{}/", link_dir.display()));
            assert!(prepare_cert_dir(&link_slash).is_err());
            assert!(verify_cert_dir_safe(&link_slash, false).is_err());

            // R38-HIGH-3: Group-writable (0770) or world-readable (0755) live cert_dir MUST fail closed!
            let gw_dir = dir.join("certs-0770");
            std::fs::create_dir(&gw_dir).unwrap();
            std::fs::set_permissions(&gw_dir, Permissions::from_mode(0o770)).unwrap();
            assert!(prepare_cert_dir(&gw_dir).is_err());
            assert!(verify_cert_dir_safe(&gw_dir, false).is_err());
            let wr_dir = dir.join("certs-0755");
            std::fs::create_dir(&wr_dir).unwrap();
            std::fs::set_permissions(&wr_dir, Permissions::from_mode(0o755)).unwrap();
            assert!(prepare_cert_dir(&wr_dir).is_err());
            assert!(verify_cert_dir_safe(&wr_dir, false).is_ok());
        }

        // R38-MED-1: Stale 0600 `.cert.tmp.<32-hex>` crash leftover is safely cleaned on startup!
        let stale_tmp = cert_dir.join(".cert.tmp.0123456789abcdef0123456789abcdef");
        {
            let f = platform::create_new_file_with_mode(&stale_tmp, 0o600, false).unwrap();
            platform::set_file_mode(&f, 0o600).unwrap();
        }
        assert!(stale_tmp.exists());
        assert_eq!(prepare_cert_dir(&cert_dir).unwrap(), 2);
        assert!(!stale_tmp.exists());

        // R38-HIGH-3: Hard-linked cert (`nlink == 2`) MUST fail closed on Unix!
        #[cfg(unix)]
        {
            let hl_target = dir.join("external-hardlink.json");
            std::fs::hard_link(cert_dir.join(&fname), &hl_target).unwrap();
            assert!(prepare_cert_dir(&cert_dir).is_err());
            std::fs::remove_file(&hl_target).unwrap();
            assert_eq!(prepare_cert_dir(&cert_dir).unwrap(), 2);
        }

        // R38-HIGH-4: Stripped cert ledger with BLOCK verdicts MUST fail closed under `--cert-dir`!
        let stripped_path = dir.join("stripped-audit.jsonl");
        let empty_cdir = dir.join("empty-certs");
        assert_eq!(prepare_cert_dir(&empty_cdir).unwrap(), 1);
        {
            let mut l = AuditLedger::open(&stripped_path).unwrap();
            let ep = l.next_boot_epoch(0).unwrap();
            l.record_boot(0, ep, &encode_sha256_hex(&model_id), &encode_sha256_hex(&pcr0))
                .unwrap();
            // R38-CRIT-1: Cert entry before any verdict MUST be rejected!
            assert!(
                l.record_cert(
                    0,
                    ep,
                    1,
                    "single",
                    &fname,
                    &fsha,
                    "industrial_ot",
                    "BLOCK",
                    "modbus_write_blocked",
                    9,
                    &encode_sha256_hex(&pcr0),
                )
                .is_err()
            );
            l.record_verdict(
                0,
                ep,
                "industrial_ot",
                "MODBUS_FC05",
                "unit=1/coil=0",
                "BLOCK",
                "modbus_write_blocked",
                9,
                &encode_sha256_hex(&r1),
                &encode_sha256_hex(&pcr1),
            )
            .unwrap();
        }
        let strip_opts = AuditVerifyOptions {
            cert_dir: Some(empty_cdir),
            allow_unpinned_aks: true,
            ..Default::default()
        };
        assert!(
            verify_audit_file_with_options(&stripped_path, &strip_opts)
                .unwrap_err()
                .contains("Nullplane Pro/Enterprise")
        );

        // Orphan extra file in cert_dir MUST fail closed on prepare_cert_dir!
        std::fs::write(cert_dir.join("rogue.json"), "{}").unwrap();
        assert!(prepare_cert_dir(&cert_dir).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_posture_audit_entries_chaining_and_tamper_rejection() {
        let dir = std::env::temp_dir().join(format!(
            "nullplane-posture-audit-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let audit_path = dir.join("audit.jsonl");

        let model_id = sha256(b"posture-model");
        let pcr0 = tpm2_pcr_extend(&[0u8; 32], &model_id);
        let r1 = sha256(b"posture-verdict-1");
        let pcr1 = tpm2_pcr_extend(&pcr0, &r1);
        let fleet0 = encode_sha256_hex(&sha256(b"fleet-snap-0"));
        let fleet1 = encode_sha256_hex(&sha256(b"fleet-snap-1"));

        {
            let mut l = AuditLedger::open(&audit_path).unwrap();
            let ep = l.next_boot_epoch(0).unwrap();
            l.record_boot(0, ep, &encode_sha256_hex(&model_id), &encode_sha256_hex(&pcr0))
                .unwrap();
            // Posture entry directly after boot genesis (seq=1, 0 PCR 16 mutation!) MUST succeed
            l.record_posture(
                0,
                ep,
                0,
                "compliant",
                "none",
                &fleet0,
                1500,
                1,
                0,
                &encode_sha256_hex(&pcr0),
            )
            .unwrap();
            // R42 H-5: `record_cert` MUST STILL fail closed after startup `kind:"posture"` with 0 verdicts!
            let dummy_sha = encode_sha256_hex(&sha256(b"dummy-cert"));
            let dummy_fname = format!("cert-00000001-{}.json", &dummy_sha[..16]);
            assert!(
                l.record_cert(
                    0,
                    ep,
                    1,
                    "single",
                    &dummy_fname,
                    &dummy_sha,
                    "http_waf",
                    "BLOCK",
                    "sqli",
                    9,
                    &encode_sha256_hex(&pcr0),
                )
                .is_err()
            );
            // R42 H-5: Inconsistent status <-> finding MUST fail closed
            assert!(
                l.record_posture(
                    0,
                    ep,
                    1,
                    "compliant",
                    "FLEET_DRIFT_LORA:slot0",
                    &fleet0,
                    1600,
                    1,
                    0,
                    &encode_sha256_hex(&pcr0),
                )
                .is_err()
            );
            assert!(
                l.record_posture(
                    0,
                    ep,
                    1,
                    "quarantined",
                    "none",
                    &fleet0,
                    1600,
                    1,
                    0,
                    &encode_sha256_hex(&pcr0),
                )
                .is_err()
            );
            // Invalid status or wrong PCR16 MUST fail closed
            assert!(
                l.record_posture(
                    0,
                    ep,
                    1,
                    "bogus",
                    "none",
                    &fleet0,
                    1600,
                    1,
                    0,
                    &encode_sha256_hex(&pcr0),
                )
                .is_err()
            );
            assert!(
                l.record_posture(
                    0,
                    ep,
                    1,
                    "compliant",
                    "none",
                    &fleet0,
                    1600,
                    1,
                    0,
                    &encode_sha256_hex(&pcr1),
                )
                .is_err()
            );
            // Normal verdict extends PCR 16 cleanly after posture entry!
            l.record_verdict(
                0,
                ep,
                "http_waf",
                "GET",
                "/api/v1/grid",
                "ALLOW",
                "benign",
                0,
                &encode_sha256_hex(&r1),
                &encode_sha256_hex(&pcr1),
            )
            .unwrap();
            // Quarantine posture entry chained at exact post-verdict PCR16 tip!
            l.record_posture(
                0,
                ep,
                1,
                "quarantined",
                "FLEET_UNACCOUNTED_PCR16_MUTATION:127.0.0.1:18443",
                &fleet1,
                2500,
                1,
                0,
                &encode_sha256_hex(&pcr1),
            )
            .unwrap();
        }

        let opts = AuditVerifyOptions::default();
        let rep = verify_audit_file_with_options(&audit_path, &opts).unwrap();
        assert_eq!(rep.total_boots, 1);
        assert_eq!(rep.total_verdicts, 1);
        assert_eq!(rep.total_posture_checks, 2);
        assert_eq!(rep.total_posture_quarantines, 1);
        assert_eq!(rep.final_pcr16, vec![(0, 1, encode_sha256_hex(&pcr1))]);

        // Tampering ANY posture field (e.g. status or reset_count) MUST break the hash chain!
        let orig = std::fs::read_to_string(&audit_path).unwrap();
        let tampered_status = orig.replace("\"status\":\"quarantined\"", "\"status\":\"compliant\"");
        let t1 = dir.join("tampered-status.jsonl");
        std::fs::write(&t1, tampered_status).unwrap();
        assert!(verify_audit_file_with_options(&t1, &opts).is_err());

        let tampered_clock = orig.replace("\"tpm_clock\":2500", "\"tpm_clock\":2501");
        let t2 = dir.join("tampered-clock.jsonl");
        std::fs::write(&t2, tampered_clock).unwrap();
        assert!(verify_audit_file_with_options(&t2, &opts).is_err());

        // R42 H-5: Validly chained ledger with non-monotonic compliant tpm_clock OR reset_count drift MUST fail closed!
        let bad_clk_path = dir.join("bad-posture-clk.jsonl");
        {
            let mut l = AuditLedger::open(&bad_clk_path).unwrap();
            let ep = l.next_boot_epoch(0).unwrap();
            l.record_boot(0, ep, &encode_sha256_hex(&model_id), &encode_sha256_hex(&pcr0))
                .unwrap();
            l.record_posture(0, ep, 0, "compliant", "none", &fleet0, 2000, 1, 0, &encode_sha256_hex(&pcr0))
                .unwrap();
            l.record_posture(0, ep, 1, "compliant", "none", &fleet1, 2000, 1, 0, &encode_sha256_hex(&pcr0))
                .unwrap();
        }
        assert!(verify_audit_file_with_options(&bad_clk_path, &opts).is_err());

        let bad_rc_path = dir.join("bad-posture-rc.jsonl");
        {
            let mut l = AuditLedger::open(&bad_rc_path).unwrap();
            let ep = l.next_boot_epoch(0).unwrap();
            l.record_boot(0, ep, &encode_sha256_hex(&model_id), &encode_sha256_hex(&pcr0))
                .unwrap();
            l.record_posture(0, ep, 0, "compliant", "none", &fleet0, 2000, 1, 0, &encode_sha256_hex(&pcr0))
                .unwrap();
            l.record_posture(0, ep, 1, "compliant", "none", &fleet1, 3000, 2, 0, &encode_sha256_hex(&pcr0))
                .unwrap();
        }
        assert!(verify_audit_file_with_options(&bad_rc_path, &opts).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_safety_bypass_audit_chain_and_tamper_detection() {
        let dir = std::env::temp_dir().join(format!("nullplane-bypass-audit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let audit_path = dir.join("bypass.jsonl");

        let model = sha256(b"smollm2-ot-bypass-test");
        let pcr0 = tpm2_pcr_extend(&[0u8; 32], &model);
        let pcr0_hex = encode_sha256_hex(&pcr0);

        {
            let mut l = AuditLedger::open(&audit_path).unwrap();
            let ep = l.next_boot_epoch(0).unwrap();
            l.record_boot(0, ep, &encode_sha256_hex(&model), &pcr0_hex)
                .unwrap();
            let (tid, tep, tpcr) = l.tip_pcr16_for(0, ep).unwrap();
            assert_eq!((tid, tep), (0, ep));
            assert_eq!(tpcr, pcr0_hex);
            l.record_safety_bypass(
                0,
                ep,
                "industrial_ot",
                "MODBUS_READ",
                "/modbus/unit/1/fc/03",
                "enclave timeout during OT scan cycle",
                &pcr0_hex,
            )
            .unwrap();
            // R44 H-2: Hostile quotes, backslashes, non-ASCII UTF-8 & overlong strings MUST be strictly
            // sanitized so they NEVER poison verify_audit_file or AuditLedger::open!
            l.record_safety_bypass(
                0,
                ep,
                "industrial_ot",
                "MQTT\"\\PUB",
                "/plant/\"café\"\\sensor/über/long/path/012345678901234567890123456789012345678901234567890123456789",
                "err=\"quoted\\bad\" café",
                &pcr0_hex,
            )
            .unwrap();
            // Wrong PCR16 must fail closed
            let bad_pcr = encode_sha256_hex(&sha256(b"wrong"));
            assert!(l
                .record_safety_bypass(
                    0,
                    ep,
                    "industrial_ot",
                    "MODBUS_READ",
                    "/modbus/unit/1/fc/03",
                    "bad pcr",
                    &bad_pcr,
                )
                .is_err());
        }

        // Re-opening ledger must succeed cleanly after hostile safety_bypass inputs!
        let _reopen = AuditLedger::open(&audit_path).unwrap();
        let rep = verify_audit_file(&audit_path).unwrap();
        assert_eq!(rep.total_safety_bypasses, 2);
        assert_eq!(rep.final_pcr16, vec![(0, 1, pcr0_hex)]);

        // Tampering reason field MUST fail closed!
        let orig = std::fs::read_to_string(&audit_path).unwrap();
        let tampered = orig.replace("enclave timeout during OT scan cycle", "forged reason");
        let t_path = dir.join("tampered-bypass.jsonl");
        std::fs::write(&t_path, tampered).unwrap();
        assert!(verify_audit_file(&t_path).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_audit_log_size_rotation_and_chain_continuity_across_segments() {
        let dir = std::env::temp_dir().join(format!(
            "nullplane-audit-rotation-{}-{}",
            std::process::id(),
            now_unix_ms()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let audit_path = dir.join("audit.jsonl");

        let model = sha256(b"rotation-test-model-v621");
        let pol = sha256(b"allow_ip = 10.20.0.0/24\n");
        let lora = sha256(b"rotation-test-lora-v621");
        let model_hex = encode_sha256_hex(&model);
        let pol_hex = encode_sha256_hex(&pol);
        let lora_hex = encode_sha256_hex(&lora);

        let pcr0 = tpm2_pcr_extend(
            &tpm2_pcr_extend(&tpm2_pcr_extend(&[0u8; 32], &model), &pol),
            &lora_event_hash(true, &lora),
        );
        let mut cur_pcr_e0 = pcr0;
        let mut cur_pcr_e1 = pcr0;

        let sealed_segments: Vec<PathBuf>;
        {
            // Default must be 64 MiB; override to 768 bytes to exercise multi-segment rotation deterministically!
            let mut ledger = AuditLedger::open(&audit_path).unwrap();
            assert_eq!(ledger.max_file_bytes(), DEFAULT_MAX_AUDIT_FILE_BYTES);
            ledger = ledger.with_max_file_bytes(768);
            assert_eq!(ledger.max_file_bytes(), 768);

            let ep0 = ledger.next_boot_epoch(0).unwrap();
            let ep1 = ledger.next_boot_epoch(1).unwrap();
            ledger
                .record_boot_with_policy_and_lora(
                    0,
                    ep0,
                    &model_hex,
                    &encode_sha256_hex(&cur_pcr_e0),
                    Some(&pol_hex),
                    Some(&lora_hex),
                )
                .unwrap();
            ledger
                .record_boot_with_policy_and_lora(
                    1,
                    ep1,
                    &model_hex,
                    &encode_sha256_hex(&cur_pcr_e1),
                    Some(&pol_hex),
                    Some(&lora_hex),
                )
                .unwrap();

            for idx in 0..6u32 {
                let r0 = sha256(format!("verdict-e0-{idx}").as_bytes());
                cur_pcr_e0 = tpm2_pcr_extend(&cur_pcr_e0, &r0);
                ledger
                    .record_verdict(
                        0,
                        ep0,
                        "industrial_ot",
                        "IEC104",
                        &format!("/substation/ioa/{idx}"),
                        if idx % 2 == 0 { "BLOCK" } else { "ALLOW" },
                        if idx % 2 == 0 { "scada_trip" } else { "benign" },
                        if idx % 2 == 0 { 9 } else { 0 },
                        &encode_sha256_hex(&r0),
                        &encode_sha256_hex(&cur_pcr_e0),
                    )
                    .unwrap();

                if idx == 2 {
                    ledger
                        .record_safety_bypass(
                            0,
                            ep0,
                            "industrial_ot",
                            "MODBUS_FC03",
                            "/modbus/unit/1",
                            "enclave_timeout",
                            &encode_sha256_hex(&cur_pcr_e0),
                        )
                        .unwrap();
                }

                let r1 = sha256(format!("verdict-e1-{idx}").as_bytes());
                cur_pcr_e1 = tpm2_pcr_extend(&cur_pcr_e1, &r1);
                ledger
                    .record_verdict(
                        1,
                        ep1,
                        "clinical_hl7",
                        "MLLP",
                        &format!("/hl7/orm/{idx}"),
                        "ALLOW",
                        "benign",
                        0,
                        &encode_sha256_hex(&r1),
                        &encode_sha256_hex(&cur_pcr_e1),
                    )
                    .unwrap();
            }

            sealed_segments = ledger.rotated_segments().to_vec();
            assert!(
                sealed_segments.len() >= 3,
                "expected >= 3 rotated .sealed segments, got {}",
                sealed_segments.len()
            );
            for seg in &sealed_segments {
                let name = seg.file_name().unwrap().to_str().unwrap();
                assert!(
                    name.starts_with("audit.jsonl.") && name.ends_with(".sealed"),
                    "unexpected sealed segment name: {name}"
                );
                #[cfg(unix)]
                {
                    let mode = platform::metadata_mode(&std::fs::symlink_metadata(seg).unwrap()).unwrap() & 0o777;
                    assert_eq!(mode, 0o400, "sealed segment must be read-only 0400");
                }
            }
            #[cfg(unix)]
            {
                let active_mode = platform::metadata_mode(&std::fs::symlink_metadata(&audit_path).unwrap()).unwrap() & 0o777;
                assert_eq!(active_mode, 0o600, "active audit log must remain mode 0600");
            }
        }

        // 1. Every individual segment (sealed AND active) verifies standalone with external artifact pins!
        let pin_opts = AuditVerifyOptions {
            expected_model_sha256: Some(model_hex.clone()),
            expected_policy_sha256: Some(pol_hex.clone()),
            expected_lora_sha256: Some(lora_hex.clone()),
            ..AuditVerifyOptions::default()
        };
        for seg in &sealed_segments {
            verify_audit_file_with_options(seg, &pin_opts)
                .unwrap_or_else(|e| panic!("standalone verification failed for {}: {e}", seg.display()));
        }
        verify_audit_file_with_options(&audit_path, &pin_opts)
            .expect("standalone verification of rotated active segment must pass");

        // 2. Active segment MUST begin with a genesis `kind:"rollover"` binding prev_segment_sha256 + prev_chain_hash!
        let active_txt = std::fs::read_to_string(&audit_path).unwrap();
        let first_line = active_txt.lines().next().unwrap();
        assert!(first_line.contains(r#""kind":"rollover""#));
        assert!(first_line.contains(r#""prev_segment_sha256":""#));
        assert!(first_line.contains(r#""prev_chain_hash":""#));

        // 3. Full cross-segment chain verification validates cryptographic continuity & exact final TPM2 PCR 16!
        let mut all_paths: Vec<&Path> = sealed_segments.iter().map(PathBuf::as_path).collect();
        all_paths.push(&audit_path);
        let chain_opts = AuditVerifyOptions {
            expected_model_sha256: Some(model_hex.clone()),
            expected_policy_sha256: Some(pol_hex.clone()),
            expected_lora_sha256: Some(lora_hex.clone()),
            expected_pcr16: vec![
                (0, 1, encode_sha256_hex(&cur_pcr_e0)),
                (1, 1, encode_sha256_hex(&cur_pcr_e1)),
            ],
            ..AuditVerifyOptions::default()
        };
        let rep = verify_audit_chain(&all_paths, &chain_opts)
            .expect("full cross-segment rotated audit chain must verify");
        assert_eq!(rep.total_boots, 2);
        assert_eq!(rep.total_verdicts, 12);
        assert_eq!(rep.total_safety_bypasses, 1);

        // 4. Adversarial tamper checks across rotated segments MUST ALL FAIL CLOSED!
        // 4a. Dropping a middle segment breaks segment_seq & prev_segment_sha256 continuity!
        let skipped = vec![all_paths[0], *all_paths.last().unwrap()];
        assert!(
            verify_audit_chain(&skipped, &pin_opts).is_err(),
            "dropping middle rotated segment MUST fail closed"
        );

        // 4b. Flipping 1 byte in segment 0 breaks prev_segment_sha256 binding in segment 1!
        let tampered_seg0 = dir.join("tampered-seg0.sealed");
        let seg0_raw = std::fs::read_to_string(&sealed_segments[0]).unwrap();
        std::fs::write(&tampered_seg0, format!("{seg0_raw} ")).unwrap();
        let mut bad_chain = all_paths.clone();
        bad_chain[0] = &tampered_seg0;
        assert!(
            verify_audit_chain(&bad_chain, &pin_opts).is_err(),
            "tampered prior segment MUST fail closed"
        );

        // 4c. Injecting a rollover record in the middle of a segment MUST fail closed!
        let mid_rollover = dir.join("mid-rollover.jsonl");
        std::fs::write(&mid_rollover, format!("{seg0_raw}{first_line}\n")).unwrap();
        assert!(
            verify_audit_file(&mid_rollover).is_err(),
            "rollover in middle of segment MUST fail closed"
        );

        // 5. Reopening rotated active log recovers epoch & segment_seq cleanly and continues rotating!
        let pre_reopen_sealed_count = sealed_segments.len();
        {
            let mut reopened = AuditLedger::open(&audit_path)
                .expect("reopening rotated active audit log must succeed")
                .with_max_file_bytes(100);
            let next_ep = reopened.next_boot_epoch(0).unwrap();
            assert_eq!(next_ep, 2);
            reopened
                .record_boot_with_policy_and_lora(
                    0,
                    next_ep,
                    &model_hex,
                    &encode_sha256_hex(&pcr0),
                    Some(&pol_hex),
                    Some(&lora_hex),
                )
                .unwrap();
            assert_eq!(reopened.rotated_segments().len(), 1);
            let new_sealed = reopened.rotated_segments()[0].clone();
            let mut extended_chain: Vec<&Path> =
                sealed_segments.iter().map(PathBuf::as_path).collect();
            extended_chain.push(&new_sealed);
            extended_chain.push(&audit_path);
            let rep2 = verify_audit_chain(&extended_chain, &pin_opts)
                .expect("cross-restart rotated segment chain must verify cleanly");
            assert_eq!(rep2.total_boots, 3);
            assert_eq!(rep2.total_verdicts, 12);
            assert_eq!(pre_reopen_sealed_count + 1, extended_chain.len() - 1);
        }

        // 6. Optional max_sealed_segments prunes oldest sealed segments without touching active file!
        {
            let mut capped = AuditLedger::open(&audit_path)
                .unwrap()
                .with_max_file_bytes(100)
                .with_max_sealed_segments(Some(1));
            let ep3 = capped.next_boot_epoch(0).unwrap();
            capped
                .record_boot_with_policy_and_lora(
                    0,
                    ep3,
                    &model_hex,
                    &encode_sha256_hex(&pcr0),
                    Some(&pol_hex),
                    Some(&lora_hex),
                )
                .unwrap();
        }
        let remaining_sealed = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| {
                e.file_name()
                    .to_str()
                    .is_some_and(|n| n.starts_with("audit.jsonl.") && n.ends_with(".sealed"))
            })
            .count();
        assert_eq!(remaining_sealed, 1, "max_sealed_segments(Some(1)) must retain exactly 1 sealed segment");
        assert!(audit_path.exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_r2_audit_rotation_post_rename_error_preserves_sealed_segment_and_fchmod_0400() {
        let dir = std::env::temp_dir().join(format!(
            "nullplane-r2-rot-postrename-{}-{}",
            std::process::id(),
            now_unix_ms()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let audit_path = dir.join("audit.jsonl");

        let model = sha256(b"r2-post-rename-model");
        let model_hex = encode_sha256_hex(&model);
        let mut cur_pcr = tpm2_pcr_extend(&[0u8; 32], &model);

        let mut ledger = AuditLedger::open(&audit_path)
            .unwrap()
            .with_max_file_bytes(1100);
        let ep = ledger.next_boot_epoch(0).unwrap();
        ledger
            .record_boot(0, ep, &model_hex, &encode_sha256_hex(&cur_pcr))
            .unwrap();

        let r1 = sha256(b"v1");
        cur_pcr = tpm2_pcr_extend(&cur_pcr, &r1);
        ledger
            .record_verdict(
                0,
                ep,
                "http_waf",
                "GET",
                "/first",
                "ALLOW",
                "benign",
                0,
                &encode_sha256_hex(&r1),
                &encode_sha256_hex(&cur_pcr),
            )
            .unwrap();
        assert_eq!(
            ledger.rotated_segments().len(),
            0,
            "boot + first ALLOW verdict must stay in segment 0 before forced rotation"
        );

        // Inject a post-rename directory fsync error on the next rotation!
        ledger.set_fail_post_rename_sync_once();
        let r2 = sha256(b"v2");
        let pcr_after_r2 = tpm2_pcr_extend(&cur_pcr, &r2);
        let err = ledger
            .record_verdict(
                0,
                ep,
                "http_waf",
                "POST",
                "/trigger-rotation",
                "BLOCK",
                "sqli",
                9,
                &encode_sha256_hex(&r2),
                &encode_sha256_hex(&pcr_after_r2),
            )
            .expect_err("simulated post-rename dir fsync failure must return Err");
        assert!(err.contains("post-rename"), "unexpected err: {err}");

        // CRITICAL INVARIANT: sealed_path MUST NOT have been deleted, MUST be mode 0400,
        // and active path MUST already be rotated to the new 0600 segment!
        assert_eq!(ledger.rotated_segments().len(), 1);
        let sealed_path = ledger.rotated_segments()[0].clone();
        assert!(sealed_path.exists(), "post-rename failure MUST NEVER delete sealed archive!");
        #[cfg(unix)]
        {
            assert_eq!(
                platform::metadata_mode(&std::fs::symlink_metadata(&sealed_path).unwrap()).unwrap() & 0o777,
                0o400,
                "sealed segment must have been fchmod'd to 0400 BEFORE rename"
            );
            assert_eq!(
                platform::metadata_mode(&std::fs::symlink_metadata(&audit_path).unwrap()).unwrap() & 0o777,
                0o600
            );
        }

        // Subsequent write MUST append to the new active segment (NOT the old sealed inode)!
        cur_pcr = pcr_after_r2;
        ledger
            .record_verdict(
                0,
                ep,
                "http_waf",
                "POST",
                "/after-recovery",
                "BLOCK",
                "sqli",
                9,
                &encode_sha256_hex(&r2),
                &encode_sha256_hex(&cur_pcr),
            )
            .unwrap();
        drop(ledger);

        let opts = AuditVerifyOptions {
            expected_model_sha256: Some(model_hex),
            expected_pcr16: vec![(0, ep, encode_sha256_hex(&cur_pcr))],
            ..AuditVerifyOptions::default()
        };
        let rep = verify_audit_chain(&[sealed_path.as_path(), audit_path.as_path()], &opts)
            .expect("chain across post-rename sync failure must remain 100% intact and verifiable");
        assert_eq!(rep.total_boots, 1);
        assert_eq!(rep.total_verdicts, 2);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_r2_verdict_and_cert_atomic_same_segment_and_pruned_vec_bounded() {
        let dir = std::env::temp_dir().join(format!(
            "nullplane-r2-cert-atomic-{}-{}",
            std::process::id(),
            now_unix_ms()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let audit_path = dir.join("audit.jsonl");

        let model = sha256(b"r2-cert-atomic-model");
        let model_hex = encode_sha256_hex(&model);
        let mut cur_pcr = tpm2_pcr_extend(&[0u8; 32], &model);

        let mut ledger = AuditLedger::open(&audit_path)
            .unwrap()
            .with_max_file_bytes(900)
            .with_max_sealed_segments(Some(2));
        let ep = ledger.next_boot_epoch(0).unwrap();
        ledger
            .record_boot(0, ep, &model_hex, &encode_sha256_hex(&cur_pcr))
            .unwrap();

        for idx in 1u64..=4 {
            let rec = sha256(format!("blk-rec-{idx}").as_bytes());
            cur_pcr = tpm2_pcr_extend(&cur_pcr, &rec);
            let cert_sha = encode_sha256_hex(&sha256(format!("cert-payload-{idx}").as_bytes()));
            let cert_file = format!("cert-{idx:08}-{}.json", &cert_sha[..16]);
            ledger
                .record_verdict_and_cert(
                    0,
                    ep,
                    "http_waf",
                    "POST",
                    &format!("/api/item/{idx}"),
                    "BLOCK",
                    "prompt_injection",
                    9,
                    &encode_sha256_hex(&rec),
                    &encode_sha256_hex(&cur_pcr),
                    idx,
                    "single",
                    &cert_file,
                    &cert_sha,
                )
                .unwrap();
        }

        // Verify `rotated_segments` Vec stayed bounded by `max_sealed_segments(Some(2))`!
        assert!(
            ledger.rotated_segments().len() <= 2,
            "rotated_segments Vec must prune evicted paths (got {})",
            ledger.rotated_segments().len()
        );
        let kept_segments = ledger.rotated_segments().to_vec();
        drop(ledger);

        // Every segment containing a BLOCK verdict MUST also contain its paired cert entry!
        let mut all_files = kept_segments;
        all_files.push(audit_path.clone());
        for seg in &all_files {
            let txt = std::fs::read_to_string(seg).unwrap();
            let block_verdicts = txt.lines().filter(|l| l.contains(r#""kind":"verdict""#) && l.contains(r#""action":"BLOCK""#)).count();
            let cert_entries = txt.lines().filter(|l| l.contains(r#""kind":"cert""#)).count();
            assert_eq!(
                block_verdicts, cert_entries,
                "verdict and cert split across segment boundary in {}: verdicts={} certs={}",
                seg.display(),
                block_verdicts,
                cert_entries
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_r2_gdpr_path_scrub_and_deterministic_block_chaining() {
        let dir = std::env::temp_dir().join(format!(
            "nullplane-r2-gdpr-detblk-{}-{}",
            std::process::id(),
            now_unix_ms()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let audit_path = dir.join("audit.jsonl");

        let model = sha256(b"r2-gdpr-model");
        let model_hex = encode_sha256_hex(&model);
        let pcr0 = tpm2_pcr_extend(&[0u8; 32], &model);
        let pcr0_hex = encode_sha256_hex(&pcr0);

        let r1 = sha256(b"verdict-after-detblk");
        let pcr1 = tpm2_pcr_extend(&pcr0, &r1);
        let pcr1_hex = encode_sha256_hex(&pcr1);

        {
            let mut ledger = AuditLedger::open(&audit_path).unwrap();
            let ep = ledger.next_boot_epoch(0).unwrap();
            ledger.record_boot(0, ep, &model_hex, &pcr0_hex).unwrap();

            // 1. Deterministic Layer-1/2 block with GDPR query & matrix PHI MUST strip secrets and preserve PCR16!
            let det_hash = ledger
                .record_deterministic_block(
                    0,
                    ep,
                    "clinical_health",
                    "GET",
                    "/fhir/Patient?patient_ssn=1234&dob=1980",
                    "BLOCK",
                    "sqli",
                    9,
                    &pcr0_hex,
                )
                .unwrap();
            assert_eq!(det_hash.len(), 64);

            // 2. Subsequent enclave verdict MUST still chain cleanly onto unmodified Hardware TPM2 PCR16!
            ledger
                .record_verdict(
                    0,
                    ep,
                    "http_waf",
                    "POST",
                    "/api/v1/session;jsessionid=SECRET#frag",
                    "BLOCK",
                    "xss",
                    8,
                    &encode_sha256_hex(&r1),
                    &pcr1_hex,
                )
                .unwrap();

            // 3. Path starting with `?` must fall back to `/` without leaking query!
            ledger
                .record_safety_bypass(
                    0,
                    ep,
                    "clinical_health",
                    "GET",
                    "?patient_ssn=9999&dob=1970",
                    "enclave_timeout",
                    &pcr1_hex,
                )
                .unwrap();
        }

        let raw = std::fs::read_to_string(&audit_path).unwrap();
        for forbidden in ["patient_ssn", "1234", "dob", "1980", "jsessionid", "SECRET", "frag", "9999", "1970"] {
            assert!(
                !raw.lines().filter_map(|l| l.split_once(r#""path":""#).and_then(|(_, r)| r.split_once('"')).map(|(p, _)| p)).any(|p| p.contains(forbidden)),
                "GDPR PHI/secret '{forbidden}' leaked into audit.jsonl:\n{raw}"
            );
        }
        assert!(raw.contains(r#""kind":"deterministic_block""#));
        assert!(raw.contains(r#""path":"/fhir/Patient""#));
        assert!(raw.contains(r#""path":"/api/v1/session""#));

        let opts = AuditVerifyOptions {
            expected_model_sha256: Some(model_hex),
            expected_pcr16: vec![(0, 1, pcr1_hex)],
            ..AuditVerifyOptions::default()
        };
        let rep = verify_audit_file_with_options(&audit_path, &opts)
            .expect("audit ledger with deterministic_block + enclave verdict must verify cleanly");
        assert_eq!(rep.total_verdicts, 2);
        assert_eq!(rep.verdicts_by_action.get("BLOCK").copied(), Some(2));
        assert_eq!(rep.total_safety_bypasses, 1);

        // Tampering 1 field in deterministic_block MUST fail closed!
        let tampered = dir.join("tampered-det.jsonl");
        std::fs::write(&tampered, raw.replacen(r#""threat":"sqli""#, r#""threat":"benign""#, 1)).unwrap();
        assert!(verify_audit_file(&tampered).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_r3_rollover_pruning_cert_dir_reopen_report_and_64k_line_cap() {
        let dir = std::env::temp_dir().join(format!(
            "nullplane-r3-rollover-certdir-{}-{}",
            std::process::id(),
            now_unix_ms()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let audit_path = dir.join("audit.jsonl");
        let cert_dir = dir.join("certs");

        assert_eq!(prepare_cert_dir(&cert_dir).unwrap(), 1);

        let model = sha256(b"r3-rollover-certdir-model");
        let model_hex = encode_sha256_hex(&model);
        let mut cur_pcr = tpm2_pcr_extend(&[0u8; 32], &model);

        let mut ledger = AuditLedger::open(&audit_path)
            .unwrap()
            .with_max_file_bytes(900)
            .with_max_sealed_segments(Some(1))
            .with_cert_dir(Some(cert_dir.clone()));
        let ep = ledger.next_boot_epoch(0).unwrap();
        ledger
            .record_boot(0, ep, &model_hex, &encode_sha256_hex(&cur_pcr))
            .unwrap();

        for idx in 1u64..=5 {
            let rec = sha256(format!("r3-blk-rec-{idx}").as_bytes());
            cur_pcr = tpm2_pcr_extend(&cur_pcr, &rec);
            let dummy_cert = format!(r#"{{"cert_version":"NULLPLANE-CERT-v2","seq":{idx}}}"#);
            let (cert_file, cert_sha) =
                write_verdict_cert_file_atomic(&cert_dir, idx, &dummy_cert).unwrap();
            ledger
                .record_verdict_and_cert(
                    0,
                    ep,
                    "industrial_ot",
                    "MODBUS",
                    &format!("/plc/unit/1/fc06/{idx}"),
                    "BLOCK",
                    "modbus_write_blocked",
                    9,
                    &encode_sha256_hex(&rec),
                    &encode_sha256_hex(&cur_pcr),
                    idx,
                    "single",
                    &cert_file,
                    &cert_sha,
                )
                .unwrap();
        }

        // Pruning to max_sealed_segments(Some(1)) MUST keep <= 1 sealed segment AND reconcile cert_dir!
        assert_eq!(ledger.rotated_segments().len(), 1);
        let kept_sealed = ledger.rotated_segments()[0].clone();
        drop(ledger);

        // Re-opening AuditLedger MUST scan the full contiguous [.sealed..., active] chain so
        // `existing_cert_files()` matches `--cert-dir` 1:1 and startup NEVER bricks after rollover!
        let reopened = AuditLedger::open(&audit_path)
            .expect("AuditLedger::open must scan full sealed+active chain after rollover/pruning");
        let (next_id, disk_certs) = prepare_cert_dir_with_files(&cert_dir).unwrap();
        assert_eq!(
            &disk_certs,
            reopened.existing_cert_files(),
            "cert-dir files must match reopened multi-segment ledger cert set 1:1"
        );
        assert!(
            disk_certs.len() < 5 && !disk_certs.is_empty(),
            "pruned segments' obsolete certs must be removed while retained certs survive (got {})",
            disk_certs.len()
        );
        assert_eq!(reopened.max_cert_id(), 5);
        assert_eq!(next_id, 6);
        drop(reopened);

        // Multi-segment verify-audit + --report MUST include full segment list & technical-evidence disclaimer!
        let chain_refs = [kept_sealed.as_path(), audit_path.as_path()];
        let opts = AuditVerifyOptions {
            expected_model_sha256: Some(model_hex),
            ..AuditVerifyOptions::default()
        };
        let rep = verify_audit_chain(&chain_refs, &opts)
            .expect("retained sealed + active chain must verify cleanly");
        assert_eq!(rep.verified_segments.len(), 2);

        // Oversized JSONL line (> 64 KiB) MUST fail closed instead of OOMing!
        let huge_path = dir.join("huge-line.jsonl");
        let mut huge = String::from(r#"{"kind":"boot","pad":""#);
        huge.push_str(&"A".repeat(MAX_AUDIT_LINE_BYTES + 128));
        huge.push_str("\"}\n");
        std::fs::write(&huge_path, huge).unwrap();
        let err = verify_audit_file(&huge_path).unwrap_err();
        assert!(
            err.contains("safety cap"),
            "oversized >64 KiB audit JSONL line must fail closed: {err}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_v634_audit_sync_modes_tail_verify_and_software_only_compliance_report() {
        let dir = std::env::temp_dir().join(format!("nullplane-audit-v634-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let audit_path = dir.join("sw-only.jsonl");
        let model_bytes = sha256(b"rules-only-profile");
        let model_hex = encode_sha256_hex(&model_bytes);
        let boot_pcr = tpm2_pcr_extend(&[0u8; 32], &model_bytes);
        let boot_pcr_hex = encode_sha256_hex(&boot_pcr);
        let rec1 = encode_sha256_hex(&sha256(b"r1"));
        let rec2 = encode_sha256_hex(&sha256(b"r2"));

        let mut ledger = AuditLedger::open_with_options(&audit_path, AuditReopenVerify::Tail)
            .expect("open software-only ledger with tail verify")
            .with_sync_mode(AuditSyncMode::BatchMs(50));

        ledger
            .record_boot_with_policy_and_mode(
                0,
                1,
                &model_hex,
                &boot_pcr_hex,
                None,
                AttestationMode::SoftwareHashChainOnly,
            )
            .unwrap();
        let pcr1 = tpm2_pcr_extend(&boot_pcr, &decode_sha256_hex(&rec1).unwrap());
        let pcr1_hex = encode_sha256_hex(&pcr1);
        ledger
            .record_verdict(
                0,
                1,
                "ai_agent",
                "MCP",
                "/mcp/tools/call",
                "ALLOW",
                "benign",
                0,
                &rec1,
                &pcr1_hex,
            )
            .unwrap();
        drop(ledger);

        // Reopen with Tail verification must succeed, start boot epoch 2, and preserve chain continuity
        let mut reopened = AuditLedger::open_with_options(&audit_path, AuditReopenVerify::Tail)
            .expect("reopen with tail verify")
            .with_sync_mode(AuditSyncMode::Every);
        reopened
            .record_boot_with_policy_and_mode(
                0,
                2,
                &model_hex,
                &boot_pcr_hex,
                None,
                AttestationMode::SoftwareHashChainOnly,
            )
            .unwrap();
        let pcr2 = tpm2_pcr_extend(&boot_pcr, &decode_sha256_hex(&rec2).unwrap());
        let pcr2_hex = encode_sha256_hex(&pcr2);
        reopened
            .record_verdict(
                0,
                2,
                "ai_agent",
                "MCP",
                "/mcp/tools/call",
                "BLOCK",
                "prompt_injection",
                9,
                &rec2,
                &pcr2_hex,
            )
            .unwrap();
        drop(reopened);

        let rep = verify_audit_file(&audit_path).expect("full verification must pass");
        assert_eq!(rep.total_verdicts, 2);
        assert_eq!(rep.attested_verdicts, 0);
        assert_eq!(rep.software_chained_verdicts, 2);
        let raw_jsonl = std::fs::read_to_string(&audit_path).unwrap();
        assert!(raw_jsonl.contains("\"attestation_mode\":\"software_hash_chain_only\""));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_v640_audit_camel_violation_and_early_exit_layer_tamper_detection() {
        let dir = std::env::temp_dir().join(format!(
            "nullplane-audit-v640-{}-{}",
            std::process::id(),
            now_unix_ms()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let audit_path = dir.join("v640.jsonl");
        let model_hex = "11".repeat(32);
        let model_bytes = decode_sha256_hex(&model_hex).unwrap();
        let boot_pcr = tpm2_pcr_extend(&[0u8; 32], &model_bytes);
        let boot_pcr_hex = encode_sha256_hex(&boot_pcr);
        let rec1_hex = "22".repeat(32);
        let pcr1 = tpm2_pcr_extend(&boot_pcr, &decode_sha256_hex(&rec1_hex).unwrap());
        let pcr1_hex = encode_sha256_hex(&pcr1);
        let prov_hex = "ab".repeat(32);

        let mut ledger = AuditLedger::open(&audit_path).unwrap();
        ledger.record_boot(0, 1, &model_hex, &boot_pcr_hex).unwrap();
        // 1. Verdict with optional `early_exit_layer=14`
        ledger
            .record_verdict_with_early_exit(
                0,
                1,
                "http_waf",
                "GET",
                "/api/v1/health",
                "ALLOW",
                "benign",
                0,
                &rec1_hex,
                &pcr1_hex,
                Some(14),
            )
            .unwrap();
        // 2. Structured `camel_violation` anchored at PCR16 tip (0 PCR mutation)
        ledger
            .record_camel_violation(
                0,
                1,
                "BLOCK",
                "camel_flow_violation",
                "SECRET_STORE",
                "NetworkEgress",
                "read_file",
                "http_post",
                true,
                Some(&prov_hex),
                &pcr1_hex,
            )
            .unwrap();
        drop(ledger);

        let rep = verify_audit_file(&audit_path).expect("v6.4.0 audit ledger must verify");
        assert_eq!(rep.total_verdicts, 2);
        let raw = std::fs::read_to_string(&audit_path).unwrap();
        assert!(raw.contains(r#""early_exit_layer":14"#));
        assert!(raw.contains(r#""kind":"camel_violation""#));
        assert!(raw.contains(r#""value_match":true"#));
        assert!(raw.contains(&prov_hex));

        // Tampering with `early_exit_layer` MUST break metadata chain fail-closed!
        let tampered_ee = dir.join("tampered_ee.jsonl");
        std::fs::write(&tampered_ee, raw.replace(r#""early_exit_layer":14"#, r#""early_exit_layer":12"#)).unwrap();
        assert!(verify_audit_file(&tampered_ee).is_err());

        // Tampering with `value_match` or `sink_tool` on `camel_violation` MUST break metadata chain fail-closed!
        let tampered_camel = dir.join("tampered_camel.jsonl");
        std::fs::write(&tampered_camel, raw.replace(r#""value_match":true"#, r#""value_match":false"#)).unwrap();
        assert!(verify_audit_file(&tampered_camel).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
