//! Zero-Crate `#![forbid(unsafe_code)]` EU CRA (2024/2847) & BSI TR-03183-2
//! SBOM + CBOM + AIBOM Generator (`nullplane sbom`).
//!
//! Emits machine-verifiable **CycloneDX 1.6 JSON** (default) or **SPDX 2.3 JSON** (`--format spdx`)
//! compliance artifacts containing:
//! 1. **SBOM (Software Bill of Materials):** Verified `externalDependencies: 0`,
//!    `#![forbid(unsafe_code)]` control-plane attestation, `Cargo.lock` SHA-256, running binary
//!    SHA-256/SHA-512, crate version, target architecture/OS, and completeness composition.
//! 2. **CBOM (Cryptography Bill of Materials — CycloneDX 1.6 `cryptoProperties`):** Honest
//!    zero-custom-encryption inventory documenting keyless NIST FIPS 180-4 `SHA-256`
//!    (`2.16.840.1.101.3.4.2.1`) and `SHA-512` (`2.16.840.1.101.3.4.2.3`) digests plus the
//!    `--tls-offload` external FIPS 140-3 CMVP terminator boundary (`PROXY Protocol v2` over
//!    `0600` UDS). Release signing is delegated to Sigstore `cosign` / `gh attestation`.
//! 3. **AIBOM / ML-BOM (EU AI Act Art. 11/12):** Optional cryptographic binding of `--model
//!    <m.rnlm>` (`RNLM0001`), `--lora <a.rnla>` (`RNLA0001`), and `--vault <v.rnkv>` (`RNKV0001`)
//!    with constant-memory streaming SHA-256/SHA-512 and Merkle payload integrity checks.
//!
//! Security Invariants:
//! - `#![forbid(unsafe_code)]`, zero third-party crate dependencies, zero hand-rolled encryption.
//! - Anti-symlink / anti-FIFO file opens (`symlink_metadata` + `O_NOFOLLOW | O_NONBLOCK` +
//!   post-open `fstat` regular-file verification) for all inputs and output files.

#![forbid(unsafe_code)]

use crate::audit::{encode_sha256_hex, reject_non_regular_if_exists, sha256};
use crate::hash::StackSha512;
use crate::platform;
use std::fs::{File, Metadata};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_CARGO_LOCK_BYTES: u64 = 1024 * 1024;
const STREAM_CHUNK_BYTES: usize = 64 * 1024;

// Nullplane binary artifact header constants.
const RNLM_MAGIC: [u8; 8] = *b"RNLM0001";
const RNLM_HEADER_SIZE: usize = 512;
const RNLM_CONF_TRAILER_MAGIC: [u8; 8] = *b"RNLMENC1";
const RNLM_CONF_TRAILER_SIZE: u64 = 128;
const RNLM_MAX_MERKLE_CHUNKS: u64 = 8192;
const RNLM_MAX_MERKLE_CHUNK_BYTES: u32 = 16 * 1024 * 1024;
const RNLM_MIN_CONF_MERKLE_CHUNK_BYTES: u32 = 4096;
const RNLM_FLAG_MERKLE_SHA256: u32 = 1 << 1;
const RNLM_FLAG_ED25519_SIGNED: u32 = 1 << 2;
const RNLM_FLAG_CONFIDENTIAL_TPM2: u32 = 1 << 8;
const RNLM_FLAG_GATED_DELTANET: u32 = 1 << 10;
const RNLM_FLAG_TENSOR_SHARD: u32 = 1 << 14;
const RNLM_FLAG_EXT_HEADER_TAIL: u32 = 1 << 15;
const RNLM_FLAG_SIGNED_TAIL_EXT16: u32 = 1 << 16;
const RNLM_SIGNED_TAIL_FLAGS: u32 = RNLM_FLAG_GATED_DELTANET
    | RNLM_FLAG_TENSOR_SHARD
    | RNLM_FLAG_EXT_HEADER_TAIL
    | RNLM_FLAG_SIGNED_TAIL_EXT16;
const RNLM_KNOWN_FLAGS_MASK: u32 = 0x0003_FFFF;

const RNLA_MAGIC: [u8; 8] = *b"RNLA0001";
const RNLA_HEADER_SIZE: usize = 256;
const RNLA_CONF_MAGIC: [u8; 8] = *b"RNLAENC1";
const RNLA_CONF_TRAILER_SIZE: u64 = 128;
const RNLA_MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;
const RNLA_ID_DOMAIN: &[u8; 21] = b"NULLPLANE-RNLA-ID-v1\0";
const RNLA_FLAG_SIGNED: u32 = 1 << 0;
const RNLA_FLAG_CONFIDENTIAL_TPM2: u32 = 1 << 1;
const RNLA_KNOWN_FLAGS_MASK: u32 = RNLA_FLAG_SIGNED | RNLA_FLAG_CONFIDENTIAL_TPM2;

const RNKV_MAGIC: [u8; 8] = *b"RNKV0001";
const RNKV_HEADER_SIZE: usize = 256;
const RNKV_CONF_MAGIC: [u8; 8] = *b"RNKVENC1";
const RNKV_CONF_TRAILER_SIZE: u64 = 128;
const RNKV_MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;
const RNKV_ID_DOMAIN: &[u8; 21] = b"NULLPLANE-RNKV-ID-v1\0";
const RNKV_FLAG_SIGNED: u32 = 1 << 0;
const RNKV_FLAG_CONFIDENTIAL_TPM2: u32 = 1 << 1;
const RNKV_KNOWN_FLAGS_MASK: u32 = RNKV_FLAG_SIGNED | RNKV_FLAG_CONFIDENTIAL_TPM2;

/// Output BOM serialization format.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SbomFormat {
    CycloneDx16,
    Spdx23,
}

/// Active or documented external TLS transport compliance profile recorded in CBOM metadata.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransportProfile {
    FipsOffloadProxyV2,
    LoopbackUds,
}

impl TransportProfile {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FipsOffloadProxyV2 => "fips_offload_proxy_v2",
            Self::LoopbackUds => "loopback_uds",
        }
    }
}

/// Configuration options for generating a Nullplane SBOM/CBOM/AIBOM artifact.
#[derive(Clone, Debug)]
pub struct SbomOptions {
    pub format: SbomFormat,
    pub model_path: Option<PathBuf>,
    pub lora_path: Option<PathBuf>,
    pub vault_path: Option<PathBuf>,
    pub cargo_lock_path: Option<PathBuf>,
    pub binary_path: Option<PathBuf>,
    pub out_path: Option<PathBuf>,
    pub transport_profile: TransportProfile,
}

impl Default for SbomOptions {
    fn default() -> Self {
        Self {
            format: SbomFormat::CycloneDx16,
            model_path: None,
            lora_path: None,
            vault_path: None,
            cargo_lock_path: None,
            binary_path: None,
            out_path: None,
            transport_profile: TransportProfile::FipsOffloadProxyV2,
        }
    }
}

/// CLI entrypoint for `nullplane sbom`.
///
/// Supported flags:
/// - `--format cyclonedx|spdx` (default: `cyclonedx` = CycloneDX 1.6 JSON)
/// - `--model <m.rnlm>` (optional AIBOM model image)
/// - `--lora <a.rnla>` (optional AIBOM LoRA adapter)
/// - `--vault <v.rnkv>` (optional AIBOM Sovereign Knowledge Vault)
/// - `--cargo-lock <Cargo.lock>` (optional explicit `Cargo.lock` path; auto-detected if present)
/// - `--binary <path>` (optional explicit binary path; defaults to current executable)
/// - `--transport-profile fips_offload_proxy_v2|loopback_uds`
/// - `-o <path>` / `--out <path>` (optional output file; defaults to stdout)
pub fn run_sbom(args: &[String]) -> Result<(), String> {
    let opts = parse_sbom_args(args)?;
    let json = generate_sbom_json(&opts)?;

    if let Some(ref out_path) = opts.out_path {
        write_regular_file_nofollow(out_path, json.as_bytes())?;
        eprintln!(
            "wrote {} compliance BOM ({} bytes) to {}",
            match opts.format {
                SbomFormat::CycloneDx16 => "CycloneDX 1.6",
                SbomFormat::Spdx23 => "SPDX 2.3",
            },
            json.len(),
            out_path.display()
        );
    } else {
        println!("{json}");
    }
    Ok(())
}

fn parse_sbom_args(args: &[String]) -> Result<SbomOptions, String> {
    let mut opts = SbomOptions::default();
    let mut seen_format = false;
    let mut seen_profile = false;
    let mut i = 0usize;

    while i < args.len() {
        match args[i].as_str() {
            "--format" => {
                if seen_format {
                    return Err("duplicate --format flag".into());
                }
                seen_format = true;
                i += 1;
                let v = args.get(i).ok_or("missing value after --format (expected cyclonedx|spdx)")?;
                opts.format = match v.to_ascii_lowercase().as_str() {
                    "cyclonedx" | "cdx" | "cyclonedx-1.6" => SbomFormat::CycloneDx16,
                    "spdx" | "spdx-2.3" => SbomFormat::Spdx23,
                    _ => return Err(format!("unsupported --format '{v}' (expected cyclonedx|spdx)")),
                };
            }
            "--model" => {
                if opts.model_path.is_some() {
                    return Err("duplicate --model flag".into());
                }
                i += 1;
                let p = args.get(i).ok_or("missing path after --model")?;
                opts.model_path = Some(PathBuf::from(p));
            }
            "--lora" => {
                if opts.lora_path.is_some() {
                    return Err("duplicate --lora flag".into());
                }
                i += 1;
                let p = args.get(i).ok_or("missing path after --lora")?;
                opts.lora_path = Some(PathBuf::from(p));
            }
            "--vault" => {
                if opts.vault_path.is_some() {
                    return Err("duplicate --vault flag".into());
                }
                i += 1;
                let p = args.get(i).ok_or("missing path after --vault")?;
                opts.vault_path = Some(PathBuf::from(p));
            }
            "--cargo-lock" => {
                if opts.cargo_lock_path.is_some() {
                    return Err("duplicate --cargo-lock flag".into());
                }
                i += 1;
                let p = args.get(i).ok_or("missing path after --cargo-lock")?;
                opts.cargo_lock_path = Some(PathBuf::from(p));
            }
            "--binary" => {
                if opts.binary_path.is_some() {
                    return Err("duplicate --binary flag".into());
                }
                i += 1;
                let p = args.get(i).ok_or("missing path after --binary")?;
                opts.binary_path = Some(PathBuf::from(p));
            }
            "--transport-profile" => {
                if seen_profile {
                    return Err("duplicate --transport-profile flag".into());
                }
                seen_profile = true;
                i += 1;
                let v = args.get(i).ok_or("missing value after --transport-profile")?;
                opts.transport_profile = match v.to_ascii_lowercase().as_str() {
                    "fips" | "offload" | "fips_offload_proxy_v2" => {
                        TransportProfile::FipsOffloadProxyV2
                    }
                    "loopback" | "loopback_uds" | "uds" => TransportProfile::LoopbackUds,
                    "builtin" | "builtin_pq_tls13" | "dual" => {
                        return Err(crate::transport::BUILTIN_TLS_REMOVED_MSG.to_string());
                    }
                    _ => {
                        return Err(format!(
                            "unsupported --transport-profile '{v}' (expected fips_offload_proxy_v2|loopback_uds)"
                        ));
                    }
                };
            }
            "--sign-key" => {
                return Err(
                    "Nullplane intentionally contains zero hand-rolled asymmetric cryptography; sign emitted CycloneDX/SPDX BOMs externally with Sigstore `cosign sign-blob` or `gh attestation`."
                        .into(),
                );
            }
            "-o" | "--out" => {
                if opts.out_path.is_some() {
                    return Err("duplicate -o/--out flag".into());
                }
                i += 1;
                let p = args.get(i).ok_or("missing path after -o/--out")?;
                opts.out_path = Some(PathBuf::from(p));
            }
            other => {
                return Err(format!(
                    "unknown sbom argument '{other}' (expected --format, --model, --lora, --vault, --cargo-lock, --binary, --transport-profile, -o/--out)"
                ));
            }
        }
        i += 1;
    }

    Ok(opts)
}

struct CargoLockAudit {
    sha256_hex: String,
    external_dependencies: usize,
    verified_from_file: bool,
}

#[derive(Debug)]
struct ModelArtifact {
    name: String,
    path_display: String,
    file_bytes: u64,
    file_sha256: String,
    file_sha512: String,
    model_id_sha256: String,
    payload_digest_sha256: String,
    merkle: bool,
    ed25519_signed: bool,
    confidential_tpm2: bool,
    gated_deltanet: bool,
    security_version: u32,
}

#[derive(Debug)]
struct LoraArtifact {
    name: String,
    path_display: String,
    file_bytes: u64,
    file_sha256: String,
    file_sha512: String,
    adapter_id_sha256: String,
    payload_sha256: String,
    max_rank: u16,
    n_adapters: u32,
    ed25519_signed: bool,
    confidential_tpm2: bool,
    security_version: u32,
}

#[derive(Debug)]
struct VaultArtifact {
    name: String,
    path_display: String,
    file_bytes: u64,
    file_sha256: String,
    file_sha512: String,
    vault_id_sha256: String,
    payload_sha256: String,
    num_chunks: u32,
    ed25519_signed: bool,
    confidential_tpm2: bool,
    security_version: u32,
}

struct BomArtifacts {
    timestamp_utc: String,
    serial_urn: String,
    version: &'static str,
    target_arch: &'static str,
    target_os: &'static str,
    binary_sha256: String,
    binary_sha512: String,
    cargo_lock: CargoLockAudit,
    transport_profile: TransportProfile,
    model: Option<ModelArtifact>,
    lora: Option<LoraArtifact>,
    vault: Option<VaultArtifact>,
}

/// Generates a complete EU CRA / BSI TR-03183-2 CycloneDX 1.6 or SPDX 2.3 JSON compliance BOM.
pub fn generate_sbom_json(opts: &SbomOptions) -> Result<String, String> {
    let version = env!("CARGO_PKG_VERSION");
    let target_arch = std::env::consts::ARCH;
    let target_os = std::env::consts::OS;

    let (binary_sha256, binary_sha512) = resolve_and_hash_binary(opts.binary_path.as_deref())?;
    let cargo_lock = resolve_and_audit_cargo_lock(opts.cargo_lock_path.as_deref())?;

    let model = match opts.model_path {
        Some(ref p) => Some(inspect_and_hash_rnlm(p)?),
        None => None,
    };
    let lora = match opts.lora_path {
        Some(ref p) => Some(inspect_and_hash_rnla(p)?),
        None => None,
    };
    let vault = match opts.vault_path {
        Some(ref p) => Some(inspect_and_hash_rnkv(p)?),
        None => None,
    };

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let timestamp_utc = format_utc_rfc3339(now_secs);
    let serial_urn = derive_bom_uuid_urn(
        &timestamp_utc,
        version,
        &binary_sha256,
        &cargo_lock.sha256_hex,
        model.as_ref().map(|m| m.file_sha256.as_str()).unwrap_or(""),
        lora.as_ref().map(|l| l.file_sha256.as_str()).unwrap_or(""),
        vault.as_ref().map(|v| v.file_sha256.as_str()).unwrap_or(""),
    );

    let artifacts = BomArtifacts {
        timestamp_utc,
        serial_urn,
        version,
        target_arch,
        target_os,
        binary_sha256,
        binary_sha512,
        cargo_lock,
        transport_profile: opts.transport_profile,
        model,
        lora,
        vault,
    };

    let bom = match opts.format {
        SbomFormat::CycloneDx16 => render_cyclonedx_16_unsigned(&artifacts),
        SbomFormat::Spdx23 => render_spdx_23_unsigned(&artifacts),
    };
    Ok(bom)
}

fn render_cyclonedx_16_unsigned(a: &BomArtifacts) -> String {
    let root_ref = format!("pkg:cargo/nullplane@{}", a.version);
    let mut s = String::with_capacity(12 * 1024);

    s.push_str("{\n");
    s.push_str("  \"$schema\": \"http://cyclonedx.org/schema/bom-1.6.schema.json\",\n");
    s.push_str("  \"bomFormat\": \"CycloneDX\",\n");
    s.push_str("  \"specVersion\": \"1.6\",\n");
    s.push_str(&format!("  \"serialNumber\": \"{}\",\n", escape_json(&a.serial_urn)));
    s.push_str("  \"version\": 1,\n");

    // --- metadata ---
    s.push_str("  \"metadata\": {\n");
    s.push_str(&format!("    \"timestamp\": \"{}\",\n", escape_json(&a.timestamp_utc)));
    s.push_str("    \"lifecycles\": [\n");
    s.push_str("      { \"phase\": \"build\" },\n");
    s.push_str("      { \"phase\": \"operations\" }\n");
    s.push_str("    ],\n");
    s.push_str("    \"tools\": {\n");
    s.push_str("      \"components\": [\n");
    s.push_str("        {\n");
    s.push_str("          \"type\": \"application\",\n");
    s.push_str("          \"name\": \"nullplane\",\n");
    s.push_str(&format!("          \"version\": \"{}\",\n", escape_json(a.version)));
    s.push_str("          \"publisher\": \"Nullplane Contributors\"\n");
    s.push_str("        }\n");
    s.push_str("      ]\n");
    s.push_str("    },\n");
    s.push_str("    \"supplier\": {\n");
    s.push_str("      \"name\": \"Nullplane Contributors\",\n");
    s.push_str("      \"url\": [\"https://nullplane.dev\"],\n");
    s.push_str("      \"contact\": [\n");
    s.push_str("        { \"email\": \"security@nullplane.dev\" }\n");
    s.push_str("      ]\n");
    s.push_str("    },\n");

    // Root application component
    s.push_str("    \"component\": {\n");
    s.push_str("      \"type\": \"application\",\n");
    s.push_str(&format!("      \"bom-ref\": \"{}\",\n", escape_json(&root_ref)));
    s.push_str("      \"name\": \"nullplane\",\n");
    s.push_str(&format!("      \"version\": \"{}\",\n", escape_json(a.version)));
    s.push_str(&format!("      \"purl\": \"{}\",\n", escape_json(&root_ref)));
    s.push_str("      \"description\": \"Nullplane - Deterministic wire-level runtime firewall for AI agents (Clean-Room Zero-Crate #![forbid(unsafe_code)])\",\n");
    s.push_str("      \"licenses\": [\n");
    s.push_str("        { \"license\": { \"id\": \"Apache-2.0\" } }\n");
    s.push_str("      ],\n");
    s.push_str("      \"externalReferences\": [\n");
    s.push_str("        { \"type\": \"vcs\", \"url\": \"https://github.com/marselnenaj/nullplane\" },\n");
    s.push_str("        { \"type\": \"distribution\", \"url\": \"https://github.com/marselnenaj/nullplane/releases\" }\n");
    s.push_str("      ],\n");
    if is_sha256_hex(&a.binary_sha256) {
        s.push_str("      \"hashes\": [\n");
        if is_sha512_hex(&a.binary_sha512) {
            s.push_str(&format!(
                "        {{ \"alg\": \"SHA-256\", \"content\": \"{}\" }},\n",
                escape_json(&a.binary_sha256)
            ));
            s.push_str(&format!(
                "        {{ \"alg\": \"SHA-512\", \"content\": \"{}\" }}\n",
                escape_json(&a.binary_sha512)
            ));
        } else {
            s.push_str(&format!(
                "        {{ \"alg\": \"SHA-256\", \"content\": \"{}\" }}\n",
                escape_json(&a.binary_sha256)
            ));
        }
        s.push_str("      ],\n");
    }
    s.push_str("      \"properties\": [\n");
    s.push_str(&format!(
        "        {{ \"name\": \"externalDependencies\", \"value\": \"{}\" }},\n",
        a.cargo_lock.external_dependencies
    ));
    s.push_str("        { \"name\": \"nullplane:forbidUnsafeCode\", \"value\": \"true\" },\n");
    s.push_str("        { \"name\": \"nullplane:unsafeDirective\", \"value\": \"#![forbid(unsafe_code)]\" },\n");
    s.push_str(&format!(
        "        {{ \"name\": \"nullplane:cargoLockSha256\", \"value\": \"{}\" }},\n",
        escape_json(&a.cargo_lock.sha256_hex)
    ));
    s.push_str(&format!(
        "        {{ \"name\": \"nullplane:cargoLockVerified\", \"value\": \"{}\" }},\n",
        a.cargo_lock.verified_from_file
    ));
    s.push_str(&format!(
        "        {{ \"name\": \"nullplane:binarySha256\", \"value\": \"{}\" }},\n",
        escape_json(&a.binary_sha256)
    ));
    s.push_str(&format!(
        "        {{ \"name\": \"nullplane:transport_profile\", \"value\": \"{}\" }},\n",
        escape_json(a.transport_profile.as_str())
    ));
    s.push_str("        { \"name\": \"nullplane:fipsOffloadOption\", \"value\": \"--tls-offload (PROXY Protocol v2 over 0600 UDS /run/nullplane/ingress.sock to FIPS 140-3 CMVP + PKCS#11 HSM TLS 1.3 terminator)\" },\n");
    s.push_str("        { \"name\": \"nullplane:compliance:eu_cra\", \"value\": \"Regulation (EU) 2024/2847 Art. 13\" },\n");
    s.push_str("        { \"name\": \"nullplane:compliance:bsi_tr_03183_2\", \"value\": \"v2.0\" },\n");
    s.push_str(&format!(
        "        {{ \"name\": \"nullplane:build:targetArch\", \"value\": \"{}\" }},\n",
        escape_json(a.target_arch)
    ));
    s.push_str(&format!(
        "        {{ \"name\": \"nullplane:build:targetOs\", \"value\": \"{}\" }},\n",
        escape_json(a.target_os)
    ));
    s.push_str("        { \"name\": \"nullplane:build:rustEdition\", \"value\": \"2024\" }\n");
    s.push_str("      ]\n");
    s.push_str("    },\n");

    // Top-level metadata.properties (BSI TR-03183-2 / CRA quick-lookup)
    s.push_str("    \"properties\": [\n");
    s.push_str(&format!(
        "      {{ \"name\": \"externalDependencies\", \"value\": \"{}\" }},\n",
        a.cargo_lock.external_dependencies
    ));
    s.push_str("      { \"name\": \"forbidUnsafeCode\", \"value\": \"true\" },\n");
    s.push_str(&format!(
        "      {{ \"name\": \"cargoLockSha256\", \"value\": \"{}\" }},\n",
        escape_json(&a.cargo_lock.sha256_hex)
    ));
    s.push_str(&format!(
        "      {{ \"name\": \"binarySha256\", \"value\": \"{}\" }},\n",
        escape_json(&a.binary_sha256)
    ));
    s.push_str(&format!(
        "      {{ \"name\": \"transport_profile\", \"value\": \"{}\" }},\n",
        escape_json(a.transport_profile.as_str())
    ));
    s.push_str("      { \"name\": \"nullplane:customEncryption\", \"value\": \"none (FIPS 180-4 SHA-256/SHA-512 hashing only; external TLS via --tls-offload or WireGuard)\" }\n");
    s.push_str("    ]\n");
    s.push_str("  },\n");

    // --- components: CBOM cryptographic-assets + optional AIBOM ML/data assets ---
    s.push_str("  \"components\": [\n");
    let mut comp_entries: Vec<String> = Vec::with_capacity(16);
    push_cbom_components(&mut comp_entries, a);
    if let Some(ref m) = a.model {
        comp_entries.push(render_cdx_model_component(m));
    }
    if let Some(ref l) = a.lora {
        comp_entries.push(render_cdx_lora_component(l));
    }
    if let Some(ref v) = a.vault {
        comp_entries.push(render_cdx_vault_component(v));
    }
    for (idx, entry) in comp_entries.iter().enumerate() {
        s.push_str(entry);
        if idx + 1 < comp_entries.len() {
            s.push(',');
        }
        s.push('\n');
    }
    s.push_str("  ],\n");

    // --- dependencies (explicitly empty dependsOn -> 0 external dependencies) ---
    s.push_str("  \"dependencies\": [\n");
    s.push_str("    {\n");
    s.push_str(&format!("      \"ref\": \"{}\",\n", escape_json(&root_ref)));
    s.push_str("      \"dependsOn\": []\n");
    s.push_str("    }\n");
    s.push_str("  ],\n");

    // --- compositions (complete supply-chain attestation) ---
    s.push_str("  \"compositions\": [\n");
    s.push_str("    {\n");
    s.push_str("      \"aggregate\": \"complete\",\n");
    s.push_str(&format!("      \"assemblies\": [\"{}\"],\n", escape_json(&root_ref)));
    s.push_str(&format!("      \"dependencies\": [\"{}\"]\n", escape_json(&root_ref)));
    s.push_str("    }\n");
    s.push_str("  ],\n");

    // --- annotations (auditor summary including exact CRA/FIPS/CBOM notes) ---
    let has_aibom = a.model.is_some() || a.lora.is_some() || a.vault.is_some();
    let bom_scope = if has_aibom { "SBOM/CBOM/AIBOM" } else { "SBOM/CBOM" };
    let annotation_text = format!(
        "EU CRA (2024/2847) & BSI TR-03183-2 {bom_scope} for nullplane v{}: externalDependencies: {}, #![forbid(unsafe_code)], transport_profile: {}, FIPS 140-3 CMVP offload available via --tls-offload (PROXY Protocol v2 over 0600 UDS).",
        a.version,
        a.cargo_lock.external_dependencies,
        a.transport_profile.as_str()
    );
    s.push_str("  \"annotations\": [\n");
    s.push_str("    {\n");
    s.push_str("      \"bom-ref\": \"annotation:nullplane-cra-attestation\",\n");
    s.push_str(&format!("      \"subjects\": [\"{}\"],\n", escape_json(&root_ref)));
    s.push_str("      \"annotator\": { \"organization\": { \"name\": \"Nullplane Contributors\" } },\n");
    s.push_str(&format!("      \"timestamp\": \"{}\",\n", escape_json(&a.timestamp_utc)));
    s.push_str(&format!("      \"text\": \"{}\"\n", escape_json(&annotation_text)));
    s.push_str("    }\n");
    s.push_str("  ]\n");
    s.push_str("}\n");

    s
}

#[allow(clippy::too_many_arguments)]
fn render_cdx_crypto_alg(
    bom_ref: &str,
    name: &str,
    version: &str,
    description: &str,
    oid: &str,
    primitive: &str,
    param_set: Option<&str>,
    curve: Option<&str>,
    arch: &str,
    functions: &[&str],
    classical_sec: u32,
    nist_pq_level: u32,
) -> String {
    let mut s = String::with_capacity(640);
    s.push_str("    {\n");
    s.push_str("      \"type\": \"cryptographic-asset\",\n");
    s.push_str(&format!("      \"bom-ref\": \"{}\",\n", escape_json(bom_ref)));
    s.push_str(&format!("      \"name\": \"{}\",\n", escape_json(name)));
    s.push_str(&format!("      \"version\": \"{}\",\n", escape_json(version)));
    s.push_str(&format!("      \"description\": \"{}\",\n", escape_json(description)));
    s.push_str("      \"cryptoProperties\": {\n");
    s.push_str("        \"assetType\": \"algorithm\",\n");
    s.push_str(&format!("        \"oid\": \"{}\",\n", escape_json(oid)));
    s.push_str("        \"algorithmProperties\": {\n");
    s.push_str(&format!("          \"primitive\": \"{}\",\n", escape_json(primitive)));
    if let Some(ps) = param_set {
        s.push_str(&format!(
            "          \"parameterSetIdentifier\": \"{}\",\n",
            escape_json(ps)
        ));
    }
    if let Some(c) = curve {
        s.push_str(&format!("          \"curve\": \"{}\",\n", escape_json(c)));
    }
    s.push_str("          \"executionEnvironment\": \"software-plain-ram\",\n");
    s.push_str(&format!(
        "          \"implementationPlatform\": \"{}\",\n",
        escape_json(arch)
    ));
    s.push_str("          \"certificationLevel\": [\"none\"],\n");
    s.push_str("          \"cryptoFunctions\": [");
    for (idx, f) in functions.iter().enumerate() {
        if idx > 0 {
            s.push_str(", ");
        }
        s.push('"');
        s.push_str(&escape_json(f));
        s.push('"');
    }
    s.push_str("],\n");
    s.push_str(&format!("          \"classicalSecurityLevel\": {classical_sec},\n"));
    s.push_str(&format!("          \"nistQuantumSecurityLevel\": {nist_pq_level}\n"));
    s.push_str("        }\n");
    s.push_str("      }\n");
    s.push_str("    }");
    s
}

fn cbom_impl_platform(arch: &str) -> &str {
    match arch {
        "aarch64" => "armv8-a",
        other => other,
    }
}

fn push_cbom_components(out: &mut Vec<String>, a: &BomArtifacts) {
    let impl_platform = cbom_impl_platform(a.target_arch);

    // 1. SHA-256 (FIPS 180-4 keyless hashing only)
    out.push(render_cdx_crypto_alg(
        "crypto:alg:sha256",
        "SHA-256",
        "FIPS 180-4",
        "Keyless NIST FIPS 180-4 SHA-256 digest used for tamper-evident audit hash-chaining, MCP tool schema pinning, A2A Agent Card TOFU, CaMeL provenance digests, and SBOM artifact hashing (zero encryption or asymmetric crypto)",
        "2.16.840.1.101.3.4.2.1",
        "hash",
        Some("256"),
        None,
        impl_platform,
        &["digest"],
        128,
        2,
    ));

    // 2. SHA-512 (FIPS 180-4 keyless hashing only)
    out.push(render_cdx_crypto_alg(
        "crypto:alg:sha512",
        "SHA-512",
        "FIPS 180-4",
        "Keyless NIST FIPS 180-4 SHA-512 digest used for CycloneDX/SPDX artifact integrity hashing (zero encryption or asymmetric crypto)",
        "2.16.840.1.101.3.4.2.3",
        "hash",
        Some("512"),
        None,
        impl_platform,
        &["digest"],
        256,
        3,
    ));

    // 3. Protocol: External FIPS 140-3 CMVP TLS 1.3 Offload (--tls-offload PROXYv2 over 0600 UDS)
    let tls_fips_offload = format!(
        "    {{\n\
      \"type\": \"cryptographic-asset\",\n\
      \"bom-ref\": \"crypto:protocol:tls13-fips-offload\",\n\
      \"name\": \"TLS 1.3 External Offload (--tls-offload PROXYv2 UDS)\",\n\
      \"version\": \"1.3\",\n\
      \"description\": \"Zero hand-rolled TLS or encryption inside Nullplane: external TLS 1.3 and FIPS 140-3 CMVP / PKCS#11 HSM mTLS are terminated strictly by an audited external terminator (Envoy, Caddy, Nginx, HAProxy-FIPS) forwarding PROXY Protocol v2 over 0600 UDS /run/nullplane/ingress.sock, or over WireGuard/loopback.\",\n\
      \"cryptoProperties\": {{\n\
        \"assetType\": \"protocol\",\n\
        \"protocolProperties\": {{\n\
          \"type\": \"tls\",\n\
          \"version\": \"1.3\",\n\
          \"cipherSuites\": [\n\
            {{\n\
              \"name\": \"TLS_AES_256_GCM_SHA384\",\n\
              \"identifiers\": [\"0x13\", \"0x02\"]\n\
            }}\n\
          ]\n\
        }}\n\
      }},\n\
      \"properties\": [\n\
        {{ \"name\": \"transport_profile\", \"value\": \"fips_offload_proxy_v2\" }},\n\
        {{ \"name\": \"nullplane:activeTransportProfile\", \"value\": \"{}\" }},\n\
        {{ \"name\": \"nullplane:customEncryption\", \"value\": \"none\" }},\n\
        {{ \"name\": \"nullplane:cliFlag\", \"value\": \"--tls-offload [--tls-offload-require-mtls]\" }},\n\
        {{ \"name\": \"nullplane:fipsStandard\", \"value\": \"FIPS 140-3 CMVP + PKCS#11 HSM (external terminator)\" }},\n\
        {{ \"name\": \"nullplane:udsBoundary\", \"value\": \"unix:/run/nullplane/ingress.sock (mode 0600/0660, HAProxy PROXY Protocol v2 + PP2_TYPE_SSL)\" }}\n\
      ]\n\
    }}",
        escape_json(a.transport_profile.as_str())
    );
    out.push(tls_fips_offload);
}

fn render_cdx_model_component(m: &ModelArtifact) -> String {
    let short = &m.file_sha256[..16];
    let arch_family = if m.gated_deltanet {
        "Hybrid Gated-DeltaNet Transformer (RNLM0001)"
    } else {
        "Deterministic Ring-0 Transformer (RNLM0001)"
    };
    format!(
        "    {{\n\
      \"type\": \"machine-learning-model\",\n\
      \"bom-ref\": \"aibom:model:{short}\",\n\
      \"name\": \"{}\",\n\
      \"version\": \"sv-{}\",\n\
      \"description\": \"Nullplane compiled neural model image (.rnlm, EU AI Act Art. 11/12 AIBOM binding)\",\n\
      \"hashes\": [\n\
        {{ \"alg\": \"SHA-256\", \"content\": \"{}\" }},\n\
        {{ \"alg\": \"SHA-512\", \"content\": \"{}\" }}\n\
      ],\n\
      \"modelCard\": {{\n\
        \"modelParameters\": {{\n\
          \"task\": \"security-classification-and-structured-inference\",\n\
          \"architectureFamily\": \"{}\",\n\
          \"modelArchitecture\": \"RNLM0001\"\n\
        }}\n\
      }},\n\
      \"properties\": [\n\
        {{ \"name\": \"nullplane:aibom:kind\", \"value\": \"model_rnlm\" }},\n\
        {{ \"name\": \"nullplane:aibom:path\", \"value\": \"{}\" }},\n\
        {{ \"name\": \"nullplane:rnlm:fileBytes\", \"value\": \"{}\" }},\n\
        {{ \"name\": \"nullplane:rnlm:modelIdSha256\", \"value\": \"{}\" }},\n\
        {{ \"name\": \"nullplane:rnlm:payloadDigestSha256\", \"value\": \"{}\" }},\n\
        {{ \"name\": \"nullplane:rnlm:payloadIntegrityVerified\", \"value\": \"true\" }},\n\
        {{ \"name\": \"nullplane:rnlm:merkle\", \"value\": \"{}\" }},\n\
        {{ \"name\": \"nullplane:rnlm:ed25519Signed\", \"value\": \"{}\" }},\n\
        {{ \"name\": \"nullplane:rnlm:confidentialTpm2\", \"value\": \"{}\" }},\n\
        {{ \"name\": \"nullplane:rnlm:gatedDeltaNet\", \"value\": \"{}\" }},\n\
        {{ \"name\": \"nullplane:rnlm:securityVersion\", \"value\": \"{}\" }}\n\
      ]\n\
    }}",
        escape_json(&m.name),
        m.security_version,
        escape_json(&m.file_sha256),
        escape_json(&m.file_sha512),
        escape_json(arch_family),
        escape_json(&m.path_display),
        m.file_bytes,
        escape_json(&m.model_id_sha256),
        escape_json(&m.payload_digest_sha256),
        m.merkle,
        m.ed25519_signed,
        m.confidential_tpm2,
        m.gated_deltanet,
        m.security_version
    )
}

fn render_cdx_lora_component(l: &LoraArtifact) -> String {
    let short = &l.file_sha256[..16];
    format!(
        "    {{\n\
      \"type\": \"machine-learning-model\",\n\
      \"bom-ref\": \"aibom:lora:{short}\",\n\
      \"name\": \"{}\",\n\
      \"version\": \"sv-{}\",\n\
      \"description\": \"Nullplane LoRA fine-tuning adapter (.rnla, RNLA0001)\",\n\
      \"hashes\": [\n\
        {{ \"alg\": \"SHA-256\", \"content\": \"{}\" }},\n\
        {{ \"alg\": \"SHA-512\", \"content\": \"{}\" }}\n\
      ],\n\
      \"properties\": [\n\
        {{ \"name\": \"nullplane:aibom:kind\", \"value\": \"lora_rnla\" }},\n\
        {{ \"name\": \"nullplane:aibom:path\", \"value\": \"{}\" }},\n\
        {{ \"name\": \"nullplane:rnla:fileBytes\", \"value\": \"{}\" }},\n\
        {{ \"name\": \"nullplane:rnla:adapterIdSha256\", \"value\": \"{}\" }},\n\
        {{ \"name\": \"nullplane:rnla:payloadSha256\", \"value\": \"{}\" }},\n\
        {{ \"name\": \"nullplane:rnla:payloadIntegrityVerified\", \"value\": \"true\" }},\n\
        {{ \"name\": \"nullplane:rnla:maxRank\", \"value\": \"{}\" }},\n\
        {{ \"name\": \"nullplane:rnla:nAdapters\", \"value\": \"{}\" }},\n\
        {{ \"name\": \"nullplane:rnla:ed25519Signed\", \"value\": \"{}\" }},\n\
        {{ \"name\": \"nullplane:rnla:confidentialTpm2\", \"value\": \"{}\" }},\n\
        {{ \"name\": \"nullplane:rnla:securityVersion\", \"value\": \"{}\" }}\n\
      ]\n\
    }}",
        escape_json(&l.name),
        l.security_version,
        escape_json(&l.file_sha256),
        escape_json(&l.file_sha512),
        escape_json(&l.path_display),
        l.file_bytes,
        escape_json(&l.adapter_id_sha256),
        escape_json(&l.payload_sha256),
        l.max_rank,
        l.n_adapters,
        l.ed25519_signed,
        l.confidential_tpm2,
        l.security_version
    )
}

fn render_cdx_vault_component(v: &VaultArtifact) -> String {
    let short = &v.file_sha256[..16];
    format!(
        "    {{\n\
      \"type\": \"data\",\n\
      \"bom-ref\": \"aibom:vault:{short}\",\n\
      \"name\": \"{}\",\n\
      \"version\": \"sv-{}\",\n\
      \"description\": \"Nullplane Knowledge Vault (.rnkv, RNKV0001)\",\n\
      \"hashes\": [\n\
        {{ \"alg\": \"SHA-256\", \"content\": \"{}\" }},\n\
        {{ \"alg\": \"SHA-512\", \"content\": \"{}\" }}\n\
      ],\n\
      \"properties\": [\n\
        {{ \"name\": \"nullplane:aibom:kind\", \"value\": \"vault_rnkv\" }},\n\
        {{ \"name\": \"nullplane:aibom:path\", \"value\": \"{}\" }},\n\
        {{ \"name\": \"nullplane:rnkv:fileBytes\", \"value\": \"{}\" }},\n\
        {{ \"name\": \"nullplane:rnkv:vaultIdSha256\", \"value\": \"{}\" }},\n\
        {{ \"name\": \"nullplane:rnkv:payloadSha256\", \"value\": \"{}\" }},\n\
        {{ \"name\": \"nullplane:rnkv:payloadIntegrityVerified\", \"value\": \"true\" }},\n\
        {{ \"name\": \"nullplane:rnkv:numChunks\", \"value\": \"{}\" }},\n\
        {{ \"name\": \"nullplane:rnkv:ed25519Signed\", \"value\": \"{}\" }},\n\
        {{ \"name\": \"nullplane:rnkv:confidentialTpm2\", \"value\": \"{}\" }},\n\
        {{ \"name\": \"nullplane:rnkv:securityVersion\", \"value\": \"{}\" }}\n\
      ]\n\
    }}",
        escape_json(&v.name),
        v.security_version,
        escape_json(&v.file_sha256),
        escape_json(&v.file_sha512),
        escape_json(&v.path_display),
        v.file_bytes,
        escape_json(&v.vault_id_sha256),
        escape_json(&v.payload_sha256),
        v.num_chunks,
        v.ed25519_signed,
        v.confidential_tpm2,
        v.security_version
    )
}

fn render_spdx_23_unsigned(a: &BomArtifacts) -> String {
    let ns = format!(
        "https://nullplane.dev/spdx/nullplane/{}/{}",
        a.version,
        a.serial_urn.strip_prefix("urn:uuid:").unwrap_or(&a.serial_urn)
    );
    let has_aibom = a.model.is_some() || a.lora.is_some() || a.vault.is_some();
    let bom_scope = if has_aibom { "SBOM/CBOM/AIBOM" } else { "SBOM/CBOM" };
    let doc_comment = format!(
        "EU CRA (2024/2847) & BSI TR-03183-2 {bom_scope} | externalDependencies: {} | #![forbid(unsafe_code)] | zero custom encryption | Cargo.lock SHA-256: {} | transport_profile: {} | CBOM: SHA-256 (2.16.840.1.101.3.4.2.1), SHA-512 (2.16.840.1.101.3.4.2.3), --tls-offload FIPS 140-3 CMVP PROXYv2 UDS",
        a.cargo_lock.external_dependencies,
        a.cargo_lock.sha256_hex,
        a.transport_profile.as_str()
    );

    let mut packages: Vec<String> = Vec::new();
    let mut pkg_ids: Vec<String> = vec!["SPDXRef-Package-nullplane".to_string()];

    let binary_checksum_json = if is_sha256_hex(&a.binary_sha256) {
        if is_sha512_hex(&a.binary_sha512) {
            format!(
                ",\n      \"checksums\": [\n        {{ \"algorithm\": \"SHA256\", \"checksumValue\": \"{}\" }},\n        {{ \"algorithm\": \"SHA512\", \"checksumValue\": \"{}\" }}\n      ]",
                escape_json(&a.binary_sha256),
                escape_json(&a.binary_sha512)
            )
        } else {
            format!(
                ",\n      \"checksums\": [\n        {{ \"algorithm\": \"SHA256\", \"checksumValue\": \"{}\" }}\n      ]",
                escape_json(&a.binary_sha256)
            )
        }
    } else {
        String::new()
    };

    packages.push(format!(
        "    {{\n\
      \"SPDXID\": \"SPDXRef-Package-nullplane\",\n\
      \"name\": \"nullplane\",\n\
      \"versionInfo\": \"{}\",\n\
      \"supplier\": \"Organization: Nullplane Contributors\",\n\
      \"downloadLocation\": \"NOASSERTION\",\n\
      \"filesAnalyzed\": false,\n\
      \"licenseConcluded\": \"Apache-2.0\",\n\
      \"licenseDeclared\": \"Apache-2.0\",\n\
      \"copyrightText\": \"Copyright (c) Nullplane Contributors\",\n\
      \"primaryPackagePurpose\": \"APPLICATION\",\n\
      \"comment\": \"externalDependencies: {}, #![forbid(unsafe_code)], arch={}, os={}, cargoLockSha256={}\"{}\n\
    }}",
        escape_json(a.version),
        a.cargo_lock.external_dependencies,
        escape_json(a.target_arch),
        escape_json(a.target_os),
        escape_json(&a.cargo_lock.sha256_hex),
        binary_checksum_json
    ));

    if let Some(ref m) = a.model {
        pkg_ids.push("SPDXRef-AIBOM-Model-RNLM".to_string());
        packages.push(format!(
            "    {{\n\
      \"SPDXID\": \"SPDXRef-AIBOM-Model-RNLM\",\n\
      \"name\": \"{}\",\n\
      \"versionInfo\": \"sv-{}\",\n\
      \"downloadLocation\": \"NOASSERTION\",\n\
      \"filesAnalyzed\": false,\n\
      \"licenseConcluded\": \"NOASSERTION\",\n\
      \"licenseDeclared\": \"NOASSERTION\",\n\
      \"copyrightText\": \"NOASSERTION\",\n\
      \"primaryPackagePurpose\": \"DATA\",\n\
      \"checksums\": [\n\
        {{ \"algorithm\": \"SHA256\", \"checksumValue\": \"{}\" }}\n\
      ],\n\
      \"comment\": \"RNLM0001 model_id={} payload_digest={} signed={} confidential_tpm2={} deltanet={}\"\n\
    }}",
            escape_json(&m.name),
            m.security_version,
            escape_json(&m.file_sha256),
            escape_json(&m.model_id_sha256),
            escape_json(&m.payload_digest_sha256),
            m.ed25519_signed,
            m.confidential_tpm2,
            m.gated_deltanet
        ));
    }

    if let Some(ref l) = a.lora {
        pkg_ids.push("SPDXRef-AIBOM-LoRA-RNLA".to_string());
        packages.push(format!(
            "    {{\n\
      \"SPDXID\": \"SPDXRef-AIBOM-LoRA-RNLA\",\n\
      \"name\": \"{}\",\n\
      \"versionInfo\": \"sv-{}\",\n\
      \"downloadLocation\": \"NOASSERTION\",\n\
      \"filesAnalyzed\": false,\n\
      \"licenseConcluded\": \"NOASSERTION\",\n\
      \"licenseDeclared\": \"NOASSERTION\",\n\
      \"copyrightText\": \"NOASSERTION\",\n\
      \"primaryPackagePurpose\": \"DATA\",\n\
      \"checksums\": [\n\
        {{ \"algorithm\": \"SHA256\", \"checksumValue\": \"{}\" }}\n\
      ],\n\
      \"comment\": \"RNLA0001 adapter_id={} max_rank={} n_adapters={} signed={} confidential_tpm2={}\"\n\
    }}",
            escape_json(&l.name),
            l.security_version,
            escape_json(&l.file_sha256),
            escape_json(&l.adapter_id_sha256),
            l.max_rank,
            l.n_adapters,
            l.ed25519_signed,
            l.confidential_tpm2
        ));
    }

    if let Some(ref v) = a.vault {
        pkg_ids.push("SPDXRef-AIBOM-Vault-RNKV".to_string());
        packages.push(format!(
            "    {{\n\
      \"SPDXID\": \"SPDXRef-AIBOM-Vault-RNKV\",\n\
      \"name\": \"{}\",\n\
      \"versionInfo\": \"sv-{}\",\n\
      \"downloadLocation\": \"NOASSERTION\",\n\
      \"filesAnalyzed\": false,\n\
      \"licenseConcluded\": \"NOASSERTION\",\n\
      \"licenseDeclared\": \"NOASSERTION\",\n\
      \"copyrightText\": \"NOASSERTION\",\n\
      \"primaryPackagePurpose\": \"DATA\",\n\
      \"checksums\": [\n\
        {{ \"algorithm\": \"SHA256\", \"checksumValue\": \"{}\" }}\n\
      ],\n\
      \"comment\": \"RNKV0001 vault_id={} chunks={} signed={} confidential_tpm2={}\"\n\
    }}",
            escape_json(&v.name),
            v.security_version,
            escape_json(&v.file_sha256),
            escape_json(&v.vault_id_sha256),
            v.num_chunks,
            v.ed25519_signed,
            v.confidential_tpm2
        ));
    }

    let mut s = String::with_capacity(4096);
    s.push_str("{\n");
    s.push_str("  \"spdxVersion\": \"SPDX-2.3\",\n");
    s.push_str("  \"dataLicense\": \"CC0-1.0\",\n");
    s.push_str("  \"SPDXID\": \"SPDXRef-DOCUMENT\",\n");
    s.push_str(&format!(
        "  \"name\": \"nullplane-{}-sbom\",\n",
        escape_json(a.version)
    ));
    s.push_str(&format!("  \"documentNamespace\": \"{}\",\n", escape_json(&ns)));
    s.push_str("  \"creationInfo\": {\n");
    s.push_str(&format!("    \"created\": \"{}\",\n", escape_json(&a.timestamp_utc)));
    s.push_str("    \"creators\": [\n");
    s.push_str("      \"Organization: Nullplane Contributors\",\n");
    s.push_str(&format!(
        "      \"Tool: nullplane-{}\"\n",
        escape_json(a.version)
    ));
    s.push_str("    ]\n");
    s.push_str("  },\n");
    s.push_str(&format!("  \"comment\": \"{}\",\n", escape_json(&doc_comment)));
    s.push_str("  \"documentDescribes\": [\"SPDXRef-Package-nullplane\"],\n");
    s.push_str("  \"packages\": [\n");
    for (idx, p) in packages.iter().enumerate() {
        s.push_str(p);
        if idx + 1 < packages.len() {
            s.push(',');
        }
        s.push('\n');
    }
    s.push_str("  ],\n");
    s.push_str("  \"relationships\": [\n");
    for (idx, pid) in pkg_ids.iter().enumerate() {
        let rel = if idx == 0 {
            format!(
                "    {{ \"spdxElementId\": \"SPDXRef-DOCUMENT\", \"relationshipType\": \"DESCRIBES\", \"relatedSpdxElement\": \"{}\" }}",
                escape_json(pid)
            )
        } else {
            format!(
                "    {{ \"spdxElementId\": \"SPDXRef-Package-nullplane\", \"relationshipType\": \"DEPENDS_ON\", \"relatedSpdxElement\": \"{}\" }}",
                escape_json(pid)
            )
        };
        s.push_str(&rel);
        if idx + 1 < pkg_ids.len() {
            s.push(',');
        }
        s.push('\n');
    }
    s.push_str("  ]\n");
    s.push_str("}\n");
    s
}

// -----------------------------------------------------------------------------
// Artifact Inspection & Zero-Copy/Streaming SHA-256 Helpers
// -----------------------------------------------------------------------------

fn open_regular_nofollow(path: &Path, label: &str) -> Result<(File, Metadata), String> {
    let pre = std::fs::symlink_metadata(path)
        .map_err(|e| format!("lstat {label} {}: {e}", path.display()))?;
    if !pre.file_type().is_file() {
        return Err(format!(
            "{label} {} is not a regular file (symlinks/FIFOs/specials rejected)",
            path.display()
        ));
    }
    let file = platform::open_read_nofollow_nonblock(path)
        .map_err(|e| format!("open {label} {}: {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("fstat {label} {}: {e}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!(
            "{label} {} is not a regular file after open",
            path.display()
        ));
    }
    Ok((file, meta))
}

static SBOM_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn write_regular_file_nofollow(path: &Path, content: &[u8]) -> Result<(), String> {
    reject_non_regular_if_exists(path, "sbom output")?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty() && !s.contains('/') && *s != "." && *s != "..")
        .ok_or_else(|| format!("sbom output {} has invalid file name", path.display()))?;

    let pid = std::process::id();
    let mut opened: Option<(PathBuf, File)> = None;
    for _ in 0..16 {
        let seq = SBOM_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let ts_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp_path = parent.join(format!(".{file_name}.sbom.tmp.{pid}.{ts_ns}.{seq}"));
        match platform::create_new_file_with_mode(&tmp_path, 0o600, true) {
            Ok(f) => {
                opened = Some((tmp_path, f));
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(format!(
                    "create temp sbom output {}: {e}",
                    tmp_path.display()
                ));
            }
        }
    }
    let (tmp_path, mut f) = opened.ok_or_else(|| {
        format!(
            "failed to allocate unique temp file for sbom output {}",
            path.display()
        )
    })?;

    let write_res = (|| -> Result<(), String> {
        let meta = f
            .metadata()
            .map_err(|e| format!("fstat temp sbom output {}: {e}", tmp_path.display()))?;
        if !meta.file_type().is_file() {
            return Err(format!(
                "temp sbom output {} is not a regular file",
                tmp_path.display()
            ));
        }
        f.write_all(content)
            .map_err(|e| format!("write temp sbom output {}: {e}", tmp_path.display()))?;
        f.sync_all()
            .map_err(|e| format!("sync temp sbom output {}: {e}", tmp_path.display()))?;
        Ok(())
    })();
    drop(f);
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }

    if let Err(e) = reject_non_regular_if_exists(path, "sbom output") {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }
    if let Err(e) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!(
            "rename sbom output {} -> {}: {e}",
            tmp_path.display(),
            path.display()
        ));
    }
    Ok(())
}

fn resolve_and_hash_binary(explicit: Option<&Path>) -> Result<(String, String), String> {
    let path = match explicit {
        Some(p) => p.to_path_buf(),
        None => match std::env::current_exe() {
            Ok(p) => p,
            Err(_) => {
                return Ok((
                    "unavailable-at-runtime".to_string(),
                    "unavailable-at-runtime".to_string(),
                ));
            }
        },
    };
    let (mut file, meta) = open_regular_nofollow(&path, "binary")?;
    let (digest256, digest512, total_len) = stream_sha256_sha512_file_counted(&mut file)?;
    if total_len != meta.len() {
        return Err(format!(
            "binary {} size changed during streaming hash (fstat={}, read={total_len})",
            path.display(),
            meta.len()
        ));
    }
    Ok((encode_sha256_hex(&digest256), encode_sha512_hex(&digest512)))
}

fn resolve_and_audit_cargo_lock(explicit: Option<&Path>) -> Result<CargoLockAudit, String> {
    let (path, required) = match explicit {
        Some(p) => (p.to_path_buf(), true),
        None => (PathBuf::from("Cargo.lock"), false),
    };

    let open_res = open_regular_nofollow(&path, "Cargo.lock");
    let (file, meta) = match open_res {
        Ok(v) => v,
        Err(e) => {
            if required {
                return Err(e);
            }
            return Ok(CargoLockAudit {
                sha256_hex: "not-present-at-runtime".to_string(),
                external_dependencies: 0,
                verified_from_file: false,
            });
        }
    };

    if meta.len() > MAX_CARGO_LOCK_BYTES {
        return Err(format!(
            "Cargo.lock {} exceeds cap ({} > {MAX_CARGO_LOCK_BYTES})",
            path.display(),
            meta.len()
        ));
    }
    let mut raw = Vec::with_capacity(meta.len().min(MAX_CARGO_LOCK_BYTES) as usize);
    file.take(MAX_CARGO_LOCK_BYTES + 1)
        .read_to_end(&mut raw)
        .map_err(|e| format!("read Cargo.lock {}: {e}", path.display()))?;
    if (raw.len() as u64) > MAX_CARGO_LOCK_BYTES {
        return Err(format!(
            "Cargo.lock {} exceeded {MAX_CARGO_LOCK_BYTES}-byte read cap",
            path.display()
        ));
    }
    let text = std::str::from_utf8(&raw)
        .map_err(|_| format!("Cargo.lock {} is not valid UTF-8", path.display()))?;

    let ext_deps = count_external_packages_in_cargo_lock(text)?;
    if ext_deps != 0 {
        return Err(format!(
            "clean-room policy violation: Cargo.lock {} declares {ext_deps} external crate(s) (expected 0)",
            path.display()
        ));
    }

    let digest = sha256(&raw);
    Ok(CargoLockAudit {
        sha256_hex: encode_sha256_hex(&digest),
        external_dependencies: 0,
        verified_from_file: true,
    })
}

fn strip_toml_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, &b) in bytes.iter().enumerate() {
        if in_double {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
        } else if in_single {
            if b == b'\'' {
                in_single = false;
            }
        } else {
            match b {
                b'"' => in_double = true,
                b'\'' => in_single = true,
                b'#' => return &line[..idx],
                _ => {}
            }
        }
    }
    line
}

fn unquote_toml_string(val: &str) -> Result<&str, String> {
    let trimmed = val.trim();
    if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
        let inner = &trimmed[1..trimmed.len() - 1];
        let bytes = inner.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i] == b'\\' {
                if i + 1 >= bytes.len() {
                    return Err("unterminated escape in Cargo.lock string".into());
                }
                i += 2;
            } else if bytes[i] == b'"' {
                return Err("unescaped quote inside Cargo.lock string".into());
            } else {
                i += 1;
            }
        }
        Ok(inner)
    } else if trimmed.len() >= 2 && trimmed.starts_with('\'') && trimmed.ends_with('\'') {
        let inner = &trimmed[1..trimmed.len() - 1];
        if inner.contains('\'') {
            return Err("unescaped single quote inside Cargo.lock literal string".into());
        }
        Ok(inner)
    } else {
        Err(format!(
            "expected quoted TOML string in Cargo.lock, got '{trimmed}'"
        ))
    }
}

fn normalize_toml_key(raw_key: &str) -> Result<&str, String> {
    let k = raw_key.trim();
    if k.is_empty() {
        return Err("empty TOML key in Cargo.lock".into());
    }
    if k.starts_with('"') || k.starts_with('\'') {
        unquote_toml_string(k)
    } else if k
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        Ok(k)
    } else {
        Err(format!("invalid TOML key '{k}' in Cargo.lock"))
    }
}

/// Strictly audits `Cargo.lock` for clean-room zero-crate compliance fail-closed:
/// strips `#` comments outside quoted strings, normalizes whitespace around `=`, recognizes
/// `[[package]]` with trailing comments/spaces, and fails closed on ANY second `[[package]]`,
/// ANY `source` key, ANY `dependencies` key/array, ANY `checksum` key, ANY non-root package name,
/// or ANY unexpected TOML table/key.
fn count_external_packages_in_cargo_lock(text: &str) -> Result<usize, String> {
    let mut package_count = 0usize;
    let mut in_pkg = false;
    let mut current_name: Option<String> = None;
    let mut seen_version = false;

    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with("[[") && line.ends_with("]]") {
            let table_name = line[2..line.len() - 2].trim();
            if table_name == "package" {
                package_count += 1;
                if package_count > 1 {
                    return Err(format!(
                        "clean-room policy violation: Cargo.lock line {line_no} declares a second [[package]] table (expected exactly 1 root package)"
                    ));
                }
                in_pkg = true;
                continue;
            }
            return Err(format!(
                "clean-room policy violation: Cargo.lock line {line_no} declares disallowed array-table '[[{table_name}]]'"
            ));
        }
        if line.starts_with('[') && line.ends_with(']') {
            let table_name = line[1..line.len() - 1].trim();
            return Err(format!(
                "clean-room policy violation: Cargo.lock line {line_no} declares disallowed table '[{table_name}]'"
            ));
        }
        let Some((raw_key, raw_val)) = line.split_once('=') else {
            return Err(format!(
                "malformed Cargo.lock line {line_no}: expected key = value or [[package]]"
            ));
        };
        let key = normalize_toml_key(raw_key)
            .map_err(|e| format!("Cargo.lock line {line_no}: {e}"))?;
        let val = raw_val.trim();

        if !in_pkg {
            if key == "version" && !val.is_empty() && val.bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            return Err(format!(
                "clean-room policy violation: Cargo.lock line {line_no} declares disallowed top-level key '{key}'"
            ));
        }

        match key {
            "name" => {
                if current_name.is_some() {
                    return Err(format!(
                        "Cargo.lock line {line_no}: duplicate 'name' key in [[package]]"
                    ));
                }
                let pkg_name = unquote_toml_string(val)
                    .map_err(|e| format!("Cargo.lock line {line_no}: {e}"))?;
                if pkg_name != "nullplane" {
                    return Err(format!(
                        "clean-room policy violation: Cargo.lock line {line_no} declares non-root package '{pkg_name}'"
                    ));
                }
                current_name = Some(pkg_name.to_string());
            }
            "version" => {
                if seen_version {
                    return Err(format!(
                        "Cargo.lock line {line_no}: duplicate 'version' key in [[package]]"
                    ));
                }
                let _ver = unquote_toml_string(val)
                    .map_err(|e| format!("Cargo.lock line {line_no}: {e}"))?;
                seen_version = true;
            }
            "source" => {
                return Err(format!(
                    "clean-room policy violation: Cargo.lock line {line_no} declares external 'source' key"
                ));
            }
            "dependencies" => {
                return Err(format!(
                    "clean-room policy violation: Cargo.lock line {line_no} declares 'dependencies' key/array"
                ));
            }
            "checksum" => {
                return Err(format!(
                    "clean-room policy violation: Cargo.lock line {line_no} declares external 'checksum' key"
                ));
            }
            other => {
                return Err(format!(
                    "clean-room policy violation: Cargo.lock line {line_no} declares disallowed package key '{other}'"
                ));
            }
        }
    }

    if package_count != 1 || current_name.as_deref() != Some("nullplane") {
        return Err("Cargo.lock does not declare root package 'nullplane'".into());
    }

    Ok(0)
}

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= std::hint::black_box(a[i]) ^ std::hint::black_box(b[i]);
    }
    std::hint::black_box(diff) == 0
}

fn capture_tail_window(
    tail_buf: &mut [u8; 128],
    payload_total_len: u64,
    prev_off: u64,
    data: &[u8],
) {
    let trailer_start = payload_total_len - 128;
    let chunk_end = prev_off + data.len() as u64;
    if chunk_end > trailer_start {
        let copy_start = prev_off.max(trailer_start);
        let src_off = (copy_start - prev_off) as usize;
        let dst_off = (copy_start - trailer_start) as usize;
        let copy_len = (chunk_end.min(payload_total_len) - copy_start) as usize;
        tail_buf[dst_off..dst_off + copy_len].copy_from_slice(&data[src_off..src_off + copy_len]);
    }
}

fn stream_verify_linear_artifact(
    file: &mut File,
    path: &Path,
    label: &str,
    hdr: &[u8],
    expected_file_len: u64,
    expected_payload_sha256: &[u8; 32],
    confidential_trailer_magic: Option<&[u8; 8]>,
) -> Result<([u8; 32], [u8; 64]), String> {
    let payload_total_len = expected_file_len
        .checked_sub(hdr.len() as u64)
        .ok_or_else(|| format!("{label} {} header exceeds file length", path.display()))?;
    if confidential_trailer_magic.is_some() && payload_total_len < 128 {
        return Err(format!(
            "{label} {} payload too small for confidential trailer",
            path.display()
        ));
    }

    let mut file_hasher = StreamingSha256::new();
    file_hasher.update(hdr);
    let mut file_sha512 = StackSha512::new();
    file_sha512.update(hdr);
    let mut payload_hasher = StreamingSha256::new();
    let mut trailer_buf = [0u8; 128];
    let mut streamed: u64 = 0;
    let mut buf = vec![0u8; STREAM_CHUNK_BYTES];

    loop {
        let n = match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("stream read {label} {}: {e}", path.display())),
        };
        let new_streamed = streamed
            .checked_add(n as u64)
            .ok_or_else(|| format!("{label} {} length overflow", path.display()))?;
        if new_streamed > payload_total_len {
            return Err(format!(
                "{label} {} size grew during streaming verification (expected={expected_file_len}, read>{expected_file_len})",
                path.display()
            ));
        }
        let data = &buf[..n];
        if confidential_trailer_magic.is_some() {
            capture_tail_window(&mut trailer_buf, payload_total_len, streamed, data);
        }
        file_hasher.update(data);
        file_sha512.update(data);
        payload_hasher.update(data);
        streamed = new_streamed;
    }

    let total_streamed = (hdr.len() as u64).saturating_add(streamed);
    if total_streamed != expected_file_len {
        return Err(format!(
            "{label} {} size changed during streaming verification (fstat={expected_file_len}, read={total_streamed})",
            path.display()
        ));
    }

    if let Some(magic) = confidential_trailer_magic {
        if &trailer_buf[0..8] != magic {
            return Err(format!(
                "{label} CONFIDENTIAL_TPM2 set but confidential trailer missing or corrupt in {}",
                path.display()
            ));
        }
    }

    let computed_payload = payload_hasher.finalize();
    if !ct_eq_32(&computed_payload, expected_payload_sha256) {
        return Err(format!(
            "{label} payload SHA-256 MISMATCH in {} (header={}, computed={})",
            path.display(),
            encode_sha256_hex(expected_payload_sha256),
            encode_sha256_hex(&computed_payload)
        ));
    }

    Ok((file_hasher.finalize(), file_sha512.finalize()))
}

fn inspect_and_hash_rnlm(path: &Path) -> Result<ModelArtifact, String> {
    let (mut file, meta) = open_regular_nofollow(path, "model .rnlm")?;
    let file_len = meta.len();
    if file_len < RNLM_HEADER_SIZE as u64 {
        return Err(format!(
            "RNLM0001 model {} too small ({file_len} bytes < {RNLM_HEADER_SIZE})",
            path.display()
        ));
    }

    let mut hdr = [0u8; RNLM_HEADER_SIZE];
    file.read_exact(&mut hdr)
        .map_err(|e| format!("read RNLM0001 header {}: {e}", path.display()))?;

    if hdr[0..8] != RNLM_MAGIC {
        return Err(format!(
            "invalid RNLM0001 magic in {} (expected RNLM0001)",
            path.display()
        ));
    }
    let version = rd_u32_le(&hdr, 8);
    if version != 1 {
        return Err(format!(
            "unsupported RNLM0001 format_version={version} in {}",
            path.display()
        ));
    }
    let flags = rd_u32_le(&hdr, 12);
    if (flags & !RNLM_KNOWN_FLAGS_MASK) != 0 {
        return Err(format!(
            "unknown RNLM0001 flags 0x{flags:08x} in {}",
            path.display()
        ));
    }
    let total_file_bytes = rd_u64_le(&hdr, 16);
    if total_file_bytes != file_len {
        return Err(format!(
            "RNLM0001 file size mismatch in {} (header={total_file_bytes}, disk={file_len})",
            path.display()
        ));
    }

    let merkle = (flags & RNLM_FLAG_MERKLE_SHA256) != 0;
    let ed25519_signed = (flags & RNLM_FLAG_ED25519_SIGNED) != 0;
    let confidential_tpm2 = (flags & RNLM_FLAG_CONFIDENTIAL_TPM2) != 0;
    let gated_deltanet = (flags & RNLM_FLAG_GATED_DELTANET) != 0;
    let tensor_shard = (flags & RNLM_FLAG_TENSOR_SHARD) != 0;
    let ext_header_tail = (flags & RNLM_FLAG_EXT_HEADER_TAIL) != 0;
    let signed_tail_ext16 = (flags & RNLM_FLAG_SIGNED_TAIL_EXT16) != 0;
    let signed_tail = (flags & RNLM_SIGNED_TAIL_FLAGS) != 0;
    let security_version = rd_u32_le(&hdr, 360);
    let merkle_chunk_bytes = rd_u32_le(&hdr, 32);
    let merkle_chunk_count = rd_u32_le(&hdr, 36);

    let pad_tail = &hdr[448..512];
    if !signed_tail {
        if pad_tail.iter().any(|&b| b != 0) {
            return Err(format!(
                "non-zero reserved _pad_tail in non-extended RNLM0001 {}",
                path.display()
            ));
        }
    } else if (!signed_tail_ext16 && pad_tail[56..64].iter().any(|&b| b != 0))
        || (!gated_deltanet && pad_tail[0..12].iter().any(|&b| b != 0))
        || (!ext_header_tail && pad_tail[12..32].iter().any(|&b| b != 0))
        || (!tensor_shard && pad_tail[32..56].iter().any(|&b| b != 0))
    {
        return Err(format!(
            "non-zero reserved _pad_tail sub-region in extended RNLM0001 {}",
            path.display()
        ));
    }

    if confidential_tpm2 {
        if !merkle || !ed25519_signed {
            return Err(format!(
                "RNLM0001 CONFIDENTIAL_TPM2 requires MERKLE_SHA256 and ED25519_SIGNED in {}",
                path.display()
            ));
        }
        if file_len <= (RNLM_HEADER_SIZE as u64) + RNLM_CONF_TRAILER_SIZE {
            return Err(format!(
                "RNLM0001 CONFIDENTIAL_TPM2 file {} too small for RNLMENC1 trailer",
                path.display()
            ));
        }
    }

    let mut sig_buf = [0u8; 448];
    sig_buf[..384].copy_from_slice(&hdr[..384]);
    let sig_len = if signed_tail {
        sig_buf[384..448].copy_from_slice(&hdr[448..512]);
        448
    } else {
        384
    };
    let sig_msg = &sig_buf[..sig_len];

    let payload_digest_slice = if merkle { &hdr[168..200] } else { &hdr[200..232] };
    let mut payload_digest = [0u8; 32];
    payload_digest.copy_from_slice(payload_digest_slice);

    let payload_len = file_len - (RNLM_HEADER_SIZE as u64);
    let (file_digest, file_digest_512) = if merkle {
        if merkle_chunk_bytes == 0 || merkle_chunk_bytes > RNLM_MAX_MERKLE_CHUNK_BYTES {
            return Err(format!(
                "RNLM0001 invalid merkle_chunk_bytes={merkle_chunk_bytes} in {}",
                path.display()
            ));
        }
        if confidential_tpm2 && merkle_chunk_bytes < RNLM_MIN_CONF_MERKLE_CHUNK_BYTES {
            return Err(format!(
                "RNLM0001 CONFIDENTIAL_TPM2 invalid merkle_chunk_bytes={merkle_chunk_bytes} in {}",
                path.display()
            ));
        }
        let chunk_size = merkle_chunk_bytes as u64;
        let expected_chunks = if payload_len == 0 {
            1u64
        } else {
            payload_len.div_ceil(chunk_size)
        };
        if expected_chunks == 0
            || expected_chunks > RNLM_MAX_MERKLE_CHUNKS
            || (merkle_chunk_count as u64) != expected_chunks
        {
            return Err(format!(
                "RNLM0001 invalid merkle_chunk_count={merkle_chunk_count} (expected {expected_chunks}) in {}",
                path.display()
            ));
        }

        let mut file_hasher = StreamingSha256::new();
        file_hasher.update(&hdr);
        let mut file_sha512 = StackSha512::new();
        file_sha512.update(&hdr);
        let mut root_hasher = StreamingSha256::new();
        root_hasher.update(&[0x01u8]);
        root_hasher.update(&(expected_chunks as u32).to_le_bytes());

        let mut leaf_hasher: Option<StreamingSha256> = None;
        let mut chunk_idx: u32 = 0;
        let mut chunk_pos: u64 = 0;
        let mut streamed_payload: u64 = 0;
        let mut trailer_buf = [0u8; 128];
        let mut buf = vec![0u8; STREAM_CHUNK_BYTES];

        loop {
            let n = match file.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(format!("stream read RNLM0001 {}: {e}", path.display())),
            };
            let new_streamed = streamed_payload
                .checked_add(n as u64)
                .ok_or_else(|| format!("RNLM0001 {} length overflow", path.display()))?;
            if new_streamed > payload_len {
                return Err(format!(
                    "RNLM0001 {} size grew during streaming verification (expected={file_len})",
                    path.display()
                ));
            }
            let data = &buf[..n];
            if confidential_tpm2 {
                capture_tail_window(&mut trailer_buf, payload_len, streamed_payload, data);
            }
            file_hasher.update(data);
            file_sha512.update(data);

            let mut off = 0usize;
            while off < data.len() {
                let lh = leaf_hasher.get_or_insert_with(|| {
                    let mut h = StreamingSha256::new();
                    h.update(&[0x00u8]);
                    h.update(&chunk_idx.to_le_bytes());
                    h
                });
                let take = ((chunk_size - chunk_pos) as usize).min(data.len() - off);
                lh.update(&data[off..off + take]);
                chunk_pos += take as u64;
                off += take;
                if chunk_pos == chunk_size {
                    if let Some(finished) = leaf_hasher.take() {
                        root_hasher.update(&finished.finalize());
                    }
                    chunk_idx += 1;
                    chunk_pos = 0;
                }
            }
            streamed_payload = new_streamed;
        }

        let total_streamed = (RNLM_HEADER_SIZE as u64).saturating_add(streamed_payload);
        if total_streamed != file_len {
            return Err(format!(
                "RNLM0001 {} size changed during streaming verification (fstat={file_len}, read={total_streamed})",
                path.display()
            ));
        }

        if payload_len == 0 {
            let mut lh = StreamingSha256::new();
            lh.update(&[0x00u8]);
            lh.update(&0u32.to_le_bytes());
            root_hasher.update(&lh.finalize());
            chunk_idx = 1;
        } else if let Some(finished) = leaf_hasher.take() {
            root_hasher.update(&finished.finalize());
            chunk_idx += 1;
        }
        if (chunk_idx as u64) != expected_chunks {
            return Err(format!(
                "RNLM0001 Merkle chunk count mismatch in {} (expected={expected_chunks}, hashed={chunk_idx})",
                path.display()
            ));
        }
        if confidential_tpm2 && trailer_buf[0..8] != RNLM_CONF_TRAILER_MAGIC {
            return Err(format!(
                "RNLM0001 CONFIDENTIAL_TPM2 set but RNLMENC1 trailer missing in {}",
                path.display()
            ));
        }
        let computed_root = root_hasher.finalize();
        if !ct_eq_32(&computed_root, &payload_digest) {
            return Err(format!(
                "RNLM0001 Merkle payload integrity MISMATCH in {} (header={}, computed={})",
                path.display(),
                encode_sha256_hex(&payload_digest),
                encode_sha256_hex(&computed_root)
            ));
        }
        (file_hasher.finalize(), file_sha512.finalize())
    } else {
        stream_verify_linear_artifact(
            &mut file,
            path,
            "RNLM0001",
            &hdr,
            file_len,
            &payload_digest,
            None,
        )?
    };

    let mut id_input = [0u8; 448 + 32];
    id_input[..sig_len].copy_from_slice(sig_msg);
    id_input[sig_len..sig_len + 32].copy_from_slice(&payload_digest);
    let model_id_sha256 = encode_sha256_hex(&sha256(&id_input[..sig_len + 32]));
    let payload_digest_sha256 = encode_sha256_hex(&payload_digest);

    let name_raw = &hdr[232..296];
    let name_end = name_raw.iter().position(|&b| b == 0).unwrap_or(name_raw.len());
    let name_parsed = std::str::from_utf8(&name_raw[..name_end])
        .unwrap_or("unnamed-rnlm")
        .trim();
    let name = if name_parsed.is_empty() {
        file_name_fallback(path, "unnamed-rnlm")
    } else {
        name_parsed.to_string()
    };

    let file_sha256 = encode_sha256_hex(&file_digest);
    let file_sha512 = encode_sha512_hex(&file_digest_512);

    Ok(ModelArtifact {
        name,
        path_display: file_name_fallback(path, "model.rnlm"),
        file_bytes: file_len,
        file_sha256,
        file_sha512,
        model_id_sha256,
        payload_digest_sha256,
        merkle,
        ed25519_signed,
        confidential_tpm2,
        gated_deltanet,
        security_version,
    })
}

fn inspect_and_hash_rnla(path: &Path) -> Result<LoraArtifact, String> {
    let (mut file, meta) = open_regular_nofollow(path, "LoRA .rnla")?;
    let file_len = meta.len();
    if file_len < RNLA_HEADER_SIZE as u64 || file_len > RNLA_MAX_FILE_BYTES {
        return Err(format!(
            "RNLA0001 size {file_len} out of bounds in {}",
            path.display()
        ));
    }
    let mut hdr = [0u8; RNLA_HEADER_SIZE];
    file.read_exact(&mut hdr)
        .map_err(|e| format!("read RNLA0001 header {}: {e}", path.display()))?;
    if hdr[0..8] != RNLA_MAGIC {
        return Err(format!(
            "invalid RNLA0001 magic in {} (expected RNLA0001)",
            path.display()
        ));
    }
    let version = rd_u32_le(&hdr, 8);
    let flags = rd_u32_le(&hdr, 12);
    if version != 1 || (flags & !RNLA_KNOWN_FLAGS_MASK) != 0 {
        return Err(format!(
            "invalid RNLA0001 version={version} or flags=0x{flags:08x} in {}",
            path.display()
        ));
    }
    let ed25519_signed = (flags & RNLA_FLAG_SIGNED) != 0;
    let confidential_tpm2 = (flags & RNLA_FLAG_CONFIDENTIAL_TPM2) != 0;
    let max_rank = u16::from_le_bytes([hdr[16], hdr[17]]);
    let n_adapters = rd_u32_le(&hdr, 36);
    let security_version = rd_u32_le(&hdr, 40);
    let payload_bytes = rd_u64_le(&hdr, 48);
    let trailer_bytes = if confidential_tpm2 { RNLA_CONF_TRAILER_SIZE } else { 0 };
    let expected_len = (RNLA_HEADER_SIZE as u64)
        .checked_add(payload_bytes)
        .and_then(|v| v.checked_add(trailer_bytes));
    if expected_len != Some(file_len) {
        return Err(format!(
            "RNLA0001 size mismatch in {} (disk={file_len}, expected={expected_len:?})",
            path.display()
        ));
    }

    let mut expected_payload_sha256 = [0u8; 32];
    let mut expected_plaintext_sha256 = [0u8; 32];
    expected_payload_sha256.copy_from_slice(&hdr[88..120]);
    expected_plaintext_sha256.copy_from_slice(&hdr[120..152]);
    if !confidential_tpm2 && !ct_eq_32(&expected_payload_sha256, &expected_plaintext_sha256) {
        return Err(format!(
            "RNLA0001 plaintext_sha256 mismatch with payload_sha256 in {}",
            path.display()
        ));
    }

    let (file_digest, file_digest_512) = stream_verify_linear_artifact(
        &mut file,
        path,
        "RNLA0001",
        &hdr,
        file_len,
        &expected_payload_sha256,
        if confidential_tpm2 {
            Some(&RNLA_CONF_MAGIC)
        } else {
            None
        },
    )?;

    let mut id_buf = [0u8; RNLA_ID_DOMAIN.len() + 160];
    id_buf[..RNLA_ID_DOMAIN.len()].copy_from_slice(RNLA_ID_DOMAIN);
    id_buf[RNLA_ID_DOMAIN.len()..].copy_from_slice(&hdr[..160]);
    let adapter_id_sha256 = encode_sha256_hex(&sha256(&id_buf));
    let payload_sha256 = encode_sha256_hex(&expected_payload_sha256);
    let file_sha256 = encode_sha256_hex(&file_digest);
    let file_sha512 = encode_sha512_hex(&file_digest_512);

    Ok(LoraArtifact {
        name: file_name_fallback(path, "adapter.rnla"),
        path_display: file_name_fallback(path, "adapter.rnla"),
        file_bytes: file_len,
        file_sha256,
        file_sha512,
        adapter_id_sha256,
        payload_sha256,
        max_rank,
        n_adapters,
        ed25519_signed,
        confidential_tpm2,
        security_version,
    })
}

fn inspect_and_hash_rnkv(path: &Path) -> Result<VaultArtifact, String> {
    let (mut file, meta) = open_regular_nofollow(path, "Knowledge Vault .rnkv")?;
    let file_len = meta.len();
    if file_len < RNKV_HEADER_SIZE as u64 || file_len > RNKV_MAX_FILE_BYTES {
        return Err(format!(
            "RNKV0001 size {file_len} out of bounds in {}",
            path.display()
        ));
    }
    let mut hdr = [0u8; RNKV_HEADER_SIZE];
    file.read_exact(&mut hdr)
        .map_err(|e| format!("read RNKV0001 header {}: {e}", path.display()))?;
    if hdr[0..8] != RNKV_MAGIC {
        return Err(format!(
            "invalid RNKV0001 magic in {} (expected RNKV0001)",
            path.display()
        ));
    }
    let version = rd_u32_le(&hdr, 8);
    let flags = rd_u32_le(&hdr, 12);
    if version != 1 || (flags & !RNKV_KNOWN_FLAGS_MASK) != 0 {
        return Err(format!(
            "invalid RNKV0001 version={version} or flags=0x{flags:08x} in {}",
            path.display()
        ));
    }
    let ed25519_signed = (flags & RNKV_FLAG_SIGNED) != 0;
    let confidential_tpm2 = (flags & RNKV_FLAG_CONFIDENTIAL_TPM2) != 0;
    if confidential_tpm2 && !ed25519_signed {
        return Err(format!(
            "RNKV0001 CONFIDENTIAL_TPM2 requires SIGNED flag in {}",
            path.display()
        ));
    }
    let security_version = rd_u32_le(&hdr, 16);
    let num_chunks = rd_u32_le(&hdr, 28);
    let payload_bytes = rd_u64_le(&hdr, 40);
    let trailer_bytes = if confidential_tpm2 { RNKV_CONF_TRAILER_SIZE } else { 0 };
    let expected_len = (RNKV_HEADER_SIZE as u64)
        .checked_add(payload_bytes)
        .and_then(|v| v.checked_add(trailer_bytes));
    if expected_len != Some(file_len) {
        return Err(format!(
            "RNKV0001 size mismatch in {} (disk={file_len}, expected={expected_len:?})",
            path.display()
        ));
    }

    let mut expected_payload_sha256 = [0u8; 32];
    let mut expected_plaintext_sha256 = [0u8; 32];
    expected_payload_sha256.copy_from_slice(&hdr[80..112]);
    expected_plaintext_sha256.copy_from_slice(&hdr[112..144]);
    if !confidential_tpm2 && !ct_eq_32(&expected_payload_sha256, &expected_plaintext_sha256) {
        return Err(format!(
            "RNKV0001 plaintext_sha256 mismatch with payload_sha256 in {}",
            path.display()
        ));
    }

    let (file_digest, file_digest_512) = stream_verify_linear_artifact(
        &mut file,
        path,
        "RNKV0001",
        &hdr,
        file_len,
        &expected_payload_sha256,
        if confidential_tpm2 {
            Some(&RNKV_CONF_MAGIC)
        } else {
            None
        },
    )?;

    let name_raw = &hdr[144..160];
    let name_end = name_raw.iter().position(|&b| b == 0).unwrap_or(name_raw.len());
    let parsed_name = std::str::from_utf8(&name_raw[..name_end])
        .unwrap_or("")
        .trim();
    let name = if parsed_name.is_empty() {
        file_name_fallback(path, "vault.rnkv")
    } else {
        parsed_name.to_string()
    };

    let mut id_buf = [0u8; RNKV_ID_DOMAIN.len() + RNKV_HEADER_SIZE];
    id_buf[..RNKV_ID_DOMAIN.len()].copy_from_slice(RNKV_ID_DOMAIN);
    id_buf[RNKV_ID_DOMAIN.len()..].copy_from_slice(&hdr);
    let vault_id_sha256 = encode_sha256_hex(&sha256(&id_buf));
    let payload_sha256 = encode_sha256_hex(&expected_payload_sha256);
    let file_sha256 = encode_sha256_hex(&file_digest);
    let file_sha512 = encode_sha512_hex(&file_digest_512);

    Ok(VaultArtifact {
        name,
        path_display: file_name_fallback(path, "vault.rnkv"),
        file_bytes: file_len,
        file_sha256,
        file_sha512,
        vault_id_sha256,
        payload_sha256,
        num_chunks,
        ed25519_signed,
        confidential_tpm2,
        security_version,
    })
}

fn file_name_fallback(path: &Path, default_name: &str) -> String {
    path.file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(default_name)
        .to_string()
}

fn rd_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn rd_u64_le(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_sha512_hex(s: &str) -> bool {
    s.len() == 128 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn encode_sha512_hex(d: &[u8; 64]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(128);
    for &b in d {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0xF) as usize] as char);
    }
    s
}

// -----------------------------------------------------------------------------
// Clean-Room Streaming FIPS 180-4 SHA-256 (Constant Memory for Multi-GiB Models)
// -----------------------------------------------------------------------------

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

struct StreamingSha256 {
    state: [u32; 8],
    block: [u8; 64],
    block_len: usize,
    total_len: u64,
}

impl StreamingSha256 {
    fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            block: [0u8; 64],
            block_len: 0,
            total_len: 0,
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
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.block_len > 0 {
            let need = 64 - self.block_len;
            if data.len() < need {
                self.block[self.block_len..self.block_len + data.len()].copy_from_slice(data);
                self.block_len += data.len();
                return;
            }
            self.block[self.block_len..64].copy_from_slice(&data[..need]);
            let blk = self.block;
            self.compress(&blk);
            self.block_len = 0;
            data = &data[need..];
        }
        while data.len() >= 64 {
            let mut blk = [0u8; 64];
            blk.copy_from_slice(&data[..64]);
            self.compress(&blk);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.block[..data.len()].copy_from_slice(data);
            self.block_len = data.len();
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.block[self.block_len] = 0x80;
        self.block_len += 1;
        if self.block_len > 56 {
            for b in &mut self.block[self.block_len..64] {
                *b = 0;
            }
            let blk = self.block;
            self.compress(&blk);
            self.block = [0u8; 64];
        } else {
            for b in &mut self.block[self.block_len..56] {
                *b = 0;
            }
        }
        self.block[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let blk = self.block;
        self.compress(&blk);

        let mut out = [0u8; 32];
        for (i, &word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

fn stream_sha256_sha512_file_counted<R: Read>(
    reader: &mut R,
) -> Result<([u8; 32], [u8; 64], u64), String> {
    let mut hasher256 = StreamingSha256::new();
    let mut hasher512 = StackSha512::new();
    let mut total_len: u64 = 0;
    let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                total_len = total_len
                    .checked_add(n as u64)
                    .ok_or_else(|| "stream SHA-256/SHA-512 length overflow".to_string())?;
                hasher256.update(&buf[..n]);
                hasher512.update(&buf[..n]);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("stream read for SHA-256/SHA-512 failed: {e}")),
        }
    }
    Ok((hasher256.finalize(), hasher512.finalize(), total_len))
}

#[cfg(test)]
fn stream_sha256_file<R: Read>(reader: &mut R) -> Result<[u8; 32], String> {
    stream_sha256_sha512_file_counted(reader).map(|(digest, _, _)| digest)
}

// -----------------------------------------------------------------------------
// Zero-Crate Formatting Helpers (RFC 3339 UTC, RFC 4122 UUID, Base64URL, JSON)
// -----------------------------------------------------------------------------

/// Converts Unix epoch seconds to an RFC 3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`)
/// using Howard Hinnant's exact civil-from-days integer algorithm.
fn format_utc_rfc3339(unix_secs: u64) -> String {
    let secs_of_day = (unix_secs % 86_400) as u32;
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;

    let z = (unix_secs / 86_400) as i64 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let day = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let month = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = if month <= 2 { y + 1 } else { y };

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

fn derive_bom_uuid_urn(
    ts: &str,
    version: &str,
    binary_sha: &str,
    lock_sha: &str,
    model_sha: &str,
    lora_sha: &str,
    vault_sha: &str,
) -> String {
    let mut seed = Vec::with_capacity(256);
    seed.extend_from_slice(b"NULLPLANE-BOM-UUID-v1\0");
    for field in [ts, version, binary_sha, lock_sha, model_sha, lora_sha, vault_sha] {
        seed.extend_from_slice(&(field.len() as u32).to_be_bytes());
        seed.extend_from_slice(field.as_bytes());
    }
    let digest = sha256(&seed);
    let mut b = [0u8; 16];
    b.copy_from_slice(&digest[..16]);
    // Set RFC 4122 version 5 and variant 1 bits.
    b[6] = (b[6] & 0x0F) | 0x50;
    b[8] = (b[8] & 0x3F) | 0x80;
    format!(
        "urn:uuid:{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3],
        b[4], b[5],
        b[6], b[7],
        b[8], b[9],
        b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0C' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    // Minimal strict RFC 8259 recursive-descent JSON parser for verifying generated BOMs.
    #[derive(Debug, PartialEq)]
    enum JsonVal {
        Null,
        Bool(bool),
        Num(String),
        Str(String),
        Arr(Vec<JsonVal>),
        Obj(HashMap<String, JsonVal>),
    }

    impl JsonVal {
        fn as_obj(&self) -> &HashMap<String, JsonVal> {
            match self {
                Self::Obj(m) => m,
                other => panic!("expected JSON object, got {other:?}"),
            }
        }
        fn as_arr(&self) -> &[JsonVal] {
            match self {
                Self::Arr(v) => v,
                other => panic!("expected JSON array, got {other:?}"),
            }
        }
        fn as_str(&self) -> &str {
            match self {
                Self::Str(s) => s,
                other => panic!("expected JSON string, got {other:?}"),
            }
        }
    }

    struct JsonParser<'a> {
        b: &'a [u8],
        p: usize,
    }

    impl<'a> JsonParser<'a> {
        fn parse_all(input: &'a str) -> Result<JsonVal, String> {
            let mut parser = Self {
                b: input.as_bytes(),
                p: 0,
            };
            let v = parser.parse_val()?;
            parser.skip_ws();
            if parser.p != parser.b.len() {
                return Err(format!("trailing bytes at offset {}", parser.p));
            }
            Ok(v)
        }

        fn skip_ws(&mut self) {
            while self.p < self.b.len() && matches!(self.b[self.p], b' ' | b'\t' | b'\r' | b'\n') {
                self.p += 1;
            }
        }

        fn parse_val(&mut self) -> Result<JsonVal, String> {
            self.skip_ws();
            if self.p >= self.b.len() {
                return Err("unexpected EOF".into());
            }
            match self.b[self.p] {
                b'{' => self.parse_obj(),
                b'[' => self.parse_arr(),
                b'"' => Ok(JsonVal::Str(self.parse_str()?)),
                b't' => self.expect_lit(b"true", JsonVal::Bool(true)),
                b'f' => self.expect_lit(b"false", JsonVal::Bool(false)),
                b'n' => self.expect_lit(b"null", JsonVal::Null),
                b'-' | b'0'..=b'9' => self.parse_num(),
                c => Err(format!("unexpected byte 0x{c:02x} at offset {}", self.p)),
            }
        }

        fn expect_lit(&mut self, lit: &[u8], val: JsonVal) -> Result<JsonVal, String> {
            if self.b[self.p..].starts_with(lit) {
                self.p += lit.len();
                Ok(val)
            } else {
                Err(format!("invalid literal at offset {}", self.p))
            }
        }

        fn parse_str(&mut self) -> Result<String, String> {
            if self.p >= self.b.len() || self.b[self.p] != b'"' {
                return Err(format!("expected '\"' at {}", self.p));
            }
            self.p += 1;
            let mut out = String::new();
            while self.p < self.b.len() {
                let c = self.b[self.p];
                if c == b'"' {
                    self.p += 1;
                    return Ok(out);
                }
                if c == b'\\' {
                    self.p += 1;
                    if self.p >= self.b.len() {
                        return Err("unterminated escape".into());
                    }
                    match self.b[self.p] {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\x08'),
                        b'f' => out.push('\x0C'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            if self.p + 5 > self.b.len() {
                                return Err("truncated \\u escape".into());
                            }
                            let hx = std::str::from_utf8(&self.b[self.p + 1..self.p + 5])
                                .map_err(|_| "invalid utf8 in \\u")?;
                            let code = u32::from_str_radix(hx, 16)
                                .map_err(|_| "invalid hex in \\u")?;
                            let ch = char::from_u32(code).ok_or("invalid unicode scalar")?;
                            out.push(ch);
                            self.p += 4;
                        }
                        other => return Err(format!("bad escape 0x{other:02x}")),
                    }
                    self.p += 1;
                } else if c < 0x20 {
                    return Err(format!("unescaped control byte 0x{c:02x} at {}", self.p));
                } else {
                    let s = std::str::from_utf8(&self.b[self.p..]).map_err(|_| "bad utf8")?;
                    let ch = s.chars().next().ok_or("eof")?;
                    out.push(ch);
                    self.p += ch.len_utf8();
                }
            }
            Err("unterminated string".into())
        }

        fn parse_num(&mut self) -> Result<JsonVal, String> {
            let start = self.p;
            if self.b[self.p] == b'-' {
                self.p += 1;
            }
            let digits_start = self.p;
            while self.p < self.b.len() && self.b[self.p].is_ascii_digit() {
                self.p += 1;
            }
            if self.p == digits_start {
                return Err(format!("invalid number at {start}"));
            }
            let s = std::str::from_utf8(&self.b[start..self.p]).map_err(|_| "bad num")?;
            Ok(JsonVal::Num(s.to_string()))
        }

        fn parse_arr(&mut self) -> Result<JsonVal, String> {
            self.p += 1; // '['
            let mut items = Vec::new();
            self.skip_ws();
            if self.p < self.b.len() && self.b[self.p] == b']' {
                self.p += 1;
                return Ok(JsonVal::Arr(items));
            }
            loop {
                items.push(self.parse_val()?);
                self.skip_ws();
                if self.p < self.b.len() && self.b[self.p] == b',' {
                    self.p += 1;
                    continue;
                }
                if self.p < self.b.len() && self.b[self.p] == b']' {
                    self.p += 1;
                    return Ok(JsonVal::Arr(items));
                }
                return Err(format!("expected ',' or ']' at {}", self.p));
            }
        }

        fn parse_obj(&mut self) -> Result<JsonVal, String> {
            self.p += 1; // '{'
            let mut map = HashMap::new();
            self.skip_ws();
            if self.p < self.b.len() && self.b[self.p] == b'}' {
                self.p += 1;
                return Ok(JsonVal::Obj(map));
            }
            loop {
                self.skip_ws();
                let key = self.parse_str()?;
                self.skip_ws();
                if self.p >= self.b.len() || self.b[self.p] != b':' {
                    return Err(format!("expected ':' at {}", self.p));
                }
                self.p += 1;
                let val = self.parse_val()?;
                if map.insert(key.clone(), val).is_some() {
                    return Err(format!("duplicate JSON key '{key}'"));
                }
                self.skip_ws();
                if self.p < self.b.len() && self.b[self.p] == b',' {
                    self.p += 1;
                    continue;
                }
                if self.p < self.b.len() && self.b[self.p] == b'}' {
                    self.p += 1;
                    return Ok(JsonVal::Obj(map));
                }
                return Err(format!("expected ',' or '}}' at {}", self.p));
            }
        }
    }

    fn compute_test_merkle_root(payload: &[u8], chunk_bytes: usize) -> [u8; 32] {
        let n_chunks = if payload.is_empty() {
            1
        } else {
            payload.len().div_ceil(chunk_bytes)
        };
        let mut root = StreamingSha256::new();
        root.update(&[0x01u8]);
        root.update(&(n_chunks as u32).to_le_bytes());
        for idx in 0..n_chunks {
            let start = idx * chunk_bytes;
            let end = (start + chunk_bytes).min(payload.len());
            let mut lh = StreamingSha256::new();
            lh.update(&[0x00u8]);
            lh.update(&(idx as u32).to_le_bytes());
            if start < end {
                lh.update(&payload[start..end]);
            }
            root.update(&lh.finalize());
        }
        root.finalize()
    }

    fn make_synthetic_rnlm_with_payload(
        name: &str,
        seed: &[u8; 32],
        payload: &[u8],
        merkle: bool,
        chunk_bytes: u32,
    ) -> Vec<u8> {
        let mut img = vec![0u8; RNLM_HEADER_SIZE + payload.len()];
        img[RNLM_HEADER_SIZE..].copy_from_slice(payload);
        img[0..8].copy_from_slice(&RNLM_MAGIC);
        img[8..12].copy_from_slice(&1u32.to_le_bytes());
        let flags = if merkle {
            RNLM_FLAG_MERKLE_SHA256 | RNLM_FLAG_ED25519_SIGNED
        } else {
            RNLM_FLAG_ED25519_SIGNED
        };
        img[12..16].copy_from_slice(&flags.to_le_bytes());
        let img_len = img.len() as u64;
        img[16..24].copy_from_slice(&img_len.to_le_bytes());
        if merkle {
            let n_chunks = if payload.is_empty() {
                1u32
            } else {
                payload.len().div_ceil(chunk_bytes as usize) as u32
            };
            img[32..36].copy_from_slice(&chunk_bytes.to_le_bytes());
            img[36..40].copy_from_slice(&n_chunks.to_le_bytes());
            let payload_root = compute_test_merkle_root(payload, chunk_bytes as usize);
            img[168..200].copy_from_slice(&payload_root);
        }
        let linear_digest = sha256(payload);
        img[200..232].copy_from_slice(&linear_digest);
        let nb = name.as_bytes();
        img[232..232 + nb.len()].copy_from_slice(nb);
        img[296..328].copy_from_slice(seed);
        img[360..364].copy_from_slice(&7u32.to_le_bytes());
        img
    }

    fn make_synthetic_rnlm(name: &str, seed: &[u8; 32]) -> Vec<u8> {
        let payload = [0x5Au8; 64];
        make_synthetic_rnlm_with_payload(name, seed, &payload, true, 4096)
    }

    fn make_synthetic_rnla(seed: &[u8; 32]) -> Vec<u8> {
        let payload_len = 32usize;
        let mut img = vec![0u8; RNLA_HEADER_SIZE + payload_len];
        for (i, b) in img[RNLA_HEADER_SIZE..].iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(17).wrapping_add(3);
        }
        img[0..8].copy_from_slice(&RNLA_MAGIC);
        img[8..12].copy_from_slice(&1u32.to_le_bytes());
        img[12..16].copy_from_slice(&0u32.to_le_bytes());
        img[16..18].copy_from_slice(&8u16.to_le_bytes());
        img[36..40].copy_from_slice(&4u32.to_le_bytes());
        img[40..44].copy_from_slice(&3u32.to_le_bytes());
        img[48..56].copy_from_slice(&(payload_len as u64).to_le_bytes());
        let payload_hash = sha256(&img[RNLA_HEADER_SIZE..]);
        img[88..120].copy_from_slice(&payload_hash);
        img[120..152].copy_from_slice(&payload_hash);
        img[160..192].copy_from_slice(seed);
        img
    }

    fn make_synthetic_rnkv(name: &str, seed: &[u8; 32]) -> Vec<u8> {
        let payload_len = 48usize;
        let mut img = vec![0u8; RNKV_HEADER_SIZE + payload_len];
        for (i, b) in img[RNKV_HEADER_SIZE..].iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(29).wrapping_add(11);
        }
        img[0..8].copy_from_slice(&RNKV_MAGIC);
        img[8..12].copy_from_slice(&1u32.to_le_bytes());
        img[12..16].copy_from_slice(&0u32.to_le_bytes());
        img[16..20].copy_from_slice(&2u32.to_le_bytes());
        img[28..32].copy_from_slice(&12u32.to_le_bytes());
        img[40..48].copy_from_slice(&(payload_len as u64).to_le_bytes());
        let payload_hash = sha256(&img[RNKV_HEADER_SIZE..]);
        img[80..112].copy_from_slice(&payload_hash);
        img[112..144].copy_from_slice(&payload_hash);
        let nb = name.as_bytes();
        img[144..144 + nb.len()].copy_from_slice(nb);
        img[160..192].copy_from_slice(seed);
        img
    }

    #[test]
    fn streaming_sha256_matches_single_shot() {
        for len in [0usize, 1, 55, 56, 63, 64, 65, 128, 100_003] {
            let data: Vec<u8> = (0..len).map(|i| ((i * 37 + 13) & 0xFF) as u8).collect();
            let expected = sha256(&data);
            let mut cursor = std::io::Cursor::new(data);
            let got = stream_sha256_file(&mut cursor).unwrap();
            assert_eq!(got, expected, "mismatch for len={len}");
        }
    }

    #[test]
    fn formats_utc_rfc3339_accurately() {
        assert_eq!(format_utc_rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_utc_rfc3339(1_709_164_800), "2024-02-29T00:00:00Z");
        assert_eq!(format_utc_rfc3339(1_798_243_200), "2026-12-26T00:00:00Z");
    }

    #[test]
    fn generates_valid_cyclonedx_16_sbom_cbom_with_zero_external_deps() {
        let pid = std::process::id();
        let lock_path = std::env::temp_dir().join(format!("rn_sbom_lock_{pid}.lock"));
        std::fs::write(
            &lock_path,
            "version = 4\n\n[[package]]\nname = \"nullplane\"\nversion = \"0.9.0\"\n",
        )
        .unwrap();

        let opts = SbomOptions {
            format: SbomFormat::CycloneDx16,
            cargo_lock_path: Some(lock_path.clone()),
            ..SbomOptions::default()
        };
        let json_str = generate_sbom_json(&opts).expect("generate CycloneDX 1.6");
        let _ = std::fs::remove_file(&lock_path);

        let root = JsonParser::parse_all(&json_str).expect("valid RFC 8259 JSON");
        let obj = root.as_obj();
        assert_eq!(obj.get("bomFormat").unwrap().as_str(), "CycloneDX");
        assert_eq!(obj.get("specVersion").unwrap().as_str(), "1.6");
        assert!(obj.get("serialNumber").unwrap().as_str().starts_with("urn:uuid:"));

        // Verify externalDependencies == 0 in metadata.properties AND empty dependsOn[]
        let meta = obj.get("metadata").unwrap().as_obj();
        let meta_props = meta.get("properties").unwrap().as_arr();
        let ext_prop = meta_props
            .iter()
            .find(|p| p.as_obj().get("name").unwrap().as_str() == "externalDependencies")
            .expect("externalDependencies property present");
        assert_eq!(ext_prop.as_obj().get("value").unwrap().as_str(), "0");

        let deps = obj.get("dependencies").unwrap().as_arr();
        assert_eq!(deps.len(), 1);
        assert!(deps[0].as_obj().get("dependsOn").unwrap().as_arr().is_empty());

        // Verify zero-custom-encryption CBOM: keyless FIPS 180-4 SHA-256 & SHA-512 + external --tls-offload ONLY
        let comps = obj.get("components").unwrap().as_arr();
        let has_oid = |oid: &str| {
            comps.iter().any(|c| {
                c.as_obj()
                    .get("cryptoProperties")
                    .and_then(|cp| cp.as_obj().get("oid"))
                    .map(|v| v.as_str() == oid)
                    .unwrap_or(false)
            })
        };
        assert!(has_oid("2.16.840.1.101.3.4.2.1"), "SHA-256 OID required");
        assert!(has_oid("2.16.840.1.101.3.4.2.3"), "SHA-512 OID required");
        assert!(!has_oid("1.2.840.113549.1.9.16.3.18"), "no custom ChaCha20-Poly1305");
        assert!(!has_oid("1.3.101.112"), "no custom Ed25519");
        assert!(!has_oid("2.16.840.1.101.3.4.4.2"), "no custom ML-KEM");
        assert!(!has_oid("2.16.840.1.101.3.4.3.18"), "no custom ML-DSA");
        assert!(json_str.contains("--tls-offload"));
        assert!(json_str.contains("FIPS 140-3 CMVP"));
        assert!(json_str.contains("nullplane:customEncryption"));
        assert!(json_str.contains("#![forbid(unsafe_code)]"));
        // Without AI model/lora/vault components, annotation emits SBOM/CBOM (not AIBOM).
        assert!(json_str.contains("BSI TR-03183-2 SBOM/CBOM for nullplane"));
        assert!(!json_str.contains("SBOM/CBOM/AIBOM"));
    }

    #[test]
    fn generates_cyclonedx_with_aibom_and_rejects_custom_sign_key() {
        let pid = std::process::id();
        let seed = [0x42u8; 32];
        let tmp = std::env::temp_dir();

        let model_path = tmp.join(format!("rn_sbom_model_{pid}.rnlm"));
        let lora_path = tmp.join(format!("rn_sbom_lora_{pid}.rnla"));
        let vault_path = tmp.join(format!("rn_sbom_vault_{pid}.rnkv"));
        let out_path = tmp.join(format!("rn_sbom_out_{pid}.cdx.json"));

        std::fs::write(&model_path, make_synthetic_rnlm("guard-qwen-test", &seed)).unwrap();
        std::fs::write(&lora_path, make_synthetic_rnla(&seed)).unwrap();
        std::fs::write(&vault_path, make_synthetic_rnkv("kritis-sop", &seed)).unwrap();

        let args = vec![
            "--format".to_string(),
            "cyclonedx".to_string(),
            "--model".to_string(),
            model_path.display().to_string(),
            "--lora".to_string(),
            lora_path.display().to_string(),
            "--vault".to_string(),
            vault_path.display().to_string(),
            "--transport-profile".to_string(),
            "fips_offload_proxy_v2".to_string(),
            "-o".to_string(),
            out_path.display().to_string(),
        ];

        run_sbom(&args).expect("run_sbom AIBOM succeeds");
        let bom_json = std::fs::read_to_string(&out_path).unwrap();

        let parsed = JsonParser::parse_all(&bom_json).expect("BOM JSON valid");
        let obj = parsed.as_obj();
        assert!(bom_json.contains("BSI TR-03183-2 SBOM/CBOM/AIBOM for nullplane"));
        let comps = obj.get("components").unwrap().as_arr();
        assert!(comps.iter().any(|c| c.as_obj().get("name").unwrap().as_str() == "guard-qwen-test"));
        assert!(comps.iter().any(|c| c.as_obj().get("bom-ref").unwrap().as_str().starts_with("aibom:lora:")));
        assert!(comps.iter().any(|c| c.as_obj().get("name").unwrap().as_str() == "kritis-sop"));
        let mut seen_aibom_paths = 0usize;
        for c in comps {
            if let Some(props) = c.as_obj().get("properties").map(|v| v.as_arr()) {
                for p in props {
                    if p.as_obj().get("name").map(|v| v.as_str()) == Some("nullplane:aibom:path") {
                        seen_aibom_paths += 1;
                        let val = p.as_obj().get("value").unwrap().as_str();
                        assert!(
                            !val.contains('/') && !val.contains('\\'),
                            "AIBOM path property must be basename-only (no host directory leak): {val}"
                        );
                    }
                }
            }
        }
        assert_eq!(seen_aibom_paths, 3, "expected all 3 AIBOM path properties to be verified");

        // --sign-key and builtin_pq_tls13 fail closed cleanly directing to cosign / --tls-offload
        let sign_err = parse_sbom_args(&["--sign-key".into(), "/tmp/k.key".into()])
            .expect_err("--sign-key must fail closed in zero-custom-crypto builds");
        assert!(sign_err.contains("cosign"), "{sign_err}");
        let prof_err = parse_sbom_args(&["--transport-profile".into(), "builtin_pq_tls13".into()])
            .expect_err("builtin_pq_tls13 must fail closed");
        assert!(prof_err.contains("hand-rolled TLS"), "{prof_err}");

        let _ = std::fs::remove_file(&model_path);
        let _ = std::fs::remove_file(&lora_path);
        let _ = std::fs::remove_file(&vault_path);
        let _ = std::fs::remove_file(&out_path);
    }

    #[test]
    fn generates_valid_spdx_23_json_and_rejects_external_crate_lockfile() {
        let pid = std::process::id();
        let spdx_opts = SbomOptions {
            format: SbomFormat::Spdx23,
            ..SbomOptions::default()
        };
        let spdx_json = generate_sbom_json(&spdx_opts).expect("generate SPDX 2.3");
        let parsed = JsonParser::parse_all(&spdx_json).expect("valid SPDX JSON");
        assert_eq!(parsed.as_obj().get("spdxVersion").unwrap().as_str(), "SPDX-2.3");
        assert!(spdx_json.contains("externalDependencies: 0"));
        assert!(spdx_json.contains("BSI TR-03183-2 SBOM/CBOM |"));
        assert!(!spdx_json.contains("SBOM/CBOM/AIBOM"));

        // Fail closed if Cargo.lock contains any third-party dependency!
        let bad_lock = std::env::temp_dir().join(format!("rn_sbom_bad_{pid}.lock"));
        std::fs::write(
            &bad_lock,
            "version = 4\n\n[[package]]\nname = \"nullplane\"\nversion = \"0.9.0\"\n\n[[package]]\nname = \"evil-dep\"\nversion = \"0.1.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
        )
        .unwrap();
        let bad_opts = SbomOptions {
            cargo_lock_path: Some(bad_lock.clone()),
            ..SbomOptions::default()
        };
        assert!(generate_sbom_json(&bad_opts).is_err());
        let _ = std::fs::remove_file(&bad_lock);
    }

    #[test]
    fn cargo_lock_parser_rejects_comments_whitespace_source_deps_and_duplicates() {
        // Valid with trailing comment and compact key=val syntax
        let ok_lock = "version = 4 # lockfile v4\n\n[[package]] # root\nname=\"nullplane\" # crate\nversion=\"0.9.0\"\n";
        assert_eq!(count_external_packages_in_cargo_lock(ok_lock), Ok(0));

        // Second [[package]] with trailing comment and compact name="evil" MUST fail closed
        let comment_evil = "version = 4\n[[package]]\nname = \"nullplane\"\nversion = \"0.9.0\"\n[[package]] # c\nname=\"evil\"\nversion=\"1.0.0\"\n";
        assert!(count_external_packages_in_cargo_lock(comment_evil).is_err());

        // Single package with compact name="evil" MUST fail closed
        let single_evil = "version = 4\n[[package]] # c\nname=\"evil\"\nversion=\"1.0.0\"\n";
        assert!(count_external_packages_in_cargo_lock(single_evil).is_err());

        // Compact source="registry+..." (even inside nullplane, and with '#' inside quotes) MUST fail closed
        let compact_source = "version = 4\n[[package]]\nname=\"nullplane\"\nversion=\"0.9.0\"\nsource=\"registry+https://github.com/rust-lang/crates.io-index#frag\"\n";
        assert!(count_external_packages_in_cargo_lock(compact_source).is_err());

        // dependencies key/array MUST fail closed (non-empty and empty)
        let with_deps = "version = 4\n[[package]]\nname = \"nullplane\"\nversion = \"0.9.0\"\ndependencies = [\"evil 1.0\"]\n";
        assert!(count_external_packages_in_cargo_lock(with_deps).is_err());
        let with_empty_deps = "version = 4\n[[package]]\nname = \"nullplane\"\nversion = \"0.9.0\"\ndependencies = []\n";
        assert!(count_external_packages_in_cargo_lock(with_empty_deps).is_err());

        // Second [[package]] even with the same root name MUST fail closed
        let dup_root = "version = 4\n[[package]]\nname = \"nullplane\"\nversion = \"0.9.0\"\n[[package]]\nname = \"nullplane\"\nversion = \"0.9.0\"\n";
        assert!(count_external_packages_in_cargo_lock(dup_root).is_err());
    }

    #[test]
    fn rejects_tampered_aibom_payloads_with_valid_header_signatures() {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "rn_sbom_payload_tamper_{}_{ts}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let seed = [0x77u8; 32];

        // 1. Multi-chunk Merkle RNLM: valid succeeds, flipping 1 byte in chunk 2 fails closed!
        let multi_payload: Vec<u8> = (0..10_000usize).map(|i| ((i * 31 + 7) & 0xFF) as u8).collect();
        let good_merkle =
            make_synthetic_rnlm_with_payload("multi-chunk", &seed, &multi_payload, true, 4096);
        let merkle_path = dir.join("multi.rnlm");
        std::fs::write(&merkle_path, &good_merkle).unwrap();
        assert!(inspect_and_hash_rnlm(&merkle_path).is_ok());

        let mut bad_merkle = good_merkle;
        bad_merkle[RNLM_HEADER_SIZE + 9000] ^= 0x80; // Corrupt payload byte without touching header/sig
        std::fs::write(&merkle_path, &bad_merkle).unwrap();
        let err = inspect_and_hash_rnlm(&merkle_path)
            .expect_err("corrupted Merkle RNLM payload must fail closed");
        assert!(err.contains("MISMATCH"));

        // 2. Linear (non-Merkle) RNLM: valid succeeds, flipping 1 payload byte fails closed!
        let good_lin =
            make_synthetic_rnlm_with_payload("linear-model", &seed, &multi_payload[..512], false, 0);
        let lin_path = dir.join("linear.rnlm");
        std::fs::write(&lin_path, &good_lin).unwrap();
        assert!(inspect_and_hash_rnlm(&lin_path).is_ok());

        let mut bad_lin = good_lin;
        bad_lin[RNLM_HEADER_SIZE + 17] ^= 0x01;
        std::fs::write(&lin_path, &bad_lin).unwrap();
        let err = inspect_and_hash_rnlm(&lin_path)
            .expect_err("corrupted linear RNLM payload must fail closed");
        assert!(err.contains("MISMATCH"));

        // 3. RNLA payload tamper with valid header Ed25519 signature MUST fail closed!
        let mut bad_lora = make_synthetic_rnla(&seed);
        bad_lora[RNLA_HEADER_SIZE + 5] ^= 0x40;
        let lora_path = dir.join("tampered.rnla");
        std::fs::write(&lora_path, &bad_lora).unwrap();
        let err = inspect_and_hash_rnla(&lora_path)
            .expect_err("corrupted RNLA payload must fail closed");
        assert!(err.contains("MISMATCH"));

        // 4. RNKV payload tamper with valid header Ed25519 signature MUST fail closed!
        let mut bad_vault = make_synthetic_rnkv("tampered-vault", &seed);
        bad_vault[RNKV_HEADER_SIZE + 12] ^= 0x20;
        let vault_path = dir.join("tampered.rnkv");
        std::fs::write(&vault_path, &bad_vault).unwrap();
        let err = inspect_and_hash_rnkv(&vault_path)
            .expect_err("corrupted RNKV payload must fail closed");
        assert!(err.contains("MISMATCH"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_regular_file_nofollow_is_atomic_0600_and_preserves_hardlinks() {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "rn_sbom_atomic_write_{}_{ts}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let out_path = dir.join("bom.cdx.json");
        let hardlink_path = dir.join("existing_hardlink.json");
        std::fs::write(&out_path, b"OLD_CONTENT").unwrap();
        std::fs::hard_link(&out_path, &hardlink_path).unwrap();

        write_regular_file_nofollow(&out_path, b"NEW_ATOMIC_SBOM")
            .expect("atomic write should succeed");
        assert_eq!(std::fs::read(&out_path).unwrap(), b"NEW_ATOMIC_SBOM");
        assert_eq!(
            std::fs::read(&hardlink_path).unwrap(),
            b"OLD_CONTENT",
            "atomic rename must NOT overwrite pre-existing hardlink inode in place"
        );
        #[cfg(unix)]
        {
            let mode = std::fs::symlink_metadata(&out_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "atomic SBOM temp file must be created 0600");

            // Pre-existing symlink target MUST be rejected fail-closed without leaving temp files
            let real_target = dir.join("real_target.json");
            let sym_path = dir.join("sym_out.json");
            std::fs::write(&real_target, b"PROTECTED").unwrap();
            std::os::unix::fs::symlink(&real_target, &sym_path).unwrap();
            assert!(write_regular_file_nofollow(&sym_path, b"OVERWRITE").is_err());
            assert_eq!(std::fs::read(&real_target).unwrap(), b"PROTECTED");
        }

        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".sbom.tmp."))
            .collect();
        assert!(leftovers.is_empty(), "leftover temp files found: {leftovers:?}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_sbom_r3_spdx_copyright_depends_on_and_rnlm_flags_bit16_17() {
        assert_eq!(RNLM_KNOWN_FLAGS_MASK, 0x0003_FFFF);
        assert_ne!(RNLM_SIGNED_TAIL_FLAGS & (1 << 16), 0);

        let a = BomArtifacts {
            version: env!("CARGO_PKG_VERSION"),
            timestamp_utc: "2026-12-27T18:00:00Z".to_string(),
            serial_urn: "urn:uuid:00000000-0000-4000-8000-000000000001".to_string(),
            target_arch: "x86_64",
            target_os: "linux",
            binary_sha256: "a".repeat(64),
            binary_sha512: "f".repeat(128),
            transport_profile: TransportProfile::FipsOffloadProxyV2,
            cargo_lock: CargoLockAudit {
                sha256_hex: "b".repeat(64),
                external_dependencies: 0,
                verified_from_file: true,
            },
            model: Some(ModelArtifact {
                path_display: "model.rnlm".to_string(),
                name: "test-model".to_string(),
                file_bytes: 512,
                file_sha256: "c".repeat(64),
                file_sha512: "d".repeat(128),
                model_id_sha256: "d".repeat(64),
                payload_digest_sha256: "e".repeat(64),
                security_version: 1,
                merkle: true,
                ed25519_signed: true,
                confidential_tpm2: false,
                gated_deltanet: false,
            }),
            lora: None,
            vault: None,
        };
        let spdx = render_spdx_23_unsigned(&a);
        assert!(spdx.contains("\"copyrightText\": \"Copyright (c) Nullplane Contributors\""));
        assert!(spdx.contains("\"copyrightText\": \"NOASSERTION\""));
        assert!(spdx.contains("\"relationshipType\": \"DEPENDS_ON\""));
        assert!(!spdx.contains("\"relationshipType\": \"STATIC_LINK\""));
        assert!(spdx.contains("BSI TR-03183-2 SBOM/CBOM/AIBOM |"));
    }

    #[test]
    fn test_v634_sbom_honest_tls_claim_armv8a_sha512_supplier_and_cbom_levels() {
        let a = BomArtifacts {
            serial_urn: "urn:uuid:00000000-0000-4000-8000-000000000001".to_string(),
            timestamp_utc: "2026-04-20T00:00:00Z".to_string(),
            version: "6.3.4",
            target_arch: "aarch64",
            target_os: "linux",
            binary_sha256: "a".repeat(64),
            binary_sha512: "f".repeat(128),
            transport_profile: TransportProfile::FipsOffloadProxyV2,
            cargo_lock: CargoLockAudit {
                sha256_hex: "b".repeat(64),
                external_dependencies: 0,
                verified_from_file: true,
            },
            model: None,
            lora: None,
            vault: None,
        };
        let cdx = render_cyclonedx_16_unsigned(&a);
        assert!(!cdx.contains("BSI TR-02102-2 compliant"), "false BSI TR-02102-2 claim must be removed");
        assert!(!cdx.contains("tls13-builtin"), "built-in TLS must not be emitted");
        assert!(cdx.contains("--tls-offload"), "honest --tls-offload guidance expected");
        assert!(cdx.contains("armv8-a"), "aarch64 must map to armv8-a: {cdx}");
        assert!(cdx.contains("\"alg\": \"SHA-512\""), "SHA-512 hash missing");
        assert!(cdx.contains("\"externalReferences\""), "externalReferences missing");
        assert!(cdx.contains("\"type\": \"vcs\""), "vcs externalReference missing");
        assert!(cdx.contains("\"type\": \"distribution\""), "distribution externalReference missing");
        assert!(cdx.contains("\"supplier\""), "supplier missing");
        assert!(cdx.contains("security@nullplane.dev"), "supplier contact email missing");
        assert!(cdx.contains("\"nistQuantumSecurityLevel\": 2"), "SHA-256 must have nistQuantumSecurityLevel 2");
        assert!(cdx.contains("\"nistQuantumSecurityLevel\": 3"), "SHA-512 must have nistQuantumSecurityLevel 3");
    }
}
