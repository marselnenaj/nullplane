//! Clean-Room Zero-Crate `#![forbid(unsafe_code)]` HAProxy PROXY Protocol v2 Binary Parser
//! & Hardened Unix Domain Socket Boundary Validator (`--tls-offload`).
//!
//! Enables regulated enterprise deployments (BaFin / EU DORA / BSI TR-02102-2 / FIPS 140-3 CMVP)
//! to terminate external TLS 1.3 + PKCS#11 HSM mTLS on an accredited FIPS boundary appliance
//! (HAProxy-FIPS / Envoy-FIPS) and forward client attribution and verified mTLS identity over a
//! `0600`/`0660` Unix Domain Socket (`/run/nullplane/ingress.sock`) while preserving
//! `#![forbid(unsafe_code)]` and zero external crate dependencies inside `nullplane`.
//!
//! Security Invariants (Strictly Fail-Closed):
//! - Rejects any non-PROXY v2 preamble (e.g. raw HTTP or raw TLS ClientHello bytes).
//! - Rejects protocol version != 2, unknown commands (only `LOCAL=0x0` and `PROXY=0x1` allowed),
//!   unknown address families/protocols, invalid family/protocol combinations, and `PROXY` with
//!   `AF_UNSPEC` (no client identity).
//! - Enforces hard ceiling `MAX_PROXY_V2_PAYLOAD_LEN = 2048` bytes BEFORE reading the payload.
//! - Rejects truncated headers, truncated address blocks, truncated TLVs, truncated nested SSL
//!   sub-TLVs, duplicate `PP2_TYPE_SSL` / `PP2_TYPE_CRC32C` / CN / cipher / cert-hash TLVs, and
//!   unknown `PP2_CLIENT_*` flag bits.
//! - Verifies `PP2_TYPE_CRC32C (0x03)` (Castagnoli) whenever present.
//! - Prevents the classic `verify optional` bypass: `ssl_verified` is `true` ONLY when
//!   `PP2_CLIENT_SSL (0x01)` is set AND (`PP2_CLIENT_CERT_CONN (0x02)` or
//!   `PP2_CLIENT_CERT_SESS (0x04)`) is set AND `verify == 0`.
//! - Never surfaces unverified `ssl_cn` or `ssl_client_cert_sha256` when `!ssl_verified`.
//! - Rejects control characters, CRLF, NUL, and Unicode bidi overrides in `PP2_SUBTYPE_SSL_CN`,
//!   `PP2_SUBTYPE_SSL_CIPHER`, `PP2_SUBTYPE_SSL_VERSION`, and UNIX socket paths.
//! - When `require_mtls == true`, rejects BOTH `LOCAL` healthchecks and any `PROXY` frame without
//!   `ssl_verified == true`.
//! - `validate_uds_socket_mode` uses `symlink_metadata` (never follows symlinks), requires an
//!   actual Unix domain socket (`is_socket()`), and enforces exact mode `0600` or `0660` with
//!   zero world, execute, or SUID/SGID/sticky bits.

#![forbid(unsafe_code)]

use crate::platform;
use std::io::{ErrorKind, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

/// 12-byte HAProxy PROXY Protocol v2 binary signature (`\r\n\r\n\0\r\nQUIT\n`).
pub const PROXY_V2_SIG: [u8; 12] = *b"\r\n\r\n\0\r\nQUIT\n";

/// Fixed binary preamble size: 12 B signature + 1 B ver_cmd + 1 B fam_proto + 2 B payload length.
pub const PROXY_V2_HEADER_LEN: usize = 16;

/// Hard fail-closed upper bound on PROXY Protocol v2 payload (address block + TLVs).
pub const MAX_PROXY_V2_PAYLOAD_LEN: usize = 2048;

/// PROXY Protocol version nibble (v2).
pub const PP2_VERSION: u8 = 0x2;

/// Command nibble: local connection / healthcheck (not relayed from a remote client).
pub const PP2_CMD_LOCAL: u8 = 0x0;
/// Command nibble: proxied client connection with address block.
pub const PP2_CMD_PROXY: u8 = 0x1;

/// Address family nibbles.
pub const PP2_FAM_UNSPEC: u8 = 0x0;
pub const PP2_FAM_INET: u8 = 0x1;
pub const PP2_FAM_INET6: u8 = 0x2;
pub const PP2_FAM_UNIX: u8 = 0x3;

/// Transport protocol nibbles.
pub const PP2_PROTO_UNSPEC: u8 = 0x0;
pub const PP2_PROTO_STREAM: u8 = 0x1;
pub const PP2_PROTO_DGRAM: u8 = 0x2;

/// Standard PROXY Protocol v2 TLV types.
#[allow(dead_code)]
pub const PP2_TYPE_ALPN: u8 = 0x01;
#[allow(dead_code)]
pub const PP2_TYPE_AUTHORITY: u8 = 0x02;
pub const PP2_TYPE_CRC32C: u8 = 0x03;
#[allow(dead_code)]
pub const PP2_TYPE_NOOP: u8 = 0x04;
#[allow(dead_code)]
pub const PP2_TYPE_UNIQUE_ID: u8 = 0x05;
pub const PP2_TYPE_SSL: u8 = 0x20;

/// Nested SSL sub-TLV types inside `PP2_TYPE_SSL (0x20)`.
pub const PP2_SUBTYPE_SSL_VERSION: u8 = 0x21;
pub const PP2_SUBTYPE_SSL_CN: u8 = 0x22;
pub const PP2_SUBTYPE_SSL_CIPHER: u8 = 0x23;
#[allow(dead_code)]
pub const PP2_SUBTYPE_SSL_SIG_ALG: u8 = 0x24;
#[allow(dead_code)]
pub const PP2_SUBTYPE_SSL_KEY_ALG: u8 = 0x25;
#[allow(dead_code)]
pub const PP2_SUBTYPE_SSL_GROUP: u8 = 0x26;

/// `PP2_TYPE_SSL` client bitmask flags.
pub const PP2_CLIENT_SSL: u8 = 0x01;
pub const PP2_CLIENT_CERT_CONN: u8 = 0x02;
pub const PP2_CLIENT_CERT_SESS: u8 = 0x04;
const PP2_CLIENT_KNOWN_MASK: u8 = PP2_CLIENT_SSL | PP2_CLIENT_CERT_CONN | PP2_CLIENT_CERT_SESS;

/// Nullplane custom PROXY Protocol v2 TLV (standard custom range `0xE0..=0xEF`) carrying the
/// verified mTLS client certificate SHA-256 fingerprint (either 32 raw bytes or 64 ASCII hex chars),
/// matching `set-proxy-v2-tlv-fmt(0xE0) %[ssl_c_der,sha2(256),hex]` in `haproxy-fips-mtls.cfg`.
pub const PP2_TYPE_NULLPLANE_CERT_SHA256: u8 = 0xE0;

const ADDR_LEN_INET: usize = 12;
const ADDR_LEN_INET6: usize = 36;
const ADDR_LEN_UNIX: usize = 216;
const MAX_SSL_CN_LEN: usize = 256;
const MAX_SSL_CIPHER_LEN: usize = 128;
const MAX_SSL_VERSION_LEN: usize = 32;

/// Parsed, fail-closed HAProxy PROXY Protocol v2 header metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProxyV2Header {
    pub client_ip: String,
    pub client_port: u16,
    pub server_port: u16,
    pub ssl_verified: bool,
    pub ssl_cn: Option<String>,
    pub ssl_client_cert_sha256: Option<String>,
    pub ssl_cipher: Option<String>,
    pub ssl_version: Option<String>,
    pub is_local_healthcheck: bool,
}

/// Reads and strictly validates a single HAProxy PROXY Protocol v2 header from `reader`.
///
/// Consumes **exact** header bytes (`16 + payload_len`) so subsequent application protocol bytes
/// (HTTP/1.1, OT/SCADA, etc.) remain untouched in `reader`.
///
/// When `require_mtls == true`, fails closed unless the connection is a `PROXY` frame carrying a
/// `PP2_TYPE_SSL` TLV with `PP2_CLIENT_SSL`, a presented client certificate (`PP2_CLIENT_CERT_CONN`
/// or `PP2_CLIENT_CERT_SESS`), and `verify == 0`.
pub fn read_proxy_v2_header<R: Read>(
    reader: &mut R,
    require_mtls: bool,
) -> Result<ProxyV2Header, String> {
    let mut frame = [0u8; PROXY_V2_HEADER_LEN + MAX_PROXY_V2_PAYLOAD_LEN];
    read_exact_retry(reader, &mut frame[..PROXY_V2_HEADER_LEN], "PROXY v2 fixed header")?;

    // Validate signature, version, command, family/protocol, and payload ceiling BEFORE reading body.
    let payload_len = validate_fixed_preamble(&frame[..PROXY_V2_HEADER_LEN])?;

    if payload_len > 0 {
        read_exact_retry(
            reader,
            &mut frame[PROXY_V2_HEADER_LEN..PROXY_V2_HEADER_LEN + payload_len],
            "PROXY v2 payload",
        )?;
    }

    let total_len = PROXY_V2_HEADER_LEN + payload_len;
    parse_proxy_v2_frame(&frame[..total_len], require_mtls)
}

/// Parses a complete PROXY Protocol v2 frame slice (`16 + payload_len` exact bytes).
#[allow(dead_code)]
pub fn parse_proxy_v2_frame(frame: &[u8], require_mtls: bool) -> Result<ProxyV2Header, String> {
    if frame.len() < PROXY_V2_HEADER_LEN {
        return Err(format!(
            "truncated PROXY v2 header: got {} bytes, need at least {PROXY_V2_HEADER_LEN}",
            frame.len()
        ));
    }

    let payload_len = validate_fixed_preamble(&frame[..PROXY_V2_HEADER_LEN])?;
    let expected_total = PROXY_V2_HEADER_LEN
        .checked_add(payload_len)
        .ok_or_else(|| "PROXY v2 length overflow".to_string())?;
    if frame.len() < expected_total {
        return Err(format!(
            "truncated PROXY v2 payload: declared {payload_len} bytes, got {}",
            frame.len() - PROXY_V2_HEADER_LEN
        ));
    }
    if frame.len() > expected_total {
        return Err(format!(
            "unexpected trailing bytes in PROXY v2 frame: expected {expected_total}, got {}",
            frame.len()
        ));
    }

    let cmd = frame[12] & 0x0F;
    let fam = frame[13] >> 4;
    let payload = &frame[PROXY_V2_HEADER_LEN..expected_total];

    let addr_len = match fam {
        PP2_FAM_UNSPEC => 0,
        PP2_FAM_INET => ADDR_LEN_INET,
        PP2_FAM_INET6 => ADDR_LEN_INET6,
        PP2_FAM_UNIX => ADDR_LEN_UNIX,
        _ => return Err(format!("unsupported PROXY v2 address family 0x{fam:x}")),
    };

    if payload.len() < addr_len {
        return Err(format!(
            "truncated PROXY v2 address block for family 0x{fam:x}: need {addr_len} bytes, got {}",
            payload.len()
        ));
    }

    let (client_ip, client_port, server_port, is_local_healthcheck) = if cmd == PP2_CMD_LOCAL {
        ("local".to_string(), 0u16, 0u16, true)
    } else {
        match fam {
            PP2_FAM_INET => {
                let src_ip = Ipv4Addr::new(payload[0], payload[1], payload[2], payload[3]);
                let src_port = u16::from_be_bytes([payload[8], payload[9]]);
                let dst_port = u16::from_be_bytes([payload[10], payload[11]]);
                (src_ip.to_string(), src_port, dst_port, false)
            }
            PP2_FAM_INET6 => {
                let mut src_bytes = [0u8; 16];
                src_bytes.copy_from_slice(&payload[0..16]);
                let src_ip = Ipv6Addr::from(src_bytes);
                let canonical_ip = match src_ip.to_ipv4_mapped() {
                    Some(v4) => IpAddr::V4(v4),
                    None => IpAddr::V6(src_ip),
                };
                let src_port = u16::from_be_bytes([payload[32], payload[33]]);
                let dst_port = u16::from_be_bytes([payload[34], payload[35]]);
                (canonical_ip.to_string(), src_port, dst_port, false)
            }
            PP2_FAM_UNIX => {
                let src_path = parse_unix_addr(&payload[0..108])?;
                // Also validate dst address slot has no embedded control injection if present.
                let _dst_path = parse_unix_addr(&payload[108..216])?;
                (src_path, 0u16, 0u16, false)
            }
            PP2_FAM_UNSPEC => {
                return Err("PROXY v2 PROXY command with AF_UNSPEC carries no client address".into());
            }
            _ => return Err(format!("unsupported PROXY v2 address family 0x{fam:x}")),
        }
    };

    let tlv_base_offset = PROXY_V2_HEADER_LEN + addr_len;
    let tlv_bytes = &payload[addr_len..];
    let parsed_tlvs = parse_top_level_tlvs(frame, tlv_base_offset, tlv_bytes)?;

    if require_mtls {
        if is_local_healthcheck {
            return Err(
                "PROXY v2 LOCAL healthcheck rejected: mTLS client certificate is required".into(),
            );
        }
        if !parsed_tlvs.ssl_verified {
            return Err(
                "PROXY v2 mTLS requirement failed: missing verified PP2_TYPE_SSL client certificate"
                    .into(),
            );
        }
    }

    Ok(ProxyV2Header {
        client_ip,
        client_port,
        server_port,
        ssl_verified: parsed_tlvs.ssl_verified,
        ssl_cn: parsed_tlvs.ssl_cn,
        ssl_client_cert_sha256: parsed_tlvs.ssl_client_cert_sha256,
        ssl_cipher: parsed_tlvs.ssl_cipher,
        ssl_version: parsed_tlvs.ssl_version,
        is_local_healthcheck,
    })
}

/// Validates that `path` is a real Unix Domain Socket (NOT a symlink, regular file, FIFO, or
/// directory) with strict `0600` or `0660` permissions and zero world/execute/SUID/SGID/sticky bits.
pub fn validate_uds_socket_mode(path: &Path) -> Result<(), String> {
    #[cfg(not(unix))]
    {
        let _ = path;
        Err(platform::WINDOWS_UDS_UNSUPPORTED_ERR.to_string())
    }
    #[cfg(unix)]
    {
        let meta = std::fs::symlink_metadata(path)
            .map_err(|e| format!("lstat UDS socket {}: {e}", path.display()))?;
        if !platform::is_unix_socket(&meta) {
            return Err(format!(
                "TLS-offload ingress path {} is not a Unix Domain Socket (symlinks and non-sockets rejected)",
                path.display()
            ));
        }
        let sock_uid = platform::metadata_uid(&meta).ok_or_else(|| {
            format!(
                "unable to determine owner UID of UDS socket {}",
                path.display()
            )
        })?;
        let current_euid = platform::current_process_euid()?.ok_or_else(|| {
            format!(
                "unable to determine current process EUID while validating UDS socket {}",
                path.display()
            )
        })?;
        if sock_uid != current_euid {
            return Err(format!(
                "refusing UDS socket {} owned by uid {sock_uid} (expected current process euid {current_euid})",
                path.display()
            ));
        }
        let mode = platform::metadata_mode(&meta).unwrap_or(0);
        validate_uds_mode_bits(mode)
            .map_err(|e| format!("UDS socket {}: {e}", path.display()))
    }
}

/// Pure permission bit validator for TLS-offload Unix Domain Sockets.
///
/// Permits strictly `0o600` (owner RW only) or `0o660` (owner+dedicated-group RW), rejecting all
/// world bits (`0o007`), execute bits (`0o111`), SUID/SGID/sticky bits (`0o7000`), and any other
/// non-conforming mode fail-closed.
pub fn validate_uds_mode_bits(mode: u32) -> Result<(), String> {
    let perm = mode & 0o7777;
    if (perm & 0o7000) != 0 {
        return Err(format!(
            "refusing UDS socket with SUID/SGID/sticky bits set (mode 0o{perm:04o}; require 0600 or 0660)"
        ));
    }
    if (perm & 0o007) != 0 {
        return Err(format!(
            "refusing world-accessible UDS socket (mode 0o{perm:04o}; world read/write/exec forbidden, require 0600 or 0660)"
        ));
    }
    if (perm & 0o111) != 0 {
        return Err(format!(
            "refusing UDS socket with execute bits set (mode 0o{perm:04o}; require 0600 or 0660)"
        ));
    }
    if perm != 0o600 && perm != 0o660 {
        return Err(format!(
            "refusing UDS socket with mode 0o{perm:04o} (require strictly 0600 or 0660)"
        ));
    }
    Ok(())
}

fn validate_fixed_preamble(hdr: &[u8]) -> Result<usize, String> {
    if hdr.len() != PROXY_V2_HEADER_LEN {
        return Err("invalid PROXY v2 preamble slice length".into());
    }
    if hdr[0..12] != PROXY_V2_SIG {
        return Err("invalid PROXY v2 signature (non-PROXY ingress traffic rejected)".into());
    }

    let ver = hdr[12] >> 4;
    let cmd = hdr[12] & 0x0F;
    if ver != PP2_VERSION {
        return Err(format!("unsupported PROXY protocol version {ver} (expected 2)"));
    }
    if cmd != PP2_CMD_LOCAL && cmd != PP2_CMD_PROXY {
        return Err(format!("unknown PROXY v2 command 0x{cmd:x} (only LOCAL=0x0 and PROXY=0x1 allowed)"));
    }

    let fam = hdr[13] >> 4;
    let proto = hdr[13] & 0x0F;
    match (fam, proto) {
        (PP2_FAM_UNSPEC, PP2_PROTO_UNSPEC) => {
            if cmd == PP2_CMD_PROXY {
                return Err("PROXY v2 PROXY command with AF_UNSPEC is not allowed".into());
            }
        }
        (PP2_FAM_INET | PP2_FAM_INET6 | PP2_FAM_UNIX, PP2_PROTO_STREAM) => {}
        (PP2_FAM_INET | PP2_FAM_INET6 | PP2_FAM_UNIX, PP2_PROTO_DGRAM) => {
            return Err(format!(
                "PROXY v2 DGRAM protocol (0x{proto:x}) is rejected on stream listeners (family=0x{fam:x})"
            ));
        }
        _ => {
            return Err(format!(
                "invalid PROXY v2 family/protocol combination (family=0x{fam:x}, proto=0x{proto:x})"
            ));
        }
    }

    let payload_len = u16::from_be_bytes([hdr[14], hdr[15]]) as usize;
    if payload_len > MAX_PROXY_V2_PAYLOAD_LEN {
        return Err(format!(
            "PROXY v2 payload length {payload_len} exceeds hard cap {MAX_PROXY_V2_PAYLOAD_LEN}"
        ));
    }
    Ok(payload_len)
}

fn read_exact_retry<R: Read>(reader: &mut R, buf: &mut [u8], label: &str) -> Result<(), String> {
    let mut read_total = 0usize;
    while read_total < buf.len() {
        match reader.read(&mut buf[read_total..]) {
            Ok(0) => {
                return Err(format!(
                    "truncated {label}: EOF after {read_total}/{} bytes",
                    buf.len()
                ));
            }
            Ok(n) => read_total += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("failed reading {label}: {e}")),
        }
    }
    Ok(())
}

struct ParsedTlvs {
    ssl_verified: bool,
    ssl_cn: Option<String>,
    ssl_client_cert_sha256: Option<String>,
    ssl_cipher: Option<String>,
    ssl_version: Option<String>,
}

fn parse_top_level_tlvs(
    full_frame: &[u8],
    tlv_base_offset: usize,
    tlvs: &[u8],
) -> Result<ParsedTlvs, String> {
    let mut pos = 0usize;
    let mut seen_ssl = false;
    let mut seen_crc = false;
    let mut seen_cert_hash = false;

    let mut ssl_verified = false;
    let mut ssl_cn: Option<String> = None;
    let mut ssl_cipher: Option<String> = None;
    let mut ssl_version: Option<String> = None;
    let mut raw_cert_hash: Option<String> = None;

    while pos < tlvs.len() {
        let remaining = tlvs.len() - pos;
        if remaining < 3 {
            return Err(format!(
                "truncated PROXY v2 TLV header: {remaining} trailing byte(s)"
            ));
        }
        let tlv_type = tlvs[pos];
        let tlv_len = u16::from_be_bytes([tlvs[pos + 1], tlvs[pos + 2]]) as usize;
        let val_start = pos + 3;
        let val_end = val_start
            .checked_add(tlv_len)
            .ok_or_else(|| "PROXY v2 TLV length overflow".to_string())?;
        if val_end > tlvs.len() {
            return Err(format!(
                "truncated PROXY v2 TLV 0x{tlv_type:02x}: declared {tlv_len} bytes, only {} remain",
                tlvs.len() - val_start
            ));
        }
        let val = &tlvs[val_start..val_end];

        match tlv_type {
            PP2_TYPE_CRC32C => {
                if seen_crc {
                    return Err("duplicate PROXY v2 PP2_TYPE_CRC32C TLV rejected".into());
                }
                seen_crc = true;
                if val.len() != 4 {
                    return Err(format!(
                        "invalid PROXY v2 PP2_TYPE_CRC32C length {} (expected 4)",
                        val.len()
                    ));
                }
                let expected_crc = u32::from_be_bytes([val[0], val[1], val[2], val[3]]);
                let crc_field_offset = tlv_base_offset + val_start;
                let computed_crc = crc32c_proxy_v2(full_frame, crc_field_offset);
                if computed_crc != expected_crc {
                    return Err(format!(
                        "PROXY v2 CRC32C checksum mismatch (got 0x{expected_crc:08x}, computed 0x{computed_crc:08x})"
                    ));
                }
            }
            PP2_TYPE_SSL => {
                if seen_ssl {
                    return Err("duplicate PROXY v2 PP2_TYPE_SSL TLV rejected".into());
                }
                seen_ssl = true;
                let ssl = parse_ssl_tlv(val)?;
                ssl_verified = ssl.verified;
                ssl_cn = ssl.cn;
                ssl_cipher = ssl.cipher;
                ssl_version = ssl.version;
                if ssl.seen_cert_hash {
                    if seen_cert_hash {
                        return Err("duplicate PROXY v2 client cert SHA-256 TLV rejected".into());
                    }
                    seen_cert_hash = true;
                    raw_cert_hash = ssl.cert_sha256;
                }
            }
            PP2_TYPE_NULLPLANE_CERT_SHA256 => {
                if seen_cert_hash {
                    return Err("duplicate PROXY v2 client cert SHA-256 TLV rejected".into());
                }
                seen_cert_hash = true;
                raw_cert_hash = parse_cert_sha256_tlv(val)?;
            }
            _ => {
                // Standard unknown/optional TLVs (ALPN, AUTHORITY, NOOP, UNIQUE_ID, etc.)
                // have already been strictly length-validated above.
            }
        }

        pos = val_end;
    }

    // Security invariant: never attach a client certificate fingerprint when mTLS verification
    // did not succeed; reject non-empty cert hash claims on unverified connections fail-closed.
    if raw_cert_hash.is_some() && !ssl_verified {
        return Err(
            "PROXY v2 client certificate SHA-256 TLV present without verified PP2_TYPE_SSL".into(),
        );
    }

    Ok(ParsedTlvs {
        ssl_verified,
        ssl_cn,
        ssl_client_cert_sha256: raw_cert_hash,
        ssl_cipher,
        ssl_version,
    })
}

struct ParsedSslTlv {
    verified: bool,
    cn: Option<String>,
    cipher: Option<String>,
    version: Option<String>,
    cert_sha256: Option<String>,
    seen_cert_hash: bool,
}

fn parse_ssl_tlv(val: &[u8]) -> Result<ParsedSslTlv, String> {
    if val.len() < 5 {
        return Err(format!(
            "truncated PROXY v2 PP2_TYPE_SSL TLV: need at least 5 bytes, got {}",
            val.len()
        ));
    }

    let client_flags = val[0];
    if (client_flags & !PP2_CLIENT_KNOWN_MASK) != 0 {
        return Err(format!(
            "unknown PROXY v2 PP2_TYPE_SSL client flags 0x{client_flags:02x}"
        ));
    }
    let verify = u32::from_be_bytes([val[1], val[2], val[3], val[4]]);

    let used_ssl = (client_flags & PP2_CLIENT_SSL) != 0;
    let presented_cert =
        (client_flags & (PP2_CLIENT_CERT_CONN | PP2_CLIENT_CERT_SESS)) != 0;
    // Strictly require ALL THREE: TLS session active, client certificate presented on connection
    // or resumed session, AND CA verification result == 0 (X509_V_OK).
    let verified = used_ssl && presented_cert && verify == 0;

    let mut pos = 5usize;
    let mut seen_cn = false;
    let mut seen_cipher = false;
    let mut seen_version = false;
    let mut seen_cert_hash = false;
    let mut cn: Option<String> = None;
    let mut cipher: Option<String> = None;
    let mut version: Option<String> = None;
    let mut cert_sha256: Option<String> = None;

    while pos < val.len() {
        let remaining = val.len() - pos;
        if remaining < 3 {
            return Err(format!(
                "truncated PROXY v2 SSL sub-TLV header: {remaining} trailing byte(s)"
            ));
        }
        let sub_type = val[pos];
        let sub_len = u16::from_be_bytes([val[pos + 1], val[pos + 2]]) as usize;
        let sub_start = pos + 3;
        let sub_end = sub_start
            .checked_add(sub_len)
            .ok_or_else(|| "PROXY v2 SSL sub-TLV length overflow".to_string())?;
        if sub_end > val.len() {
            return Err(format!(
                "truncated PROXY v2 SSL sub-TLV 0x{sub_type:02x}: declared {sub_len} bytes, only {} remain",
                val.len() - sub_start
            ));
        }
        let sub_val = &val[sub_start..sub_end];

        match sub_type {
            PP2_SUBTYPE_SSL_CN => {
                if seen_cn {
                    return Err("duplicate PROXY v2 PP2_SUBTYPE_SSL_CN sub-TLV rejected".into());
                }
                seen_cn = true;
                if !sub_val.is_empty() {
                    let sanitized = sanitize_utf8_field(
                        sub_val,
                        MAX_SSL_CN_LEN,
                        "PP2_SUBTYPE_SSL_CN",
                        false,
                    )?;
                    // Only surface client CN identity when mTLS certificate verification succeeded.
                    if verified {
                        cn = Some(sanitized);
                    }
                }
            }
            PP2_SUBTYPE_SSL_CIPHER => {
                if seen_cipher {
                    return Err("duplicate PROXY v2 PP2_SUBTYPE_SSL_CIPHER sub-TLV rejected".into());
                }
                seen_cipher = true;
                if !sub_val.is_empty() {
                    let sanitized = sanitize_ascii_token(
                        sub_val,
                        MAX_SSL_CIPHER_LEN,
                        "PP2_SUBTYPE_SSL_CIPHER",
                    )?;
                    if used_ssl {
                        cipher = Some(sanitized);
                    }
                }
            }
            PP2_SUBTYPE_SSL_VERSION => {
                if seen_version {
                    return Err(
                        "duplicate PROXY v2 PP2_SUBTYPE_SSL_VERSION sub-TLV rejected".into(),
                    );
                }
                seen_version = true;
                if !sub_val.is_empty() {
                    let sanitized = sanitize_utf8_field(
                        sub_val,
                        MAX_SSL_VERSION_LEN,
                        "PP2_SUBTYPE_SSL_VERSION",
                        true,
                    )?;
                    if used_ssl {
                        version = Some(sanitized);
                    }
                }
            }
            PP2_TYPE_NULLPLANE_CERT_SHA256 => {
                if seen_cert_hash {
                    return Err(
                        "duplicate PROXY v2 client cert SHA-256 sub-TLV rejected".into(),
                    );
                }
                seen_cert_hash = true;
                cert_sha256 = parse_cert_sha256_tlv(sub_val)?;
            }
            _ => {
                // Other SSL sub-TLVs (SIG_ALG, KEY_ALG, GROUP, etc.) remain bounds-checked.
            }
        }

        pos = sub_end;
    }

    Ok(ParsedSslTlv {
        verified,
        cn,
        cipher,
        version,
        cert_sha256,
        seen_cert_hash,
    })
}

fn parse_cert_sha256_tlv(val: &[u8]) -> Result<Option<String>, String> {
    if val.is_empty() {
        return Ok(None);
    }
    if val.len() == 32 {
        let mut digest = [0u8; 32];
        digest.copy_from_slice(val);
        return Ok(Some(crate::audit::encode_sha256_hex(&digest)));
    }
    if val.len() == 64 {
        let s = std::str::from_utf8(val)
            .map_err(|_| "PROXY v2 client cert SHA-256 TLV is not valid UTF-8".to_string())?;
        if !s.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("PROXY v2 client cert SHA-256 TLV contains non-hex characters".into());
        }
        return Ok(Some(s.to_ascii_lowercase()));
    }
    Err(format!(
        "invalid PROXY v2 client cert SHA-256 TLV length {} (expected 0, 32 raw bytes, or 64 hex chars)",
        val.len()
    ))
}

fn sanitize_utf8_field(
    raw: &[u8],
    max_len: usize,
    label: &str,
    ascii_only: bool,
) -> Result<String, String> {
    if raw.len() > max_len {
        return Err(format!(
            "PROXY v2 {label} length {} exceeds max {max_len}",
            raw.len()
        ));
    }
    let s = std::str::from_utf8(raw)
        .map_err(|_| format!("PROXY v2 {label} contains invalid UTF-8"))?;
    for ch in s.chars() {
        if ch.is_control() || is_bidi_control(ch) {
            return Err(format!(
                "PROXY v2 {label} contains forbidden control or bidi override character"
            ));
        }
        if ascii_only && !ch.is_ascii() {
            return Err(format!("PROXY v2 {label} contains non-ASCII character"));
        }
    }
    Ok(s.to_string())
}

fn sanitize_ascii_token(raw: &[u8], max_len: usize, label: &str) -> Result<String, String> {
    if raw.len() > max_len {
        return Err(format!(
            "PROXY v2 {label} length {} exceeds max {max_len}",
            raw.len()
        ));
    }
    for &b in raw {
        if !(0x21..=0x7E).contains(&b) {
            return Err(format!(
                "PROXY v2 {label} contains forbidden byte 0x{b:02x} (printable ASCII token required)"
            ));
        }
    }
    // Safe: all bytes verified in 0x21..=0x7E (strict ASCII).
    let s = std::str::from_utf8(raw)
        .map_err(|_| format!("PROXY v2 {label} invalid ASCII"))?;
    Ok(s.to_string())
}

fn is_bidi_control(ch: char) -> bool {
    matches!(
        ch,
        '\u{200E}'
            | '\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
    )
}

fn parse_unix_addr(slot: &[u8]) -> Result<String, String> {
    if slot.len() != 108 {
        return Err("invalid PROXY v2 AF_UNIX address slot length".into());
    }
    if slot[0] == 0 {
        if slot[1..].iter().all(|&b| b == 0) {
            return Ok("unix:unnamed".to_string());
        }
        // Linux abstract Unix namespace socket (`\0name...`)
        let end = slot[1..].iter().position(|&b| b == 0).unwrap_or(slot.len() - 1);
        let name = sanitize_utf8_field(&slot[1..1 + end], 107, "AF_UNIX abstract path", false)?;
        if name.contains('#') || name.contains('=') {
            return Err(
                "PROXY v2 AF_UNIX abstract path contains forbidden delimiter ('#' or '=')".into(),
            );
        }
        return Ok(format!("unix:@{name}"));
    }
    let end = slot.iter().position(|&b| b == 0).unwrap_or(slot.len());
    let path = sanitize_utf8_field(&slot[..end], 108, "AF_UNIX path", false)?;
    if path.contains('#') || path.contains('=') {
        return Err("PROXY v2 AF_UNIX path contains forbidden delimiter ('#' or '=')".into());
    }
    Ok(format!("unix:{path}"))
}

/// Clean-room CRC32C (Castagnoli, reflected polynomial `0x82F63B78`) per PROXY Protocol v2 §2.2.3.
/// Computes checksum over `frame` while treating `frame[crc_field_offset..crc_field_offset+4]` as zeros.
fn crc32c_proxy_v2(frame: &[u8], crc_field_offset: usize) -> u32 {
    const POLY: u32 = 0x82F6_3B78;
    let mut crc: u32 = 0xFFFF_FFFF;
    for (idx, &orig_byte) in frame.iter().enumerate() {
        let byte = if idx >= crc_field_offset && idx < crc_field_offset + 4 {
            0u8
        } else {
            orig_byte
        };
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (POLY & mask);
        }
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    #[cfg(unix)]
    use std::os::unix::net::UnixListener;

    fn build_tlv(tlv_type: u8, val: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(3 + val.len());
        out.push(tlv_type);
        out.extend_from_slice(&(val.len() as u16).to_be_bytes());
        out.extend_from_slice(val);
        out
    }

    fn build_ssl_tlv(client_flags: u8, verify: u32, sub_tlvs: &[u8]) -> Vec<u8> {
        let mut val = Vec::with_capacity(5 + sub_tlvs.len());
        val.push(client_flags);
        val.extend_from_slice(&verify.to_be_bytes());
        val.extend_from_slice(sub_tlvs);
        build_tlv(PP2_TYPE_SSL, &val)
    }

    fn build_v2_frame(ver_cmd: u8, fam_proto: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(PROXY_V2_HEADER_LEN + payload.len());
        out.extend_from_slice(&PROXY_V2_SIG);
        out.push(ver_cmd);
        out.push(fam_proto);
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    fn ipv4_payload(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, tlvs: &[u8]) -> Vec<u8> {
        let mut p = Vec::with_capacity(12 + tlvs.len());
        p.extend_from_slice(&src);
        p.extend_from_slice(&dst);
        p.extend_from_slice(&sport.to_be_bytes());
        p.extend_from_slice(&dport.to_be_bytes());
        p.extend_from_slice(tlvs);
        p
    }

    #[test]
    fn parses_valid_ipv4_and_preserves_trailing_http() {
        let payload = ipv4_payload([203, 0, 113, 42], [10, 0, 0, 5], 54321, 443, &[]);
        let mut wire = build_v2_frame(0x21, 0x11, &payload);
        let http = b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n";
        wire.extend_from_slice(http);

        let mut cursor = Cursor::new(wire);
        let hdr = read_proxy_v2_header(&mut cursor, false).expect("valid IPv4 header");
        assert_eq!(hdr.client_ip, "203.0.113.42");
        assert_eq!(hdr.client_port, 54321);
        assert_eq!(hdr.server_port, 443);
        assert!(!hdr.ssl_verified);
        assert_eq!(hdr.ssl_cn, None);
        assert_eq!(hdr.ssl_client_cert_sha256, None);
        assert_eq!(hdr.ssl_cipher, None);
        assert!(!hdr.is_local_healthcheck);

        // Ensure exact framing: subsequent HTTP bytes must remain untouched in reader.
        let mut rem = Vec::new();
        cursor.read_to_end(&mut rem).unwrap();
        assert_eq!(rem, http);
    }

    #[test]
    fn parses_valid_ipv6() {
        let src = Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0xcafe).octets();
        let dst = Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1).octets();
        let mut payload = Vec::with_capacity(36);
        payload.extend_from_slice(&src);
        payload.extend_from_slice(&dst);
        payload.extend_from_slice(&49152u16.to_be_bytes());
        payload.extend_from_slice(&8443u16.to_be_bytes());

        let wire = build_v2_frame(0x21, 0x21, &payload);
        let mut cursor = Cursor::new(wire);
        let hdr = read_proxy_v2_header(&mut cursor, false).expect("valid IPv6 header");
        assert_eq!(hdr.client_ip, "2001:db8::cafe");
        assert_eq!(hdr.client_port, 49152);
        assert_eq!(hdr.server_port, 8443);
        assert!(!hdr.is_local_healthcheck);
    }

    #[test]
    fn parses_valid_unix_address() {
        let mut payload = vec![0u8; 216];
        let src_path = b"/run/haproxy/client.sock";
        let dst_path = b"/run/nullplane/ingress.sock";
        payload[..src_path.len()].copy_from_slice(src_path);
        payload[108..108 + dst_path.len()].copy_from_slice(dst_path);

        let wire = build_v2_frame(0x21, 0x31, &payload);
        let mut cursor = Cursor::new(wire);
        let hdr = read_proxy_v2_header(&mut cursor, false).expect("valid UNIX header");
        assert_eq!(hdr.client_ip, "unix:/run/haproxy/client.sock");
        assert_eq!(hdr.client_port, 0);
        assert_eq!(hdr.server_port, 0);
        assert!(!hdr.is_local_healthcheck);
    }

    #[test]
    fn parses_local_healthcheck_and_rejects_when_mtls_required() {
        let wire = build_v2_frame(0x20, 0x00, &[]);
        let mut cursor = Cursor::new(wire.clone());
        let hdr = read_proxy_v2_header(&mut cursor, false).expect("valid LOCAL healthcheck");
        assert!(hdr.is_local_healthcheck);
        assert_eq!(hdr.client_ip, "local");
        assert!(!hdr.ssl_verified);

        let mut cursor_mtls = Cursor::new(wire);
        let err = read_proxy_v2_header(&mut cursor_mtls, true)
            .expect_err("LOCAL must be rejected when require_mtls=true");
        assert!(err.contains("LOCAL"));
    }

    #[test]
    fn parses_nested_pp2_type_ssl_cn_cipher_version_and_cert_hash() {
        let mut sub_tlvs = Vec::new();
        sub_tlvs.extend_from_slice(&build_tlv(PP2_SUBTYPE_SSL_VERSION, b"TLSv1.3"));
        sub_tlvs.extend_from_slice(&build_tlv(PP2_SUBTYPE_SSL_CN, b"eu-bank-gw-01.internal"));
        sub_tlvs.extend_from_slice(&build_tlv(PP2_SUBTYPE_SSL_CIPHER, b"TLS_AES_256_GCM_SHA384"));

        let ssl_tlv = build_ssl_tlv(PP2_CLIENT_SSL | PP2_CLIENT_CERT_CONN, 0, &sub_tlvs);
        let cert_sha_hex = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
        let hash_tlv = build_tlv(PP2_TYPE_NULLPLANE_CERT_SHA256, cert_sha_hex.as_bytes());

        let mut tlvs = Vec::new();
        tlvs.extend_from_slice(&ssl_tlv);
        tlvs.extend_from_slice(&hash_tlv);

        let payload = ipv4_payload([198, 51, 100, 7], [10, 1, 2, 3], 60000, 8443, &tlvs);
        let wire = build_v2_frame(0x21, 0x11, &payload);

        let mut cursor = Cursor::new(wire);
        let hdr = read_proxy_v2_header(&mut cursor, true).expect("valid mTLS header");
        assert!(hdr.ssl_verified);
        assert_eq!(hdr.ssl_cn.as_deref(), Some("eu-bank-gw-01.internal"));
        assert_eq!(hdr.ssl_cipher.as_deref(), Some("TLS_AES_256_GCM_SHA384"));
        assert_eq!(hdr.ssl_version.as_deref(), Some("TLSv1.3"));
        assert_eq!(hdr.ssl_client_cert_sha256.as_deref(), Some(cert_sha_hex));
        assert_eq!(hdr.client_ip, "198.51.100.7");
    }

    #[test]
    fn parses_resumed_session_mtls_and_raw_32b_cert_hash() {
        let sub_tlvs = build_tlv(PP2_SUBTYPE_SSL_CN, b"resumed-client");
        let ssl_tlv = build_ssl_tlv(PP2_CLIENT_SSL | PP2_CLIENT_CERT_SESS, 0, &sub_tlvs);
        let raw_hash = [0xABu8; 32];
        let hash_tlv = build_tlv(PP2_TYPE_NULLPLANE_CERT_SHA256, &raw_hash);

        let mut tlvs = Vec::new();
        tlvs.extend_from_slice(&ssl_tlv);
        tlvs.extend_from_slice(&hash_tlv);

        let payload = ipv4_payload([192, 0, 2, 9], [10, 0, 0, 1], 44444, 443, &tlvs);
        let wire = build_v2_frame(0x21, 0x11, &payload);

        let mut cursor = Cursor::new(wire);
        let hdr = read_proxy_v2_header(&mut cursor, true).expect("resumed mTLS session");
        assert!(hdr.ssl_verified);
        assert_eq!(hdr.ssl_cn.as_deref(), Some("resumed-client"));
        assert_eq!(
            hdr.ssl_client_cert_sha256.as_deref(),
            Some("abababababababababababababababababababababababababababababababab")
        );
    }

    #[test]
    fn rejects_mtls_when_verify_nonzero_or_cert_flag_missing() {
        // Case 1: verify != 0 (e.g. X509_V_ERR_UNABLE_TO_VERIFY_LEAF_SIGNATURE = 21)
        let sub_tlvs = build_tlv(PP2_SUBTYPE_SSL_CN, b"spoofed-unverified");
        let ssl_tlv = build_ssl_tlv(PP2_CLIENT_SSL | PP2_CLIENT_CERT_CONN, 21, &sub_tlvs);
        let payload = ipv4_payload([192, 0, 2, 10], [10, 0, 0, 1], 55555, 443, &ssl_tlv);
        let wire = build_v2_frame(0x21, 0x11, &payload);

        let mut c_strict = Cursor::new(wire.clone());
        assert!(read_proxy_v2_header(&mut c_strict, true).is_err());

        // Even when require_mtls=false, unverified CN MUST NOT be surfaced.
        let mut c_relaxed = Cursor::new(wire);
        let hdr = read_proxy_v2_header(&mut c_relaxed, false).expect("non-mtls read succeeds");
        assert!(!hdr.ssl_verified);
        assert_eq!(hdr.ssl_cn, None);

        // Case 2: PP2_CLIENT_SSL only (no cert presented) with verify == 0 (verify optional trap!)
        let ssl_no_cert = build_ssl_tlv(PP2_CLIENT_SSL, 0, &[]);
        let payload2 = ipv4_payload([192, 0, 2, 11], [10, 0, 0, 1], 55556, 443, &ssl_no_cert);
        let wire2 = build_v2_frame(0x21, 0x11, &payload2);
        let mut c2 = Cursor::new(wire2);
        assert!(read_proxy_v2_header(&mut c2, true).is_err());

        // Case 3: Missing PP2_TYPE_SSL entirely when require_mtls=true
        let payload3 = ipv4_payload([192, 0, 2, 12], [10, 0, 0, 1], 55557, 443, &[]);
        let wire3 = build_v2_frame(0x21, 0x11, &payload3);
        let mut c3 = Cursor::new(wire3);
        assert!(read_proxy_v2_header(&mut c3, true).is_err());
    }

    #[test]
    fn rejects_bad_sig_version_cmd_oversized_and_truncated_fail_closed() {
        // Non-PROXY raw HTTP bytes
        let mut c_http = Cursor::new(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n".to_vec());
        assert!(read_proxy_v2_header(&mut c_http, false).is_err());

        // Wrong version (v1 = 0x11, v3 = 0x31)
        let payload = ipv4_payload([1, 2, 3, 4], [5, 6, 7, 8], 1000, 443, &[]);
        assert!(read_proxy_v2_header(&mut Cursor::new(build_v2_frame(0x11, 0x11, &payload)), false).is_err());
        assert!(read_proxy_v2_header(&mut Cursor::new(build_v2_frame(0x31, 0x11, &payload)), false).is_err());

        // Unknown command (0x22)
        assert!(read_proxy_v2_header(&mut Cursor::new(build_v2_frame(0x22, 0x11, &payload)), false).is_err());

        // PROXY with AF_UNSPEC (0x21, 0x00)
        assert!(read_proxy_v2_header(&mut Cursor::new(build_v2_frame(0x21, 0x00, &[])), false).is_err());

        // Oversized payload length (> 2048) rejected even without body bytes!
        let mut oversized = Vec::new();
        oversized.extend_from_slice(&PROXY_V2_SIG);
        oversized.push(0x21);
        oversized.push(0x11);
        oversized.extend_from_slice(&2049u16.to_be_bytes());
        assert!(read_proxy_v2_header(&mut Cursor::new(oversized), false).is_err());

        // Truncated fixed header (10 bytes)
        assert!(read_proxy_v2_header(&mut Cursor::new(PROXY_V2_SIG[..10].to_vec()), false).is_err());

        // Truncated IPv4 address block (len = 8 < 12)
        assert!(read_proxy_v2_header(&mut Cursor::new(build_v2_frame(0x21, 0x11, &[0u8; 8])), false).is_err());

        // Truncated TLV header (2 trailing bytes)
        let mut trunc_tlv_hdr = ipv4_payload([1, 2, 3, 4], [5, 6, 7, 8], 1000, 443, &[0x20, 0x00]);
        assert!(read_proxy_v2_header(&mut Cursor::new(build_v2_frame(0x21, 0x11, &trunc_tlv_hdr)), false).is_err());

        // Truncated TLV value (declared 10 bytes, only 3 present)
        trunc_tlv_hdr = ipv4_payload(
            [1, 2, 3, 4],
            [5, 6, 7, 8],
            1000,
            443,
            &[0x04, 0x00, 0x0A, 1, 2, 3],
        );
        assert!(read_proxy_v2_header(&mut Cursor::new(build_v2_frame(0x21, 0x11, &trunc_tlv_hdr)), false).is_err());

        // Control char / CRLF injection inside CN
        let evil_sub = build_tlv(PP2_SUBTYPE_SSL_CN, b"ok\r\nX-Injected: 1");
        let evil_ssl = build_ssl_tlv(PP2_CLIENT_SSL | PP2_CLIENT_CERT_CONN, 0, &evil_sub);
        let evil_payload = ipv4_payload([1, 2, 3, 4], [5, 6, 7, 8], 1000, 443, &evil_ssl);
        assert!(read_proxy_v2_header(&mut Cursor::new(build_v2_frame(0x21, 0x11, &evil_payload)), true).is_err());

        // Duplicate PP2_TYPE_SSL rejected
        let ssl_once = build_ssl_tlv(PP2_CLIENT_SSL | PP2_CLIENT_CERT_CONN, 0, &[]);
        let mut dup_tlvs = ssl_once.clone();
        dup_tlvs.extend_from_slice(&ssl_once);
        let dup_payload = ipv4_payload([1, 2, 3, 4], [5, 6, 7, 8], 1000, 443, &dup_tlvs);
        assert!(read_proxy_v2_header(&mut Cursor::new(build_v2_frame(0x21, 0x11, &dup_payload)), true).is_err());

        // Non-empty cert SHA-256 TLV without verified SSL must fail closed
        let fake_hash = build_tlv(PP2_TYPE_NULLPLANE_CERT_SHA256, &[0x11u8; 32]);
        let hash_no_ssl = ipv4_payload([1, 2, 3, 4], [5, 6, 7, 8], 1000, 443, &fake_hash);
        assert!(read_proxy_v2_header(&mut Cursor::new(build_v2_frame(0x21, 0x11, &hash_no_ssl)), false).is_err());

        // Empty cert SHA-256 TLV without SSL (HAProxy optional mTLS unset format) is cleanly None
        let empty_hash = build_tlv(PP2_TYPE_NULLPLANE_CERT_SHA256, &[]);
        let empty_hash_payload = ipv4_payload([1, 2, 3, 4], [5, 6, 7, 8], 1000, 443, &empty_hash);
        let hdr_empty = read_proxy_v2_header(
            &mut Cursor::new(build_v2_frame(0x21, 0x11, &empty_hash_payload)),
            false,
        )
        .expect("empty optional cert hash accepted as None");
        assert_eq!(hdr_empty.ssl_client_cert_sha256, None);
    }

    #[test]
    fn verifies_crc32c_tlv_and_rejects_corruption() {
        let crc_placeholder = build_tlv(PP2_TYPE_CRC32C, &[0, 0, 0, 0]);
        let payload = ipv4_payload([10, 20, 30, 40], [10, 0, 0, 1], 12345, 443, &crc_placeholder);
        let mut wire = build_v2_frame(0x21, 0x11, &payload);
        let crc_offset = PROXY_V2_HEADER_LEN + 12 + 3;
        let crc = crc32c_proxy_v2(&wire, crc_offset);
        wire[crc_offset..crc_offset + 4].copy_from_slice(&crc.to_be_bytes());

        let hdr = read_proxy_v2_header(&mut Cursor::new(wire.clone()), false)
            .expect("valid CRC32C passes");
        assert_eq!(hdr.client_ip, "10.20.30.40");

        // Flip 1 bit in client IP -> CRC32C must fail closed!
        wire[PROXY_V2_HEADER_LEN] ^= 0x01;
        assert!(read_proxy_v2_header(&mut Cursor::new(wire), false).is_err());
    }

    #[test]
    fn validates_uds_socket_mode_bits_and_live_socket() {
        assert!(validate_uds_mode_bits(0o140600).is_ok());
        assert!(validate_uds_mode_bits(0o140660).is_ok());
        assert!(validate_uds_mode_bits(0o140666).is_err());
        assert!(validate_uds_mode_bits(0o140644).is_err());
        assert!(validate_uds_mode_bits(0o140604).is_err());
        assert!(validate_uds_mode_bits(0o140602).is_err());
        assert!(validate_uds_mode_bits(0o140700).is_err());
        assert!(validate_uds_mode_bits(0o144600).is_err());
        assert!(validate_uds_mode_bits(0o142660).is_err());
        assert!(validate_uds_mode_bits(0o140640).is_err());

        // Live Unix Domain Socket test with guaranteed cleanup.
        #[cfg(unix)]
        {
            let pid = std::process::id();
            let sock_path = std::env::temp_dir().join(format!("rn_proxy_v2_test_{pid}.sock"));
            let _ = std::fs::remove_file(&sock_path);
            let _listener = UnixListener::bind(&sock_path).expect("bind test UDS");

            std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600)).unwrap();
            assert!(validate_uds_socket_mode(&sock_path).is_ok());

            std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o660)).unwrap();
            assert!(validate_uds_socket_mode(&sock_path).is_ok());

            std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o666)).unwrap();
            assert!(validate_uds_socket_mode(&sock_path).is_err());

            // Restore 0600 on target socket and verify symlink to socket is still rejected!
            std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600)).unwrap();
            let link_path = std::env::temp_dir().join(format!("rn_proxy_v2_link_{pid}.sock"));
            let _ = std::fs::remove_file(&link_path);
            std::os::unix::fs::symlink(&sock_path, &link_path).expect("create symlink");
            assert!(validate_uds_socket_mode(&link_path).is_err());

            // Regular file with 0600 must also be rejected (not a socket).
            let reg_path = std::env::temp_dir().join(format!("rn_proxy_v2_reg_{pid}.tmp"));
            std::fs::write(&reg_path, b"not a socket").expect("write regular file");
            std::fs::set_permissions(&reg_path, std::fs::Permissions::from_mode(0o600)).unwrap();
            assert!(validate_uds_socket_mode(&reg_path).is_err());

            let _ = std::fs::remove_file(&link_path);
            let _ = std::fs::remove_file(&reg_path);
            let _ = std::fs::remove_file(&sock_path);
        }
    }

    #[test]
    fn rejects_duplicate_empty_and_unverified_ssl_sub_tlvs_and_cert_hashes() {
        // 1. Duplicate empty PP2_SUBTYPE_SSL_CN (empty + non-empty) must fail closed
        let mut dup_empty_cn = build_tlv(PP2_SUBTYPE_SSL_CN, &[]);
        dup_empty_cn.extend_from_slice(&build_tlv(PP2_SUBTYPE_SSL_CN, b"client-a"));
        let ssl_dup_empty_cn = build_ssl_tlv(PP2_CLIENT_SSL | PP2_CLIENT_CERT_CONN, 0, &dup_empty_cn);
        let pay1 = ipv4_payload([1, 2, 3, 4], [5, 6, 7, 8], 1000, 443, &ssl_dup_empty_cn);
        assert!(read_proxy_v2_header(&mut Cursor::new(build_v2_frame(0x21, 0x11, &pay1)), false).is_err());

        // 2. Duplicate PP2_SUBTYPE_SSL_CN when !verified (verify != 0) must still fail closed
        let mut dup_unver_cn = build_tlv(PP2_SUBTYPE_SSL_CN, b"client-a");
        dup_unver_cn.extend_from_slice(&build_tlv(PP2_SUBTYPE_SSL_CN, b"client-b"));
        let ssl_dup_unver_cn = build_ssl_tlv(PP2_CLIENT_SSL | PP2_CLIENT_CERT_CONN, 21, &dup_unver_cn);
        let pay2 = ipv4_payload([1, 2, 3, 4], [5, 6, 7, 8], 1000, 443, &ssl_dup_unver_cn);
        assert!(read_proxy_v2_header(&mut Cursor::new(build_v2_frame(0x21, 0x11, &pay2)), false).is_err());

        // 3. Duplicate PP2_SUBTYPE_SSL_CIPHER (empty or !used_ssl) must fail closed
        let mut dup_cipher_empty = build_tlv(PP2_SUBTYPE_SSL_CIPHER, &[]);
        dup_cipher_empty.extend_from_slice(&build_tlv(PP2_SUBTYPE_SSL_CIPHER, b"TLS_AES_256_GCM_SHA384"));
        let ssl_dup_cipher1 = build_ssl_tlv(PP2_CLIENT_SSL, 0, &dup_cipher_empty);
        let pay3 = ipv4_payload([1, 2, 3, 4], [5, 6, 7, 8], 1000, 443, &ssl_dup_cipher1);
        assert!(read_proxy_v2_header(&mut Cursor::new(build_v2_frame(0x21, 0x11, &pay3)), false).is_err());

        let mut dup_cipher_nossl = build_tlv(PP2_SUBTYPE_SSL_CIPHER, b"AES256");
        dup_cipher_nossl.extend_from_slice(&build_tlv(PP2_SUBTYPE_SSL_CIPHER, b"AES128"));
        let ssl_dup_cipher2 = build_ssl_tlv(0, 0, &dup_cipher_nossl);
        let pay4 = ipv4_payload([1, 2, 3, 4], [5, 6, 7, 8], 1000, 443, &ssl_dup_cipher2);
        assert!(read_proxy_v2_header(&mut Cursor::new(build_v2_frame(0x21, 0x11, &pay4)), false).is_err());

        // 4. Duplicate PP2_SUBTYPE_SSL_VERSION (empty or !used_ssl) must fail closed
        let mut dup_ver_empty = build_tlv(PP2_SUBTYPE_SSL_VERSION, &[]);
        dup_ver_empty.extend_from_slice(&build_tlv(PP2_SUBTYPE_SSL_VERSION, b"TLSv1.3"));
        let ssl_dup_ver1 = build_ssl_tlv(PP2_CLIENT_SSL, 0, &dup_ver_empty);
        let pay5 = ipv4_payload([1, 2, 3, 4], [5, 6, 7, 8], 1000, 443, &ssl_dup_ver1);
        assert!(read_proxy_v2_header(&mut Cursor::new(build_v2_frame(0x21, 0x11, &pay5)), false).is_err());

        let mut dup_ver_nossl = build_tlv(PP2_SUBTYPE_SSL_VERSION, b"TLSv1.2");
        dup_ver_nossl.extend_from_slice(&build_tlv(PP2_SUBTYPE_SSL_VERSION, b"TLSv1.3"));
        let ssl_dup_ver2 = build_ssl_tlv(0, 0, &dup_ver_nossl);
        let pay6 = ipv4_payload([1, 2, 3, 4], [5, 6, 7, 8], 1000, 443, &ssl_dup_ver2);
        assert!(read_proxy_v2_header(&mut Cursor::new(build_v2_frame(0x21, 0x11, &pay6)), false).is_err());

        // 5. Duplicate top-level 0xE0 cert hash (two empty, or empty + non-empty) must fail closed
        let mut dup_top_empty = build_tlv(PP2_TYPE_NULLPLANE_CERT_SHA256, &[]);
        dup_top_empty.extend_from_slice(&build_tlv(PP2_TYPE_NULLPLANE_CERT_SHA256, &[]));
        let pay7 = ipv4_payload([1, 2, 3, 4], [5, 6, 7, 8], 1000, 443, &dup_top_empty);
        assert!(read_proxy_v2_header(&mut Cursor::new(build_v2_frame(0x21, 0x11, &pay7)), false).is_err());

        let mut dup_top_mixed = build_ssl_tlv(PP2_CLIENT_SSL | PP2_CLIENT_CERT_CONN, 0, &[]);
        dup_top_mixed.extend_from_slice(&build_tlv(PP2_TYPE_NULLPLANE_CERT_SHA256, &[]));
        dup_top_mixed.extend_from_slice(&build_tlv(PP2_TYPE_NULLPLANE_CERT_SHA256, &[0x22u8; 32]));
        let pay8 = ipv4_payload([1, 2, 3, 4], [5, 6, 7, 8], 1000, 443, &dup_top_mixed);
        assert!(read_proxy_v2_header(&mut Cursor::new(build_v2_frame(0x21, 0x11, &pay8)), true).is_err());

        // 6. Duplicate nested 0xE0 sub-TLV (two empty) and cross-level nested-empty + top-level 0xE0
        let mut dup_sub_hash = build_tlv(PP2_TYPE_NULLPLANE_CERT_SHA256, &[]);
        dup_sub_hash.extend_from_slice(&build_tlv(PP2_TYPE_NULLPLANE_CERT_SHA256, &[]));
        let ssl_dup_sub_hash = build_ssl_tlv(PP2_CLIENT_SSL | PP2_CLIENT_CERT_CONN, 0, &dup_sub_hash);
        let pay9 = ipv4_payload([1, 2, 3, 4], [5, 6, 7, 8], 1000, 443, &ssl_dup_sub_hash);
        assert!(read_proxy_v2_header(&mut Cursor::new(build_v2_frame(0x21, 0x11, &pay9)), false).is_err());

        let empty_sub_hash = build_tlv(PP2_TYPE_NULLPLANE_CERT_SHA256, &[]);
        let ssl_with_empty_hash = build_ssl_tlv(PP2_CLIENT_SSL | PP2_CLIENT_CERT_CONN, 0, &empty_sub_hash);
        let mut cross_a = ssl_with_empty_hash.clone();
        cross_a.extend_from_slice(&build_tlv(PP2_TYPE_NULLPLANE_CERT_SHA256, &[0x33u8; 32]));
        let pay10 = ipv4_payload([1, 2, 3, 4], [5, 6, 7, 8], 1000, 443, &cross_a);
        assert!(read_proxy_v2_header(&mut Cursor::new(build_v2_frame(0x21, 0x11, &pay10)), true).is_err());

        let mut cross_b = build_tlv(PP2_TYPE_NULLPLANE_CERT_SHA256, &[0x33u8; 32]);
        cross_b.extend_from_slice(&ssl_with_empty_hash);
        let pay11 = ipv4_payload([1, 2, 3, 4], [5, 6, 7, 8], 1000, 443, &cross_b);
        assert!(read_proxy_v2_header(&mut Cursor::new(build_v2_frame(0x21, 0x11, &pay11)), true).is_err());
    }

    #[test]
    fn rejects_tracker_delimiter_chars_in_af_unix_addresses() {
        for bad_src in [
            b"/run/client#mtls=deadbeef".as_slice(),
            b"/run/client=spoof.sock".as_slice(),
            b"\0abstract#mtls=deadbeef".as_slice(),
            b"\0abstract=spoof".as_slice(),
        ] {
            let mut payload = vec![0u8; 216];
            payload[..bad_src.len()].copy_from_slice(bad_src);
            let dst_path = b"/run/nullplane/ingress.sock";
            payload[108..108 + dst_path.len()].copy_from_slice(dst_path);
            let wire = build_v2_frame(0x21, 0x31, &payload);
            assert!(
                read_proxy_v2_header(&mut Cursor::new(wire), false).is_err(),
                "expected AF_UNIX src with '#' or '=' to fail closed"
            );
        }

        // Also reject '#' / '=' in dst AF_UNIX slot
        let mut payload_dst = vec![0u8; 216];
        let ok_src = b"/run/haproxy/client.sock";
        let bad_dst = b"/run/nullplane/in#bad.sock";
        payload_dst[..ok_src.len()].copy_from_slice(ok_src);
        payload_dst[108..108 + bad_dst.len()].copy_from_slice(bad_dst);
        let wire_dst = build_v2_frame(0x21, 0x31, &payload_dst);
        assert!(read_proxy_v2_header(&mut Cursor::new(wire_dst), false).is_err());
    }

    #[test]
    fn normalizes_ipv4_mapped_ipv6_and_rejects_dgram_on_stream_listeners() {
        // IPv4-mapped IPv6 (`::ffff:203.0.113.42` and `::ffff:127.0.0.1`) MUST normalize to canonical IPv4!
        for (v4_octets, expected_str) in [
            ([203u8, 0, 113, 42], "203.0.113.42"),
            ([127u8, 0, 0, 1], "127.0.0.1"),
        ] {
            let src_v6 = Ipv4Addr::from(v4_octets).to_ipv6_mapped().octets();
            let dst_v6 = Ipv6Addr::LOCALHOST.octets();
            let mut payload = Vec::with_capacity(36);
            payload.extend_from_slice(&src_v6);
            payload.extend_from_slice(&dst_v6);
            payload.extend_from_slice(&51234u16.to_be_bytes());
            payload.extend_from_slice(&8443u16.to_be_bytes());
            let wire = build_v2_frame(0x21, 0x21, &payload);
            let hdr = read_proxy_v2_header(&mut Cursor::new(wire), false)
                .expect("IPv4-mapped IPv6 PROXY v2 header parses cleanly");
            assert_eq!(hdr.client_ip, expected_str);
            assert_eq!(hdr.client_port, 51234);
            assert_eq!(hdr.server_port, 8443);
        }

        // PP2_PROTO_DGRAM (0x02) MUST be rejected fail-closed on stream listeners for INET, INET6, and UNIX!
        let v4_pay = ipv4_payload([203, 0, 113, 42], [10, 0, 0, 1], 40000, 443, &[]);
        let err_v4 = read_proxy_v2_header(&mut Cursor::new(build_v2_frame(0x21, 0x12, &v4_pay)), false)
            .expect_err("AF_INET + DGRAM must fail closed");
        assert!(err_v4.contains("DGRAM"), "{err_v4}");

        let v6_pay = vec![0u8; 36];
        let err_v6 = read_proxy_v2_header(&mut Cursor::new(build_v2_frame(0x21, 0x22, &v6_pay)), false)
            .expect_err("AF_INET6 + DGRAM must fail closed");
        assert!(err_v6.contains("DGRAM"), "{err_v6}");

        let unix_pay = vec![0u8; 216];
        let err_ux = read_proxy_v2_header(&mut Cursor::new(build_v2_frame(0x21, 0x32, &unix_pay)), false)
            .expect_err("AF_UNIX + DGRAM must fail closed");
        assert!(err_ux.contains("DGRAM"), "{err_ux}");
    }
}
