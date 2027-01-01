//! Zero-Dependency Kani Bounded Model Checking Formal Proofs for `nullplane`.
//!
//! Activated exclusively under `cargo kani` (`#![cfg(kani)]`), preserving zero runtime overhead
//! and zero third-party crate dependencies in production builds.
//!
//! Machine-checked safety & fail-closed security invariants (7 proofs):
//! 1. **HTTPS CONNECT `ClientHello` SNI & ECH Parser (`egress.rs`)**:
//!    Zero panics / integer overflows on arbitrary bounded TLS record slices.
//! 2. **External TLS Offload `PROXY Protocol v2` Parser (`proxy_v2.rs`)**:
//!    Zero panics / bounds violations on arbitrary bounded PROXYv2 headers.
//! 3. **HTTP Request Smuggling Rejection (`server.rs`)**:
//!    Zero panics on arbitrary bytes, plus symbolic proofs that `Transfer-Encoding`, duplicate
//!    `Content-Length`, bare LF/CR/NUL in headers, and trailing pipelined bytes ALWAYS fail closed.

#![cfg(kani)]
#![forbid(unsafe_code)]

use crate::egress::parse_tls_client_hello_sni_with_opts;
use crate::proxy_v2::parse_proxy_v2_frame;
use crate::server::{HttpParseErr, parse_http_bytes};
use std::net::{IpAddr, Ipv4Addr};

// =============================================================================
// 1. HTTPS CONNECT TLS ClientHello SNI & PROXY Protocol v2 Formal Proofs
// =============================================================================

#[kani::proof]
#[kani::unwind(68)]
fn prove_egress_tls_client_hello_sni_no_panic() {
    let buf: [u8; 64] = kani::any();
    let len: usize = kani::any();
    let block_ech: bool = kani::any();
    kani::assume(len <= buf.len());

    let _ = parse_tls_client_hello_sni_with_opts(&buf[..len], block_ech);
}

#[kani::proof]
#[kani::unwind(68)]
fn prove_proxy_v2_header_no_panic() {
    let buf: [u8; 64] = kani::any();
    let len: usize = kani::any();
    let require_mtls: bool = kani::any();
    kani::assume(len <= buf.len());

    let _ = parse_proxy_v2_frame(&buf[..len], require_mtls);
}

// =============================================================================
// 2. HTTP Request Smuggling Rejection Formal Proofs
// =============================================================================

#[kani::proof]
#[kani::unwind(52)]
fn prove_http_parse_no_panic_on_arbitrary_bytes() {
    let buf: [u8; 48] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= buf.len());

    let peer = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let _ = parse_http_bytes(&buf[..len], peer);
}

#[kani::proof]
#[kani::unwind(64)]
fn prove_http_smuggling_transfer_encoding_rejected() {
    // Construct: "POST /a HTTP/1.1\r\n<Transfer-Encoding with symbolic ASCII case>: <4B>\r\n\r\n"
    let base = *b"Transfer-Encoding";
    let case_mask: u32 = kani::any();
    let val: [u8; 4] = kani::any();
    for &b in &val {
        kani::assume((0x20..=0x7E).contains(&b));
    }

    let mut req = [0u8; 45];
    req[..18].copy_from_slice(b"POST /a HTTP/1.1\r\n");
    for i in 0..17 {
        let mut ch = base[i];
        if ((case_mask >> i) & 1) != 0 && ch.is_ascii_alphabetic() {
            ch ^= 0x20;
        }
        req[18 + i] = ch;
    }
    req[35] = b':';
    req[36] = b' ';
    req[37..41].copy_from_slice(&val);
    req[41..45].copy_from_slice(b"\r\n\r\n");

    let peer = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let res = parse_http_bytes(&req, peer);
    assert!(matches!(res, Err(HttpParseErr::NotImplemented)));
}

#[kani::proof]
#[kani::unwind(72)]
fn prove_http_smuggling_duplicate_content_length_rejected() {
    let d1: u8 = kani::any();
    let d2: u8 = kani::any();
    kani::assume((b'0'..=b'9').contains(&d1));
    kani::assume((b'0'..=b'9').contains(&d2));

    let mut req = [0u8; 58];
    req[..18].copy_from_slice(b"POST /a HTTP/1.1\r\n");
    req[18..34].copy_from_slice(b"Content-Length: ");
    req[34] = d1;
    req[35..37].copy_from_slice(b"\r\n");
    req[37..53].copy_from_slice(b"Content-Length: ");
    req[53] = d2;
    req[54..58].copy_from_slice(b"\r\n\r\n");

    let peer = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let res = parse_http_bytes(&req, peer);
    assert!(matches!(res, Err(HttpParseErr::BadRequest)));
}

#[kani::proof]
#[kani::unwind(52)]
fn prove_http_smuggling_bare_lf_cr_or_nul_rejected() {
    let kind: u8 = kani::any();
    kani::assume(kind < 3);
    let bad_byte = match kind {
        0 => b'\n', // bare LF (preceded by 'a', not '\r')
        1 => b'\r', // bare CR (followed by 'b', not '\n')
        _ => 0x00,  // embedded NUL byte
    };

    let mut req = [0u8; 31];
    req[..17].copy_from_slice(b"GET /a HTTP/1.1\r\n");
    req[17..24].copy_from_slice(b"X-Hdr: ");
    req[24] = b'a';
    req[25] = bad_byte;
    req[26] = b'b';
    req[27..31].copy_from_slice(b"\r\n\r\n");

    let peer = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let res = parse_http_bytes(&req, peer);
    assert!(matches!(res, Err(HttpParseErr::BadRequest)));
}

#[kani::proof]
#[kani::unwind(56)]
fn prove_http_smuggling_trailing_pipelined_bytes_rejected() {
    let body_len: usize = kani::any();
    let extra_len: usize = kani::any();
    kani::assume(body_len <= 4);
    kani::assume(extra_len >= 1 && extra_len <= 4);

    let payload: [u8; 8] = kani::any();
    let mut req = [0u8; 47];
    req[..18].copy_from_slice(b"POST /a HTTP/1.1\r\n");
    req[18..34].copy_from_slice(b"Content-Length: ");
    req[34] = b'0' + (body_len as u8);
    req[35..39].copy_from_slice(b"\r\n\r\n");
    let total_payload = body_len + extra_len;
    req[39..39 + total_payload].copy_from_slice(&payload[..total_payload]);

    let peer = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let res = parse_http_bytes(&req[..39 + total_payload], peer);
    assert!(matches!(res, Err(HttpParseErr::BadRequest)));
}
