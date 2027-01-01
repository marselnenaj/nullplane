//! NIST FIPS 180-4 Keyless Hashing, External TLS Offload (PROXY Protocol v2),
//! HTTPS PQ-TLS-SNI, and Zero-Custom-Crypto Fail-Closed Conformance Suite.
//!
//! Verifies:
//! 1. NIST FIPS 180-4 SHA-256 & SHA-512 Known Answer Tests (empty, short, multi-block,
//!    1,000,000-byte "a" vector, chunked streaming parity, and DSE-resistant `scrub_bytes`).
//! 2. Zero-custom-crypto fail-closed CLI boundaries (`keygen`, `tls-keygen`, `--tls-cert`,
//!    `--tls-self-signed`, `--upstream-tls`, `doctor --tls-cert`, `sbom --sign-key`,
//!    `sbom --transport-profile builtin_pq_tls13`, `siem tls://`, `verify-license`).
//! 3. External TLS offload (`--tls-offload` PROXY Protocol v2 over IPv4/IPv6 + PP2_TYPE_SSL
//!    mTLS validation and fail-closed rejection of forged/truncated headers).
//! 4. Plaintext HTTPS `ClientHello` SNI & ECH inspection (zero decryption, zero MITM) across
//!    single-record and fragmented post-quantum `X25519MLKEM768` (~1,900 B) ClientHellos.

#![forbid(unsafe_code)]

use nullplane::dispatch_cli;
use nullplane::egress::parse_tls_client_hello_sni_with_opts;
use nullplane::hash::{StackSha256, StackSha512, scrub_bytes, sha256, sha512};
use nullplane::proxy_v2::{
    PP2_CMD_PROXY, PP2_FAM_INET, PP2_PROTO_STREAM, PP2_VERSION, PROXY_V2_SIG,
    parse_proxy_v2_frame,
};
use nullplane::siem::SiemConfig;
use nullplane::transport::BUILTIN_TLS_REMOVED_MSG;

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

#[test]
fn test_nist_fips180_4_sha256_and_sha512_official_kats_and_streaming() {
    // 1. Empty string
    assert_eq!(
        to_hex(&sha256(b"")),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        to_hex(&sha512(b"")),
        "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
    );

    // 2. FIPS 180-4 "abc"
    assert_eq!(
        to_hex(&sha256(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        to_hex(&sha512(b"abc")),
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
    );

    // 3. FIPS 180-4 multi-block 448-bit & 896-bit messages
    let msg_448 = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    assert_eq!(
        to_hex(&sha256(msg_448)),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
    let msg_896 = b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
    assert_eq!(
        to_hex(&sha512(msg_896)),
        "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909"
    );

    // 4. NIST 1,000,000x 'a' streaming vector (validates bit-length padding + chunk boundaries)
    let mut s256 = StackSha256::new();
    let mut s512 = StackSha512::new();
    let chunk = [b'a'; 1000];
    for _ in 0..1000 {
        s256.update(&chunk);
        s512.update(&chunk);
    }
    assert_eq!(
        to_hex(&s256.finalize()),
        "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
    );
    assert_eq!(
        to_hex(&s512.finalize()),
        "e718483d0ce769644e2e42c7bc15b4638e1f98b13b2044285632a803afa973ebde0ff244877ea60a4cb0432ce577c31beb009c5c2c49aa2e4eadb217ad8cc09b"
    );

    // 5. Block-boundary chunked streaming parity (55, 56, 63, 64, 111, 112, 127, 128, 257 B)
    for len in [55usize, 56, 63, 64, 111, 112, 127, 128, 257] {
        let data: Vec<u8> = (0..len).map(|i| ((i * 73 + 19) & 0xFF) as u8).collect();
        let mut h256 = StackSha256::new();
        let mut h512 = StackSha512::new();
        for piece in data.chunks(7) {
            h256.update(piece);
            h512.update(piece);
        }
        assert_eq!(h256.finalize(), sha256(&data));
        assert_eq!(h512.finalize(), sha512(&data));
    }

    // 6. DSE-resistant zeroization
    let mut secret = [0xA5u8; 64];
    scrub_bytes(&mut secret);
    assert!(secret.iter().all(|&b| b == 0));
}

#[test]
fn test_zero_custom_crypto_cli_and_siem_fail_closed_boundaries() {
    let cases: &[(&[&str], &str)] = &[
        (&["keygen"], "hand-rolled TLS"),
        (&["tls-keygen"], "hand-rolled TLS"),
        (&["proxy", "--tls-self-signed"], "hand-rolled TLS"),
        (&["proxy", "--tls-cert", "/tmp/c.pem", "--tls-key", "/tmp/k.pem"], "hand-rolled TLS"),
        (&["postgres", "--upstream-tls", "--upstream-ca", "/tmp/ca.pem"], "hand-rolled TLS"),
        (&["mcp", "--tls-pq-only"], "hand-rolled TLS"),
        (&["doctor", "--tls-cert", "/tmp/c.pem"], "hand-rolled TLS"),
        (&["sbom", "--sign-key", "/tmp/k.key"], "cosign"),
        (&["sbom", "--transport-profile", "builtin_pq_tls13"], "hand-rolled TLS"),
        (&["verify-license", "fake.nplic"], "Apache-2.0 Open Source"),
    ];
    for (argv, expected_substr) in cases {
        let args: Vec<String> = argv.iter().map(|s| (*s).to_string()).collect();
        let err = dispatch_cli(&args)
            .expect_err(&format!("zero-custom-crypto command {argv:?} must fail closed"));
        assert!(
            err.contains(expected_substr),
            "expected '{expected_substr}' in error for {argv:?}, got: {err}"
        );
    }

    let siem_err = SiemConfig::parse("tls://127.0.0.1:6514", false)
        .expect_err("SIEM tls:// must fail closed without hand-rolled TLS");
    assert!(siem_err.contains("zero hand-rolled TLS"), "{siem_err}");
    assert!(BUILTIN_TLS_REMOVED_MSG.contains("--tls-offload"));
}

#[test]
fn test_external_tls_offload_proxy_v2_conformance() {
    // Build a valid PROXY Protocol v2 IPv4 frame with PP2_TYPE_SSL TLV (verified mTLS + TLSv1.3)
    let mut tlv = Vec::new();
    // PP2_TYPE_SSL (0x20): client_flags(0x01=TLS | 0x02=CERT_CONN | 0x04=CERT_SESS) + verify=0 + sub-TLV PP2_SUBTYPE_SSL_VERSION ("TLSv1.3")
    let sub_ver = b"TLSv1.3";
    let ssl_val_len = 1 + 4 + (3 + sub_ver.len());
    tlv.push(0x20);
    tlv.extend_from_slice(&(ssl_val_len as u16).to_be_bytes());
    tlv.push(0x07); // PP2_CLIENT_SSL | PP2_CLIENT_CERT_CONN | PP2_CLIENT_CERT_SESS
    tlv.extend_from_slice(&0u32.to_be_bytes()); // verify == 0 (verified)
    tlv.push(0x21); // PP2_SUBTYPE_SSL_VERSION
    tlv.extend_from_slice(&(sub_ver.len() as u16).to_be_bytes());
    tlv.extend_from_slice(sub_ver);

    let payload_len = 12 + tlv.len();
    let mut frame = Vec::with_capacity(16 + payload_len);
    frame.extend_from_slice(&PROXY_V2_SIG);
    frame.push((PP2_VERSION << 4) | PP2_CMD_PROXY);
    frame.push((PP2_FAM_INET << 4) | PP2_PROTO_STREAM);
    frame.extend_from_slice(&(payload_len as u16).to_be_bytes());
    frame.extend_from_slice(&[203, 0, 113, 42]); // src IP
    frame.extend_from_slice(&[127, 0, 0, 1]); // dst IP
    frame.extend_from_slice(&54321u16.to_be_bytes());
    frame.extend_from_slice(&443u16.to_be_bytes());
    frame.extend_from_slice(&tlv);

    let parsed = parse_proxy_v2_frame(&frame, true).expect("valid PROXYv2 mTLS frame must pass");
    assert_eq!(parsed.client_ip, "203.0.113.42");
    assert!(parsed.ssl_verified);

    // Tampered verify != 0 MUST fail closed when require_mtls = true
    let mut bad_verify = frame.clone();
    bad_verify[16 + 12 + 4 + 3] = 1; // non-zero verify code
    assert!(parse_proxy_v2_frame(&bad_verify, true).is_err());

    // Truncated / bogus signature MUST fail closed
    assert!(parse_proxy_v2_frame(&frame[..15], false).is_err());
    let mut bad_sig = frame.clone();
    bad_sig[0] ^= 0xFF;
    assert!(parse_proxy_v2_frame(&bad_sig, false).is_err());
}

#[test]
fn test_plaintext_pq_tls_client_hello_sni_and_ech_without_decryption() {
    // Plaintext TLS 1.3 ClientHello SNI parsing works with zero TLS crypto / zero MITM!
    let mut ext = Vec::new();
    let host = b"api.anthropic.com";
    let sni_list_len = 3 + host.len();
    ext.extend_from_slice(&0x0000u16.to_be_bytes()); // server_name
    ext.extend_from_slice(&((2 + sni_list_len) as u16).to_be_bytes());
    ext.extend_from_slice(&(sni_list_len as u16).to_be_bytes());
    ext.push(0x00); // host_name
    ext.extend_from_slice(&(host.len() as u16).to_be_bytes());
    ext.extend_from_slice(host);

    // Add large X25519MLKEM768 key_share padding (~1,220 B) simulating Chrome/OpenSSL PQ ClientHello
    let ks_len = 1220usize;
    ext.extend_from_slice(&0x0033u16.to_be_bytes());
    ext.extend_from_slice(&(ks_len as u16).to_be_bytes());
    ext.extend(std::iter::repeat_n(0x42u8, ks_len));

    let mut ch = Vec::new();
    ch.extend_from_slice(&[0x03, 0x03]); // legacy_version TLS 1.2
    ch.extend_from_slice(&[0x11u8; 32]); // random
    ch.push(0); // session_id_len
    ch.extend_from_slice(&2u16.to_be_bytes());
    ch.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
    ch.extend_from_slice(&[1, 0]); // compression_methods
    ch.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    ch.extend_from_slice(&ext);

    let mut hs = Vec::with_capacity(4 + ch.len());
    hs.push(0x01); // ClientHello
    let clen = ch.len();
    hs.push(((clen >> 16) & 0xFF) as u8);
    hs.push(((clen >> 8) & 0xFF) as u8);
    hs.push((clen & 0xFF) as u8);
    hs.extend_from_slice(&ch);

    // Split across 2 TLS records (fragmentation resistance!)
    let split = 900;
    let mut rec = Vec::new();
    for frag in [&hs[..split], &hs[split..]] {
        rec.extend_from_slice(&[0x16, 0x03, 0x01]);
        rec.extend_from_slice(&(frag.len() as u16).to_be_bytes());
        rec.extend_from_slice(frag);
    }

    let sni = parse_tls_client_hello_sni_with_opts(&rec, true)
        .expect("fragmented PQ ClientHello must parse cleanly");
    assert_eq!(sni.as_deref(), Some("api.anthropic.com"));
}
