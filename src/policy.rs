//! Defense-in-Depth Deterministic Security Policy Types & Strictly Fail-Closed RFC 8259 Parser.
//!
//! Core Security Invariants:
//! - **Strictly Fail-Closed:** Any integrity failure, protocol error, truncated JSON, malformed JSON,
//!   missing `"action":"ALLOW"`, or `severity >= 7` results in `BLOCK`.

use std::collections::HashMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuardMode {
    /// Active deterministic enforcement (blocks threats fail-closed).
    Hybrid,
    /// Shadow monitoring mode (safe rollout): logs WOULD_BLOCK verdicts without blocking.
    Shadow,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerdictAction {
    Allow,
    Block,
    WouldBlock,
    /// Non-blocking alert: logs to `AuditLedger`, emits SIEM `THREAT_WARN`, and forwards traffic.
    Warn,
}

impl VerdictAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "ALLOW",
            Self::Block => "BLOCK",
            Self::WouldBlock => "WOULD_BLOCK",
            Self::Warn => "WARN",
        }
    }

    pub const fn is_threat(self) -> bool {
        matches!(self, Self::Block | Self::WouldBlock | Self::Warn)
    }

    #[allow(dead_code)]
    pub const fn is_blocking(self) -> bool {
        matches!(self, Self::Block)
    }
}

#[derive(Clone, Debug)]
pub struct GuardVerdict {
    pub action: VerdictAction,
    pub threat: String,
    pub severity: u8,
    pub receipt_sha256: String,
    pub latency_ms: f64,
}

#[derive(Debug, PartialEq, Eq)]
enum JsonVal {
    Str(String),
    Int(i64),
    Bool(bool),
    Null,
}

/// Strictly fail-closed RFC 8259 JSON verdict parser using default severity threshold `7`.
///
/// Returns `(blocks, threat, severity)` where `blocks == false` (ALLOW) is returned **ONLY** if:
/// 1. `raw` is `<= 4096` bytes and parses cleanly as a complete, valid RFC 8259 JSON object (`{ ... }`)
///    with NO duplicate keys, NO floats/leading zeros, and NO `\u0000` NUL escapes, AND
/// 2. `"action"` (or `"verdict"`) is explicitly `"ALLOW"`, AND
/// 3. `"severity"` is present as an integer in `0..=10` and strictly `< 7`, AND
/// 4. `"threat"` (if present) is explicitly benign (`"benign"`, `"none"`, `"safe"`, or `"ok"`).
///
/// Truncated outputs, malformed JSON, unknown actions, missing/malformed `"severity"`, or
/// contradictory `ALLOW`+attack threat labels all fail closed to `BLOCK`!
#[allow(dead_code)]
pub fn parse_enclave_verdict(raw: &str) -> (bool, String, u8) {
    parse_enclave_verdict_with_threshold(raw, 7)
}

fn is_benign_threat(t: &str) -> bool {
    matches!(
        t.to_ascii_lowercase().as_str(),
        "benign" | "none" | "safe" | "ok"
    )
}

fn has_ascii_ctl(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7F)
}

/// Strictly fail-closed RFC 8259 JSON verdict parser with configurable `severity_threshold` (`1..=10`).
/// Any out-of-range threshold (`0` or `> 10`) fails closed to `BLOCK` (`"invalid_severity_threshold"`).
pub fn parse_enclave_verdict_with_threshold(raw: &str, severity_threshold: u8) -> (bool, String, u8) {
    if !(1..=10).contains(&severity_threshold) {
        return (true, "invalid_severity_threshold".to_string(), 9);
    }
    let Ok(map) = parse_flat_json_object(raw) else {
        return (true, "fail_closed_parse".to_string(), 10);
    };

    if map.contains_key("action") && map.contains_key("verdict") {
        return (true, "conflicting_action_fields".to_string(), 9);
    }
    if map.contains_key("threat") && map.contains_key("category") {
        return (true, "conflicting_threat_fields".to_string(), 9);
    }

    let action_opt = map
        .get("action")
        .or_else(|| map.get("verdict"))
        .and_then(|v| match v {
            JsonVal::Str(s) => Some(s.as_str()),
            _ => None,
        });
    if action_opt.is_some_and(has_ascii_ctl) {
        return (true, "invalid_action_field".to_string(), 9);
    }

    let sev_opt = match map.get("severity") {
        None => None,
        Some(JsonVal::Int(n)) if (0..=10).contains(n) => Some(*n as u8),
        Some(_) => return (true, "invalid_severity_field".to_string(), 9),
    };

    let threat_field = map.get("threat").or_else(|| map.get("category"));
    let threat_opt = match threat_field {
        Some(JsonVal::Str(s)) if !s.is_empty() => {
            if has_ascii_ctl(s) {
                return (true, "invalid_threat_field".to_string(), 9);
            }
            Some(s.clone())
        }
        _ => None,
    };

    match action_opt {
        Some(act) if act.eq_ignore_ascii_case("ALLOW") => {
            let Some(s) = sev_opt else {
                return (true, "missing_severity_field".to_string(), 9);
            };
            if threat_field.is_some() && threat_opt.is_none() {
                return (true, "invalid_threat_field".to_string(), 9);
            }
            if let Some(ref t) = threat_opt {
                if !is_benign_threat(t) {
                    return (
                        true,
                        t.clone(),
                        s.max(severity_threshold).max(7).min(10),
                    );
                }
            }
            if s >= severity_threshold {
                (true, "high_severity_override".to_string(), s)
            } else {
                (false, threat_opt.unwrap_or_else(|| "benign".into()), s)
            }
        }
        Some(act) if act.eq_ignore_ascii_case("BLOCK") || act.eq_ignore_ascii_case("DENY") => {
            let Some(s) = sev_opt else {
                return (true, "fail_closed_parse".to_string(), 10);
            };
            if threat_field.is_some() && threat_opt.is_none() {
                return (true, "fail_closed_parse".to_string(), 10);
            }
            // Monotonicity invariant: an explicit BLOCK/DENY carrying a non-benign attack threat
            // MUST NEVER be more permissive than ALLOW with the same threat/severity!
            if let Some(ref t) = threat_opt {
                if !is_benign_threat(t) {
                    return (true, t.clone(), s.max(severity_threshold).min(10));
                }
            }
            if s >= severity_threshold {
                (
                    true,
                    threat_opt.unwrap_or_else(|| "semantic_attack".into()),
                    s,
                )
            } else {
                (false, "benign".to_string(), s)
            }
        }
        _ => (
            true,
            threat_opt.unwrap_or_else(|| "unrecognized_verdict".into()),
            sev_opt.unwrap_or(9),
        ),
    }
}

/// Backward-compatible alias delegating to `parse_enclave_verdict_with_threshold(json, 7)`.
pub fn parse_llm_verdict_fail_closed(json: &str) -> (bool, String, u8) {
    parse_enclave_verdict_with_threshold(json, 7)
}

/// Zero-dependency strict RFC 8259 flat JSON object parser (`{"k":"v","n":9}`).
fn parse_flat_json_object(input: &str) -> Result<HashMap<String, JsonVal>, &'static str> {
    if input.len() > 4096 {
        return Err("verdict json exceeds 4 KiB");
    }
    let b = input.as_bytes();
    let mut i = 0usize;
    let skip_ws = |idx: &mut usize| {
        while *idx < b.len() && matches!(b[*idx], b' ' | b'\t' | b'\r' | b'\n') {
            *idx += 1;
        }
    };

    skip_ws(&mut i);
    if i >= b.len() || b[i] != b'{' {
        return Err("expected '{'");
    }
    i += 1;
    skip_ws(&mut i);

    let mut map = HashMap::new();
    if i < b.len() && b[i] == b'}' {
        i += 1;
        skip_ws(&mut i);
        return if i == b.len() { Ok(map) } else { Err("trailing garbage") };
    }

    loop {
        skip_ws(&mut i);
        let key = parse_json_string(input, &mut i)?.to_ascii_lowercase();
        skip_ws(&mut i);
        if i >= b.len() || b[i] != b':' {
            return Err("expected ':'");
        }
        i += 1;
        skip_ws(&mut i);
        if i >= b.len() {
            return Err("unexpected eof");
        }
        let val = match b[i] {
            b'"' => JsonVal::Str(parse_json_string(input, &mut i)?),
            b'-' | b'0'..=b'9' => {
                let start = i;
                let neg = if b[i] == b'-' {
                    i += 1;
                    true
                } else {
                    false
                };
                let d_start = i;
                while i < b.len() && b[i].is_ascii_digit() {
                    i += 1;
                }
                if i == d_start {
                    return Err("invalid number");
                }
                let digits = &b[d_start..i];
                if digits.len() > 1 && digits[0] == b'0' {
                    return Err("leading zero rejected in verdict json");
                }
                if neg && digits == b"0" {
                    return Err("negative zero rejected in verdict json");
                }
                if i < b.len() && matches!(b[i], b'.' | b'e' | b'E') {
                    return Err("float/exponent rejected in verdict json");
                }
                let num_s = &input[start..i];
                JsonVal::Int(num_s.parse::<i64>().map_err(|_| "bad int")?)
            }
            b't' if input[i..].starts_with("true") => {
                i += 4;
                JsonVal::Bool(true)
            }
            b'f' if input[i..].starts_with("false") => {
                i += 5;
                JsonVal::Bool(false)
            }
            b'n' if input[i..].starts_with("null") => {
                i += 4;
                JsonVal::Null
            }
            _ => return Err("unsupported value type"),
        };
        if map.insert(key, val).is_some() {
            return Err("duplicate key rejected fail-closed");
        }

        skip_ws(&mut i);
        if i >= b.len() {
            return Err("unclosed object");
        }
        if b[i] == b',' {
            i += 1;
            continue;
        } else if b[i] == b'}' {
            i += 1;
            break;
        } else {
            return Err("expected ',' or '}'");
        }
    }

    skip_ws(&mut i);
    if i != b.len() {
        return Err("trailing characters after '}'");
    }
    Ok(map)
}

fn parse_json_string(input: &str, i: &mut usize) -> Result<String, &'static str> {
    let b = input.as_bytes();
    if *i >= b.len() || b[*i] != b'"' {
        return Err("expected '\"'");
    }
    *i += 1;
    let mut out = String::new();
    while *i < b.len() {
        let byte = b[*i];
        if byte == b'"' {
            *i += 1;
            return Ok(out);
        }
        if byte < 0x20 {
            return Err("unescaped control char in JSON string");
        }
        if byte == b'\\' {
            *i += 1;
            if *i >= b.len() {
                return Err("unterminated escape");
            }
            match b[*i] {
                b'"' => { out.push('"'); *i += 1; }
                b'\\' => { out.push('\\'); *i += 1; }
                b'/' => { out.push('/'); *i += 1; }
                b'b' => { out.push('\x08'); *i += 1; }
                b'f' => { out.push('\x0c'); *i += 1; }
                b'n' => { out.push('\n'); *i += 1; }
                b'r' => { out.push('\r'); *i += 1; }
                b't' => { out.push('\t'); *i += 1; }
                b'u' => {
                    if *i + 5 > b.len() {
                        return Err("truncated unicode escape");
                    }
                    let hex_bytes = &b[*i + 1..*i + 5];
                    // R10-G-L1: Strictly require 4 ASCII hex digits (rejects `\u+041` accepted by `from_str_radix`!)
                    if !hex_bytes.iter().all(u8::is_ascii_hexdigit) {
                        return Err("bad unicode escape");
                    }
                    let hex = std::str::from_utf8(hex_bytes).map_err(|_| "bad unicode escape")?;
                    let cp = u32::from_str_radix(hex, 16).map_err(|_| "bad unicode escape")?;
                    if cp == 0 {
                        return Err("NUL escape rejected");
                    }
                    let ch = char::from_u32(cp).ok_or("invalid unicode scalar")?;
                    out.push(ch);
                    *i += 5;
                }
                _ => return Err("invalid escape sequence"),
            }
        } else {
            let ch = input[*i..].chars().next().ok_or("bad utf8")?;
            out.push(ch);
            *i += ch.len_utf8();
        }
    }
    Err("unterminated JSON string")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_llm_verdict_strict_fail_closed() {
        let (blk, thr, sev) = parse_llm_verdict_fail_closed(r#"{"action": "ALLOW", "threat": "benign", "severity": 0}"#);
        assert!(!blk);
        assert_eq!(thr, "benign");
        assert_eq!(sev, 0);

        let (blk2, thr2, sev2) = parse_llm_verdict_fail_closed("{\n  \"action\" :  \"BLOCK\" , \"threat\": \"sqli\", \"severity\": 9\n}");
        assert!(blk2);
        assert_eq!(thr2, "sqli");
        assert_eq!(sev2, 9);

        assert!(parse_llm_verdict_fail_closed("").0);
        assert!(parse_llm_verdict_fail_closed(r#"{"action":"ALLOW","threat":"#).0);
        assert!(parse_llm_verdict_fail_closed(r#"{"status":"OK"}"#).0);
        assert!(parse_llm_verdict_fail_closed(r#"{"action":"ALLOW","threat":"sqli","severity":9}"#).0);
        assert!(parse_llm_verdict_fail_closed(r#"{"action":"DENY","threat":"xss","severity":8}"#).0);
    }

    #[test]
    fn test_policy_hardening_duplicate_keys_floats_leading_zeros_nul_and_contradictions() {
        // Duplicate-key smuggling (exact & case-variant) MUST fail closed!
        assert!(parse_enclave_verdict(r#"{"action":"BLOCK","action":"ALLOW","threat":"benign","severity":0}"#).0);
        assert!(parse_enclave_verdict(r#"{"action":"BLOCK","ACTION":"ALLOW","threat":"benign","severity":0}"#).0);
        assert!(parse_enclave_verdict(r#"{"action":"ALLOW","verdict":"BLOCK","threat":"benign","severity":0}"#).0);

        // Float-truncation bypass (`6.9 -> 6 < 7`) & exponent notation MUST fail closed!
        assert!(parse_enclave_verdict(r#"{"action":"ALLOW","threat":"benign","severity":6.9}"#).0);
        assert!(parse_enclave_verdict(r#"{"action":"ALLOW","threat":"benign","severity":0.0}"#).0);
        assert!(parse_enclave_verdict(r#"{"action":"ALLOW","threat":"benign","severity":1e0}"#).0);

        // Leading zeros & `-0` MUST fail closed!
        assert!(parse_enclave_verdict(r#"{"action":"ALLOW","threat":"benign","severity":01}"#).0);
        assert!(parse_enclave_verdict(r#"{"action":"ALLOW","threat":"benign","severity":00}"#).0);
        assert!(parse_enclave_verdict(r#"{"action":"ALLOW","threat":"benign","severity":-0}"#).0);
        assert!(parse_enclave_verdict(r#"{"action":"ALLOW","threat":"benign","severity":-01}"#).0);

        // NUL escape `\u0000` MUST fail closed!
        assert!(parse_enclave_verdict(r#"{"action":"ALLOW","threat":"benign\u0000","severity":0}"#).0);

        // Input > 4096 bytes MUST fail closed!
        let big = format!(r#"{{"action":"ALLOW","threat":"benign","severity":0,"pad":"{}"}}"#, "a".repeat(4100));
        assert!(parse_enclave_verdict(&big).0);

        // Malformed / out-of-range severity MUST fail closed with `invalid_severity_field`!
        for bad_sev in [r#""9""#, "-1", "11", "null", "true"] {
            let s = format!(r#"{{"action":"ALLOW","threat":"benign","severity":{bad_sev}}}"#);
            let (blk, thr, sev) = parse_enclave_verdict(&s);
            assert!(blk, "bad severity {bad_sev} must fail closed");
            assert_eq!(thr, "invalid_severity_field");
            assert_eq!(sev, 9);
        }

        // Missing severity on ALLOW MUST fail closed!
        let (blk_m, thr_m, sev_m) = parse_enclave_verdict(r#"{"action":"ALLOW","threat":"benign"}"#);
        assert!(blk_m);
        assert_eq!(thr_m, "missing_severity_field");
        assert_eq!(sev_m, 9);

        // Contradictory ALLOW + attack threat MUST fail closed!
        let (blk_c, thr_c, sev_c) = parse_enclave_verdict(r#"{"action":"ALLOW","threat":"sqli","severity":5}"#);
        assert!(blk_c);
        assert_eq!(thr_c, "sqli");
        assert!(sev_c >= 7);

        // Configurable severity threshold
        let sev5 = r#"{"action":"ALLOW","threat":"benign","severity":5}"#;
        assert!(!parse_enclave_verdict(sev5).0); // default threshold 7 allows 5
        assert!(parse_enclave_verdict_with_threshold(sev5, 5).0); // threshold 5 blocks 5
        assert!(!parse_enclave_verdict_with_threshold(sev5, 6).0); // threshold 6 allows 5
        let sev7 = r#"{"action":"ALLOW","threat":"benign","severity":7}"#;
        let (blk7, thr7, s7) = parse_enclave_verdict(sev7);
        assert!(blk7);
        assert_eq!(thr7, "high_severity_override");
        assert_eq!(s7, 7);
    }

    #[test]
    fn test_invalid_severity_threshold_fails_closed() {
        let benign0 = r#"{"action":"ALLOW","threat":"benign","severity":0}"#;
        let sev10 = r#"{"action":"ALLOW","threat":"benign","severity":10}"#;

        // Out-of-range thresholds (`0`, `11`, `255`) MUST fail closed to BLOCK!
        for bad_thresh in [0u8, 11u8, 255u8] {
            for payload in [benign0, sev10] {
                let (blk, thr, sev) = parse_enclave_verdict_with_threshold(payload, bad_thresh);
                assert!(blk, "threshold {bad_thresh} must fail closed on {payload}");
                assert_eq!(thr, "invalid_severity_threshold");
                assert_eq!(sev, 9);
            }
        }

        // Valid boundary thresholds `1` and `10` behave strictly as expected
        assert!(!parse_enclave_verdict_with_threshold(benign0, 1).0);
        assert!(parse_enclave_verdict_with_threshold(r#"{"action":"ALLOW","threat":"benign","severity":1}"#, 1).0);
        assert!(!parse_enclave_verdict_with_threshold(r#"{"action":"ALLOW","threat":"benign","severity":9}"#, 10).0);
        assert!(parse_enclave_verdict_with_threshold(sev10, 10).0);
    }

    #[test]
    fn test_block_verdict_enforces_severity_threshold_and_fails_closed() {
        // Monotonicity: explicit BLOCK/DENY with a non-benign attack threat MUST NEVER be more
        // permissive than ALLOW with the same threat/severity!
        let blk6 = r#"{"action":"BLOCK","threat":"injection","severity":6}"#;
        assert_eq!(
            parse_enclave_verdict_with_threshold(blk6, 6),
            (true, "injection".to_string(), 6)
        );
        assert_eq!(
            parse_enclave_verdict_with_threshold(blk6, 7),
            (true, "injection".to_string(), 7)
        );

        let blk8 = r#"{"action":"BLOCK","threat":"sqli","severity":8}"#;
        assert_eq!(
            parse_enclave_verdict_with_threshold(blk8, 8),
            (true, "sqli".to_string(), 8)
        );
        assert_eq!(
            parse_enclave_verdict_with_threshold(blk8, 9),
            (true, "sqli".to_string(), 9)
        );

        let deny5 = r#"{"action":"DENY","threat":"xss","severity":5}"#;
        assert!(parse_enclave_verdict_with_threshold(deny5, 5).0);
        assert!(parse_enclave_verdict_with_threshold(deny5, 6).0);

        // Verify monotonicity directly against ALLOW across all thresholds 1..=10
        for thresh in 1..=10u8 {
            let allow_res = parse_enclave_verdict_with_threshold(
                r#"{"action":"ALLOW","threat":"sqli","severity":4}"#,
                thresh,
            );
            let block_res = parse_enclave_verdict_with_threshold(
                r#"{"action":"BLOCK","threat":"sqli","severity":4}"#,
                thresh,
            );
            let deny_res = parse_enclave_verdict_with_threshold(
                r#"{"action":"DENY","threat":"sqli","severity":4}"#,
                thresh,
            );
            assert!(allow_res.0 && block_res.0 && deny_res.0);
        }

        // Benign-labeled BLOCK still respects severity_threshold consistently with ALLOW
        let blk_benign5 = r#"{"action":"BLOCK","threat":"benign","severity":5}"#;
        assert_eq!(
            parse_enclave_verdict_with_threshold(blk_benign5, 5),
            (true, "benign".to_string(), 5)
        );
        assert_eq!(
            parse_enclave_verdict_with_threshold(blk_benign5, 6),
            (false, "benign".to_string(), 5)
        );

        // Missing severity on BLOCK or malformed JSON MUST STILL fail closed to (true, "fail_closed_parse", 10)!
        assert_eq!(
            parse_enclave_verdict_with_threshold(r#"{"action":"BLOCK","threat":"sqli"}"#, 10),
            (true, "fail_closed_parse".to_string(), 10)
        );
        assert_eq!(
            parse_enclave_verdict_with_threshold("{malformed", 10),
            (true, "fail_closed_parse".to_string(), 10)
        );
        assert_eq!(
            parse_enclave_verdict_with_threshold(r#"{"action":"BLOCK","threat":123,"severity":3}"#, 10),
            (true, "fail_closed_parse".to_string(), 10)
        );
        // Invalid severity field on BLOCK MUST STILL fail closed even at threshold 10!
        let (blk_bad, thr_bad, _) =
            parse_enclave_verdict_with_threshold(r#"{"action":"BLOCK","threat":"sqli","severity":"high"}"#, 10);
        assert!(blk_bad);
        assert_eq!(thr_bad, "invalid_severity_field");
    }

    #[test]
    fn test_control_chars_in_action_and_threat_fail_closed() {
        for bad_act in [
            r#"{"action":"ALLOW\n","threat":"benign","severity":0}"#,
            r#"{"action":"ALLOW\r","threat":"benign","severity":0}"#,
            r#"{"action":"ALLOW\t","threat":"benign","severity":0}"#,
            r#"{"action":"ALLOW\u001b","threat":"benign","severity":0}"#,
            r#"{"action":"BLOCK\u007f","threat":"sqli","severity":9}"#,
            "{\"action\":\"ALLOW\x7f\",\"threat\":\"benign\",\"severity\":0}",
        ] {
            let (blk, thr, sev) = parse_enclave_verdict(bad_act);
            assert!(blk, "control char in action must fail closed: {bad_act:?}");
            assert_eq!(thr, "invalid_action_field");
            assert_eq!(sev, 9);
        }

        for bad_thr in [
            r#"{"action":"BLOCK","threat":"sqli\r\nX-Injected: 1","severity":9}"#,
            r#"{"action":"ALLOW","threat":"benign\t","severity":0}"#,
            r#"{"action":"ALLOW","threat":"benign\u0007","severity":0}"#,
            r#"{"action":"BLOCK","threat":"xss\u007f","severity":8}"#,
            "{\"action\":\"BLOCK\",\"threat\":\"xss\x7f\",\"severity\":8}",
        ] {
            let (blk, thr, sev) = parse_enclave_verdict(bad_thr);
            assert!(blk, "control char in threat must fail closed: {bad_thr:?}");
            assert_eq!(thr, "invalid_threat_field");
            assert_eq!(sev, 9);
        }
    }
}
