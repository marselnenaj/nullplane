//! Bounded Stateful Per-Client Behavioral Activity & Cross-Turn AI-Agent Taint Tracker.
//!
//! Tracks sliding-window client telemetry using strictly bounded memory (`MAX_CLIENTS`):
//! - Confirmed attacks live in an isolated `attack_times` ring buffer (immune to 32-req reputation washing).
//! - **Cross-Turn "Lethal Trifecta" Taint Tracking:** When an AI-Agent session reads sensitive local
//!   secrets/files/PII (`secret_read_taint = true`), `ClientTracker` marks the session tainted within
//!   the sliding window so a subsequent outbound tool call (`http_post`, `webhook`, `send_email`)
//!   is immediately caught as a 2-step split exfiltration attack — even if each turn looks innocent alone!
//! - Purely behavioral blocks are NOT re-fed into `attack_times` (no permanent lockout feedback loop).
//! - Path templates strip query strings and hash with a keyed per-process `RandomState`.

use std::collections::hash_map::RandomState;
use std::collections::{HashMap, VecDeque};
use std::hash::{BuildHasher, Hasher};
use std::time::{Duration, Instant};

const MAX_CLIENTS: usize = 4096;
const WINDOW_SECS: u64 = 120;
const TAINT_TTL_SECS: u64 = 300;
const MAX_EVENTS_PER_CLIENT: usize = 32;
const MAX_ATTACKS_PER_CLIENT: usize = 32;

#[derive(Clone, Debug)]
struct ClientEvent {
    at: Instant,
    path_hash: u64,
}

#[derive(Clone, Debug)]
struct ClientRecord {
    last_seen: Instant,
    events: VecDeque<ClientEvent>,
    /// Separate ring buffer strictly for confirmed structural/semantic attacks (cannot be washed by benign traffic!).
    attack_times: VecDeque<(Instant, &'static str)>,
    total_confirmed_attacks: u32,
    /// Cross-turn AI-Agent secret-read taint timestamp (for Lethal Trifecta split-exfiltration defense).
    tainted_at: Option<Instant>,
}

/// Compact behavioral & taint summary for security event classification.
#[derive(Clone, Debug, Default)]
pub struct ClientSummary {
    #[cfg_attr(not(test), allow(dead_code))]
    pub attacks_in_window: u32,
    pub behavioral_risk_boost: u8,
    pub secret_tainted: bool,
    #[allow(dead_code)]
    pub summary_line: String,
}

pub struct ClientTracker {
    clients: HashMap<String, ClientRecord>,
    window: Duration,
    taint_ttl: Duration,
    hasher_state: RandomState,
}

impl ClientTracker {
    pub fn new() -> Self {
        Self {
            clients: HashMap::new(),
            window: Duration::from_secs(WINDOW_SECS),
            taint_ttl: Duration::from_secs(TAINT_TTL_SECS),
            hasher_state: RandomState::new(),
        }
    }

    fn hash_path_template(&self, path: &str) -> u64 {
        let base = path.split('?').next().unwrap_or(path);
        let mut h = self.hasher_state.build_hasher();
        h.write(base.as_bytes());
        h.finish()
    }

    /// Snapshots current sliding-window behavioral & taint state for `client_ip` BEFORE recording this request.
    pub fn summarize(&mut self, client_ip: &str, now: Instant) -> ClientSummary {
        let Some(rec) = self.clients.get_mut(client_ip) else {
            return ClientSummary {
                summary_line: "new_client reqs=0 attacks=0 taint=0".to_string(),
                ..ClientSummary::default()
            };
        };

        while let Some(front) = rec.events.front() {
            if now.saturating_duration_since(front.at) > self.window {
                rec.events.pop_front();
            } else {
                break;
            }
        }
        while let Some(&(at, _)) = rec.attack_times.front() {
            if now.saturating_duration_since(at) > self.window {
                rec.attack_times.pop_front();
            } else {
                break;
            }
        }

        let secret_tainted = match rec.tainted_at {
            Some(t) if now.saturating_duration_since(t) <= self.taint_ttl => true,
            Some(_) => {
                rec.tainted_at = None;
                false
            }
            None => false,
        };

        let reqs = rec.events.len() as u32;
        let attacks = rec.attack_times.len() as u32;
        let mut uniq_paths: Vec<u64> = rec.events.iter().map(|e| e.path_hash).collect();
        uniq_paths.sort_unstable();
        uniq_paths.dedup();
        let distinct_paths = uniq_paths.len() as u32;

        let mut boost = 0u8;
        if attacks >= 1 {
            boost = boost.saturating_add(3);
        }
        if attacks >= 3 {
            boost = boost.saturating_add(4); // Reaches 7 -> guaranteed monotonic escalation
        }
        if reqs >= 20 && distinct_paths >= 10 {
            boost = boost.saturating_add(3);
        }

        let last_cat = rec.attack_times.back().map(|&(_, c)| c).unwrap_or("none");
        let summary_line = format!(
            "reqs_2m={} attacks_2m={} paths={} taint={} last={}",
            reqs,
            attacks,
            distinct_paths,
            if secret_tainted { 1 } else { 0 },
            last_cat
        );

        ClientSummary {
            attacks_in_window: attacks,
            behavioral_risk_boost: boost.min(8),
            secret_tainted,
            summary_line,
        }
    }

    /// Immediately marks `client_key` as secret-tainted BEFORE enclave execution (closes H5 concurrency window).
    pub fn mark_tainted(&mut self, client_key: &str, now: Instant) {
        self.evict_if_full(client_key, now);
        let rec = self.clients.entry(client_key.to_string()).or_insert_with(|| ClientRecord {
            last_seen: now,
            events: VecDeque::with_capacity(MAX_EVENTS_PER_CLIENT),
            attack_times: VecDeque::with_capacity(MAX_ATTACKS_PER_CLIENT),
            total_confirmed_attacks: 0,
            tainted_at: None,
        });
        rec.last_seen = now;
        rec.tainted_at = Some(now);
    }

    fn evict_if_full(&mut self, incoming_key: &str, now: Instant) {
        if !self.clients.contains_key(incoming_key) && self.clients.len() >= MAX_CLIENTS {
            let max_ttl = self.window.max(self.taint_ttl);
            let victim = self
                .clients
                .iter()
                .min_by_key(|(_, v)| {
                    // M1: Respect max(window, taint_ttl) AND active taint TTL (never prematurely evict live taint!)
                    let live_taint = v
                        .tainted_at
                        .is_some_and(|t| now.saturating_duration_since(t) <= self.taint_ttl);
                    let expired = now.saturating_duration_since(v.last_seen) > max_ttl && !live_taint;
                    let has_attacks = v.total_confirmed_attacks > 0 || live_taint;
                    (!expired, has_attacks, v.last_seen)
                })
                .map(|(k, _)| k.clone());
            if let Some(k) = victim {
                self.clients.remove(&k);
            }
        }
    }

    /// Records inspection outcome and updates cross-turn secret-read taint state.
    pub fn record(
        &mut self,
        client_ip: &str,
        path: &str,
        confirmed_attack: bool,
        secret_read_taint: bool,
        category: &'static str,
        now: Instant,
    ) {
        self.evict_if_full(client_ip, now);

        let path_hash = self.hash_path_template(path);
        let rec = self.clients.entry(client_ip.to_string()).or_insert_with(|| ClientRecord {
            last_seen: now,
            events: VecDeque::with_capacity(MAX_EVENTS_PER_CLIENT),
            attack_times: VecDeque::with_capacity(MAX_ATTACKS_PER_CLIENT),
            total_confirmed_attacks: 0,
            tainted_at: None,
        });
        rec.last_seen = now;
        if secret_read_taint {
            rec.tainted_at = Some(now);
        }
        if rec.events.len() >= MAX_EVENTS_PER_CLIENT {
            rec.events.pop_front();
        }
        rec.events.push_back(ClientEvent { at: now, path_hash });

        if confirmed_attack {
            rec.total_confirmed_attacks = rec.total_confirmed_attacks.saturating_add(1);
            if rec.attack_times.len() >= MAX_ATTACKS_PER_CLIENT {
                rec.attack_times.pop_front();
            }
            rec.attack_times.push_back((now, category));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tracker_resists_reputation_washing_and_tracks_cross_turn_taint() {
        let mut tr = ClientTracker::new();
        let t0 = Instant::now();

        // Turn 1: Agent reads private secrets (taints session even if not blocked)
        tr.record("198.51.100.77", "/mcp/call", false, true, "benign", t0);
        let st = tr.summarize("198.51.100.77", t0);
        assert!(st.secret_tainted);

        // Confirmed attacks cannot be washed out by 40 benign requests
        tr.record("203.0.113.50", "/admin/.env", true, false, "path_traversal", t0);
        tr.record("203.0.113.50", "/api/users?id=1'OR'1'='1", true, false, "sqli", t0);
        for i in 0..40 {
            tr.record("203.0.113.50", &format!("/api/grid?page={i}"), false, false, "benign", t0);
        }
        let s = tr.summarize("203.0.113.50", t0);
        assert_eq!(s.attacks_in_window, 2);
        assert!(s.behavioral_risk_boost >= 3);

        tr.record("203.0.113.50", "/login", true, false, "sqli", t0);
        assert!(tr.summarize("203.0.113.50", t0).behavioral_risk_boost >= 7);

        // Legitimate paginated API client -> 0 boost!
        for i in 0..25 {
            tr.record("10.0.0.5", &format!("/api/v1/grid/telemetry?page={i}"), false, false, "benign", t0);
        }
        assert_eq!(tr.summarize("10.0.0.5", t0).behavioral_risk_boost, 0);
    }
}
