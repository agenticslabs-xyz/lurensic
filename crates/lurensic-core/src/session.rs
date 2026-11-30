//! Bounded in-memory session store. Sessions are keyed by a keyed hash of
//! (IP, user agent); scores only ever go up within a session's lifetime.

use crate::config::Thresholds;
use serde::Serialize;
use std::collections::{HashMap, VecDeque};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum State {
    #[default]
    Clean,
    Suspicious,
    Flagged,
}

pub const SCORE_CAP: u32 = 10_000;
/// Keys of keyed rules remembered per session.
pub const MAX_KEYS: usize = 64;

pub struct Session {
    /// Keyed hash of the client address alone. Honeytokens are issued per
    /// source, so they can be traced back to the network that received them.
    pub source: String,
    /// Last client address seen, kept in memory only so that a machine linked
    /// through a honeytoken can be contained by address.
    pub ip: String,
    pub score: u32,
    pub state: State,
    pub last_seen: u64,
    rules: Vec<(&'static str, u32)>,
    /// Keys already reported for keyed rules, such as the agents whose
    /// canaries this session used. Bounded, so it cannot grow without limit.
    keys: Vec<(&'static str, String)>,
    pub not_found: VecDeque<u64>,
    pub auth_fail: VecDeque<u64>,
}

impl Session {
    fn new(now: u64) -> Self {
        Session {
            source: String::new(),
            ip: String::new(),
            score: 0,
            state: State::Clean,
            last_seen: now,
            rules: Vec::new(),
            keys: Vec::new(),
            not_found: VecDeque::new(),
            auth_fail: VecDeque::new(),
        }
    }

    /// Record a rule hit; returns true the first time this rule fires.
    pub fn record(&mut self, rule: &'static str) -> bool {
        if let Some(e) = self.rules.iter_mut().find(|(r, _)| *r == rule) {
            e.1 += 1;
            false
        } else {
            self.rules.push((rule, 1));
            true
        }
    }

    /// Record a key of a keyed rule; returns true the first time this rule
    /// and key are seen. After `MAX_KEYS` keys the session reports no new
    /// ones, which keeps its memory bounded.
    pub fn record_key(&mut self, rule: &'static str, key: &str) -> bool {
        if self.keys.iter().any(|(r, k)| *r == rule && k == key) {
            return false;
        }
        if self.keys.len() >= MAX_KEYS {
            return false;
        }
        self.keys.push((rule, key.to_string()));
        true
    }

    pub fn add(&mut self, points: u32) {
        self.score = (self.score + points).min(SCORE_CAP);
    }

    pub fn update_state(&mut self, t: &Thresholds, instant_flag: bool) {
        let next = if instant_flag || self.score >= t.flagged {
            State::Flagged
        } else if self.score >= t.suspicious {
            State::Suspicious
        } else {
            State::Clean
        };
        self.state = self.state.max(next);
    }

    pub fn rule_ids(&self) -> Vec<&'static str> {
        self.rules.iter().map(|(r, _)| *r).collect()
    }
}

pub struct Store {
    map: HashMap<String, Session>,
    max: usize,
    ttl_ms: u64,
}

impl Store {
    pub fn new(max: usize, ttl_secs: u64) -> Self {
        Store {
            map: HashMap::new(),
            max,
            ttl_ms: ttl_secs * 1000,
        }
    }

    pub fn get_mut(&mut self, id: &str, source: &str, now: u64) -> &mut Session {
        let expired = self
            .map
            .get(id)
            .is_some_and(|s| now.saturating_sub(s.last_seen) > self.ttl_ms);
        if expired {
            self.map.remove(id);
        }
        if !self.map.contains_key(id) {
            if self.map.len() >= self.max {
                self.evict(now);
            }
            self.map.insert(id.to_string(), Session::new(now));
        }
        let s = self.map.get_mut(id).expect("inserted above");
        s.last_seen = s.last_seen.max(now);
        if s.source.is_empty() {
            s.source = source.to_string();
        }
        s
    }

    pub fn peek(&self, id: &str) -> (u32, State) {
        self.map
            .get(id)
            .map(|s| (s.score, s.state))
            .unwrap_or((0, State::Clean))
    }

    pub fn source_of(&self, id: &str) -> Option<&str> {
        self.map.get(id).map(|s| s.source.as_str())
    }

    pub fn note_ip(&mut self, id: &str, ip: &str) {
        if let Some(s) = self.map.get_mut(id) {
            if s.ip != ip {
                s.ip = ip.to_string();
            }
        }
    }

    /// Live sessions from a source (matched by hex prefix) that have already
    /// done something suspicious. Clean sessions are left alone, so other
    /// people behind the same address are not flagged.
    pub fn active_from_source(&self, prefix: &str, except: &str) -> Vec<String> {
        let mut ids: Vec<String> = self
            .map
            .iter()
            .filter(|(id, s)| *id != except && s.source.starts_with(prefix) && s.score > 0)
            .map(|(id, _)| id.clone())
            .collect();
        ids.sort();
        ids
    }

    fn evict(&mut self, now: u64) {
        let ttl = self.ttl_ms;
        self.map
            .retain(|_, s| now.saturating_sub(s.last_seen) <= ttl);
        if self.map.len() >= self.max {
            // Drop the least recently seen 10%, but evict clean sessions before
            // flagged ones, so an attacker cannot erase its own record by
            // creating many new sessions.
            let mut order: Vec<(State, u64, String)> = self
                .map
                .iter()
                .map(|(k, s)| (s.state, s.last_seen, k.clone()))
                .collect();
            order.sort();
            for (_, _, k) in order.into_iter().take(self.max / 10 + 1) {
                self.map.remove(&k);
            }
        }
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eviction_prefers_clean_sessions() {
        let mut st = Store::new(100, 3600);
        st.get_mut("attacker", "src", 0).state = State::Flagged;
        for i in 0..200u64 {
            st.get_mut(&format!("s{i}"), "src", i + 1);
        }
        assert!(st.len() <= 100);
        assert_eq!(st.peek("attacker").1, State::Flagged);
    }

    #[test]
    fn state_never_downgrades() {
        let mut s = Session::new(0);
        let t = Thresholds::default();
        s.add(80);
        s.update_state(&t, false);
        assert_eq!(s.state, State::Flagged);
        s.score = 0;
        s.update_state(&t, false);
        assert_eq!(s.state, State::Flagged);
    }
}
