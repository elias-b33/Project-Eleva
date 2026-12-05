//! Per-client request budgeting for the public RPC surface.
//!
//! Every limiter here is keyed by [`ClientKey`] (the caller's IP address, with IPv6 collapsed to
//! its /64 prefix so one host cannot rotate through its own subnet) and keeps a *bounded* map:
//! idle entries are pruned, and once the map is full new clients share a single overflow bucket
//! instead of growing memory without limit.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Default bound on distinct clients tracked by each per-client limiter.
pub const DEFAULT_MAX_TRACKED_CLIENTS: usize = 65_536;

/// Minimum interval between two full pruning passes over a limiter map.
const PRUNE_INTERVAL: Duration = Duration::from_secs(1);

/// Identity a request budget is charged to.
///
/// IPv4 addresses (including IPv4-mapped IPv6) are used as-is; IPv6 addresses are truncated to
/// their /64 network prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ClientKey(IpAddr);

impl ClientKey {
    /// Key used when the transport did not report a peer address (in-process callers and tests).
    pub const UNKNOWN: Self = Self(IpAddr::V4(Ipv4Addr::UNSPECIFIED));

    /// Key used by the in-process convenience APIs (`submit_raw_tx_hex`, `request_faucet`).
    pub const LOCAL: Self = Self(IpAddr::V4(Ipv4Addr::LOCALHOST));

    /// Normalizes a peer IP address into a budget key.
    pub fn from_ip(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(v4) => Self(IpAddr::V4(v4)),
            IpAddr::V6(v6) => {
                if let Some(v4) = v6.to_ipv4_mapped() {
                    return Self(IpAddr::V4(v4));
                }
                let seg = v6.segments();
                Self(IpAddr::V6(Ipv6Addr::new(
                    seg[0], seg[1], seg[2], seg[3], 0, 0, 0, 0,
                )))
            }
        }
    }

    /// The normalized address this key represents.
    pub const fn ip(&self) -> IpAddr {
        self.0
    }
}

impl From<IpAddr> for ClientKey {
    fn from(ip: IpAddr) -> Self {
        Self::from_ip(ip)
    }
}

#[derive(Debug, Clone, Copy)]
struct Bucket {
    tokens: f64,
    last: Instant,
}

impl Bucket {
    fn full(capacity: f64, now: Instant) -> Self {
        Self {
            tokens: capacity,
            last: now,
        }
    }

    fn refill(&mut self, capacity: f64, rate_per_sec: f64, now: Instant) {
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.tokens = (self.tokens + elapsed * rate_per_sec).min(capacity);
        self.last = now;
    }

    fn is_idle(&self, capacity: f64, rate_per_sec: f64, now: Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.tokens + elapsed * rate_per_sec >= capacity
    }
}

#[derive(Debug)]
struct LimiterState {
    buckets: HashMap<ClientKey, Bucket>,
    overflow: Bucket,
    last_prune: Instant,
}

/// Token-bucket limiter allowing `per_minute` requests per client per minute (bursting up to
/// `per_minute`). A budget of zero rejects every request.
#[derive(Debug)]
pub struct KeyedRateLimiter {
    capacity: f64,
    rate_per_sec: f64,
    max_keys: usize,
    state: Mutex<LimiterState>,
}

impl KeyedRateLimiter {
    pub fn new(per_minute: u32, max_keys: usize) -> Self {
        let capacity = f64::from(per_minute);
        let now = Instant::now();
        Self {
            capacity,
            rate_per_sec: capacity / 60.0,
            max_keys: max_keys.max(1),
            state: Mutex::new(LimiterState {
                buckets: HashMap::new(),
                overflow: Bucket::full(capacity, now),
                last_prune: now,
            }),
        }
    }

    /// Charges one request to `key`. Returns `false` if the client's budget is exhausted.
    pub fn check(&self, key: ClientKey) -> bool {
        self.check_at(key, Instant::now())
    }

    pub(crate) fn check_at(&self, key: ClientKey, now: Instant) -> bool {
        if self.capacity < 1.0 {
            return false;
        }
        let Ok(mut state) = self.state.lock() else {
            return false;
        };
        let (capacity, rate) = (self.capacity, self.rate_per_sec);

        if !state.buckets.contains_key(&key) && state.buckets.len() >= self.max_keys {
            if now.saturating_duration_since(state.last_prune) >= PRUNE_INTERVAL {
                state.buckets.retain(|_, b| !b.is_idle(capacity, rate, now));
                state.last_prune = now;
            }
            if state.buckets.len() >= self.max_keys {
                // Table full of active clients: new clients share one overflow budget.
                let bucket = &mut state.overflow;
                bucket.refill(capacity, rate, now);
                return take(bucket);
            }
        }

        let bucket = state
            .buckets
            .entry(key)
            .or_insert_with(|| Bucket::full(capacity, now));
        bucket.refill(capacity, rate, now);
        take(bucket)
    }

    /// Number of clients currently tracked (for tests and diagnostics).
    pub fn tracked_clients(&self) -> usize {
        self.state.lock().map(|s| s.buckets.len()).unwrap_or(0)
    }
}

fn take(bucket: &mut Bucket) -> bool {
    if bucket.tokens >= 1.0 {
        bucket.tokens -= 1.0;
        true
    } else {
        false
    }
}

/// Bounded "last seen" map used for faucet cooldowns.
///
/// Entries older than the cooldown are pruned before inserting; if the map is still full the
/// insert is refused so memory stays bounded.
#[derive(Debug)]
pub(crate) struct CooldownMap<K> {
    entries: HashMap<K, Instant>,
    max_entries: usize,
}

impl<K: std::hash::Hash + Eq + Copy> CooldownMap<K> {
    pub(crate) fn new(max_entries: usize) -> Self {
        Self {
            entries: HashMap::new(),
            max_entries: max_entries.max(1),
        }
    }

    /// Remaining cooldown for `key`, if any.
    pub(crate) fn remaining(&self, key: &K, cooldown: Duration, now: Instant) -> Option<Duration> {
        let last = self.entries.get(key)?;
        let elapsed = now.saturating_duration_since(*last);
        (elapsed < cooldown).then(|| cooldown - elapsed)
    }

    /// Whether `key` could be recorded without exceeding the bound (prunes expired entries).
    pub(crate) fn has_room(&mut self, key: &K, cooldown: Duration, now: Instant) -> bool {
        if self.entries.contains_key(key) || self.entries.len() < self.max_entries {
            return true;
        }
        self.entries
            .retain(|_, last| now.saturating_duration_since(*last) < cooldown);
        self.entries.len() < self.max_entries
    }

    pub(crate) fn record(&mut self, key: K, now: Instant) {
        self.entries.insert(key, now);
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(n: u8) -> ClientKey {
        ClientKey::from_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, n)))
    }

    #[test]
    fn budgets_are_per_client() {
        let lim = KeyedRateLimiter::new(2, 16);
        let now = Instant::now();
        assert!(lim.check_at(key(1), now));
        assert!(lim.check_at(key(1), now));
        assert!(
            !lim.check_at(key(1), now),
            "client 1 exhausted its own budget"
        );
        assert!(
            lim.check_at(key(2), now),
            "client 2 is unaffected by client 1"
        );
    }

    #[test]
    fn budget_refills_over_time() {
        let lim = KeyedRateLimiter::new(60, 16);
        let now = Instant::now();
        for _ in 0..60 {
            assert!(lim.check_at(key(1), now));
        }
        assert!(!lim.check_at(key(1), now));
        assert!(lim.check_at(key(1), now + Duration::from_secs(1)));
    }

    #[test]
    fn zero_budget_rejects_everything() {
        let lim = KeyedRateLimiter::new(0, 16);
        assert!(!lim.check(key(1)));
    }

    #[test]
    fn tracked_clients_stay_bounded_and_idle_entries_are_pruned() {
        let lim = KeyedRateLimiter::new(1, 4);
        let now = Instant::now();
        for n in 0..50u8 {
            let _ = lim.check_at(key(n), now);
        }
        assert!(lim.tracked_clients() <= 4);

        // After the window passes every tracked client is idle and gets pruned on demand.
        let later = now + Duration::from_secs(120);
        assert!(lim.check_at(key(200), later));
        assert_eq!(lim.tracked_clients(), 1);
    }

    #[test]
    fn overflow_clients_share_one_budget() {
        let lim = KeyedRateLimiter::new(1, 1);
        let now = Instant::now();
        assert!(lim.check_at(key(1), now));
        // Table is full of an active client: new clients share the overflow bucket.
        assert!(lim.check_at(key(2), now));
        assert!(!lim.check_at(key(3), now));
        assert_eq!(lim.tracked_clients(), 1);
    }

    #[test]
    fn ipv6_clients_are_grouped_by_64_prefix() {
        let a: IpAddr = "2001:db8:1:2::1".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2:ffff::9".parse().unwrap();
        let c: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        assert_eq!(ClientKey::from_ip(a), ClientKey::from_ip(b));
        assert_ne!(ClientKey::from_ip(a), ClientKey::from_ip(c));
        let mapped: IpAddr = "::ffff:192.0.2.7".parse().unwrap();
        assert_eq!(
            ClientKey::from_ip(mapped),
            ClientKey::from_ip("192.0.2.7".parse().unwrap())
        );
    }

    #[test]
    fn cooldown_map_is_bounded() {
        let mut map = CooldownMap::new(2);
        let now = Instant::now();
        let cd = Duration::from_secs(60);
        assert!(map.has_room(&1u32, cd, now));
        map.record(1u32, now);
        map.record(2u32, now);
        assert!(!map.has_room(&3u32, cd, now));
        assert!(map.has_room(&3u32, cd, now + Duration::from_secs(61)));
        assert_eq!(map.len(), 0);
        assert_eq!(map.remaining(&1u32, cd, now), None);
    }
}
