//! Prometheus text for the relay. Plain atomics: nothing here allocates or locks on the request path.
use std::{
    collections::BTreeMap,
    fmt::Write,
    sync::{
        atomic::{AtomicI64, AtomicU64, Ordering::Relaxed},
        Mutex,
    },
    time::Duration,
};

/// Upper bounds in microseconds. The relay hop target is under 1 ms p99, so the buckets are dense below 5 ms.
const BOUNDS_US: [u64; 14] = [50, 100, 200, 300, 500, 750, 1_000, 2_000, 5_000, 10_000, 50_000, 250_000, 1_000_000, 30_000_000];

pub struct Histogram {
    buckets: [AtomicU64; BOUNDS_US.len() + 1],
    sum_us: AtomicU64,
    count: AtomicU64,
}

impl Default for Histogram {
    fn default() -> Self { Histogram { buckets: std::array::from_fn(|_| AtomicU64::new(0)), sum_us: AtomicU64::new(0), count: AtomicU64::new(0) } }
}

impl Histogram {
    pub fn observe(&self, d: Duration) {
        let us = d.as_micros().min(u64::MAX as u128) as u64;
        let i = BOUNDS_US.iter().position(|b| us <= *b).unwrap_or(BOUNDS_US.len());
        self.buckets[i].fetch_add(1, Relaxed);
        self.sum_us.fetch_add(us, Relaxed);
        self.count.fetch_add(1, Relaxed);
    }
    pub fn count(&self) -> u64 { self.count.load(Relaxed) }
    /// Upper bound (microseconds) of the bucket holding quantile q; None when empty.
    pub fn quantile_us(&self, q: f64) -> Option<u64> {
        let total = self.count();
        if total == 0 { return None; }
        let want = ((total as f64) * q).ceil() as u64;
        let mut acc = 0;
        for (i, b) in self.buckets.iter().enumerate() {
            acc += b.load(Relaxed);
            if acc >= want { return Some(BOUNDS_US.get(i).copied().unwrap_or(u64::MAX)); }
        }
        None
    }
    fn render(&self, out: &mut String, name: &str, help: &str) {
        let _ = writeln!(out, "# HELP {name} {help}\n# TYPE {name} histogram");
        let mut acc = 0;
        for (i, b) in BOUNDS_US.iter().enumerate() {
            acc += self.buckets[i].load(Relaxed);
            let _ = writeln!(out, "{name}_bucket{{le=\"{}\"}} {acc}", *b as f64 / 1e6);
        }
        acc += self.buckets[BOUNDS_US.len()].load(Relaxed);
        let _ = writeln!(out, "{name}_bucket{{le=\"+Inf\"}} {acc}");
        let _ = writeln!(out, "{name}_sum {}\n{name}_count {}", self.sum_us.load(Relaxed) as f64 / 1e6, self.count.load(Relaxed));
    }
}

#[derive(Default)]
pub struct Metrics {
    pub sessions: AtomicI64,
    pub sessions_total: AtomicU64,
    pub replaced_total: AtomicU64,
    pub streams: AtomicI64,
    pub holds_total: AtomicU64,
    pub held: AtomicI64,
    pub req_forwarded: AtomicU64,
    pub req_not_found: AtomicU64,
    pub req_offline: AtomicU64,
    pub req_rate_limited: AtomicU64,
    pub req_busy: AtomicU64,
    pub req_too_large: AtomicU64,
    pub req_bad: AtomicU64,
    pub req_failed: AtomicU64,
    pub refused_unauthorized: AtomicU64,
    pub refused_forbidden: AtomicU64,
    pub refused_not_found: AtomicU64,
    pub refused_other: AtomicU64,
    /// Time the relay itself adds on the way in: request head received -> request fully handed to the yamux stream
    /// (session lookup, limits, stream open, header rewrite, write). The shop's own time is not in it.
    pub added_latency: Histogram,
    /// Whole request: head received -> response body finished (or failed).
    pub request_duration: Histogram,
    tls: Mutex<BTreeMap<(String, bool), u64>>,
    /// Tunnel mode (visitor leg): handshakes by group, and WebSocket / Upgrade pipes.
    visitor_tls: Mutex<BTreeMap<(String, bool), u64>>,
    pub tunnel_upgrades_total: AtomicU64,
    pub tunnel_upgrades_open: AtomicI64,
}

impl Metrics {
    pub fn tls_handshake(&self, group: &str, pq: bool) {
        if let Ok(mut m) = self.tls.lock() { *m.entry((group.to_string(), pq)).or_insert(0) += 1; }
    }

    pub fn visitor_tls_handshake(&self, group: &str, pq: bool) {
        if let Ok(mut m) = self.visitor_tls.lock() { *m.entry((group.to_string(), pq)).or_insert(0) += 1; }
    }

    pub fn render(&self) -> String {
        let mut o = String::with_capacity(4096);
        let g = |o: &mut String, n: &str, h: &str, v: i64| { let _ = writeln!(o, "# HELP {n} {h}\n# TYPE {n} gauge\n{n} {v}"); };
        let c = |o: &mut String, n: &str, h: &str, v: u64| { let _ = writeln!(o, "# HELP {n} {h}\n# TYPE {n} counter\n{n} {v}"); };
        g(&mut o, "unicomm_relay_sessions", "Shop sessions (yamux over websocket) connected now.", self.sessions.load(Relaxed));
        c(&mut o, "unicomm_relay_sessions_total", "Shop sessions accepted since start.", self.sessions_total.load(Relaxed));
        c(&mut o, "unicomm_relay_sessions_replaced_total", "Sessions closed because the same name reconnected.", self.replaced_total.load(Relaxed));
        g(&mut o, "unicomm_relay_streams", "Visitor requests in flight on yamux streams now.", self.streams.load(Relaxed));
        g(&mut o, "unicomm_relay_held_requests", "Visitor requests waiting for an offline shop to redial now.", self.held.load(Relaxed));
        c(&mut o, "unicomm_relay_holds_total", "Visitor requests that waited for a redial.", self.holds_total.load(Relaxed));
        let _ = writeln!(o, "# HELP unicomm_relay_requests_total Forward-leg requests by outcome.\n# TYPE unicomm_relay_requests_total counter");
        for (k, v) in [("forwarded", &self.req_forwarded), ("not_found", &self.req_not_found), ("shop_offline", &self.req_offline), ("rate_limited", &self.req_rate_limited),
            ("shop_busy", &self.req_busy), ("too_large", &self.req_too_large), ("bad_request", &self.req_bad), ("failed", &self.req_failed)] {
            let _ = writeln!(o, "unicomm_relay_requests_total{{outcome=\"{k}\"}} {}", v.load(Relaxed));
        }
        let _ = writeln!(o, "# HELP unicomm_relay_refused_total Shop dials refused before the upgrade, by status.\n# TYPE unicomm_relay_refused_total counter");
        for (k, v) in [("401", &self.refused_unauthorized), ("403", &self.refused_forbidden), ("404", &self.refused_not_found), ("other", &self.refused_other)] {
            let _ = writeln!(o, "unicomm_relay_refused_total{{status=\"{k}\"}} {}", v.load(Relaxed));
        }
        self.added_latency.render(&mut o, "unicomm_relay_added_latency_seconds", "Time the relay adds before the shop sees the request (lookup, limits, stream open, rewrite, write).");
        self.request_duration.render(&mut o, "unicomm_relay_request_duration_seconds", "Whole forwarded request including the shop's time.");
        let _ = writeln!(o, "# HELP unicomm_relay_tls_handshakes_total Shop-leg TLS handshakes by key-exchange group.\n# TYPE unicomm_relay_tls_handshakes_total counter");
        if let Ok(m) = self.tls.lock() {
            for ((grp, pq), v) in m.iter() { let _ = writeln!(o, "unicomm_relay_tls_handshakes_total{{group=\"{grp}\",pq=\"{pq}\"}} {v}"); }
        }
        let vt = self.visitor_tls.lock().map(|m| m.clone()).unwrap_or_default();
        if !vt.is_empty() {
            let _ = writeln!(o, "# HELP unicomm_relay_visitor_tls_handshakes_total Tunnel visitor-leg TLS handshakes by key-exchange group.\n# TYPE unicomm_relay_visitor_tls_handshakes_total counter");
            for ((grp, pq), v) in vt.iter() { let _ = writeln!(o, "unicomm_relay_visitor_tls_handshakes_total{{group=\"{grp}\",pq=\"{pq}\"}} {v}"); }
        }
        if self.tunnel_upgrades_total.load(Relaxed) > 0 {
            c(&mut o, "unicomm_relay_tunnel_upgrades_total", "Tunnel WebSocket/Upgrade connections piped since start.", self.tunnel_upgrades_total.load(Relaxed));
            g(&mut o, "unicomm_relay_tunnel_upgrades_open", "Tunnel WebSocket/Upgrade connections open now.", self.tunnel_upgrades_open.load(Relaxed));
        }
        o
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn histogram_quantiles_and_render() {
        let h = Histogram::default();
        for _ in 0..99 { h.observe(Duration::from_micros(120)); }
        h.observe(Duration::from_millis(40));
        assert_eq!(h.quantile_us(0.5), Some(200));
        assert_eq!(h.quantile_us(0.99), Some(200));
        assert_eq!(h.quantile_us(1.0), Some(50_000));
        let m = Metrics::default();
        m.added_latency.observe(Duration::from_micros(80));
        m.tls_handshake("X25519MLKEM768", true);
        let t = m.render();
        assert!(t.contains("unicomm_relay_added_latency_seconds_bucket{le=\"0.0001\"} 1"), "{t}");
        assert!(t.contains("unicomm_relay_sessions 0"));
        assert!(t.contains("unicomm_relay_tls_handshakes_total{group=\"X25519MLKEM768\",pq=\"true\"} 1"));
    }
}
