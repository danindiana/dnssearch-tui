//! Async subdomain enumeration engine with dynamic concurrency, pause/resume,
//! optional QPS rate limiting, wildcard filtering, and live telemetry streaming.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, Notify, mpsc};

use crate::dns::{DnsClient, DnsError, MxRecord, RecordData, RecordType};
use crate::wildcard::{WildcardProfile, detect_wildcard};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanResult {
    pub hostname: String,
    pub a: Vec<Ipv4Addr>,
    pub aaaa: Vec<Ipv6Addr>,
    pub cname: Option<String>,
    pub txt: Vec<String>,
    pub mx: Vec<MxRecord>,
    pub ns: Vec<String>,
    pub latency_ms: u64,
    pub discovered_at: DateTime<Utc>,
}

impl ScanResult {
    pub fn has_any_record(&self) -> bool {
        !self.a.is_empty()
            || !self.aaaa.is_empty()
            || self.cname.is_some()
            || !self.txt.is_empty()
            || !self.mx.is_empty()
            || !self.ns.is_empty()
    }

    pub fn has_record_type(&self, rt: RecordType) -> bool {
        match rt {
            RecordType::A => !self.a.is_empty(),
            RecordType::Aaaa => !self.aaaa.is_empty(),
            RecordType::Cname => self.cname.is_some(),
            RecordType::Txt => !self.txt.is_empty(),
            RecordType::Mx => !self.mx.is_empty(),
            RecordType::Ns => !self.ns.is_empty(),
        }
    }

    pub fn primary_address(&self) -> String {
        if let Some(ip) = self.a.first() {
            ip.to_string()
        } else if let Some(ip) = self.aaaa.first() {
            ip.to_string()
        } else if let Some(ref c) = self.cname {
            c.clone()
        } else if let Some(mx) = self.mx.first() {
            mx.exchange.clone()
        } else if let Some(ns) = self.ns.first() {
            ns.clone()
        } else {
            String::new()
        }
    }

    pub fn record_badges(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        if !self.a.is_empty() {
            out.push("A");
        }
        if !self.aaaa.is_empty() {
            out.push("AAAA");
        }
        if self.cname.is_some() {
            out.push("CNAME");
        }
        if !self.txt.is_empty() {
            out.push("TXT");
        }
        if !self.mx.is_empty() {
            out.push("MX");
        }
        if !self.ns.is_empty() {
            out.push("NS");
        }
        out
    }

    pub fn format_plain_line(&self) -> String {
        let mut parts = Vec::new();
        if !self.a.is_empty() {
            let ips: Vec<String> = self.a.iter().map(ToString::to_string).collect();
            parts.push(format!("A [{}]", ips.join(", ")));
        }
        if !self.aaaa.is_empty() {
            let ips: Vec<String> = self.aaaa.iter().map(ToString::to_string).collect();
            parts.push(format!("AAAA [{}]", ips.join(", ")));
        }
        if let Some(ref c) = self.cname {
            parts.push(format!("CNAME [{c}]"));
        }
        if !self.txt.is_empty() {
            parts.push(format!("TXT [{}]", self.txt.join(" | ")));
        }
        if !self.mx.is_empty() {
            let mxs: Vec<String> = self.mx.iter().map(ToString::to_string).collect();
            parts.push(format!("MX [{}]", mxs.join(", ")));
        }
        if !self.ns.is_empty() {
            parts.push(format!("NS [{}]", self.ns.join(", ")));
        }
        format!("{:>32} : {}", self.hostname, parts.join(" | "))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogLevel {
    Info,
    Success,
    Warn,
    Error,
}

#[derive(Debug, Clone)]
pub struct LogEntry {
    pub timestamp: DateTime<Utc>,
    pub level: LogLevel,
    pub message: String,
}

impl LogEntry {
    pub fn new(level: LogLevel, message: impl Into<String>) -> Self {
        Self {
            timestamp: Utc::now(),
            level,
            message: message.into(),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct ScanStats {
    pub total: usize,
    pub completed: usize,
    pub hits: usize,
    pub wildcards_filtered: usize,
    pub nxdomains: usize,
    pub errors: usize,
    pub dns_queries: u64,
    pub avg_latency_ms: f64,
    pub current_qps: f64,
    pub elapsed: Duration,
    pub concurrency: usize,
}

impl ScanStats {
    pub fn progress_ratio(&self) -> f64 {
        if self.total == 0 {
            return 0.0;
        }
        (self.completed as f64 / self.total as f64).clamp(0.0, 1.0)
    }

    pub fn eta(&self) -> Option<Duration> {
        if self.completed == 0 || self.completed >= self.total {
            return None;
        }
        let elapsed_secs = self.elapsed.as_secs_f64();
        if elapsed_secs < 0.1 {
            return None;
        }
        let rate = self.completed as f64 / elapsed_secs;
        if rate <= 0.0 {
            return None;
        }
        let remaining = (self.total - self.completed) as f64 / rate;
        Some(Duration::from_secs_f64(remaining.min(86_400.0 * 30.0)))
    }
}

#[derive(Debug, Clone)]
pub enum ScanEvent {
    WildcardDetected(WildcardProfile),
    Result(ScanResult),
    Progress(ScanStats),
    Log(LogEntry),
    Finished(ScanStats),
}

#[derive(Debug, Clone)]
pub struct ScanConfig {
    pub domain: String,
    pub wordlist: Vec<String>,
    pub record_types: Vec<RecordType>,
    pub consumers: usize,
    pub check_wildcard: bool,
    pub rate_limit_qps: Option<u64>,
}

/// Shared control handle allowing live pause/resume, cancellation, and concurrency tuning.
#[derive(Debug, Clone)]
pub struct ScanControl {
    paused: Arc<AtomicBool>,
    cancelled: Arc<AtomicBool>,
    pause_notify: Arc<Notify>,
    limiter: Arc<DynamicLimiter>,
}

impl ScanControl {
    pub fn new(initial_concurrency: usize) -> Self {
        Self {
            paused: Arc::new(AtomicBool::new(false)),
            cancelled: Arc::new(AtomicBool::new(false)),
            pause_notify: Arc::new(Notify::new()),
            limiter: Arc::new(DynamicLimiter::new(initial_concurrency.max(1))),
        }
    }

    pub fn toggle_pause(&self) -> bool {
        let now_paused = !self.paused.fetch_xor(true, Ordering::SeqCst);
        if !now_paused {
            self.pause_notify.notify_waiters();
        }
        now_paused
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        self.paused.store(false, Ordering::SeqCst);
        self.pause_notify.notify_waiters();
        self.limiter.notify_all();
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Relaxed)
    }

    pub fn concurrency(&self) -> usize {
        self.limiter.limit()
    }

    pub fn set_concurrency(&self, new_limit: usize) -> usize {
        let clamped = new_limit.clamp(1, 2048);
        self.limiter.set_limit(clamped);
        clamped
    }

    async fn wait_if_paused(&self) {
        while self.paused.load(Ordering::Relaxed) && !self.cancelled.load(Ordering::Relaxed) {
            self.pause_notify.notified().await;
        }
    }
}

#[derive(Debug)]
struct DynamicLimiter {
    limit: AtomicUsize,
    in_flight: Mutex<usize>,
    notify: Notify,
}

impl DynamicLimiter {
    fn new(limit: usize) -> Self {
        Self {
            limit: AtomicUsize::new(limit.max(1)),
            in_flight: Mutex::new(0),
            notify: Notify::new(),
        }
    }

    fn limit(&self) -> usize {
        self.limit.load(Ordering::Relaxed)
    }

    fn set_limit(&self, new_limit: usize) {
        self.limit.store(new_limit.max(1), Ordering::SeqCst);
        self.notify.notify_waiters();
    }

    fn notify_all(&self) {
        self.notify.notify_waiters();
    }

    async fn acquire(self: &Arc<Self>) -> DynamicPermit {
        loop {
            let notified = self.notify.notified();
            {
                let mut guard = self.in_flight.lock().await;
                if *guard < self.limit.load(Ordering::Relaxed) {
                    *guard += 1;
                    return DynamicPermit {
                        limiter: Arc::clone(self),
                    };
                }
            }
            notified.await;
        }
    }
}

struct DynamicPermit {
    limiter: Arc<DynamicLimiter>,
}

impl Drop for DynamicPermit {
    fn drop(&mut self) {
        let limiter = Arc::clone(&self.limiter);
        // Safe non-blocking release using try_lock fallback to spawned unlock
        if let Ok(mut guard) = limiter.in_flight.try_lock() {
            *guard = guard.saturating_sub(1);
            drop(guard);
            limiter.notify.notify_one();
        } else {
            tokio::spawn(async move {
                let mut guard = limiter.in_flight.lock().await;
                *guard = guard.saturating_sub(1);
                drop(guard);
                limiter.notify.notify_one();
            });
        }
    }
}

struct Counters {
    total: usize,
    completed: AtomicUsize,
    hits: AtomicUsize,
    wildcards_filtered: AtomicUsize,
    nxdomains: AtomicUsize,
    errors: AtomicUsize,
    dns_queries: AtomicU64,
    total_latency_ms: AtomicU64,
}

impl Counters {
    fn new(total: usize) -> Self {
        Self {
            total,
            completed: AtomicUsize::new(0),
            hits: AtomicUsize::new(0),
            wildcards_filtered: AtomicUsize::new(0),
            nxdomains: AtomicUsize::new(0),
            errors: AtomicUsize::new(0),
            dns_queries: AtomicU64::new(0),
            total_latency_ms: AtomicU64::new(0),
        }
    }

    fn snapshot(&self, elapsed: Duration, current_qps: f64, concurrency: usize) -> ScanStats {
        let queries = self.dns_queries.load(Ordering::Relaxed);
        let lat_sum = self.total_latency_ms.load(Ordering::Relaxed);
        let avg_latency_ms = if queries > 0 {
            lat_sum as f64 / queries as f64
        } else {
            0.0
        };
        ScanStats {
            total: self.total,
            completed: self.completed.load(Ordering::Relaxed),
            hits: self.hits.load(Ordering::Relaxed),
            wildcards_filtered: self.wildcards_filtered.load(Ordering::Relaxed),
            nxdomains: self.nxdomains.load(Ordering::Relaxed),
            errors: self.errors.load(Ordering::Relaxed),
            dns_queries: queries,
            avg_latency_ms,
            current_qps,
            elapsed,
            concurrency,
        }
    }
}

/// Launch an async subdomain enumeration task, returning its `ScanControl` and event receiver.
pub fn spawn_scan(
    client: DnsClient,
    config: ScanConfig,
) -> (ScanControl, mpsc::UnboundedReceiver<ScanEvent>) {
    let (tx, rx) = mpsc::unbounded_channel();
    let control = ScanControl::new(config.consumers);
    let task_control = control.clone();

    tokio::spawn(async move {
        run_scan(client, config, task_control, tx).await;
    });

    (control, rx)
}

async fn run_scan(
    client: DnsClient,
    config: ScanConfig,
    control: ScanControl,
    tx: mpsc::UnboundedSender<ScanEvent>,
) {
    let started_at = Instant::now();
    let total = config.wordlist.len();
    let counters = Arc::new(Counters::new(total));

    let resolvers_str: Vec<String> = client.resolvers().iter().map(ToString::to_string).collect();
    let _ = tx.send(ScanEvent::Log(LogEntry::new(
        LogLevel::Info,
        format!(
            "Target: {} | {} candidates | Resolvers: {}",
            config.domain,
            total,
            resolvers_str.join(", ")
        ),
    )));

    // Step 1: Multi-probe wildcard detection
    let wildcard = if config.check_wildcard {
        let _ = tx.send(ScanEvent::Log(LogEntry::new(
            LogLevel::Info,
            format!("Probing *.{} for wildcard DNS records...", config.domain),
        )));
        let profile = detect_wildcard(&client, &config.domain, &config.record_types).await;
        if profile.detected {
            let _ = tx.send(ScanEvent::Log(LogEntry::new(
                LogLevel::Warn,
                format!("Wildcard detected -> {} (auto-filtering)", profile.summary()),
            )));
        } else {
            let _ = tx.send(ScanEvent::Log(LogEntry::new(
                LogLevel::Success,
                "No wildcard DNS records detected".to_string(),
            )));
        }
        let _ = tx.send(ScanEvent::WildcardDetected(profile.clone()));
        Arc::new(profile)
    } else {
        let profile = WildcardProfile::default();
        let _ = tx.send(ScanEvent::WildcardDetected(profile.clone()));
        Arc::new(profile)
    };

    if control.is_cancelled() {
        let final_stats = counters.snapshot(started_at.elapsed(), 0.0, control.concurrency());
        let _ = tx.send(ScanEvent::Finished(final_stats));
        return;
    }

    // Background progress ticker (every 200ms) for smooth QPS sparkline and ETA updates
    let ticker_counters = Arc::clone(&counters);
    let ticker_control = control.clone();
    let ticker_tx = tx.clone();
    let ticker_stop = Arc::new(AtomicBool::new(false));
    let ticker_stop_clone = Arc::clone(&ticker_stop);

    let ticker_handle = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_millis(200));
        let mut last_queries = 0u64;
        let mut last_tick = Instant::now();
        loop {
            interval.tick().await;
            if ticker_stop_clone.load(Ordering::Relaxed) {
                break;
            }
            let now = Instant::now();
            let dt = now.duration_since(last_tick).as_secs_f64().max(0.001);
            let cur_q = ticker_counters.dns_queries.load(Ordering::Relaxed);
            let qps = (cur_q.saturating_sub(last_queries)) as f64 / dt;
            last_queries = cur_q;
            last_tick = now;

            let snap = ticker_counters.snapshot(
                started_at.elapsed(),
                qps,
                ticker_control.concurrency(),
            );
            if ticker_tx.send(ScanEvent::Progress(snap)).is_err() {
                break;
            }
        }
    });

    // Optional token-bucket pace interval
    let pace_interval = config.rate_limit_qps.and_then(|qps| {
        if qps == 0 {
            None
        } else {
            Some(Duration::from_secs_f64(1.0 / qps as f64))
        }
    });
    let mut pace_timer = pace_interval.map(tokio::time::interval);

    let record_types = Arc::new(config.record_types);
    let base_domain = Arc::new(config.domain);
    let mut join_set = tokio::task::JoinSet::new();

    for sub in config.wordlist {
        if control.is_cancelled() {
            break;
        }
        control.wait_if_paused().await;
        if control.is_cancelled() {
            break;
        }

        if let Some(ref mut timer) = pace_timer {
            timer.tick().await;
        }

        let permit = control.limiter.acquire().await;
        if control.is_cancelled() {
            drop(permit);
            break;
        }

        let client = client.clone();
        let base_domain = Arc::clone(&base_domain);
        let record_types = Arc::clone(&record_types);
        let wildcard = Arc::clone(&wildcard);
        let counters = Arc::clone(&counters);
        let tx = tx.clone();

        join_set.spawn(async move {
            let _permit = permit;
            let hostname = format!("{sub}.{base_domain}");
            query_subdomain(
                &client,
                &hostname,
                &record_types,
                &wildcard,
                &counters,
                &tx,
            )
            .await;
            counters.completed.fetch_add(1, Ordering::Relaxed);
        });
    }

    while join_set.join_next().await.is_some() {}

    ticker_stop.store(true, Ordering::Relaxed);
    let _ = ticker_handle.await;

    let elapsed = started_at.elapsed();
    let total_q = counters.dns_queries.load(Ordering::Relaxed);
    let avg_qps = if elapsed.as_secs_f64() > 0.0 {
        total_q as f64 / elapsed.as_secs_f64()
    } else {
        0.0
    };
    let final_stats = counters.snapshot(elapsed, avg_qps, control.concurrency());
    let _ = tx.send(ScanEvent::Log(LogEntry::new(
        LogLevel::Success,
        format!(
            "Scan complete: {} hits / {} tested ({} wildcards filtered, {} errors) in {:.2}s",
            final_stats.hits,
            final_stats.completed,
            final_stats.wildcards_filtered,
            final_stats.errors,
            elapsed.as_secs_f64()
        ),
    )));
    let _ = tx.send(ScanEvent::Finished(final_stats));
}

async fn query_subdomain(
    client: &DnsClient,
    hostname: &str,
    record_types: &[RecordType],
    wildcard: &WildcardProfile,
    counters: &Counters,
    tx: &mpsc::UnboundedSender<ScanEvent>,
) {
    let mut handles = Vec::with_capacity(record_types.len());
    for &rt in record_types {
        let client = client.clone();
        let host = hostname.to_string();
        handles.push(tokio::spawn(async move { (rt, client.lookup(&host, rt).await) }));
    }

    let mut result = ScanResult {
        hostname: hostname.to_string(),
        a: Vec::new(),
        aaaa: Vec::new(),
        cname: None,
        txt: Vec::new(),
        mx: Vec::new(),
        ns: Vec::new(),
        latency_ms: 0,
        discovered_at: Utc::now(),
    };

    let mut max_latency = 0u64;
    let mut saw_wildcard = false;

    for h in handles {
        let Ok((rt, outcome_res)) = h.await else {
            continue;
        };
        counters.dns_queries.fetch_add(1, Ordering::Relaxed);

        match outcome_res {
            Ok(outcome) => {
                let lat = outcome.latency.as_millis() as u64;
                counters
                    .total_latency_ms
                    .fetch_add(lat, Ordering::Relaxed);
                max_latency = max_latency.max(lat);

                match rt {
                    RecordType::A => {
                        let ips: Vec<Ipv4Addr> = outcome
                            .records
                            .into_iter()
                            .filter_map(|r| match r {
                                RecordData::A(ip) => Some(ip),
                                _ => None,
                            })
                            .collect();
                        if wildcard.matches_a(&ips) {
                            saw_wildcard = true;
                        } else {
                            result.a.extend(ips);
                        }
                    }
                    RecordType::Aaaa => {
                        let ips: Vec<Ipv6Addr> = outcome
                            .records
                            .into_iter()
                            .filter_map(|r| match r {
                                RecordData::Aaaa(ip) => Some(ip),
                                _ => None,
                            })
                            .collect();
                        if wildcard.matches_aaaa(&ips) {
                            saw_wildcard = true;
                        } else {
                            result.aaaa.extend(ips);
                        }
                    }
                    RecordType::Cname => {
                        for rec in outcome.records {
                            if let RecordData::Cname(target) = rec {
                                let clean = target.trim_end_matches('.').to_string();
                                if !clean.eq_ignore_ascii_case(hostname) {
                                    if wildcard.matches_cname(&clean) {
                                        saw_wildcard = true;
                                    } else {
                                        result.cname = Some(clean);
                                    }
                                }
                            }
                        }
                    }
                    RecordType::Txt => {
                        let txts: Vec<String> = outcome
                            .records
                            .into_iter()
                            .filter_map(|r| match r {
                                RecordData::Txt(t) => Some(t),
                                _ => None,
                            })
                            .collect();
                        if wildcard.matches_txt(&txts) {
                            saw_wildcard = true;
                        } else {
                            result.txt.extend(txts);
                        }
                    }
                    RecordType::Mx => {
                        for rec in outcome.records {
                            if let RecordData::Mx(mx) = rec {
                                result.mx.push(mx);
                            }
                        }
                    }
                    RecordType::Ns => {
                        for rec in outcome.records {
                            if let RecordData::Ns(ns) = rec {
                                result.ns.push(ns.trim_end_matches('.').to_string());
                            }
                        }
                    }
                }
            }
            Err(DnsError::NxDomain) => {
                counters.nxdomains.fetch_add(1, Ordering::Relaxed);
            }
            Err(_) => {
                counters.errors.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    result.latency_ms = max_latency;

    if result.has_any_record() {
        counters.hits.fetch_add(1, Ordering::Relaxed);
        let _ = tx.send(ScanEvent::Result(result));
    } else if saw_wildcard {
        counters.wildcards_filtered.fetch_add(1, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::MockDnsServer;
    use std::collections::HashMap;

    #[tokio::test]
    async fn end_to_end_scan_discovers_records_and_filters_wildcards() {
        let mut zones = HashMap::new();
        zones.insert(
            ("www.test.local".into(), RecordType::A),
            vec![RecordData::A(Ipv4Addr::new(93, 184, 216, 34))],
        );
        zones.insert(
            ("api.test.local".into(), RecordType::Cname),
            vec![RecordData::Cname("gw.test.net".into())],
        );
        zones.insert(
            ("api.test.local".into(), RecordType::Txt),
            vec![RecordData::Txt("env=prod".into())],
        );

        let wildcard = Some((
            "test.local".into(),
            vec![RecordData::A(Ipv4Addr::new(192, 0, 2, 254))],
        ));

        let server = MockDnsServer::start(zones, wildcard, Duration::ZERO)
            .await
            .expect("start mock dns");

        let client = DnsClient::new(vec![server.addr], Duration::from_secs(1), 0).unwrap();
        let config = ScanConfig {
            domain: "test.local".into(),
            wordlist: vec![
                "www".into(),
                "api".into(),
                "nonexistent-should-wildcard".into(),
                "also-wildcard".into(),
            ],
            record_types: vec![RecordType::A, RecordType::Cname, RecordType::Txt],
            consumers: 4,
            check_wildcard: true,
            rate_limit_qps: None,
        };

        let (_ctrl, mut rx) = spawn_scan(client, config);
        let mut results = Vec::new();
        let mut wildcard_detected = false;
        let mut final_stats = None;

        while let Some(ev) = rx.recv().await {
            match ev {
                ScanEvent::WildcardDetected(w) => wildcard_detected = w.detected,
                ScanEvent::Result(r) => results.push(r),
                ScanEvent::Finished(s) => {
                    final_stats = Some(s);
                    break;
                }
                _ => {}
            }
        }

        assert!(wildcard_detected);
        assert_eq!(results.len(), 2);
        let hostnames: Vec<&str> = results.iter().map(|r| r.hostname.as_str()).collect();
        assert!(hostnames.contains(&"www.test.local"));
        assert!(hostnames.contains(&"api.test.local"));
        let stats = final_stats.expect("finished stats");
        assert_eq!(stats.wildcards_filtered, 2);
        assert_eq!(stats.hits, 2);
    }
}
