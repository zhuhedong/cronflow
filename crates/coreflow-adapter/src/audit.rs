use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};

use chrono::{DateTime, Utc};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

pub const REQUEST_HISTORY_CAP: usize = 500;
pub const DNS_RING_CAP: usize = 300;
pub const FAILURE_RING_CAP: usize = 300;

/// Lifecycle state of a tracked proxy connection or outbound dial attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuditRequestStatus {
    Active,
    Closed,
    Failed(String),
}

impl AuditRequestStatus {
    pub fn is_active(&self) -> bool {
        matches!(self, Self::Active)
    }

    pub fn label(&self) -> &str {
        match self {
            Self::Active => "Active",
            Self::Closed => "Closed",
            Self::Failed(reason) => reason.as_str(),
        }
    }
}

/// Normalized input observation of a live connection polled from Clash/sing-box/Xray telemetry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveConnectionObservation {
    pub id: String,
    pub app_name: String,
    pub network: String,
    pub target_host: String,
    pub target_port: u16,
    pub rule_hit: String,
    pub outbound_label: String,
    pub up_bytes: u64,
    pub down_bytes: u64,
}

/// Historical or active request audit record stored in `RequestAuditor`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditedRequest {
    pub id: String,
    pub app_name: String,
    pub network: String,
    pub target_host: String,
    pub target_port: u16,
    pub rule_hit: String,
    pub outbound_label: String,
    pub up_bytes: u64,
    pub down_bytes: u64,
    pub started_at: DateTime<Utc>,
    pub ended_at: Option<DateTime<Utc>>,
    pub duration_ms: u64,
    pub status: AuditRequestStatus,
}

/// Parsed DNS query / resolution record extracted from proxy core logs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsLogEntry {
    pub timestamp: DateTime<Utc>,
    pub source: String,
    pub domain: String,
    pub query_type: String,
    pub result: String,
    pub upstream: Option<String>,
    pub latency_ms: Option<u32>,
}

/// Classified category for outbound dial / TLS / QUIC / socket failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DialFailureKind {
    Timeout,
    ConnectionRefused,
    ConnectionReset,
    TlsHandshake,
    DnsFailed,
    NetworkUnreachable,
    AuthFailed,
    Other,
}

impl DialFailureKind {
    pub fn summary_zh(&self) -> &'static str {
        match self {
            Self::Timeout => coreflow_ir::i18n::tr("握手/连接超时", "Handshake / connect timeout"),
            Self::ConnectionRefused => coreflow_ir::i18n::tr(
                "连接被拒绝 (ECONNREFUSED)",
                "Connection refused (ECONNREFUSED)",
            ),
            Self::ConnectionReset => coreflow_ir::i18n::tr(
                "对端重置连接 (RST/EOF)",
                "Connection reset by peer (RST/EOF)",
            ),
            Self::TlsHandshake => {
                coreflow_ir::i18n::tr("TLS/QUIC 握手异常", "TLS/QUIC handshake error")
            }
            Self::DnsFailed => coreflow_ir::i18n::tr("DNS 解析失败", "DNS resolution failed"),
            Self::NetworkUnreachable => coreflow_ir::i18n::tr(
                "网络不可达 (ENETUNREACH)",
                "Network unreachable (ENETUNREACH)",
            ),
            Self::AuthFailed => {
                coreflow_ir::i18n::tr("节点认证/鉴权失败", "Node authentication failed")
            }
            Self::Other => coreflow_ir::i18n::tr("拨号连接异常", "Dial error"),
        }
    }
}

/// Structured outbound dial failure entry extracted from core runtime logs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DialFailureEntry {
    pub timestamp: DateTime<Utc>,
    pub source: String,
    pub kind: DialFailureKind,
    pub target_host: Option<String>,
    pub outbound_hint: Option<String>,
    pub reason: String,
    pub raw_line: String,
}

/// Thread-safe historical request tracker, DNS query extractor, and dial failure classifier.
pub struct RequestAuditor {
    requests: Mutex<VecDeque<AuditedRequest>>,
    dns_logs: Mutex<VecDeque<DnsLogEntry>>,
    failures: Mutex<VecDeque<DialFailureEntry>>,
    synthetic_seq: AtomicU64,
}

impl Default for RequestAuditor {
    fn default() -> Self {
        Self::new()
    }
}

impl RequestAuditor {
    pub fn new() -> Self {
        Self {
            requests: Mutex::new(VecDeque::with_capacity(REQUEST_HISTORY_CAP)),
            dns_logs: Mutex::new(VecDeque::with_capacity(DNS_RING_CAP)),
            failures: Mutex::new(VecDeque::with_capacity(FAILURE_RING_CAP)),
            synthetic_seq: AtomicU64::new(1),
        }
    }

    /// Ingests a full frame of currently active connections (e.g. polled at 2Hz from `/connections`),
    /// updating byte counters & durations for still-open connections, inserting newly opened ones,
    /// and transitioning vanished connections from `Active` -> `Closed`.
    pub fn ingest_live_connections(&self, live: &[LiveConnectionObservation]) {
        let now = Utc::now();
        let live_by_id: HashMap<&str, &LiveConnectionObservation> =
            live.iter().map(|c| (c.id.as_str(), c)).collect();
        let mut seen_existing: HashSet<&str> = HashSet::with_capacity(live.len());
        let mut guard = self.requests.lock();

        // 1. Update existing entries in-place in a single pass with zero String key allocations.
        for item in guard.iter_mut() {
            if let Some(obs) = live_by_id.get(item.id.as_str()) {
                seen_existing.insert(obs.id.as_str());
                item.up_bytes = obs.up_bytes;
                item.down_bytes = obs.down_bytes;
                if !obs.outbound_label.is_empty() {
                    item.outbound_label.clone_from(&obs.outbound_label);
                }
                if !obs.rule_hit.is_empty() {
                    item.rule_hit.clone_from(&obs.rule_hit);
                }
                if item.status == AuditRequestStatus::Active {
                    item.duration_ms = duration_between_ms(item.started_at, now);
                }
            } else if item.status == AuditRequestStatus::Active {
                item.status = AuditRequestStatus::Closed;
                item.ended_at = Some(now);
                item.duration_ms = duration_between_ms(item.started_at, now);
            }
        }

        // 2. Append brand-new observations bounded by `REQUEST_HISTORY_CAP`.
        for obs in live {
            if seen_existing.contains(obs.id.as_str()) {
                continue;
            }
            push_request_bounded(
                &mut guard,
                AuditedRequest {
                    id: obs.id.clone(),
                    app_name: if obs.app_name.is_empty() {
                        "system".to_string()
                    } else {
                        obs.app_name.clone()
                    },
                    network: if obs.network.is_empty() {
                        "tcp".to_string()
                    } else {
                        obs.network.clone()
                    },
                    target_host: obs.target_host.clone(),
                    target_port: obs.target_port,
                    rule_hit: if obs.rule_hit.is_empty() {
                        "MATCH".to_string()
                    } else {
                        obs.rule_hit.clone()
                    },
                    outbound_label: if obs.outbound_label.is_empty() {
                        "proxy".to_string()
                    } else {
                        obs.outbound_label.clone()
                    },
                    up_bytes: obs.up_bytes,
                    down_bytes: obs.down_bytes,
                    started_at: now,
                    ended_at: None,
                    duration_ms: 0,
                    status: AuditRequestStatus::Active,
                },
            );
        }
    }

    /// Marks all remaining `Active` connections as `Closed` (e.g. when Sidecar stops or switches core).
    pub fn mark_all_closed(&self) {
        let now = Utc::now();
        let mut guard = self.requests.lock();
        for item in guard.iter_mut() {
            if item.status == AuditRequestStatus::Active {
                item.status = AuditRequestStatus::Closed;
                item.ended_at = Some(now);
                item.duration_ms = duration_between_ms(item.started_at, now);
            }
        }
    }

    /// Parses a single `sing-box` / `mihomo` / `xray` log line for DNS queries and outbound dial failures.
    pub fn ingest_log_for_dns_and_failures(&self, source: &str, line: &str) {
        let clean = strip_ansi_codes(line);
        let trimmed = clean.trim();
        if trimmed.is_empty() {
            return;
        }

        if let Some(dns_entry) = parse_dns_log_line(source, trimmed) {
            let mut dns_guard = self.dns_logs.lock();
            if dns_guard.len() >= DNS_RING_CAP {
                dns_guard.pop_front();
            }
            dns_guard.push_back(dns_entry);
        }

        if let Some(failure) = parse_dial_failure_line(source, trimmed) {
            self.correlate_or_record_failure(&failure);
            let mut fail_guard = self.failures.lock();
            if fail_guard.len() >= FAILURE_RING_CAP {
                fail_guard.pop_front();
            }
            fail_guard.push_back(failure);
        }
    }

    fn correlate_or_record_failure(&self, failure: &DialFailureEntry) {
        let mut req_guard = self.requests.lock();
        let reason_tag = match &failure.reason {
            r if !r.is_empty() => format!("{}: {r}", failure.kind.summary_zh()),
            _ => failure.kind.summary_zh().to_string(),
        };

        // Try matching a recent connection to the same target host that transferred 0 downstream bytes.
        let (synthetic_host, synthetic_port) = if let Some(ref host_port) = failure.target_host {
            let (host_only, port_opt) = split_host_and_port(host_port);
            if let Some(matched) = req_guard.iter_mut().rev().take(40).find(|r| {
                r.down_bytes == 0
                    && !matches!(r.status, AuditRequestStatus::Failed(_))
                    && r.target_host.eq_ignore_ascii_case(host_only)
                    && port_opt
                        .map(|p| r.target_port == p || r.target_port == 0)
                        .unwrap_or(true)
            }) {
                matched.status = AuditRequestStatus::Failed(reason_tag);
                if matched.ended_at.is_none() {
                    matched.ended_at = Some(failure.timestamp);
                    matched.duration_ms =
                        duration_between_ms(matched.started_at, failure.timestamp);
                }
                return;
            }
            (host_only.to_string(), port_opt.unwrap_or(0))
        } else {
            (
                failure
                    .outbound_hint
                    .clone()
                    .unwrap_or_else(|| "[unknown]".to_string()),
                0,
            )
        };

        // Always append a synthetic failed request record (even when the log line lacks `host:port`,
        // e.g. `authentication failed` or `x509: certificate signed by unknown authority`) so the
        // request audit table surfaces it!
        let seq = self.synthetic_seq.fetch_add(1, Ordering::Relaxed);
        let synthetic_id = format!("fail-{}-{seq}", failure.timestamp.timestamp_millis());
        push_request_bounded(
            &mut req_guard,
            AuditedRequest {
                id: synthetic_id,
                app_name: failure.source.clone(),
                network: "tcp".to_string(),
                target_host: synthetic_host,
                target_port: synthetic_port,
                rule_hit: "DIAL_ERR".to_string(),
                outbound_label: failure
                    .outbound_hint
                    .clone()
                    .unwrap_or_else(|| "proxy".to_string()),
                up_bytes: 0,
                down_bytes: 0,
                started_at: failure.timestamp,
                ended_at: Some(failure.timestamp),
                duration_ms: 0,
                status: AuditRequestStatus::Failed(reason_tag),
            },
        );
    }

    /// Returns audited requests ordered newest-first (up to `limit`, max 500).
    pub fn recent_requests(&self, limit: usize) -> Vec<AuditedRequest> {
        let guard = self.requests.lock();
        guard.iter().rev().take(limit).cloned().collect()
    }

    /// Returns DNS query entries ordered newest-first (up to `limit`, max 300).
    pub fn recent_dns_queries(&self, limit: usize) -> Vec<DnsLogEntry> {
        let guard = self.dns_logs.lock();
        guard.iter().rev().take(limit).cloned().collect()
    }

    /// Returns classified dial failures ordered newest-first (up to `limit`, max 300).
    pub fn recent_failures(&self, limit: usize) -> Vec<DialFailureEntry> {
        let guard = self.failures.lock();
        guard.iter().rev().take(limit).cloned().collect()
    }

    /// Clears all historical rings.
    pub fn clear(&self) {
        self.requests.lock().clear();
        self.dns_logs.lock().clear();
        self.failures.lock().clear();
    }
}

fn push_request_bounded(ring: &mut VecDeque<AuditedRequest>, entry: AuditedRequest) {
    if ring.len() >= REQUEST_HISTORY_CAP {
        // Prefer evicting the oldest non-Active record first so long-lived streams remain tracked.
        if let Some(closed_idx) = ring.iter().position(|r| !r.status.is_active()) {
            ring.remove(closed_idx);
        } else {
            ring.pop_front();
        }
    }
    ring.push_back(entry);
}

fn duration_between_ms(start: DateTime<Utc>, end: DateTime<Utc>) -> u64 {
    (end - start).num_milliseconds().max(0) as u64
}

// ─── macOS Sub-Microsecond Resident Memory (RSS) Sampler ────────────────────

/// Reads the exact resident set size (`pti_resident_size` in bytes) of `pid` directly from the
/// macOS XNU kernel via `libc::proc_pidinfo(PROC_PIDTASKINFO)` with zero child process spawn.
pub fn sample_process_rss_bytes(pid: u32) -> u64 {
    if pid == 0 {
        return 0;
    }

    #[cfg(target_os = "macos")]
    {
        let mut task_info: libc::proc_taskinfo = unsafe { std::mem::zeroed() };
        let expected_size = std::mem::size_of::<libc::proc_taskinfo>() as libc::c_int;
        let ret = unsafe {
            libc::proc_pidinfo(
                pid as libc::c_int,
                libc::PROC_PIDTASKINFO,
                0,
                (&mut task_info as *mut libc::proc_taskinfo).cast::<libc::c_void>(),
                expected_size,
            )
        };
        if ret == expected_size {
            task_info.pti_resident_size
        } else {
            0
        }
    }

    #[cfg(target_os = "linux")]
    {
        if let Ok(statm) = std::fs::read_to_string(format!("/proc/{pid}/statm"))
            && let Some(rss_pages_str) = statm.split_whitespace().nth(1)
            && let Ok(pages) = rss_pages_str.parse::<u64>()
        {
            let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) }.max(4096) as u64;
            return pages.saturating_mul(page_size);
        }
        0
    }

    #[cfg(windows)]
    {
        use std::ffi::c_void;
        const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;

        #[repr(C)]
        #[derive(Default)]
        struct ProcessMemoryCounters {
            cb: u32,
            page_fault_count: u32,
            peak_working_set_size: usize,
            working_set_size: usize,
            quota_peak_paged_pool_usage: usize,
            quota_paged_pool_usage: usize,
            quota_peak_non_paged_pool_usage: usize,
            quota_non_paged_pool_usage: usize,
            pagefile_usage: usize,
            peak_pagefile_usage: usize,
        }

        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut c_void;
            fn K32GetProcessMemoryInfo(
                process: *mut c_void,
                ppsmem_counters: *mut ProcessMemoryCounters,
                cb: u32,
            ) -> i32;
            fn CloseHandle(handle: *mut c_void) -> i32;
        }

        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if handle.is_null() {
                return 0;
            }
            let mut counters = ProcessMemoryCounters {
                cb: std::mem::size_of::<ProcessMemoryCounters>() as u32,
                ..Default::default()
            };
            let ok = K32GetProcessMemoryInfo(handle, &mut counters, counters.cb);
            CloseHandle(handle);
            if ok != 0 {
                counters.working_set_size as u64
            } else {
                0
            }
        }
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    {
        let _ = pid;
        0
    }
}

// ─── Log Line Parsers (sing-box / mihomo / xray) ────────────────────────────

fn parse_dns_log_line(source: &str, line: &str) -> Option<DnsLogEntry> {
    let lower = line.to_ascii_lowercase();
    let is_dns_line = lower.contains("dns:")
        || lower.contains("[dns]")
        || lower.contains("app/dns")
        || lower.contains("dns resolve")
        || lower.contains("lookup domain");
    if !is_dns_line {
        return None;
    }

    let latency_ms = extract_duration_ms_token(line);
    let upstream = extract_dns_upstream(line);

    // Pattern 1: Mihomo `[DNS] example.com --> [1.2.3.4]` or `[DNS] resolve example.com from ...`
    if let Some(idx) = line.find("[DNS]") {
        let rest = line[idx + "[DNS]".len()..].trim();
        if let Some((left, right)) = rest.split_once("-->") {
            let domain = clean_domain_token(left.split_whitespace().last().unwrap_or(""));
            if looks_like_domain(&domain) {
                return Some(DnsLogEntry {
                    timestamp: Utc::now(),
                    source: source.to_string(),
                    domain,
                    query_type: detect_qtype(rest).unwrap_or_else(|| "A/AAAA".to_string()),
                    result: right.trim().to_string(),
                    upstream,
                    latency_ms,
                });
            }
        }
    }

    // Pattern 2: sing-box `dns: exchanged example.com NOERROR 93.184.216.34` or `dns: exchange example.com. IN A`
    if let Some(idx) = lower.find("dns:") {
        let rest = line[idx + 4..].trim();
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        for (i, tok) in tokens.iter().enumerate() {
            if (tok.eq_ignore_ascii_case("exchange")
                || tok.eq_ignore_ascii_case("exchanged")
                || tok.eq_ignore_ascii_case("domain")
                || tok.eq_ignore_ascii_case("cached"))
                && let Some(&cand) = tokens.get(i + 1)
            {
                let domain = clean_domain_token(cand);
                if looks_like_domain(&domain) {
                    let tail = tokens[i + 2..].join(" ");
                    let qtype = detect_qtype(&tail).unwrap_or_else(|| "A".to_string());
                    let result = if tail.is_empty() {
                        "queried".to_string()
                    } else {
                        tail
                    };
                    return Some(DnsLogEntry {
                        timestamp: Utc::now(),
                        source: source.to_string(),
                        domain,
                        query_type: qtype,
                        result,
                        upstream,
                        latency_ms,
                    });
                }
            }
        }
    }

    // Pattern 3: Xray `app/dns: ... querying domain: example.com` or `domain example.com -> [1.2.3.4]`
    for tok in line.split_whitespace() {
        let stripped = tok.strip_prefix("domain:").unwrap_or(tok);
        let cand = clean_domain_token(stripped);
        if looks_like_domain(&cand) && !is_upstream_host(&cand, upstream.as_deref()) {
            let result = if let Some((_, rhs)) = line.split_once("->") {
                rhs.trim().to_string()
            } else if lower.contains("nxdomain") {
                "NXDOMAIN".to_string()
            } else {
                "queried".to_string()
            };
            return Some(DnsLogEntry {
                timestamp: Utc::now(),
                source: source.to_string(),
                domain: cand,
                query_type: detect_qtype(line).unwrap_or_else(|| "A".to_string()),
                result,
                upstream,
                latency_ms,
            });
        }
    }

    None
}

fn parse_dial_failure_line(source: &str, line: &str) -> Option<DialFailureEntry> {
    let lower = line.to_ascii_lowercase();

    // Fast path: skip benign info lines that have no error/failure/timeout/errno keywords
    let has_err_signal = lower.contains("i/o timeout")
        || lower.contains("handshake timeout")
        || lower.contains("deadline exceeded")
        || lower.contains("timed out")
        || lower.contains("etimedout")
        || lower.contains("connection refused")
        || lower.contains("econnrefused")
        || lower.contains("connection reset")
        || lower.contains("econnreset")
        || lower.contains("broken pipe")
        || lower.contains("epipe")
        || lower.contains("tls:")
        || lower.contains("handshake failure")
        || lower.contains("bad certificate")
        || lower.contains("x509:")
        || lower.contains("network is unreachable")
        || lower.contains("no route to host")
        || lower.contains("enetunreach")
        || lower.contains("ehostunreach")
        || lower.contains("errno")
        || lower.contains("failed to dial")
        || (lower.contains("dial ") && lower.contains("error:"))
        || lower.contains("authentication failed");

    if !has_err_signal {
        return None;
    }

    let kind = if lower.contains("tls:")
        || lower.contains("tls handshake")
        || lower.contains("x509:")
        || lower.contains("bad certificate")
        || lower.contains("certificate")
        || lower.contains("handshake failure")
    {
        DialFailureKind::TlsHandshake
    } else if lower.contains("timeout")
        || lower.contains("timed out")
        || lower.contains("deadline exceeded")
        || lower.contains("etimedout")
    {
        DialFailureKind::Timeout
    } else if lower.contains("connection refused") || lower.contains("econnrefused") {
        DialFailureKind::ConnectionRefused
    } else if lower.contains("connection reset")
        || lower.contains("econnreset")
        || lower.contains("broken pipe")
        || lower.contains("epipe")
        || lower.contains("unexpected eof")
    {
        DialFailureKind::ConnectionReset
    } else if lower.contains("no such host")
        || lower.contains("nxdomain")
        || lower.contains("server misbehaving")
    {
        DialFailureKind::DnsFailed
    } else if lower.contains("unreachable") || lower.contains("no route to host") {
        DialFailureKind::NetworkUnreachable
    } else if lower.contains("authentication failed") || lower.contains("auth failed") {
        DialFailureKind::AuthFailed
    } else {
        DialFailureKind::Other
    };

    let target_host = extract_host_port_token(line);
    let outbound_hint = extract_outbound_hint(line).map(|h| coreflow_ir::sanitize_log_line(&h));
    let sanitized_line = coreflow_ir::sanitize_log_line(line);
    let reason = extract_concise_failure_reason(&sanitized_line);

    Some(DialFailureEntry {
        timestamp: Utc::now(),
        source: source.to_string(),
        kind,
        target_host,
        outbound_hint,
        reason,
        raw_line: sanitized_line,
    })
}

fn strip_ansi_codes(input: &str) -> String {
    if !input.contains('\x1b') {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' && chars.peek() == Some(&'[') {
            let _ = chars.next();
            for c in chars.by_ref() {
                if c.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn clean_domain_token(raw: &str) -> String {
    raw.trim_matches(|c: char| {
        matches!(
            c,
            '.' | ',' | ';' | ':' | '[' | ']' | '(' | ')' | '"' | '\''
        )
    })
    .to_ascii_lowercase()
}

fn looks_like_domain(cand: &str) -> bool {
    if cand.len() < 3 || cand.len() > 253 || !cand.contains('.') {
        return false;
    }
    if cand.parse::<std::net::IpAddr>().is_ok() {
        return false;
    }
    let parts: Vec<&str> = cand.split('.').collect();
    let Some(tld) = parts.last() else {
        return false;
    };
    tld.len() >= 2
        && tld.chars().all(|c| c.is_ascii_alphabetic())
        && parts.iter().all(|label| {
            !label.is_empty()
                && label
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        })
}

fn is_upstream_host(cand: &str, upstream: Option<&str>) -> bool {
    upstream.map(|u| u.contains(cand)).unwrap_or(false)
}

fn detect_qtype(text: &str) -> Option<String> {
    for tok in text.split_whitespace() {
        let clean = tok.trim_matches(|c: char| !c.is_ascii_alphabetic());
        match clean {
            "AAAA" | "A" | "HTTPS" | "CNAME" | "TXT" | "SVCB" | "MX" => {
                return Some(clean.to_string());
            }
            _ => {}
        }
    }
    None
}

fn extract_dns_upstream(line: &str) -> Option<String> {
    for tok in line.split_whitespace() {
        let clean = tok.trim_matches(|c: char| matches!(c, '[' | ']' | '(' | ')' | ',' | ';'));
        if clean.starts_with("https://")
            || clean.starts_with("tls://")
            || clean.starts_with("quic://")
            || clean.starts_with("udp://")
            || clean.starts_with("tcp://")
            || clean.starts_with("dhcp://")
        {
            return Some(clean.to_string());
        }
    }
    None
}

fn extract_duration_ms_token(line: &str) -> Option<u32> {
    for tok in line.split_whitespace() {
        let clean = tok.trim_matches(|c: char| matches!(c, '(' | ')' | '[' | ']' | ',' | ';'));
        if let Some(num) = clean.strip_suffix("ms")
            && !num.ends_with('u')
            && let Ok(val) = num.parse::<f64>()
            && val >= 0.0
        {
            return Some(val.round().min(u32::MAX as f64) as u32);
        }
    }
    None
}

fn extract_host_port_token(line: &str) -> Option<String> {
    for tok in line.split_whitespace() {
        let trimmed = tok.trim_matches(|c: char| matches!(c, ',' | ';' | '"' | '\'' | '(' | ')'));
        if let Some(rest) = trimmed.strip_prefix('[')
            && let Some((host, port_str)) = rest.split_once("]:")
        {
            let clean_port = port_str.trim_end_matches(':');
            if let Ok(port) = clean_port.parse::<u16>()
                && port > 0
                && host.parse::<std::net::IpAddr>().is_ok()
            {
                return Some(format!("[{host}]:{port}"));
            }
        }
        let clean = trimmed.trim_matches(|c: char| matches!(c, '[' | ']' | ':'));
        if let Some((host, port_str)) = clean.rsplit_once(':')
            && let Ok(port) = port_str.parse::<u16>()
            && port > 0
        {
            let h = host.trim_matches(|c| c == '[' || c == ']');
            if looks_like_domain(h) || h.parse::<std::net::IpAddr>().is_ok() {
                if h.contains(':') {
                    return Some(format!("[{h}]:{port}"));
                }
                return Some(format!("{h}:{port}"));
            }
        }
    }
    None
}

fn split_host_and_port(host_port: &str) -> (&str, Option<u16>) {
    let trimmed = host_port.trim();
    if let Some(rest) = trimmed.strip_prefix('[')
        && let Some((h, p)) = rest.split_once("]:")
        && let Ok(port) = p.parse::<u16>()
    {
        return (h, Some(port));
    }
    if let Some((h, p)) = trimmed.rsplit_once(':')
        && !h.contains(':')
        && let Ok(port) = p.parse::<u16>()
    {
        return (h, Some(port));
    }
    (trimmed, None)
}

fn extract_outbound_hint(line: &str) -> Option<String> {
    // sing-box: `outbound/vless[HK-01]: ...`
    if let Some(idx) = line.find("outbound/") {
        let rest = &line[idx + "outbound/".len()..];
        let seg = rest.split([':', ' ']).next().unwrap_or("");
        if !seg.is_empty() {
            return Some(seg.to_string());
        }
    }
    // mihomo: `dial Proxy-Group ...`
    if let Some(idx) = line.find("dial ") {
        let rest = &line[idx + 5..];
        let first = rest.split_whitespace().next().unwrap_or("");
        if !first.is_empty() && first != "tcp" && first != "udp" {
            return Some(first.to_string());
        }
    }
    None
}

fn extract_concise_failure_reason(line: &str) -> String {
    if let Some((_, rhs)) = line.rsplit_once("error:") {
        let t = rhs.trim();
        if !t.is_empty() {
            return t.chars().take(120).collect();
        }
    }
    if let Some((_, rhs)) = line.rsplit_once(": ") {
        let t = rhs.trim();
        if !t.is_empty() {
            return t.chars().take(120).collect();
        }
    }
    line.chars().take(120).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_connection_lifecycle_and_ring_cap() {
        let auditor = RequestAuditor::new();
        auditor.ingest_live_connections(&[
            LiveConnectionObservation {
                id: "c1".to_string(),
                app_name: "Google Chrome".to_string(),
                network: "tcp".to_string(),
                target_host: "api.openai.com".to_string(),
                target_port: 443,
                rule_hit: "DOMAIN-SUFFIX,openai.com".to_string(),
                outbound_label: "US-IEPL-01".to_string(),
                up_bytes: 1200,
                down_bytes: 8400,
            },
            LiveConnectionObservation {
                id: "c2".to_string(),
                app_name: "curl".to_string(),
                network: "tcp".to_string(),
                target_host: "blocked.example.org".to_string(),
                target_port: 443,
                rule_hit: "MATCH".to_string(),
                outbound_label: "HK-02".to_string(),
                up_bytes: 256,
                down_bytes: 0,
            },
        ]);

        // Second frame: c1 continues with more traffic, c2 vanished -> Closed
        auditor.ingest_live_connections(&[LiveConnectionObservation {
            id: "c1".to_string(),
            app_name: "Google Chrome".to_string(),
            network: "tcp".to_string(),
            target_host: "api.openai.com".to_string(),
            target_port: 443,
            rule_hit: "DOMAIN-SUFFIX,openai.com".to_string(),
            outbound_label: "US-IEPL-01".to_string(),
            up_bytes: 2400,
            down_bytes: 32_000,
        }]);

        let snap = auditor.recent_requests(10);
        assert_eq!(snap.len(), 2);
        let c1 = snap.iter().find(|r| r.id == "c1").unwrap();
        let c2 = snap.iter().find(|r| r.id == "c2").unwrap();
        assert_eq!(c1.status, AuditRequestStatus::Active);
        assert_eq!(c1.down_bytes, 32_000);
        assert_eq!(c2.status, AuditRequestStatus::Closed);
        assert!(c2.ended_at.is_some());
    }

    #[test]
    fn test_dns_and_failure_log_parsing() {
        let auditor = RequestAuditor::new();
        auditor.ingest_log_for_dns_and_failures(
            "sing-box",
            "+0800 2026-12-01 00:10:00 INFO dns: exchanged claude.ai NOERROR 160.79.104.10 (28ms) https://1.1.1.1/dns-query",
        );
        auditor.ingest_log_for_dns_and_failures(
            "mihomo",
            "time=\"2026-12-01T00:10:01Z\" level=info msg=\"[DNS] www.netflix.com --> [52.26.14.20]\"",
        );
        auditor.ingest_log_for_dns_and_failures(
            "sing-box",
            "ERROR outbound/vless[JP-Tokyo]: dial tcp 203.0.113.55:443: i/o timeout",
        );

        let dns = auditor.recent_dns_queries(10);
        assert_eq!(dns.len(), 2);
        assert_eq!(dns[0].domain, "www.netflix.com");
        assert_eq!(dns[1].domain, "claude.ai");
        assert_eq!(dns[1].latency_ms, Some(28));

        let fails = auditor.recent_failures(10);
        assert_eq!(fails.len(), 1);
        assert_eq!(fails[0].kind, DialFailureKind::Timeout);
        assert_eq!(fails[0].target_host.as_deref(), Some("203.0.113.55:443"));
    }

    #[test]
    fn test_macos_rss_sampler_self_process() {
        let my_pid = std::process::id();
        let rss = sample_process_rss_bytes(my_pid);
        let _ = rss;
        #[cfg(target_os = "macos")]
        assert!(
            rss > 100_000,
            "expected positive RSS bytes on macOS, got {rss}"
        );
    }
}
