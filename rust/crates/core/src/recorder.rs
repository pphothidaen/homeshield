//! HomeShield Recorder — Dashcam / DVR-style Event-Triggered Logging.
//!
//! Zero-dependency pure Rust implementation designed for both the LAN host CLI
//! and the embedded ARMv7 router daemon:
//! - **Loop Buffer**: fixed-capacity in-RAM ring buffer (`VecDeque`) with zero disk I/O while healthy.
//! - **Smart Trigger**: activates recording on outage, `ip_forward=0`, Deceive Mode, or Memory Guard.
//! - **Incident Snapshot**: freezes pre-event context, records during-event state, collects
//!   post-recovery context, and emits a single compact JSON bundle.
//! - **Store-and-Forward Queue**: persists sealed snapshots to disk when offline and removes
//!   them only after confirmed cloud upload (e.g. Better Stack / Axiom / Grafana Cloud).

use std::collections::VecDeque;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// A single lightweight telemetry sample stored in the RAM ring buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TelemetrySample {
    pub epoch_secs: u64,
    pub gw_ok: bool,
    pub dns_ok: bool,
    pub wan_ok: bool,
    pub https_ok: bool,
    pub mem_avail_kb: Option<u64>,
    pub mem_usage_pct: Option<u8>,
    pub ip_forward: Option<u8>,
    pub note: Option<String>,
}

impl TelemetrySample {
    /// Returns `true` when all core connectivity probes succeeded.
    pub fn is_healthy(&self) -> bool {
        self.gw_ok && self.dns_ok && self.wan_ok && self.https_ok
    }

    /// Serialize this sample to a compact JSON object without external dependencies.
    pub fn to_json(&self) -> String {
        let mut s = format!(
            "{{\"epoch\":{},\"gw\":{},\"dns\":{},\"wan\":{},\"https\":{}",
            self.epoch_secs, self.gw_ok, self.dns_ok, self.wan_ok, self.https_ok
        );
        if let Some(kb) = self.mem_avail_kb {
            s.push_str(&format!(",\"mem_avail_kb\":{kb}"));
        }
        if let Some(pct) = self.mem_usage_pct {
            s.push_str(&format!(",\"mem_usage_pct\":{pct}"));
        }
        if let Some(ipf) = self.ip_forward {
            s.push_str(&format!(",\"ip_forward\":{ipf}"));
        }
        if let Some(ref note) = self.note {
            s.push_str(&format!(",\"note\":\"{}\"", escape_json(note)));
        }
        s.push('}');
        s
    }
}

/// Smart trigger reason (analogous to a dashcam G-sensor).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IncidentTrigger {
    OutageDetected,
    IpForwardDisabled,
    DeceiveModeActive,
    MemoryGuardTriggered,
    Manual(String),
}

impl IncidentTrigger {
    pub fn as_str(&self) -> &str {
        match self {
            Self::OutageDetected => "outage_detected",
            Self::IpForwardDisabled => "ip_forward_disabled",
            Self::DeceiveModeActive => "deceive_mode_active",
            Self::MemoryGuardTriggered => "memory_guard_triggered",
            Self::Manual(reason) => reason.as_str(),
        }
    }
}

/// Sealed incident bundle containing Pre-, During-, and Post-event context.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncidentSnapshot {
    pub id: String,
    pub trigger: IncidentTrigger,
    pub started_epoch: u64,
    pub recovered_epoch: Option<u64>,
    pub pre_context: Vec<TelemetrySample>,
    pub during_context: Vec<TelemetrySample>,
    pub post_context: Vec<TelemetrySample>,
}

impl IncidentSnapshot {
    /// Serialize the full incident snapshot to JSON suitable for Better Stack / Axiom / Loki.
    pub fn to_json(&self) -> String {
        let pre = join_samples(&self.pre_context);
        let during = join_samples(&self.during_context);
        let post = join_samples(&self.post_context);
        let rec = match self.recovered_epoch {
            Some(ep) => ep.to_string(),
            None => "null".to_string(),
        };
        format!(
            "{{\"id\":\"{}\",\"trigger\":\"{}\",\"started_epoch\":{},\"recovered_epoch\":{},\"pre\":[{}],\"during\":[{}],\"post\":[{}]}}",
            escape_json(&self.id),
            escape_json(self.trigger.as_str()),
            self.started_epoch,
            rec,
            pre,
            during,
            post,
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum RecorderState {
    /// Idle / normal operation: samples only rotate in the RAM ring buffer.
    Idle,
    /// Active incident: capturing during-event samples until recovery.
    Recording { snapshot: IncidentSnapshot },
    /// Post-recovery tail: capturing `post_capacity` healthy samples before sealing.
    PostCapture { snapshot: IncidentSnapshot },
}

/// DVR-style ring-buffer recorder with pre/during/post incident capture.
pub struct IncidentRecorder {
    pre_capacity: usize,
    during_capacity: usize,
    post_capacity: usize,
    ring: VecDeque<TelemetrySample>,
    state: RecorderState,
    seq: u64,
}

impl IncidentRecorder {
    /// Create a new recorder with bounded RAM capacities.
    pub fn new(pre_capacity: usize, during_capacity: usize, post_capacity: usize) -> Self {
        Self {
            pre_capacity: pre_capacity.max(1),
            during_capacity: during_capacity.max(1),
            post_capacity,
            ring: VecDeque::with_capacity(pre_capacity.max(1)),
            state: RecorderState::Idle,
            seq: 0,
        }
    }

    /// Number of samples currently held in the pre-event RAM ring buffer.
    pub fn ring_len(&self) -> usize {
        self.ring.len()
    }

    /// Returns `true` when an incident is actively being recorded (during or post-capture).
    pub fn is_recording(&self) -> bool {
        !matches!(self.state, RecorderState::Idle)
    }

    /// Clear the pre-event RAM ring buffer (e.g. after a workstation sleep gap).
    pub fn reset_pre_context(&mut self) {
        self.ring.clear();
    }

    /// If `current_epoch - prev > max_gap_secs`, clear stale pre-context samples and return the gap.
    pub fn handle_time_gap(
        &mut self,
        current_epoch: u64,
        last_epoch: Option<u64>,
        max_gap_secs: u64,
    ) -> Option<u64> {
        let prev = last_epoch?;
        if current_epoch > prev {
            let gap = current_epoch - prev;
            if gap > max_gap_secs {
                self.reset_pre_context();
                return Some(gap);
            }
        }
        None
    }

    /// Return up to `max_count` most recent samples from the RAM ring buffer in chronological order.
    pub fn recent_samples(&self, max_count: usize) -> Vec<TelemetrySample> {
        if max_count == 0 || self.ring.is_empty() {
            return Vec::new();
        }
        let skip = self.ring.len().saturating_sub(max_count);
        self.ring.iter().skip(skip).cloned().collect()
    }

    /// Feed a new telemetry sample. Returns `Some(IncidentSnapshot)` when an incident
    /// finishes its post-recovery window and is ready to be flushed/shipped.
    pub fn record(&mut self, sample: TelemetrySample) -> Option<IncidentSnapshot> {
        let unhealthy = !sample.is_healthy() || sample.ip_forward == Some(0);
        let trigger = if sample.ip_forward == Some(0) {
            Some(IncidentTrigger::IpForwardDisabled)
        } else if !sample.is_healthy() {
            Some(IncidentTrigger::OutageDetected)
        } else {
            None
        };

        let current_state = std::mem::replace(&mut self.state, RecorderState::Idle);
        match current_state {
            RecorderState::Idle => {
                if let Some(trig) = trigger {
                    self.seq = self.seq.saturating_add(1);
                    let snap = IncidentSnapshot {
                        id: format!("inc-{}-{}", sample.epoch_secs, self.seq),
                        trigger: trig,
                        started_epoch: sample.epoch_secs,
                        recovered_epoch: None,
                        pre_context: self.ring.iter().cloned().collect(),
                        during_context: vec![sample],
                        post_context: Vec::with_capacity(self.post_capacity),
                    };
                    self.state = RecorderState::Recording { snapshot: snap };
                    None
                } else {
                    self.push_ring(sample);
                    self.state = RecorderState::Idle;
                    None
                }
            }
            RecorderState::Recording { mut snapshot } => {
                if unhealthy {
                    if snapshot.during_context.len() < self.during_capacity {
                        snapshot.during_context.push(sample);
                    }
                    self.state = RecorderState::Recording { snapshot };
                    None
                } else {
                    snapshot.recovered_epoch = Some(sample.epoch_secs);
                    self.push_ring(sample.clone());
                    if self.post_capacity == 0 {
                        self.state = RecorderState::Idle;
                        Some(snapshot)
                    } else {
                        snapshot.post_context.push(sample);
                        if snapshot.post_context.len() >= self.post_capacity {
                            self.state = RecorderState::Idle;
                            Some(snapshot)
                        } else {
                            self.state = RecorderState::PostCapture { snapshot };
                            None
                        }
                    }
                }
            }
            RecorderState::PostCapture { mut snapshot } => {
                if unhealthy {
                    // Relapse during post-capture: stay in the same incident.
                    snapshot.recovered_epoch = None;
                    if snapshot.during_context.len() < self.during_capacity {
                        snapshot.during_context.push(sample);
                    }
                    self.state = RecorderState::Recording { snapshot };
                    None
                } else {
                    self.push_ring(sample.clone());
                    snapshot.post_context.push(sample);
                    if snapshot.post_context.len() >= self.post_capacity {
                        self.state = RecorderState::Idle;
                        Some(snapshot)
                    } else {
                        self.state = RecorderState::PostCapture { snapshot };
                        None
                    }
                }
            }
        }
    }

    /// Force-flush an in-progress incident (e.g. on shutdown or before reboot).
    pub fn flush_active(&mut self) -> Option<IncidentSnapshot> {
        match std::mem::replace(&mut self.state, RecorderState::Idle) {
            RecorderState::Idle => None,
            RecorderState::Recording { snapshot } | RecorderState::PostCapture { snapshot } => {
                Some(snapshot)
            }
        }
    }

    fn push_ring(&mut self, sample: TelemetrySample) {
        if self.ring.len() == self.pre_capacity {
            self.ring.pop_front();
        }
        self.ring.push_back(sample);
    }
}

/// Durable local store-and-forward queue for offline-resilient cloud shipping.
pub struct StoreAndForwardQueue {
    dir: PathBuf,
    max_files: usize,
}

impl StoreAndForwardQueue {
    pub fn new(dir: impl Into<PathBuf>, max_files: usize) -> Self {
        Self {
            dir: dir.into(),
            max_files: max_files.max(1),
        }
    }

    /// Atomically enqueue a sealed incident snapshot as `<id>.json`.
    pub fn enqueue(&self, snapshot: &IncidentSnapshot) -> io::Result<PathBuf> {
        fs::create_dir_all(&self.dir)?;
        self.prune_if_needed()?;
        let final_path = self.dir.join(format!("{}.json", snapshot.id));
        let tmp_path = self.dir.join(format!(".{}.json.tmp", snapshot.id));
        fs::write(&tmp_path, snapshot.to_json().as_bytes())?;
        fs::rename(&tmp_path, &final_path)?;
        Ok(final_path)
    }

    /// List pending snapshot files sorted chronologically by filename.
    pub fn pending(&self) -> io::Result<Vec<PathBuf>> {
        if !self.dir.exists() {
            return Ok(Vec::new());
        }
        let mut files: Vec<PathBuf> = fs::read_dir(&self.dir)?
            .filter_map(|e| e.ok().map(|de| de.path()))
            .filter(|p| {
                p.extension().and_then(|e| e.to_str()) == Some("json")
                    && !p
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("")
                        .starts_with('.')
            })
            .collect();
        files.sort();
        Ok(files)
    }

    /// Remove a snapshot file after confirmed cloud delivery.
    pub fn ack(&self, path: &Path) -> io::Result<()> {
        fs::remove_file(path)
    }

    fn prune_if_needed(&self) -> io::Result<()> {
        let mut files = self.pending()?;
        while files.len() >= self.max_files {
            if let Some(oldest) = files.first() {
                let _ = fs::remove_file(oldest);
                files.remove(0);
            } else {
                break;
            }
        }
        Ok(())
    }
}

fn join_samples(samples: &[TelemetrySample]) -> String {
    samples
        .iter()
        .map(TelemetrySample::to_json)
        .collect::<Vec<_>>()
        .join(",")
}

fn escape_json(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn opt_u64_json(val: Option<u64>) -> String {
    match val {
        Some(v) => v.to_string(),
        None => "null".to_string(),
    }
}

fn opt_u8_json(val: Option<u8>) -> String {
    match val {
        Some(v) => v.to_string(),
        None => "null".to_string(),
    }
}

/// Per-interface Wi-Fi radio counters captured in a router blackbox record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlackboxWifiStat {
    pub iface: String,
    pub carrier: Option<u8>,
    pub operstate: String,
    pub rx_packets: u64,
    pub rx_errors: u64,
    pub rx_drops: u64,
    pub tx_packets: u64,
    pub tx_errors: u64,
    pub tx_drops: u64,
}

impl BlackboxWifiStat {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"iface\":\"{}\",\"carrier\":{},\"operstate\":\"{}\",\"rx_packets\":{},\"rx_errors\":{},\"rx_drops\":{},\"tx_packets\":{},\"tx_errors\":{},\"tx_drops\":{}}}",
            escape_json(&self.iface),
            opt_u8_json(self.carrier),
            escape_json(&self.operstate),
            self.rx_packets,
            self.rx_errors,
            self.rx_drops,
            self.tx_packets,
            self.tx_errors,
            self.tx_drops,
        )
    }
}

/// Router LED brightness state captured in a router blackbox record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlackboxLedStat {
    pub name: String,
    pub brightness: u32,
}

impl BlackboxLedStat {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"name\":\"{}\",\"brightness\":{}}}",
            escape_json(&self.name),
            self.brightness,
        )
    }
}

/// Shared raw router telemetry snapshot captured for both `before` and `after` states.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlackboxSnapshotState {
    pub ip_forward: Option<u8>,
    pub lan_ip_forward: Option<u8>,
    pub deceive_conf_enabled: bool,
    pub captive_dnat_count: usize,
    pub icmp_drop_count: usize,
    pub ppp0_route: bool,
    pub default_route: String,
    pub wan_ping_ok: bool,
    pub dnsmasq_alive: bool,
    pub dnsmasq_rss_kb: Option<u64>,
    pub mem_free_kb: Option<u64>,
    pub mem_avail_kb: Option<u64>,
    pub conntrack_count: Option<u64>,
    pub conntrack_max: Option<u64>,
    pub loadavg: String,
    pub tmpfs_use_pct: Option<u64>,
    pub hosts_file_bytes: Option<u64>,
    pub resolv_nameservers: Vec<String>,
    pub wifi: Vec<BlackboxWifiStat>,
    pub leds: Vec<BlackboxLedStat>,
}

impl BlackboxSnapshotState {
    pub fn to_json(&self) -> String {
        let resolv_json = self
            .resolv_nameservers
            .iter()
            .map(|ns| format!("\"{}\"", escape_json(ns)))
            .collect::<Vec<_>>()
            .join(",");
        let wifi_json = self
            .wifi
            .iter()
            .map(BlackboxWifiStat::to_json)
            .collect::<Vec<_>>()
            .join(",");
        let leds_json = self
            .leds
            .iter()
            .map(BlackboxLedStat::to_json)
            .collect::<Vec<_>>()
            .join(",");
        format!(
            "{{\"ip_forward\":{},\"lan_ip_forward\":{},\"deceive_conf_enabled\":{},\"captive_dnat_count\":{},\"icmp_drop_count\":{},\"ppp0_route\":{},\"default_route\":\"{}\",\"wan_ping_ok\":{},\"dnsmasq_alive\":{},\"dnsmasq_rss_kb\":{},\"mem_free_kb\":{},\"mem_avail_kb\":{},\"conntrack_count\":{},\"conntrack_max\":{},\"loadavg\":\"{}\",\"tmpfs_use_pct\":{},\"hosts_file_bytes\":{},\"resolv_nameservers\":[{}],\"wifi\":[{}],\"leds\":[{}]}}",
            opt_u8_json(self.ip_forward),
            opt_u8_json(self.lan_ip_forward),
            self.deceive_conf_enabled,
            self.captive_dnat_count,
            self.icmp_drop_count,
            self.ppp0_route,
            escape_json(&self.default_route),
            self.wan_ping_ok,
            self.dnsmasq_alive,
            opt_u64_json(self.dnsmasq_rss_kb),
            opt_u64_json(self.mem_free_kb),
            opt_u64_json(self.mem_avail_kb),
            opt_u64_json(self.conntrack_count),
            opt_u64_json(self.conntrack_max),
            escape_json(&self.loadavg),
            opt_u64_json(self.tmpfs_use_pct),
            opt_u64_json(self.hosts_file_bytes),
            resolv_json,
            wifi_json,
            leds_json,
        )
    }

    pub fn summary_text(&self) -> String {
        format!(
            "ip_fwd={} lan_fwd={} deceive={} dnat={} icmp={} ppp0={} wan_ping={} dnsmasq={} mem_avail_kb={}",
            opt_u8_json(self.ip_forward),
            opt_u8_json(self.lan_ip_forward),
            self.deceive_conf_enabled,
            self.captive_dnat_count,
            self.icmp_drop_count,
            self.ppp0_route,
            self.wan_ping_ok,
            self.dnsmasq_alive,
            opt_u64_json(self.mem_avail_kb),
        )
    }
}

/// Recovery-side (`AFTER`) snapshot and metadata attached when connectivity returns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlackboxRecoveryMeta {
    pub recovery_mode: String,
    pub recovered_epoch: u64,
    pub recovered_ts_utc: String,
    pub post_boot_epoch: u64,
    pub post_uptime_secs: u64,
    pub duration_secs: u64,
    pub after: BlackboxSnapshotState,
    pub after_heal_tail: String,
    pub after_dmesg_tail: String,
}

/// Compact 5-slot rolling history entry stored in `/userconfig/hs-blackbox/history5.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlackboxHistoryEntry {
    pub id: String,
    pub cloud_slot: u8,
    pub status: String,
    pub cloud_backed_up: bool,
    pub epoch: u64,
    pub ts_utc: String,
    pub boot_epoch: u64,
    pub recovered_epoch: Option<u64>,
    pub recovered_ts_utc: Option<String>,
    pub post_boot_epoch: Option<u64>,
    pub duration_secs: Option<u64>,
    pub recovery_mode: Option<String>,
    pub reasons: Vec<String>,
    pub diff: Vec<String>,
    pub before_summary: String,
    pub after_summary: String,
}

impl BlackboxHistoryEntry {
    pub fn to_json(&self) -> String {
        let reasons_json = self
            .reasons
            .iter()
            .map(|r| format!("\"{}\"", escape_json(r)))
            .collect::<Vec<_>>()
            .join(",");
        let diff_json = self
            .diff
            .iter()
            .map(|d| format!("\"{}\"", escape_json(d)))
            .collect::<Vec<_>>()
            .join(",");
        let rec_ts = match &self.recovered_ts_utc {
            Some(s) => format!("\"{}\"", escape_json(s)),
            None => "null".to_string(),
        };
        let rec_mode = match &self.recovery_mode {
            Some(s) => format!("\"{}\"", escape_json(s)),
            None => "null".to_string(),
        };
        format!(
            "{{\"id\":\"{}\",\"cloud_slot\":{},\"status\":\"{}\",\"cloud_backed_up\":{},\"epoch\":{},\"ts_utc\":\"{}\",\"boot_epoch\":{},\"recovered_epoch\":{},\"recovered_ts_utc\":{},\"post_boot_epoch\":{},\"duration_secs\":{},\"recovery_mode\":{},\"reasons\":[{}],\"diff\":[{}],\"before_summary\":\"{}\",\"after_summary\":\"{}\"}}",
            escape_json(&self.id),
            self.cloud_slot,
            escape_json(&self.status),
            self.cloud_backed_up,
            self.epoch,
            escape_json(&self.ts_utc),
            self.boot_epoch,
            opt_u64_json(self.recovered_epoch),
            rec_ts,
            opt_u64_json(self.post_boot_epoch),
            opt_u64_json(self.duration_secs),
            rec_mode,
            reasons_json,
            diff_json,
            escape_json(&self.before_summary),
            escape_json(&self.after_summary),
        )
    }
}

/// Power-loss-surviving router anomaly record persisted to Flash (`/userconfig/hs-blackbox`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlackboxRecord {
    pub id: String,
    pub cloud_slot: u8,
    pub cloud_backed_up: bool,
    pub epoch: u64,
    pub ts_utc: String,
    pub boot_epoch: u64,
    pub uptime_secs: u64,
    pub reasons: Vec<String>,
    pub before: BlackboxSnapshotState,
    pub pre_samples: Vec<TelemetrySample>,
    pub recent_heal_tail: String,
    pub dmesg_tail: String,
    pub recovery: Option<BlackboxRecoveryMeta>,
    pub diff: Vec<String>,
}

impl BlackboxRecord {
    /// Serialize this blackbox record to compact JSON compatible with Axiom & `homeshield blackbox`.
    pub fn to_json(&self) -> String {
        let reasons_json = self
            .reasons
            .iter()
            .map(|r| format!("\"{}\"", escape_json(r)))
            .collect::<Vec<_>>()
            .join(",");
        let pre_json = join_samples(&self.pre_samples);
        let heal_tail: String = self.recent_heal_tail.chars().take(512).collect();
        let dmesg_tail: String = self.dmesg_tail.chars().take(512).collect();

        if let Some(ref rec) = self.recovery {
            let diff_json = self
                .diff
                .iter()
                .map(|d| format!("\"{}\"", escape_json(d)))
                .collect::<Vec<_>>()
                .join(",");
            let after_heal: String = rec.after_heal_tail.chars().take(512).collect();
            let after_dmesg: String = rec.after_dmesg_tail.chars().take(512).collect();
            format!(
                "{{\"event\":\"ROUTER_BLACKBOX_COMPLETE\",\"status\":\"complete\",\"source\":\"homeshield-daemon\",\"cloud_slot\":{},\"cloud_backed_up\":{},\"id\":\"{}\",\"epoch\":{},\"ts_utc\":\"{}\",\"boot_epoch\":{},\"uptime_secs\":{},\"reasons\":[{}],\"before\":{},\"recovery_mode\":\"{}\",\"recovered_epoch\":{},\"recovered_ts_utc\":\"{}\",\"post_boot_epoch\":{},\"post_uptime_secs\":{},\"duration_secs\":{},\"after\":{},\"diff\":[{}],\"pre_samples\":[{}],\"recent_heal_tail\":\"{}\",\"dmesg_tail\":\"{}\",\"after_heal_tail\":\"{}\",\"after_dmesg_tail\":\"{}\"}}",
                self.cloud_slot,
                self.cloud_backed_up,
                escape_json(&self.id),
                self.epoch,
                escape_json(&self.ts_utc),
                self.boot_epoch,
                self.uptime_secs,
                reasons_json,
                self.before.to_json(),
                escape_json(&rec.recovery_mode),
                rec.recovered_epoch,
                escape_json(&rec.recovered_ts_utc),
                rec.post_boot_epoch,
                rec.post_uptime_secs,
                rec.duration_secs,
                rec.after.to_json(),
                diff_json,
                pre_json,
                escape_json(&heal_tail),
                escape_json(&dmesg_tail),
                escape_json(&after_heal),
                escape_json(&after_dmesg),
            )
        } else {
            format!(
                "{{\"event\":\"ROUTER_BLACKBOX_OPEN\",\"status\":\"open\",\"source\":\"homeshield-daemon\",\"cloud_slot\":{},\"cloud_backed_up\":{},\"id\":\"{}\",\"epoch\":{},\"ts_utc\":\"{}\",\"boot_epoch\":{},\"uptime_secs\":{},\"reasons\":[{}],\"before\":{},\"pre_samples\":[{}],\"recent_heal_tail\":\"{}\",\"dmesg_tail\":\"{}\"}}",
                self.cloud_slot,
                self.cloud_backed_up,
                escape_json(&self.id),
                self.epoch,
                escape_json(&self.ts_utc),
                self.boot_epoch,
                self.uptime_secs,
                reasons_json,
                self.before.to_json(),
                pre_json,
                escape_json(&heal_tail),
                escape_json(&dmesg_tail),
            )
        }
    }

    pub fn to_history_entry(&self) -> BlackboxHistoryEntry {
        BlackboxHistoryEntry {
            id: self.id.clone(),
            cloud_slot: self.cloud_slot,
            status: if self.recovery.is_some() {
                "complete".to_string()
            } else {
                "open".to_string()
            },
            cloud_backed_up: self.cloud_backed_up,
            epoch: self.epoch,
            ts_utc: self.ts_utc.clone(),
            boot_epoch: self.boot_epoch,
            recovered_epoch: self.recovery.as_ref().map(|r| r.recovered_epoch),
            recovered_ts_utc: self.recovery.as_ref().map(|r| r.recovered_ts_utc.clone()),
            post_boot_epoch: self.recovery.as_ref().map(|r| r.post_boot_epoch),
            duration_secs: self.recovery.as_ref().map(|r| r.duration_secs),
            recovery_mode: self.recovery.as_ref().map(|r| r.recovery_mode.clone()),
            reasons: self.reasons.clone(),
            diff: self.diff.clone(),
            before_summary: self.before.summary_text(),
            after_summary: self
                .recovery
                .as_ref()
                .map(|r| r.after.summary_text())
                .unwrap_or_default(),
        }
    }
}

fn find_json_key_value_start<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{key}\":");
    let idx = json.find(&needle)?;
    Some(json[idx + needle.len()..].trim_start())
}

fn extract_json_u64(json: &str, key: &str) -> Option<u64> {
    let rest = find_json_key_value_start(json, key)?;
    let end = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    if end == 0 {
        return None;
    }
    rest[..end].parse::<u64>().ok()
}

fn extract_json_bool(json: &str, key: &str) -> Option<bool> {
    let rest = find_json_key_value_start(json, key)?;
    if rest.starts_with("true") {
        Some(true)
    } else if rest.starts_with("false") {
        Some(false)
    } else {
        None
    }
}

fn extract_json_str(json: &str, key: &str) -> Option<String> {
    let rest = find_json_key_value_start(json, key)?;
    if !rest.starts_with('"') {
        return None;
    }
    let mut out = String::new();
    let mut chars = rest[1..].chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => return Some(out),
            '\\' => match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some(other) => out.push(other),
                None => break,
            },
            other => out.push(other),
        }
    }
    None
}

fn extract_balanced_block<'a>(
    json: &'a str,
    key: &str,
    open_ch: char,
    close_ch: char,
) -> Option<&'a str> {
    let rest = find_json_key_value_start(json, key)?;
    if !rest.starts_with(open_ch) {
        return None;
    }
    let mut depth = 0usize;
    let mut in_str = false;
    let mut escaped = false;
    for (idx, ch) in rest.char_indices() {
        if in_str {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        if ch == '"' {
            in_str = true;
        } else if ch == open_ch {
            depth += 1;
        } else if ch == close_ch {
            depth -= 1;
            if depth == 0 {
                return Some(&rest[..=idx]);
            }
        }
    }
    None
}

fn extract_json_str_array(json: &str, key: &str) -> Vec<String> {
    let Some(arr) = extract_balanced_block(json, key, '[', ']') else {
        return Vec::new();
    };
    let inner = &arr[1..arr.len() - 1];
    let mut out = Vec::new();
    let mut rest = inner.trim();
    while let Some(stripped) = rest.strip_prefix('"') {
        let mut val = String::new();
        let mut chars = stripped.char_indices();
        let mut end_idx = stripped.len();
        while let Some((i, c)) = chars.next() {
            if c == '"' {
                end_idx = i + 1;
                break;
            } else if c == '\\' {
                if let Some((_, next_c)) = chars.next() {
                    val.push(next_c);
                }
            } else {
                val.push(c);
            }
        }
        out.push(val);
        rest = stripped[end_idx..].trim_start();
        if let Some(comma_rest) = rest.strip_prefix(',') {
            rest = comma_rest.trim_start();
        } else {
            break;
        }
    }
    out
}

/// Compute human-readable `BEFORE -> AFTER` diffs between a serialized `before` JSON object
/// and a live `after` `BlackboxSnapshotState`.
pub fn compute_before_after_diff(
    before_json: &str,
    before_boot_epoch: u64,
    after: &BlackboxSnapshotState,
    post_boot_epoch: u64,
) -> Vec<String> {
    let mut diff = Vec::new();
    if before_boot_epoch > 0 && post_boot_epoch > before_boot_epoch {
        diff.push(format!(
            "boot_epoch: {before_boot_epoch} -> {post_boot_epoch} (reboot)"
        ));
    }
    if extract_json_u64(before_json, "ip_forward").map(|v| v as u8) != after.ip_forward {
        diff.push(format!(
            "ip_forward: {} -> {}",
            opt_u8_json(extract_json_u64(before_json, "ip_forward").map(|v| v as u8)),
            opt_u8_json(after.ip_forward)
        ));
    }
    if extract_json_u64(before_json, "lan_ip_forward").map(|v| v as u8) != after.lan_ip_forward {
        diff.push(format!(
            "lan_ip_forward: {} -> {}",
            opt_u8_json(extract_json_u64(before_json, "lan_ip_forward").map(|v| v as u8)),
            opt_u8_json(after.lan_ip_forward)
        ));
    }
    if let Some(b) = extract_json_bool(before_json, "deceive_conf_enabled") {
        if b != after.deceive_conf_enabled {
            diff.push(format!(
                "deceive_conf_enabled: {b} -> {}",
                after.deceive_conf_enabled
            ));
        }
    }
    if let Some(b) = extract_json_u64(before_json, "captive_dnat_count") {
        if b as usize != after.captive_dnat_count {
            diff.push(format!(
                "captive_dnat_count: {b} -> {}",
                after.captive_dnat_count
            ));
        }
    }
    if let Some(b) = extract_json_u64(before_json, "icmp_drop_count") {
        if b as usize != after.icmp_drop_count {
            diff.push(format!("icmp_drop_count: {b} -> {}", after.icmp_drop_count));
        }
    }
    if let Some(b) = extract_json_bool(before_json, "ppp0_route") {
        if b != after.ppp0_route {
            diff.push(format!("ppp0_route: {b} -> {}", after.ppp0_route));
        }
    }
    if let Some(b) = extract_json_bool(before_json, "wan_ping_ok") {
        if b != after.wan_ping_ok {
            diff.push(format!("wan_ping_ok: {b} -> {}", after.wan_ping_ok));
        }
    }
    if let Some(b) = extract_json_bool(before_json, "dnsmasq_alive") {
        if b != after.dnsmasq_alive {
            diff.push(format!("dnsmasq_alive: {b} -> {}", after.dnsmasq_alive));
        }
    }
    if let (Some(b), Some(a)) = (
        extract_json_u64(before_json, "mem_avail_kb"),
        after.mem_avail_kb,
    ) {
        if b.abs_diff(a) >= 2048 {
            diff.push(format!("mem_avail_kb: {b} -> {a}"));
        }
    }
    if let (Some(b), Some(a)) = (
        extract_json_u64(before_json, "conntrack_count"),
        after.conntrack_count,
    ) {
        if b.abs_diff(a) >= 50 {
            diff.push(format!("conntrack_count: {b} -> {a}"));
        }
    }
    if let (Some(b), Some(a)) = (
        extract_json_u64(before_json, "tmpfs_use_pct"),
        after.tmpfs_use_pct,
    ) {
        if b != a {
            diff.push(format!("tmpfs_use_pct: {b}% -> {a}%"));
        }
    }
    if let (Some(b), Some(a)) = (
        extract_json_u64(before_json, "hosts_file_bytes"),
        after.hosts_file_bytes,
    ) {
        if b.abs_diff(a) >= 1024 {
            diff.push(format!("hosts_file_bytes: {b} -> {a}"));
        }
    }
    for w in &after.wifi {
        let needle = format!("\"iface\":\"{}\"", w.iface);
        if let Some(pos) = before_json.find(&needle) {
            let slice = &before_json[pos..];
            let end = slice.find('}').unwrap_or(slice.len());
            let obj = &slice[..end];
            let b_carrier = extract_json_u64(obj, "carrier").map(|v| v as u8);
            if b_carrier != w.carrier {
                diff.push(format!(
                    "wifi[{}].carrier: {} -> {}",
                    w.iface,
                    opt_u8_json(b_carrier),
                    opt_u8_json(w.carrier)
                ));
            }
        }
    }
    diff
}

/// Seal an `open` blackbox JSON record with `AFTER` recovery telemetry and compute `diff`.
pub fn seal_open_record_json(
    open_raw: &str,
    recovery: &BlackboxRecoveryMeta,
    cloud_backed_up: bool,
) -> Option<(String, BlackboxHistoryEntry)> {
    let id = extract_json_str(open_raw, "id")?;
    let cloud_slot = extract_json_u64(open_raw, "cloud_slot").unwrap_or(1) as u8;
    let epoch = extract_json_u64(open_raw, "epoch").unwrap_or(0);
    let ts_utc = extract_json_str(open_raw, "ts_utc").unwrap_or_default();
    let boot_epoch = extract_json_u64(open_raw, "boot_epoch").unwrap_or(0);
    let uptime_secs = extract_json_u64(open_raw, "uptime_secs").unwrap_or(0);
    let reasons = extract_json_str_array(open_raw, "reasons");
    let before_obj = extract_balanced_block(open_raw, "before", '{', '}')?;
    let pre_samples = extract_balanced_block(open_raw, "pre_samples", '[', ']').unwrap_or("[]");
    let recent_heal_tail = extract_json_str(open_raw, "recent_heal_tail").unwrap_or_default();
    let dmesg_tail = extract_json_str(open_raw, "dmesg_tail").unwrap_or_default();

    let diff = compute_before_after_diff(
        before_obj,
        boot_epoch,
        &recovery.after,
        recovery.post_boot_epoch,
    );
    let reasons_json = reasons
        .iter()
        .map(|r| format!("\"{}\"", escape_json(r)))
        .collect::<Vec<_>>()
        .join(",");
    let diff_json = diff
        .iter()
        .map(|d| format!("\"{}\"", escape_json(d)))
        .collect::<Vec<_>>()
        .join(",");
    let after_heal: String = recovery.after_heal_tail.chars().take(512).collect();
    let after_dmesg: String = recovery.after_dmesg_tail.chars().take(512).collect();

    let sealed_json = format!(
        "{{\"event\":\"ROUTER_BLACKBOX_COMPLETE\",\"status\":\"complete\",\"source\":\"homeshield-daemon\",\"cloud_slot\":{cloud_slot},\"cloud_backed_up\":{cloud_backed_up},\"id\":\"{}\",\"epoch\":{epoch},\"ts_utc\":\"{}\",\"boot_epoch\":{boot_epoch},\"uptime_secs\":{uptime_secs},\"reasons\":[{reasons_json}],\"before\":{before_obj},\"recovery_mode\":\"{}\",\"recovered_epoch\":{},\"recovered_ts_utc\":\"{}\",\"post_boot_epoch\":{},\"post_uptime_secs\":{},\"duration_secs\":{},\"after\":{},\"diff\":[{diff_json}],\"pre_samples\":{pre_samples},\"recent_heal_tail\":\"{}\",\"dmesg_tail\":\"{}\",\"after_heal_tail\":\"{}\",\"after_dmesg_tail\":\"{}\"}}",
        escape_json(&id),
        escape_json(&ts_utc),
        escape_json(&recovery.recovery_mode),
        recovery.recovered_epoch,
        escape_json(&recovery.recovered_ts_utc),
        recovery.post_boot_epoch,
        recovery.post_uptime_secs,
        recovery.duration_secs,
        recovery.after.to_json(),
        escape_json(&recent_heal_tail),
        escape_json(&dmesg_tail),
        escape_json(&after_heal),
        escape_json(&after_dmesg),
    );

    let before_summary = format!(
        "ip_fwd={} deceive={} dnat={} icmp={} ppp0={} wan_ping={} dnsmasq={} mem_avail_kb={}",
        opt_u8_json(extract_json_u64(before_obj, "ip_forward").map(|v| v as u8)),
        extract_json_bool(before_obj, "deceive_conf_enabled").unwrap_or(false),
        extract_json_u64(before_obj, "captive_dnat_count").unwrap_or(0),
        extract_json_u64(before_obj, "icmp_drop_count").unwrap_or(0),
        extract_json_bool(before_obj, "ppp0_route").unwrap_or(false),
        extract_json_bool(before_obj, "wan_ping_ok").unwrap_or(false),
        extract_json_bool(before_obj, "dnsmasq_alive").unwrap_or(false),
        opt_u64_json(extract_json_u64(before_obj, "mem_avail_kb")),
    );

    let history_entry = BlackboxHistoryEntry {
        id,
        cloud_slot,
        status: "complete".to_string(),
        cloud_backed_up,
        epoch,
        ts_utc,
        boot_epoch,
        recovered_epoch: Some(recovery.recovered_epoch),
        recovered_ts_utc: Some(recovery.recovered_ts_utc.clone()),
        post_boot_epoch: Some(recovery.post_boot_epoch),
        duration_secs: Some(recovery.duration_secs),
        recovery_mode: Some(recovery.recovery_mode.clone()),
        reasons,
        diff,
        before_summary,
        after_summary: recovery.after.summary_text(),
    };

    Some((sealed_json, history_entry))
}

/// Wear-protected, power-loss-safe Flash store for `BlackboxRecord` bundles (`bb-*.json`,
/// 3-slot circular full ring) and `history5.jsonl` (5-slot circular summary history).
pub struct BlackboxStore {
    dir: PathBuf,
    max_files: usize,
    max_history: usize,
}

impl BlackboxStore {
    pub fn new(dir: impl Into<PathBuf>, max_files: usize) -> Self {
        Self::with_history(dir, max_files, 5)
    }

    pub fn with_history(dir: impl Into<PathBuf>, max_files: usize, max_history: usize) -> Self {
        Self {
            dir: dir.into(),
            max_files: max_files.max(1),
            max_history: max_history.max(1),
        }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Atomically persist a blackbox record with `sync_all()` and update `history5.jsonl`.
    /// Evicts oldest *already-backed-up* files first when `max_files` is reached.
    pub fn persist(&self, record: &BlackboxRecord) -> io::Result<PathBuf> {
        fs::create_dir_all(&self.dir)?;
        let mut files = self.list_records()?;
        while files.len() >= self.max_files {
            let victim_idx = self.pick_eviction_index(&files);
            let victim = files.remove(victim_idx);
            let _ = fs::remove_file(victim);
        }
        let final_path = self.write_raw_record(&record.id, &record.to_json())?;
        let _ = self.upsert_history(&record.to_history_entry());
        Ok(final_path)
    }

    fn pick_eviction_index(&self, files: &[PathBuf]) -> usize {
        for (idx, p) in files.iter().enumerate() {
            if let Some(stem) = p.file_stem().and_then(|s| s.to_str()) {
                if self.is_stage_shipped(stem, "complete") {
                    return idx;
                }
            }
        }
        for (idx, p) in files.iter().enumerate() {
            if let Some(stem) = p.file_stem().and_then(|s| s.to_str()) {
                if self.is_stage_shipped(stem, "open") {
                    return idx;
                }
            }
        }
        0
    }

    /// Atomically write raw JSON for `id` with `sync_all()`.
    pub fn write_raw_record(&self, id: &str, json: &str) -> io::Result<PathBuf> {
        fs::create_dir_all(&self.dir)?;
        let final_path = self.dir.join(format!("{id}.json"));
        let tmp_path = self.dir.join(format!(".{id}.json.tmp"));
        {
            let mut f = File::create(&tmp_path)?;
            f.write_all(json.as_bytes())?;
            f.sync_all()?;
        }
        fs::rename(&tmp_path, &final_path)?;
        Ok(final_path)
    }

    /// List persisted `bb-*.json` files sorted chronologically by filename.
    pub fn list_records(&self) -> io::Result<Vec<PathBuf>> {
        if !self.dir.exists() {
            return Ok(Vec::new());
        }
        let mut files: Vec<PathBuf> = fs::read_dir(&self.dir)?
            .filter_map(|e| e.ok().map(|de| de.path()))
            .filter(|p| {
                let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
                name.starts_with("bb-") && name.ends_with(".json")
            })
            .collect();
        files.sort();
        Ok(files)
    }

    /// Return `(id, path, raw_json)` for all persisted records currently in `"status":"open"`.
    pub fn open_records(&self) -> io::Result<Vec<(String, PathBuf, String)>> {
        let mut out = Vec::new();
        for path in self.list_records()? {
            if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                if let Ok(raw) = fs::read_to_string(&path) {
                    if raw.contains("\"status\":\"open\"") {
                        out.push((stem.to_string(), path, raw));
                    }
                }
            }
        }
        Ok(out)
    }

    /// Return the stage-tagged shipped markers (`<id>:open` or `<id>:complete`).
    pub fn shipped_ids(&self) -> Vec<String> {
        let marker = self.dir.join(".shipped_ids");
        fs::read_to_string(marker)
            .unwrap_or_default()
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect()
    }

    pub fn is_stage_shipped(&self, id: &str, stage: &str) -> bool {
        let tag = format!("{id}:{stage}");
        self.shipped_ids().iter().any(|s| s == &tag || s == id)
    }

    /// Mark `<id>:<stage>` as shipped in `.shipped_ids`, pruning markers for evicted records.
    pub fn mark_stage_shipped(&self, id: &str, stage: &str) -> io::Result<()> {
        fs::create_dir_all(&self.dir)?;
        let active_stems: Vec<String> = self
            .list_records()?
            .into_iter()
            .filter_map(|p| p.file_stem().and_then(|s| s.to_str()).map(str::to_string))
            .collect();
        let mut tags: Vec<String> = self
            .shipped_ids()
            .into_iter()
            .filter(|entry| {
                let stem = entry.split(':').next().unwrap_or(entry.as_str());
                active_stems.iter().any(|a| a == stem)
            })
            .collect();
        let tag = format!("{id}:{stage}");
        if !tags.iter().any(|s| s == &tag) && active_stems.iter().any(|a| a == id) {
            tags.push(tag);
        }
        let max_tags = self.max_files.saturating_mul(2);
        if tags.len() > max_tags {
            let drain_count = tags.len() - max_tags;
            tags.drain(..drain_count);
        }
        let marker = self.dir.join(".shipped_ids");
        let tmp = self.dir.join(".shipped_ids.tmp");
        {
            let mut f = File::create(&tmp)?;
            let mut body = tags.join("\n");
            if !body.is_empty() {
                body.push('\n');
            }
            f.write_all(body.as_bytes())?;
            f.sync_all()?;
        }
        fs::rename(&tmp, &marker)?;
        Ok(())
    }

    /// Read all lines from `history5.jsonl`.
    pub fn read_history_lines(&self) -> Vec<String> {
        let path = self.dir.join("history5.jsonl");
        fs::read_to_string(path)
            .unwrap_or_default()
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect()
    }

    /// Return the next circular cloud slot (`1..=max_history`).
    pub fn next_cloud_slot(&self) -> u8 {
        let last_slot = self
            .read_history_lines()
            .last()
            .and_then(|l| extract_json_u64(l, "cloud_slot"))
            .unwrap_or(0);
        ((last_slot % self.max_history as u64) + 1) as u8
    }

    /// Upsert a `BlackboxHistoryEntry` into `history5.jsonl` (capped at `max_history` entries).
    pub fn upsert_history(&self, entry: &BlackboxHistoryEntry) -> io::Result<()> {
        fs::create_dir_all(&self.dir)?;
        let mut lines: Vec<String> = self
            .read_history_lines()
            .into_iter()
            .filter(|l| extract_json_str(l, "id").as_deref() != Some(entry.id.as_str()))
            .collect();
        lines.push(entry.to_json());
        if lines.len() > self.max_history {
            let drain_count = lines.len() - self.max_history;
            lines.drain(..drain_count);
        }
        let path = self.dir.join("history5.jsonl");
        let tmp = self.dir.join(".history5.jsonl.tmp");
        {
            let mut f = File::create(&tmp)?;
            let mut body = lines.join("\n");
            body.push('\n');
            f.write_all(body.as_bytes())?;
            f.sync_all()?;
        }
        fs::rename(&tmp, &path)?;
        Ok(())
    }

    /// Count persisted records whose filename epoch falls within `[now_epoch - window_secs, now_epoch]`.
    pub fn recent_count(&self, now_epoch: u64, window_secs: u64) -> usize {
        let Ok(files) = self.list_records() else {
            return 0;
        };
        files
            .into_iter()
            .filter(|p| {
                let stem = p.file_stem().and_then(|s| s.to_str()).unwrap_or("");
                let rest = stem.strip_prefix("bb-").unwrap_or("");
                let ep = rest
                    .split('-')
                    .next()
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0);
                ep > 0 && ep <= now_epoch && now_epoch.saturating_sub(ep) <= window_secs
            })
            .count()
    }

    /// Remove all persisted blackbox records, `history5.jsonl`, and `.shipped_ids`.
    pub fn clear(&self) -> io::Result<usize> {
        let files = self.list_records()?;
        let mut removed = 0usize;
        for path in files {
            if fs::remove_file(path).is_ok() {
                removed += 1;
            }
        }
        let _ = fs::remove_file(self.dir.join(".shipped_ids"));
        let _ = fs::remove_file(self.dir.join("history5.jsonl"));
        Ok(removed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn sample(epoch: u64, ok: bool, ip_forward: Option<u8>) -> TelemetrySample {
        TelemetrySample {
            epoch_secs: epoch,
            gw_ok: true,
            dns_ok: ok,
            wan_ok: ok,
            https_ok: ok,
            mem_avail_kb: Some(32_000),
            mem_usage_pct: Some(85),
            ip_forward,
            note: None,
        }
    }

    #[test]
    fn ring_buffer_caps_pre_context_and_emits_only_on_incident() {
        let mut rec = IncidentRecorder::new(3, 10, 2);
        for t in 1..=5 {
            assert!(rec.record(sample(t, true, Some(1))).is_none());
        }
        assert_eq!(rec.ring_len(), 3);
        assert!(!rec.is_recording());

        // Trigger outage at t=6, continues at t=7
        assert!(rec.record(sample(6, false, Some(0))).is_none());
        assert!(rec.is_recording());
        assert!(rec.record(sample(7, false, Some(0))).is_none());

        // Recovers at t=8 (post 1/2), seals at t=9 (post 2/2)
        assert!(rec.record(sample(8, true, Some(1))).is_none());
        let snap = rec
            .record(sample(9, true, Some(1)))
            .expect("sealed snapshot");

        assert!(!rec.is_recording());
        assert_eq!(snap.trigger, IncidentTrigger::IpForwardDisabled);
        assert_eq!(snap.started_epoch, 6);
        assert_eq!(snap.recovered_epoch, Some(8));
        assert_eq!(snap.pre_context.len(), 3);
        assert_eq!(snap.pre_context[0].epoch_secs, 3);
        assert_eq!(snap.during_context.len(), 2);
        assert_eq!(snap.post_context.len(), 2);

        let json = snap.to_json();
        assert!(json.contains("\"trigger\":\"ip_forward_disabled\""));
        assert!(json.contains("\"started_epoch\":6"));
        assert!(json.contains("\"recovered_epoch\":8"));
    }

    #[test]
    fn store_and_forward_queue_enqueues_lists_prunes_and_acks() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("hs-recorder-test-{nonce}"));
        let q = StoreAndForwardQueue::new(&dir, 2);

        let mk = |id: &str, ep: u64| IncidentSnapshot {
            id: id.to_string(),
            trigger: IncidentTrigger::OutageDetected,
            started_epoch: ep,
            recovered_epoch: Some(ep + 30),
            pre_context: vec![sample(ep - 30, true, Some(1))],
            during_context: vec![sample(ep, false, Some(1))],
            post_context: vec![sample(ep + 30, true, Some(1))],
        };

        let p1 = q.enqueue(&mk("inc-100-1", 100)).unwrap();
        let p2 = q.enqueue(&mk("inc-200-2", 200)).unwrap();
        assert_eq!(q.pending().unwrap(), vec![p1.clone(), p2.clone()]);

        // Enqueuing a 3rd prunes the oldest (max_files = 2)
        let p3 = q.enqueue(&mk("inc-300-3", 300)).unwrap();
        assert_eq!(q.pending().unwrap(), vec![p2.clone(), p3.clone()]);

        q.ack(&p2).unwrap();
        assert_eq!(q.pending().unwrap(), vec![p3.clone()]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sleep_gap_resets_stale_pre_context() {
        let mut rec = IncidentRecorder::new(5, 10, 2);
        assert!(rec.record(sample(100, true, Some(1))).is_none());
        assert!(rec.record(sample(130, true, Some(1))).is_none());
        assert_eq!(rec.ring_len(), 2);

        // Normal 30s interval does not reset
        assert_eq!(rec.handle_time_gap(160, Some(130), 90), None);
        assert_eq!(rec.ring_len(), 2);

        // 20-minute sleep gap resets stale ring buffer
        assert_eq!(rec.handle_time_gap(1360, Some(160), 90), Some(1200));
        assert_eq!(rec.ring_len(), 0);
        assert!(rec.recent_samples(5).is_empty());
    }

    #[test]
    fn blackbox_store_three_full_five_history_and_shipped_first_eviction() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("hs-bb-ring-test-{nonce}"));

        let mk_state = |ipf: u8| BlackboxSnapshotState {
            ip_forward: Some(ipf),
            lan_ip_forward: Some(ipf),
            deceive_conf_enabled: false,
            captive_dnat_count: 0,
            icmp_drop_count: 0,
            ppp0_route: true,
            default_route: "default dev ppp0".to_string(),
            wan_ping_ok: true,
            dnsmasq_alive: true,
            dnsmasq_rss_kb: Some(22_000),
            mem_free_kb: Some(80_000),
            mem_avail_kb: Some(95_000),
            conntrack_count: Some(120),
            conntrack_max: Some(16384),
            loadavg: "0.10 0.08 0.05".to_string(),
            tmpfs_use_pct: Some(13),
            hosts_file_bytes: Some(6_500_000),
            resolv_nameservers: vec!["1.1.1.2".to_string()],
            wifi: vec![BlackboxWifiStat {
                iface: "wlan5".to_string(),
                carrier: Some(1),
                operstate: "up".to_string(),
                rx_packets: 1000,
                rx_errors: 2,
                rx_drops: 0,
                tx_packets: 900,
                tx_errors: 0,
                tx_drops: 0,
            }],
            leds: vec![BlackboxLedStat {
                name: "pon".to_string(),
                brightness: 1,
            }],
        };

        let mk_rec = |epoch: u64, seq: u64, slot: u8| BlackboxRecord {
            id: format!("bb-{epoch:012}-{seq:04}"),
            cloud_slot: slot,
            cloud_backed_up: false,
            epoch,
            ts_utc: "2026-12-23 00:00:00".to_string(),
            boot_epoch: epoch - 300,
            uptime_secs: 300,
            reasons: vec!["ip_forward_zero".to_string()],
            before: mk_state(0),
            pre_samples: vec![sample(epoch - 60, true, Some(1))],
            recent_heal_tail: "line1".to_string(),
            dmesg_tail: "dmesg1".to_string(),
            recovery: None,
            diff: Vec::new(),
        };

        let store = BlackboxStore::with_history(&dir, 3, 5);
        for i in 1..=6u64 {
            let slot = store.next_cloud_slot();
            let rec = mk_rec(1_798_000_000 + i * 700, i, slot);
            store.persist(&rec).unwrap();
            if i == 1 || i == 2 {
                store.mark_stage_shipped(&rec.id, "complete").unwrap();
            }
        }

        // Router keeps only 3 full files and 5 rolling history entries
        assert_eq!(store.list_records().unwrap().len(), 3);
        assert_eq!(store.read_history_lines().len(), 5);
        assert_eq!(store.next_cloud_slot(), 2); // 6th was slot 1, so next is 2

        // Seal an open record and verify BEFORE is preserved + AFTER + DIFF computed
        let open = store.open_records().unwrap();
        assert!(!open.is_empty());
        let (_, _, open_raw) = &open[0];
        let meta = BlackboxRecoveryMeta {
            recovery_mode: "reboot_or_manual_power_cycle".to_string(),
            recovered_epoch: 1_798_005_000,
            recovered_ts_utc: "2026-12-23 01:00:00".to_string(),
            post_boot_epoch: 1_798_004_900,
            post_uptime_secs: 100,
            duration_secs: 800,
            after: mk_state(1),
            after_heal_tail: "recovered".to_string(),
            after_dmesg_tail: "ok".to_string(),
        };
        let (sealed, hist) = seal_open_record_json(open_raw, &meta, true).unwrap();
        assert!(sealed.contains("\"event\":\"ROUTER_BLACKBOX_COMPLETE\""));
        assert!(sealed.contains("\"ip_forward\":0"));
        assert!(sealed.contains("\"ip_forward\":1"));
        assert!(hist.diff.iter().any(|d| d == "ip_forward: 0 -> 1"));
        assert_eq!(store.clear().unwrap(), 3);
        assert!(store.read_history_lines().is_empty());
        let _ = fs::remove_dir_all(&dir);
    }
}
