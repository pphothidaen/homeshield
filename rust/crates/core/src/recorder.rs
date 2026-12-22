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
use std::fs;
use std::io;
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
}
