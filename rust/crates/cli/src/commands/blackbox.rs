//! Post-reboot Mac Diagnostic Reader for Router Blackbox (`/userconfig/hs-blackbox`).
//!
//! Connects to the router over Telnet/Factory Mode (read-only by default), pulls all
//! persisted `bb-*.json` records (both `/userconfig/homeshield-daemon blackbox` and a
//! BusyBox-safe `awk`/`cat` fallback without `tail`/`wc`), classifies each record as
//! `PRE-REBOOT` or `CURRENT-BOOT` by comparing `boot_epoch` against the router's live
//! `btime`, infers root-cause hints, and optionally saves a local bundle on the Mac.

use crate::commands::router::connect_router_with_retry;
use anyhow::{bail, Context, Result};
use chrono::{DateTime, Local, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const BEGIN_JSON_MARKER: &str = "===HS_BB_JSON_BEGIN===";
const END_JSON_MARKER: &str = "===HS_BB_JSON_END===";
const BEGIN_FALLBACK_MARKER: &str = "===HS_BB_FALLBACK_BEGIN===";
const END_FALLBACK_MARKER: &str = "===HS_BB_FALLBACK_END===";

#[derive(Debug, Clone)]
pub struct BlackboxOptions {
    pub router_ip: String,
    pub save_dir: Option<PathBuf>,
    pub json_output: bool,
    pub clear: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PulledBlackboxBundle {
    pub pulled_epoch: u64,
    pub current_epoch: u64,
    pub current_boot_epoch: u64,
    pub current_uptime_secs: u64,
    pub blackbox_dir: String,
    pub shipped_ids: Vec<String>,
    pub records: Vec<Value>,
    #[serde(default)]
    pub history: Vec<Value>,
    #[serde(default)]
    pub heal_log_tail: String,
}

pub fn build_remote_blackbox_cmd() -> &'static str {
    "if [ -x /userconfig/homeshield-daemon ]; then \
        printf '===HS_BB_JSON_BEGIN===\\n'; \
        /userconfig/homeshield-daemon blackbox 2>/dev/null; \
        printf '\\n===HS_BB_JSON_END===\\n'; \
     else \
        printf '===HS_BB_FALLBACK_BEGIN===\\n'; \
        awk '/^btime /{print \"BTIME=\" $2}' /proc/stat 2>/dev/null; \
        awk '{print \"UPTIME=\" int($1)}' /proc/uptime 2>/dev/null; \
        for f in /userconfig/hs-blackbox/bb-*.json; do \
            [ -f \"$f\" ] && printf 'REC=' && cat \"$f\" && printf '\\n'; \
        done; \
        if [ -f /userconfig/hs-blackbox/history5.jsonl ]; then \
            awk '{print \"HIST=\" $0}' /userconfig/hs-blackbox/history5.jsonl; \
        fi; \
        if [ -f /var/tmp/homeshield-heal.log ]; then \
            printf 'HEAL_TAIL_BEGIN\\n'; \
            awk '{a[NR]=$0} END{s=NR-24; if(s<1)s=1; for(i=s;i<=NR;i++) print a[i]}' /var/tmp/homeshield-heal.log; \
            printf 'HEAL_TAIL_END\\n'; \
        fi; \
        printf '===HS_BB_FALLBACK_END===\\n'; \
     fi"
}

fn now_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn parse_remote_blackbox_output(raw: &str) -> Result<PulledBlackboxBundle> {
    if let (Some(start), Some(end)) = (raw.find(BEGIN_JSON_MARKER), raw.find(END_JSON_MARKER)) {
        if end > start {
            let body = raw[start + BEGIN_JSON_MARKER.len()..end].trim();
            let v: Value = serde_json::from_str(body)
                .context("failed to parse JSON from homeshield-daemon blackbox")?;
            return Ok(PulledBlackboxBundle {
                pulled_epoch: now_epoch(),
                current_epoch: v.get("current_epoch").and_then(Value::as_u64).unwrap_or(0),
                current_boot_epoch: v
                    .get("current_boot_epoch")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
                current_uptime_secs: v
                    .get("current_uptime_secs")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
                blackbox_dir: v
                    .get("blackbox_dir")
                    .and_then(Value::as_str)
                    .unwrap_or("/userconfig/hs-blackbox")
                    .to_string(),
                shipped_ids: v
                    .get("shipped_ids")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(str::to_string)
                            .collect()
                    })
                    .unwrap_or_default(),
                records: v
                    .get("records")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default(),
                history: v
                    .get("history")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default(),
                heal_log_tail: String::new(),
            });
        }
    }

    if let (Some(start), Some(end)) = (
        raw.find(BEGIN_FALLBACK_MARKER),
        raw.find(END_FALLBACK_MARKER),
    ) {
        if end > start {
            let body = &raw[start + BEGIN_FALLBACK_MARKER.len()..end];
            let mut btime = 0u64;
            let mut uptime = 0u64;
            let mut records = Vec::new();
            let mut history = Vec::new();
            let mut heal_lines = Vec::new();
            let mut in_heal = false;

            for raw_line in body.lines() {
                let line = raw_line.trim_end_matches('\r').trim();
                if line == "HEAL_TAIL_BEGIN" {
                    in_heal = true;
                    continue;
                }
                if line == "HEAL_TAIL_END" {
                    in_heal = false;
                    continue;
                }
                if in_heal {
                    if !line.is_empty() {
                        heal_lines.push(line.to_string());
                    }
                    continue;
                }
                if let Some(val) = line.strip_prefix("BTIME=") {
                    btime = val.trim().parse::<u64>().unwrap_or(0);
                } else if let Some(val) = line.strip_prefix("UPTIME=") {
                    uptime = val.trim().parse::<u64>().unwrap_or(0);
                } else if let Some(json_str) = line.strip_prefix("REC=") {
                    if let Ok(rec) = serde_json::from_str::<Value>(json_str.trim()) {
                        records.push(rec);
                    }
                } else if let Some(json_str) = line.strip_prefix("HIST=") {
                    if let Ok(h) = serde_json::from_str::<Value>(json_str.trim()) {
                        history.push(h);
                    }
                }
            }

            let cur_ep = if btime > 0 {
                btime.saturating_add(uptime)
            } else {
                now_epoch()
            };
            return Ok(PulledBlackboxBundle {
                pulled_epoch: now_epoch(),
                current_epoch: cur_ep,
                current_boot_epoch: btime,
                current_uptime_secs: uptime,
                blackbox_dir: "/userconfig/hs-blackbox".to_string(),
                shipped_ids: Vec::new(),
                records,
                history,
                heal_log_tail: heal_lines.join("\n"),
            });
        }
    }

    bail!("unexpected router response while reading blackbox")
}

pub fn classify_record(
    record_epoch: u64,
    record_boot_epoch: u64,
    current_boot_epoch: u64,
) -> &'static str {
    if current_boot_epoch == 0 {
        return "UNKNOWN";
    }
    if (record_boot_epoch > 0 && record_boot_epoch < current_boot_epoch)
        || (record_epoch > 0 && record_epoch < current_boot_epoch)
    {
        "PRE-REBOOT"
    } else {
        "CURRENT-BOOT"
    }
}

pub fn infer_root_cause_hints(reasons: &[String]) -> Vec<&'static str> {
    let mut hints = Vec::new();
    let has = |r: &str| reasons.iter().any(|x| x == r);

    if has("ip_forward_zero")
        || has("lan_ip_forward_zero")
        || has("deceive_enabled")
        || has("captive_dnat")
        || has("lan_icmp_drop")
    {
        hints.push(
            "ZTE firmware/cspd state fault (forwarding disabled or Deceive captive rules active)",
        );
    }
    if has("wan_route_missing") || has("wan_ping_fail") {
        hints.push("PPPoE/WAN link or ISP upstream outage (check PON/LOS/PPPoE session)");
    }
    if has("wifi_carrier_down") || has("wifi_err_spike") {
        hints.push(
            "Wi-Fi radio instability (check 5 GHz 160 MHz / DFS radar kick or 2.4 GHz AutoChannel)",
        );
    }
    if has("dnsmasq_dead") {
        hints.push("dnsmasq exited or crashed (check memory pressure / OOM)");
    }
    if has("mem_low") {
        hints.push("Router memory pressure (MemAvailable dropped below MEM_GUARD_LOW_KB)");
    }
    if has("conntrack_high") {
        hints.push("NAT conntrack table near capacity (>=85%)");
    }
    if hints.is_empty() && !reasons.is_empty() {
        hints.push("Unclassified router anomaly (inspect raw state & heal_tail)");
    }
    hints
}

fn fmt_epoch(epoch: u64) -> String {
    if epoch == 0 {
        return "unknown".to_string();
    }
    let Some(utc) = DateTime::<Utc>::from_timestamp(epoch as i64, 0) else {
        return epoch.to_string();
    };
    let local: DateTime<Local> = utc.with_timezone(&Local);
    format!(
        "{} ({})",
        local.format("%Y-%m-%d %H:%M:%S %Z"),
        utc.format("%H:%M:%S UTC")
    )
}

fn fmt_snapshot_line(label: &str, st: &Value) -> String {
    let ipf = st.get("ip_forward").and_then(Value::as_u64);
    let lan_ipf = st.get("lan_ip_forward").and_then(Value::as_u64);
    let dec = st.get("deceive_conf_enabled").and_then(Value::as_bool);
    let dnat = st.get("captive_dnat_count").and_then(Value::as_u64);
    let icmp = st.get("icmp_drop_count").and_then(Value::as_u64);
    let ppp0 = st.get("ppp0_route").and_then(Value::as_bool);
    let wan_p = st.get("wan_ping_ok").and_then(Value::as_bool);
    let dns_a = st.get("dnsmasq_alive").and_then(Value::as_bool);
    let mem_a = st.get("mem_avail_kb").and_then(Value::as_u64);
    let ct = st.get("conntrack_count").and_then(Value::as_u64);
    let ct_max = st.get("conntrack_max").and_then(Value::as_u64);
    let load = st.get("loadavg").and_then(Value::as_str).unwrap_or("");
    let tmpfs = st.get("tmpfs_use_pct").and_then(Value::as_u64);
    format!(
        "{label}: ip_fwd={ipf:?} lan_fwd={lan_ipf:?} deceive={dec:?} dnat={dnat:?} icmp={icmp:?} ppp0={ppp0:?} wan_ping={wan_p:?} dnsmasq={dns_a:?} mem_avail_kb={mem_a:?} conntrack={ct:?}/{ct_max:?} load=\"{load}\" tmpfs={tmpfs:?}%"
    )
}

pub fn format_human_report(bundle: &PulledBlackboxBundle) -> String {
    let mut out = String::new();
    out.push_str("=== HomeShield Router Blackbox Report ===\n");
    out.push_str(&format!(
        "Current Router Boot : {} (uptime {}s)\n",
        fmt_epoch(bundle.current_boot_epoch),
        bundle.current_uptime_secs
    ));
    out.push_str(&format!(
        "Local Full Records  : {} (3-slot ring in {})\n",
        bundle.records.len(),
        bundle.blackbox_dir
    ));
    out.push_str(&format!(
        "Rolling 5-History   : {} (full 30-day archive in Axiom homeshield-logs)\n",
        bundle.history.len()
    ));

    let items: Vec<(&Value, bool)> = if !bundle.history.is_empty() {
        bundle
            .history
            .iter()
            .map(|h| {
                let hid = h.get("id").and_then(Value::as_str).unwrap_or("");
                if let Some(full) = bundle
                    .records
                    .iter()
                    .find(|r| r.get("id").and_then(Value::as_str) == Some(hid))
                {
                    (full, true)
                } else {
                    (h, false)
                }
            })
            .collect()
    } else {
        bundle.records.iter().map(|r| (r, true)).collect()
    };

    if items.is_empty() {
        out.push_str("\nNo persisted blackbox records found on router.\n");
        return out;
    }

    for (idx, (rec, is_full)) in items.iter().enumerate() {
        let id = rec.get("id").and_then(Value::as_str).unwrap_or("unknown");
        let ep = rec.get("epoch").and_then(Value::as_u64).unwrap_or(0);
        let boot_ep = rec.get("boot_epoch").and_then(Value::as_u64).unwrap_or(0);
        let slot = rec.get("cloud_slot").and_then(Value::as_u64).unwrap_or(0);
        let status = rec
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("open")
            .to_ascii_uppercase();
        let backed_up = rec
            .get("cloud_backed_up")
            .and_then(Value::as_bool)
            .unwrap_or(false)
            || bundle
                .shipped_ids
                .iter()
                .any(|s| s == id || s == &format!("{id}:complete"));
        let cloud_tag = if backed_up {
            "CLOUD: BACKED UP"
        } else {
            "CLOUD: PENDING"
        };
        let tag = classify_record(ep, boot_ep, bundle.current_boot_epoch);

        let reasons: Vec<String> = rec
            .get("reasons")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();

        out.push_str(&format!(
            "\n--- [{}] [{tag}] [{status}] [{cloud_tag}] slot={slot}/5 {id} ---\n",
            idx + 1
        ));
        out.push_str(&format!("Started  : {}\n", fmt_epoch(ep)));
        if let Some(rec_ep) = rec.get("recovered_epoch").and_then(Value::as_u64) {
            let dur = rec
                .get("duration_secs")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let mode = rec
                .get("recovery_mode")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            out.push_str(&format!(
                "Recovered: {} (duration {dur}s, mode={mode})\n",
                fmt_epoch(rec_ep)
            ));
        }
        out.push_str(&format!("Reasons  : {}\n", reasons.join(", ")));

        if *is_full {
            if let Some(before) = rec.get("before").or_else(|| rec.get("state")) {
                out.push_str(&format!("{}\n", fmt_snapshot_line("BEFORE  ", before)));
            }
            if let Some(after) = rec.get("after") {
                out.push_str(&format!("{}\n", fmt_snapshot_line("AFTER   ", after)));
            }
        } else {
            let b_sum = rec
                .get("before_summary")
                .and_then(Value::as_str)
                .unwrap_or("");
            let a_sum = rec
                .get("after_summary")
                .and_then(Value::as_str)
                .unwrap_or("");
            out.push_str(&format!("BEFORE   : {b_sum}\n"));
            if !a_sum.is_empty() {
                out.push_str(&format!("AFTER    : {a_sum}\n"));
            }
            out.push_str("(Full raw payload rotated off 3-slot Flash; archived in Axiom Cloud)\n");
        }

        if let Some(diff_arr) = rec.get("diff").and_then(Value::as_array) {
            let diffs: Vec<&str> = diff_arr.iter().filter_map(Value::as_str).collect();
            if !diffs.is_empty() {
                out.push_str(&format!("DIFF     : {}\n", diffs.join(" | ")));
            }
        }

        let hints = infer_root_cause_hints(&reasons);
        if !hints.is_empty() {
            out.push_str("Hints    :\n");
            for h in hints {
                out.push_str(&format!("  - {h}\n"));
            }
        }
    }
    out
}

pub fn save_bundle_atomic(save_dir: &Path, bundle: &PulledBlackboxBundle) -> Result<PathBuf> {
    fs::create_dir_all(save_dir)?;
    let file_name = format!("blackbox-{}.json", bundle.pulled_epoch);
    let final_path = save_dir.join(&file_name);
    let tmp_path = save_dir.join(format!(".{file_name}.tmp"));
    let body = serde_json::to_string_pretty(bundle)?;
    {
        let mut f = File::create(&tmp_path)?;
        f.write_all(body.as_bytes())?;
        f.sync_all()?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp_path, &final_path)?;
    Ok(final_path)
}

pub async fn pull_and_save(router_ip: &str, save_dir: &Path) -> Result<usize> {
    let mut session = connect_router_with_retry(router_ip, 2).await?;
    let raw = session
        .run_cmd(build_remote_blackbox_cmd(), Duration::from_secs(15))
        .await?;
    let bundle = parse_remote_blackbox_output(&raw)?;
    let count = bundle.records.len();
    if count > 0 {
        let _ = save_bundle_atomic(save_dir, &bundle)?;
    }
    Ok(count)
}

pub async fn run(opts: BlackboxOptions) -> Result<()> {
    let mut session = connect_router_with_retry(&opts.router_ip, 2).await?;
    let raw = session
        .run_cmd(build_remote_blackbox_cmd(), Duration::from_secs(15))
        .await?;
    let bundle = parse_remote_blackbox_output(&raw)?;

    if let Some(ref save_dir) = opts.save_dir {
        let saved = save_bundle_atomic(save_dir, &bundle)?;
        if !opts.json_output {
            println!("Saved blackbox bundle to {}", saved.display());
        }
    }

    if opts.json_output {
        println!("{}", serde_json::to_string_pretty(&bundle)?);
    } else {
        print!("{}", format_human_report(&bundle));
    }

    if opts.clear {
        let clear_cmd = "if [ -x /userconfig/homeshield-daemon ]; then \
                            /userconfig/homeshield-daemon blackbox --clear; \
                         else \
                            rm -f /userconfig/hs-blackbox/bb-*.json /userconfig/hs-blackbox/.shipped_ids /userconfig/hs-blackbox/history5.jsonl; \
                         fi";
        let _ = session.run_cmd(clear_cmd, Duration::from_secs(10)).await?;
        if !opts.json_output {
            println!("Cleared router blackbox records.");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_daemon_json_and_classifies_pre_reboot() {
        let raw = format!(
            "noise\n{BEGIN_JSON_MARKER}\n\
             {{\"current_epoch\":1798001000,\"current_boot_epoch\":1798000500,\"current_uptime_secs\":500,\"blackbox_dir\":\"/userconfig/hs-blackbox\",\"shipped_ids\":[\"bb-1:complete\"],\"records\":[{{\"id\":\"bb-1\",\"cloud_slot\":1,\"status\":\"complete\",\"cloud_backed_up\":true,\"epoch\":1798000200,\"boot_epoch\":1797999000,\"uptime_secs\":1200,\"recovered_epoch\":1798000550,\"duration_secs\":350,\"recovery_mode\":\"reboot_or_manual_power_cycle\",\"reasons\":[\"ip_forward_zero\",\"wan_ping_fail\"],\"before\":{{\"ip_forward\":0}},\"after\":{{\"ip_forward\":1}},\"diff\":[\"ip_forward: 0 -> 1\"]}}],\"history\":[{{\"id\":\"bb-0\",\"cloud_slot\":5,\"status\":\"complete\",\"cloud_backed_up\":true,\"epoch\":1797900000,\"boot_epoch\":1797899000,\"reasons\":[\"mem_low\"],\"before_summary\":\"ip_fwd=1\",\"after_summary\":\"ip_fwd=1\",\"diff\":[\"mem_avail_kb: 10000 -> 90000\"]}},{{\"id\":\"bb-1\",\"cloud_slot\":1,\"status\":\"complete\",\"cloud_backed_up\":true,\"epoch\":1798000200,\"boot_epoch\":1797999000,\"reasons\":[\"ip_forward_zero\",\"wan_ping_fail\"]}}]}}\n\
             {END_JSON_MARKER}\n"
        );
        let bundle = parse_remote_blackbox_output(&raw).unwrap();
        assert_eq!(bundle.current_boot_epoch, 1_798_000_500);
        assert_eq!(bundle.records.len(), 1);
        assert_eq!(bundle.history.len(), 2);
        assert_eq!(
            classify_record(1_798_000_200, 1_797_999_000, bundle.current_boot_epoch),
            "PRE-REBOOT"
        );
        let report = format_human_report(&bundle);
        assert!(report.contains("[PRE-REBOOT] [COMPLETE] [CLOUD: BACKED UP] slot=1/5 bb-1"));
        assert!(report.contains("BEFORE  :"));
        assert!(report.contains("AFTER   :"));
        assert!(report.contains("DIFF     : ip_forward: 0 -> 1"));
        assert!(report.contains("archived in Axiom Cloud"));
    }

    #[test]
    fn parses_busybox_fallback_output_without_tail_or_wc() {
        let cmd = build_remote_blackbox_cmd();
        assert!(!cmd.contains("tail "));
        assert!(!cmd.contains("wc "));

        let raw = format!(
            "{BEGIN_FALLBACK_MARKER}\n\
             BTIME=1798000500\n\
             UPTIME=120\n\
             REC={{\"id\":\"bb-old\",\"epoch\":1798000100,\"boot_epoch\":1797999000,\"reasons\":[\"wifi_carrier_down\"]}}\n\
             HEAL_TAIL_BEGIN\n\
             [2026-12-23] ip_forward self-heal verified: 0 -> 1\n\
             HEAL_TAIL_END\n\
             {END_FALLBACK_MARKER}\n"
        );
        let bundle = parse_remote_blackbox_output(&raw).unwrap();
        assert_eq!(bundle.current_boot_epoch, 1_798_000_500);
        assert_eq!(bundle.current_uptime_secs, 120);
        assert_eq!(bundle.records.len(), 1);
        assert!(bundle.heal_log_tail.contains("ip_forward self-heal"));
    }

    #[test]
    fn saves_bundle_atomically() {
        let nonce = now_epoch();
        let dir = std::env::temp_dir().join(format!("hs-cli-bb-save-{nonce}"));
        let bundle = PulledBlackboxBundle {
            pulled_epoch: 1_798_001_000,
            current_epoch: 1_798_001_000,
            current_boot_epoch: 1_798_000_500,
            current_uptime_secs: 500,
            blackbox_dir: "/userconfig/hs-blackbox".to_string(),
            shipped_ids: vec![],
            records: vec![],
            history: vec![],
            heal_log_tail: String::new(),
        };
        let path = save_bundle_atomic(&dir, &bundle).unwrap();
        assert!(path.exists());
        let _ = fs::remove_dir_all(&dir);
    }
}
