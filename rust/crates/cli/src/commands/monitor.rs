//! Native Rust 24/7 LAN Outage Monitor + DVR Recorder + Axiom Cloud Shipper.
//!
//! Designed for minimal RAM (~2–4 MB RSS vs ~30 MB Python) and bounded disk storage:
//! - Pure-socket TCP/UDP probes (gateway, DNS UDP/53, WAN 8.8.8.8:53, HTTPS 443).
//! - Uses `homeshield_core::recorder::IncidentRecorder` (RAM ring buffer; zero disk I/O while healthy).
//! - Ships sealed incidents & periodic heartbeats to Axiom (`AXIOM_TOKEN` + `AXIOM_INGEST_URL`)
//!   with local `StoreAndForwardQueue` capped at `max_queue_files` (default 50).

use anyhow::Result;
use homeshield_core::recorder::{IncidentRecorder, StoreAndForwardQueue, TelemetrySample};
use std::fs::OpenOptions;
use std::io::Write;
use std::net::{SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::net::TcpStream;
use tokio::time::timeout;

#[derive(Debug, Clone)]
pub struct MonitorOptions {
    pub router_ip: String,
    pub interval_secs: u64,
    pub heartbeat_secs: u64,
    pub log_path: PathBuf,
    pub queue_dir: PathBuf,
    pub once: bool,
}

fn now_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

async fn tcp_probe(addr: &str, timeout_ms: u64) -> bool {
    timeout(Duration::from_millis(timeout_ms), TcpStream::connect(addr))
        .await
        .map(|r| r.is_ok())
        .unwrap_or(false)
}

fn udp_dns_probe(router_ip: &str, domain: &str) -> bool {
    let addr: SocketAddr = match format!("{router_ip}:53").parse() {
        Ok(a) => a,
        Err(_) => return false,
    };
    let sock = match UdpSocket::bind("0.0.0.0:0") {
        Ok(s) => s,
        Err(_) => return false,
    };
    let _ = sock.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = sock.set_write_timeout(Some(Duration::from_secs(2)));

    // Minimal DNS A query for `domain`
    let mut pkt = vec![
        0x12, 0x34, // ID
        0x01, 0x00, // Standard query, recursion desired
        0x00, 0x01, // QDCOUNT = 1
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    for label in domain.split('.') {
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.extend_from_slice(&[0x00, 0x00, 0x01, 0x00, 0x01]); // QTYPE=A, QCLASS=IN

    if sock.send_to(&pkt, addr).is_err() {
        return false;
    }
    let mut buf = [0u8; 512];
    match sock.recv_from(&mut buf) {
        Ok((n, _)) if n >= 12 => buf[0] == 0x12 && buf[1] == 0x34 && (buf[6] != 0 || buf[7] != 0),
        _ => false,
    }
}

async fn run_probe(router_ip: &str) -> TelemetrySample {
    let gw_ok = tcp_probe(&format!("{router_ip}:80"), 2000).await;
    let router_owned = router_ip.to_string();
    let dns_ok = tokio::task::spawn_blocking(move || udp_dns_probe(&router_owned, "google.com"))
        .await
        .unwrap_or(false);
    let wan_ok = tcp_probe("8.8.8.8:53", 2500).await;
    let https_ok = tcp_probe("www.google.com:443", 3500).await;

    TelemetrySample {
        epoch_secs: now_epoch(),
        gw_ok,
        dns_ok,
        wan_ok,
        https_ok,
        mem_avail_kb: None,
        mem_usage_pct: None,
        ip_forward: None,
        note: None,
    }
}

fn axiom_config() -> Option<(String, String)> {
    let token = std::env::var("AXIOM_TOKEN").ok()?.trim().to_string();
    if token.is_empty() {
        return None;
    }
    let url = std::env::var("AXIOM_INGEST_URL")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            let ds = std::env::var("AXIOM_DATASET")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "homeshield-logs".to_string());
            format!("https://eu-central-1.aws.edge.axiom.co/v1/ingest/{ds}")
        });
    Some((url, token))
}

async fn post_axiom_json(client: &reqwest::Client, url: &str, token: &str, body: String) -> bool {
    client
        .post(url)
        .header("Authorization", format!("Bearer {token}"))
        .header("Content-Type", "application/json")
        .header("User-Agent", "HomeShield-Rust-Monitor/1.4")
        .body(body)
        .send()
        .await
        .map(|r| r.status().is_success())
        .unwrap_or(false)
}

async fn flush_queue(
    client: &reqwest::Client,
    queue: &StoreAndForwardQueue,
    url: &str,
    token: &str,
) {
    if let Ok(files) = queue.pending() {
        for path in files {
            if let Ok(raw) = std::fs::read_to_string(&path) {
                let body = format!("[{raw}]");
                if post_axiom_json(client, url, token, body).await {
                    let _ = queue.ack(&path);
                } else {
                    break;
                }
            }
        }
    }
}

fn append_jsonl(path: &Path, line: &str) {
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(path) {
        let _ = writeln!(f, "{line}");
    }
}

pub async fn run(opts: MonitorOptions) -> Result<()> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()?;
    let queue = StoreAndForwardQueue::new(&opts.queue_dir, 50);
    let mut recorder = IncidentRecorder::new(20, 60, 3);
    let axiom = axiom_config();
    let mut last_heartbeat = Instant::now() - Duration::from_secs(opts.heartbeat_secs + 1);

    loop {
        let sample = run_probe(&opts.router_ip).await;
        let healthy = sample.is_healthy();
        let line = sample.to_json();
        append_jsonl(&opts.log_path, &line);

        if let Some(snapshot) = recorder.record(sample.clone()) {
            let snap_json = snapshot.to_json();
            if let Some((ref url, ref token)) = axiom {
                flush_queue(&client, &queue, url, token).await;
                if !post_axiom_json(&client, url, token, format!("[{snap_json}]")).await {
                    let _ = queue.enqueue(&snapshot);
                }
            }
        } else if healthy
            && opts.heartbeat_secs > 0
            && last_heartbeat.elapsed() >= Duration::from_secs(opts.heartbeat_secs)
        {
            if let Some((ref url, ref token)) = axiom {
                flush_queue(&client, &queue, url, token).await;
                let hb = format!(
                    "[{{\"event\":\"HEARTBEAT\",\"source\":\"homeshield-rust-monitor\",\"sample\":{line}}}]"
                );
                let shipped = post_axiom_json(&client, url, token, hb).await;
                if opts.once {
                    println!(
                        "{{\"ok\":{healthy},\"axiom\":\"{}\",\"sample\":{line}}}",
                        if shipped { "shipped" } else { "queued" }
                    );
                    return Ok(());
                }
            } else if opts.once {
                println!("{{\"ok\":{healthy},\"axiom\":\"disabled\",\"sample\":{line}}}");
                return Ok(());
            }
            last_heartbeat = Instant::now();
        } else if opts.once {
            println!("{{\"ok\":{healthy},\"sample\":{line}}}");
            return Ok(());
        }

        tokio::time::sleep(Duration::from_secs(opts.interval_secs.max(5))).await;
    }
}
