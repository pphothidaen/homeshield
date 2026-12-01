use crate::commands::router::connect_router;
use crate::TvCommands;
use anyhow::{bail, Context, Result};
use chrono::Local;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::process::Command;
use tokio::task::JoinSet;
use tokio::time::timeout;

const CLEANYOURTV_FACTS_URL: &str = "https://raw.githubusercontent.com/udhaykumarbala/cleanyourtv-app/main/core/spec/src/main/resources/tv/cleanyour/core/spec/facts.tsv";
const CACHE_FILE: &str = "config/cleanyourtv_facts.tsv";
const BACKUP_DIR: &str = "backups";

const PROTECTED_PACKAGES: &[&str] = &[
    "android",
    "com.android.systemui",
    "com.android.settings",
    "com.android.tv.settings",
    "com.android.vending",
    "com.google.android.gms",
    "com.google.android.gsf",
    "com.android.packageinstaller",
    "com.google.android.packageinstaller",
    "com.android.providers.settings",
    "com.android.providers.media",
    "com.android.providers.telephony",
    "com.android.bluetooth",
    "com.android.keyguard",
    "com.android.externalstorage",
    "com.android.inputmethod.latin",
    "com.google.android.inputmethod.latin",
    "com.android.server.telecom",
    "com.android.phone",
    "com.android.dialer",
    "com.android.contacts",
    "com.android.mms",
    "com.android.wifi.resources",
    "com.google.android.tungsten.setupwraith",
    "com.android.tv.frameworkpackagestubs",
    "com.google.android.tvlauncher",
    "com.google.android.leanbacklauncher",
    "com.google.android.apps.tv.launcherx",
    "com.amazon.firehomestarter",
    "com.amazon.tv.launcher",
    "com.miui.home",
    "com.sec.android.app.launcher",
    "com.huawei.android.launcher",
    "com.oppo.launcher",
    "com.android.networkstack",
    "com.google.android.networkstack",
    "com.android.shell",
    "com.android.webview",
    "com.google.android.webview",
    "com.android.permissioncontroller",
    "com.google.android.permissioncontroller",
    "com.android.providers.tv",
    "com.android.captiveportallogin",
];

/// Validate a target device IPv4/IPv6 address with optional `:port`, returning
/// `(host_ip, normalized_adb_target, safe_filename_tag)`.
fn validate_tv_target(raw: &str) -> Result<(String, String, String)> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('-')
        || trimmed.chars().any(|c| {
            c.is_whitespace() || matches!(c, '/' | ';' | '|' | '&' | '$' | '`' | '\'' | '"' | '\\')
        })
    {
        bail!("Invalid TV target address: {raw:?}");
    }

    let (host, port): (&str, Option<u16>) = if let Some(rest) = trimmed.strip_prefix('[') {
        let Some(end) = rest.find(']') else {
            bail!("Invalid IPv6 TV target: {raw:?}");
        };
        let ip_part = &rest[..end];
        let after = &rest[end + 1..];
        if after.is_empty() {
            (ip_part, None)
        } else if let Some(port_str) = after.strip_prefix(':') {
            let p: u16 = port_str
                .parse()
                .ok()
                .filter(|&v| v > 0)
                .with_context(|| format!("Invalid TV target port: {raw:?}"))?;
            (ip_part, Some(p))
        } else {
            bail!("Invalid TV target port syntax: {raw:?}");
        }
    } else if trimmed.parse::<std::net::IpAddr>().is_ok() {
        (trimmed, None)
    } else if let Some((h, p_str)) = trimmed.rsplit_once(':') {
        let p: u16 = p_str
            .parse()
            .ok()
            .filter(|&v| v > 0)
            .with_context(|| format!("Invalid TV target port: {raw:?}"))?;
        (h, Some(p))
    } else {
        bail!("Invalid TV IP address: {raw:?}");
    };

    let parsed: std::net::IpAddr = host
        .parse()
        .with_context(|| format!("Invalid TV IP address: {raw:?}"))?;
    let effective_port = port.unwrap_or(5555);
    let adb_target = match parsed {
        std::net::IpAddr::V6(v6) => format!("[{v6}]:{effective_port}"),
        std::net::IpAddr::V4(v4) => format!("{v4}:{effective_port}"),
    };
    let mut safe_ip = parsed.to_string().replace(['.', ':'], "_");
    if effective_port != 5555 {
        safe_ip = format!("{safe_ip}_{effective_port}");
    }
    Ok((parsed.to_string(), adb_target, safe_ip))
}

fn validate_pkg_name(pkg: &str) -> Result<&str> {
    let mut segs = pkg.split('.');
    let Some(first) = segs.next() else {
        bail!("Invalid Android package name: {pkg:?}");
    };
    let valid_first = !first.is_empty()
        && first.as_bytes()[0].is_ascii_alphabetic()
        && first.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    let valid_rest =
        segs.all(|s| !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'));
    if !valid_first || !valid_rest {
        bail!("Invalid Android package name: {pkg:?}");
    }
    Ok(pkg)
}

fn shell_quote_posix(arg: &str) -> String {
    if !arg.is_empty()
        && arg
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '/' | ':' | '-'))
    {
        arg.to_string()
    } else {
        format!("'{}'", arg.replace('\'', "'\\''"))
    }
}

fn is_adb_action_success(code: i32, out: &str, expected_phrase: &str) -> bool {
    if out.contains(expected_phrase) {
        return true;
    }
    let lower = out.to_ascii_lowercase();
    code == 0 && !lower.contains("error") && !lower.contains("exception")
}

/// Built-in OEM telemetry packages across phones, tablets, set-top boxes, and IoT Android builds.
/// Merged via Composite Pattern with CleanYourTV's upstream `facts.tsv`.
const BUILTIN_DEVICE_TELEMETRY_FACTS: &[(&str, &str, &str, &str)] = &[
    (
        "com.miui.analytics",
        "MIUI Analytics",
        "Xiaomi background usage & ad telemetry service",
        "tracking",
    ),
    (
        "com.miui.msa.global",
        "MIUI System Ads",
        "Xiaomi system-wide ad serving daemon (MSA)",
        "ads",
    ),
    (
        "com.xiaomi.joyose",
        "Xiaomi Joyose",
        "Xiaomi cloud gaming/device telemetry & ad service",
        "tracking",
    ),
    (
        "com.samsung.android.da.daagent",
        "Samsung Diagnostic Agent",
        "Samsung device analytics & diagnostic uploader",
        "tracking",
    ),
    (
        "com.samsung.android.rubin.app",
        "Samsung Customization Service",
        "Samsung cross-app behavioral profiling service",
        "tracking",
    ),
    (
        "com.huawei.bd",
        "Huawei BigData",
        "Huawei/Honor HiAnalytics background telemetry reporter",
        "tracking",
    ),
    (
        "com.facebook.system",
        "Meta App Installer",
        "Preloaded Meta system telemetry & silent installer",
        "preloads",
    ),
    (
        "com.facebook.appmanager",
        "Meta App Manager",
        "Preloaded Meta background update & telemetry agent",
        "preloads",
    ),
    (
        "com.facebook.services",
        "Meta Services",
        "Preloaded Meta background analytics helper",
        "preloads",
    ),
];

const SAFE_DISABLE_CATEGORIES: &[&str] = &["ads", "tracking", "preloads", "brand", "demo"];

/// Device keyword taxonomy covering all Android ADB-capable IoT devices.
///
/// # Design Pattern: Strategy Pattern
/// Each keyword slice is a separate detection "strategy".  The combined list is applied via a
/// single `.any()` scan over hostname / model strings, keeping O(k) match cost with zero
/// additional trait objects or dynamic dispatch overhead.
///
/// Covers:
/// - Smart TVs & streaming sticks (all major brands)
/// - Android smartphones / tablets (OEM telemetry: Xiaomi, Huawei, OPPO, Vivo, Realme, Samsung)
/// - Android set-top boxes (MiBox, Mecool, NVidia Shield, Fire TV)
/// - IP cameras with Android OS (Reolink, Dahua, Hikvision)
/// - Smart speakers and home automation hubs (Echo, Google Home, Nest)
/// - Gaming consoles with Android bridge (Android TV Stick + console keyword)
const DEVICE_KEYWORDS: &[&str] = &[
    // ── Smart TVs & Streaming Sticks ─────────────────────────────────
    "tv",
    "box",
    "stick",
    "mibox",
    "playbox",
    "trueid",
    "bravia",
    "sony",
    "tcl",
    "hisense",
    "shield",
    "firetv",
    "firestick",
    "roku",
    "chromecast",
    "google-tv",
    "androidtv",
    "smarttv",
    "vestel",
    "haier",
    "skyworth",
    "changhong",
    "panasonic",
    "philips",
    "sharp",
    "toshiba",
    "formuler",
    "mecool",
    // ── Smartphones / Tablets (OEM telemetry-heavy) ──────────────────
    "xiaomi",
    "mitv",
    "redmi",
    "mi-",
    "poco",
    "huawei",
    "honor",
    "oppo",
    "vivo",
    "realme",
    "oneplus",
    "samsung",
    "galaxy",
    "lg",
    // ── Android Boxes / Streaming Hubs ───────────────────────────────
    "nvidia",
    "amlogic",
    "rockchip",
    // ── IP Cameras (Android-based) ───────────────────────────────────
    "reolink",
    "dahua",
    "hikvision",
    "arlo",
    "ezviz",
    // ── Smart Speakers / Home Automation ─────────────────────────────
    "echo",
    "alexa",
    "googlenest",
    "nest",
    "homehub",
    "homemini",
    "tuya",
    "smartlife",
];

/// Legacy alias kept for backward compatibility with existing tests and callers.
#[allow(dead_code)]
const TV_KEYWORDS: &[&str] = DEVICE_KEYWORDS;

#[derive(Debug, Clone)]
pub struct PackageFact {
    pub name: String,
    pub description: String,
    pub category: String,
}

#[derive(Debug, Clone)]
pub struct DisableCandidate {
    pub package: String,
    pub name: String,
    pub category: String,
    pub description: String,
    pub already_disabled: bool,
}

#[derive(Debug, Clone)]
pub struct AnalysisReport {
    pub total_packages: usize,
    pub currently_disabled: usize,
    pub protected_count: usize,
    pub to_disable: Vec<DisableCandidate>,
    pub summary_by_category: BTreeMap<String, usize>,
}

#[derive(Debug, Serialize, Deserialize)]
struct TvSnapshot {
    tv_ip: String,
    timestamp: String,
    all_packages: Vec<String>,
    originally_disabled: Vec<String>,
    newly_disabled: Vec<String>,
}

pub fn parse_facts_tsv(raw: &str) -> HashMap<String, PackageFact> {
    let mut facts = HashMap::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = trimmed.split('\t').collect();
        if parts.len() >= 4 {
            let pkg = parts[0].trim().to_string();
            facts.insert(
                pkg,
                PackageFact {
                    name: parts[1].trim().to_string(),
                    description: parts[2].trim().to_string(),
                    category: parts[3].trim().to_string(),
                },
            );
        }
    }
    facts
}

const MAX_FACTS_BYTES: usize = 4 * 1024 * 1024;

fn is_private_or_link_local(ip_str: &str) -> bool {
    match ip_str.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => v4.is_private() || v4.is_link_local(),
        Ok(std::net::IpAddr::V6(v6)) => v6.is_unique_local() || v6.is_unicast_link_local(),
        Err(_) => false,
    }
}

fn sanitize_terminal_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    for nc in chars.by_ref() {
                        if ('@'..='~').contains(&nc) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    chars.next();
                    while let Some(nc) = chars.next() {
                        if nc == '\x07' {
                            break;
                        }
                        if nc == '\x1b' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                Some(_) => {
                    chars.next();
                }
                None => {}
            }
            continue;
        }
        if !c.is_control() {
            out.push(c);
        }
    }
    out
}

async fn atomic_write_with_mode(path: &Path, content: &[u8], unix_mode: Option<u32>) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            tokio::fs::create_dir_all(parent).await?;
        }
    }
    let suffix: u64 = rand::random();
    let tmp_name = format!(
        "{}.tmp.{}.{}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("homeshield"),
        std::process::id(),
        suffix
    );
    let tmp_path = path.with_file_name(tmp_name);

    let write_res: std::io::Result<()> = (|| {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        if let Some(mode) = unix_mode {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(mode);
        }
        let mut file = opts.open(&tmp_path)?;
        file.write_all(content)?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = tokio::fs::remove_file(&tmp_path).await;
        return Err(err.into());
    }
    if let Err(err) = tokio::fs::rename(&tmp_path, path).await {
        let _ = tokio::fs::remove_file(&tmp_path).await;
        return Err(err.into());
    }
    Ok(())
}

async fn fetch_facts_body(url: &str) -> Result<String> {
    if !url.starts_with("https://") && !url.starts_with("http://") {
        bail!("Unsupported CleanYourTV facts URL scheme: {url}");
    }
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(8))
        .user_agent("HomeShield-TVManager/1.0")
        .build()?;

    let mut resp = client.get(url).send().await?.error_for_status()?;
    if !matches!(resp.url().scheme(), "http" | "https") {
        bail!(
            "Unsupported redirected facts URL scheme: {}",
            resp.url().scheme()
        );
    }
    if let Some(len) = resp.content_length() {
        if len > MAX_FACTS_BYTES as u64 {
            bail!("Facts payload exceeds {MAX_FACTS_BYTES} byte limit ({len} bytes)");
        }
    }

    let mut buf = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        if buf.len().saturating_add(chunk.len()) > MAX_FACTS_BYTES {
            bail!("Facts payload exceeded {MAX_FACTS_BYTES} byte limit");
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

async fn fetch_facts(
    cache_file: &Path,
    force_refresh: bool,
) -> Result<HashMap<String, PackageFact>> {
    if force_refresh || !cache_file.exists() {
        match fetch_facts_body(CLEANYOURTV_FACTS_URL).await {
            Ok(text) => {
                let parsed = parse_facts_tsv(&text);
                if parsed.len() >= 10 {
                    if let Err(err) =
                        atomic_write_with_mode(cache_file, text.as_bytes(), None).await
                    {
                        eprintln!(
                            "[warn] Failed to write facts cache {}: {err}",
                            cache_file.display()
                        );
                    }
                    return Ok(parsed);
                }
                eprintln!(
                    "[warn] Upstream CleanYourTV facts validation failed (only {} valid rows)",
                    parsed.len()
                );
            }
            Err(err) => {
                eprintln!("[warn] Failed to fetch upstream CleanYourTV facts: {err}");
            }
        }
        if cache_file.exists() {
            let cached = tokio::fs::read_to_string(cache_file).await?;
            return Ok(parse_facts_tsv(&cached));
        }
        return Ok(HashMap::new());
    }

    let cached = tokio::fs::read_to_string(cache_file).await?;
    Ok(parse_facts_tsv(&cached))
}

fn is_ipv4(token: &str) -> bool {
    let mut count = 0;
    for part in token.split('.') {
        if part.parse::<u8>().is_err() {
            return false;
        }
        count += 1;
    }
    count == 4
}

fn is_mac(token: &str) -> bool {
    let sep = if token.contains(':') {
        ':'
    } else if token.contains('-') {
        '-'
    } else {
        return false;
    };
    let parts: Vec<&str> = token.split(sep).collect();
    parts.len() == 6
        && parts
            .iter()
            .all(|p| p.len() == 2 && p.chars().all(|c| c.is_ascii_hexdigit()))
}

pub fn parse_router_leases(leases_output: &str) -> Vec<(String, String, String, bool)> {
    let mut candidates = Vec::new();
    let mut seen_ips = HashSet::new();

    for line in leases_output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("IP address") {
            continue;
        }

        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        let mut ip_match: Option<String> = None;
        let mut mac_match: Option<String> = None;
        let mut hostname = String::new();

        for token in &parts {
            if is_ipv4(token) {
                ip_match = Some((*token).to_string());
            } else if is_mac(token) {
                mac_match = Some(token.to_ascii_lowercase());
            }
        }

        if parts.len() >= 4 && parts[3] != "*" && !is_mac(parts[3]) {
            hostname = sanitize_terminal_text(parts[3]);
        }

        let Some(ip) = ip_match else { continue };
        if !is_private_or_link_local(&ip)
            || mac_match.as_deref() == Some("00:00:00:00:00:00")
            || !seen_ips.insert(ip.clone())
        {
            continue;
        }

        let lower_host = hostname.to_ascii_lowercase();
        let is_tv_candidate = TV_KEYWORDS.iter().any(|kw| lower_host.contains(kw));
        candidates.push((
            ip,
            mac_match.unwrap_or_else(|| "unknown".to_string()),
            if hostname.is_empty() {
                "(unnamed)".to_string()
            } else {
                hostname
            },
            is_tv_candidate,
        ));
    }

    candidates
}

async fn is_port_open(ip: &str, port: u16, timeout_ms: u64) -> bool {
    let addr = format!("{ip}:{port}");
    matches!(
        timeout(Duration::from_millis(timeout_ms), TcpStream::connect(&addr)).await,
        Ok(Ok(_))
    )
}

async fn run_adb(args: &[&str], timeout_secs: u64) -> Result<(i32, String)> {
    let fut = Command::new("adb").args(args).output();
    match timeout(Duration::from_secs(timeout_secs), fut).await {
        Ok(Ok(out)) => {
            let code = out.status.code().unwrap_or(-1);
            let mut combined = String::from_utf8_lossy(&out.stdout).into_owned();
            combined.push_str(&String::from_utf8_lossy(&out.stderr));
            Ok((code, combined))
        }
        Ok(Err(e)) if e.kind() == std::io::ErrorKind::NotFound => {
            bail!("`adb` executable not found on host system")
        }
        Ok(Err(e)) => Err(e.into()),
        Err(_) => bail!("ADB command timed out"),
    }
}

/// Device classification taxonomy (Strategy Pattern).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceCategory {
    SmartTv,
    SmartphoneTablet,
    IpCamera,
    SmartSpeaker,
    GamingConsole,
    GenericAndroid,
}

impl std::fmt::Display for DeviceCategory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DeviceCategory::SmartTv => write!(f, "Smart TV / Streaming"),
            DeviceCategory::SmartphoneTablet => write!(f, "Smartphone / Tablet"),
            DeviceCategory::IpCamera => write!(f, "IP Camera / NVR"),
            DeviceCategory::SmartSpeaker => write!(f, "Smart Speaker / Hub"),
            DeviceCategory::GamingConsole => write!(f, "Gaming Console"),
            DeviceCategory::GenericAndroid => write!(f, "Android / IoT Device"),
        }
    }
}

/// Classify any LAN/ADB device by hostname, product model, and `ro.build.characteristics`.
pub fn classify_device(
    hostname: &str,
    model: Option<&str>,
    characteristics: Option<&str>,
) -> DeviceCategory {
    let chars = characteristics.unwrap_or("").to_ascii_lowercase();
    if chars.contains("tv") || chars.contains("leanback") {
        return DeviceCategory::SmartTv;
    }

    let combined = format!(
        "{} {}",
        hostname.to_ascii_lowercase(),
        model.unwrap_or("").to_ascii_lowercase()
    );

    if [
        "reolink",
        "dahua",
        "hikvision",
        "arlo",
        "ezviz",
        "ipcam",
        "camera",
    ]
    .iter()
    .any(|k| combined.contains(k))
    {
        return DeviceCategory::IpCamera;
    }
    if [
        "echo",
        "alexa",
        "googlenest",
        "nest",
        "homehub",
        "homemini",
        "tuya",
        "smartlife",
    ]
    .iter()
    .any(|k| combined.contains(k))
    {
        return DeviceCategory::SmartSpeaker;
    }
    if ["playstation", "ps4", "ps5", "xbox", "nintendo", "switch"]
        .iter()
        .any(|k| combined.contains(k))
    {
        return DeviceCategory::GamingConsole;
    }
    if [
        "redmi", "mi-", "poco", "xiaomi", "galaxy", "samsung", "oppo", "vivo", "realme", "oneplus",
        "huawei", "honor", "pixel", "ipad", "iphone",
    ]
    .iter()
    .any(|k| combined.contains(k))
    {
        return DeviceCategory::SmartphoneTablet;
    }
    if [
        "tv",
        "box",
        "stick",
        "mibox",
        "playbox",
        "trueid",
        "bravia",
        "sony",
        "tcl",
        "hisense",
        "shield",
        "firetv",
        "firestick",
        "roku",
        "chromecast",
        "google-tv",
        "androidtv",
        "smarttv",
        "vestel",
        "haier",
        "skyworth",
        "changhong",
        "panasonic",
        "philips",
        "sharp",
        "toshiba",
        "lg",
        "formuler",
        "mecool",
        "mitv",
    ]
    .iter()
    .any(|k| combined.contains(k))
    {
        return DeviceCategory::SmartTv;
    }

    DeviceCategory::GenericAndroid
}

fn builtin_device_fact(pkg: &str) -> Option<PackageFact> {
    BUILTIN_DEVICE_TELEMETRY_FACTS
        .iter()
        .find(|(p, _, _, _)| *p == pkg)
        .map(|(_, name, desc, cat)| PackageFact {
            name: (*name).to_string(),
            description: (*desc).to_string(),
            category: (*cat).to_string(),
        })
}

fn verify_adb_devices_output(target: &str, dcode: i32, dev_out: &str) -> Result<()> {
    if dcode != 0 {
        bail!("`adb devices` failed (exit {dcode}): {}", dev_out.trim());
    }
    let mut target_ready = false;
    for line in dev_out.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("List of devices") || trimmed.starts_with('*')
        {
            continue;
        }
        let mut cols = trimmed.split_whitespace();
        if let (Some(serial), Some(state)) = (cols.next(), cols.next()) {
            if serial == target {
                match state {
                    "device" => target_ready = true,
                    "unauthorized" => {
                        bail!("Device is unauthorized. Please check the device screen and select 'Always allow from this computer'.");
                    }
                    "offline" => {
                        bail!("Device {target} is offline. Verify network connectivity and USB/Network debugging on the device.");
                    }
                    other => {
                        bail!("Device {target} is not ready (ADB state: {other}).");
                    }
                }
            }
        }
    }
    if !target_ready {
        bail!("Device {target} did not appear in 'device' state in `adb devices`.");
    }
    Ok(())
}

async fn connect_and_verify_device(target_ip: &str) -> Result<DeviceCategory> {
    let (_host, target, _) = validate_tv_target(target_ip)?;
    println!("[*] Connecting to Android/IoT device at {target}...");
    let (_code, out) = run_adb(&["connect", &target], 8).await?;
    if !out.contains("connected to") && !out.contains("already connected") {
        let msg = out.trim();
        bail!(
            "Connection failed: {}",
            if msg.is_empty() {
                "Connection timed out"
            } else {
                msg
            }
        );
    }

    let (dcode, dev_out) = run_adb(&["devices"], 5).await?;
    verify_adb_devices_output(&target, dcode, &dev_out)?;

    let (_, chars_raw) = run_adb(
        &[
            "-s",
            &target,
            "shell",
            "getprop",
            "ro.build.characteristics",
        ],
        5,
    )
    .await?;
    let (_, model_raw) =
        run_adb(&["-s", &target, "shell", "getprop", "ro.product.model"], 5).await?;
    let chars = sanitize_terminal_text(chars_raw.trim()).to_ascii_lowercase();
    let model = sanitize_terminal_text(model_raw.trim());
    let category = classify_device("", Some(&model), Some(&chars));

    println!(
        "[*] Device Verified: Model: {}, Profile: {}, Characteristics: {}",
        if model.is_empty() { "Unknown" } else { &model },
        category,
        if chars.is_empty() { "standard" } else { &chars }
    );
    Ok(category)
}

async fn get_installed_packages(tv_ip: &str) -> Result<(Vec<String>, Vec<String>)> {
    let (_host, target, _) = validate_tv_target(tv_ip)?;
    let (all_code, all_out) =
        run_adb(&["-s", &target, "shell", "pm", "list", "packages"], 15).await?;
    if all_code != 0 || all_out.trim_start().starts_with("error:") {
        bail!("Failed to list packages on {target}: {}", all_out.trim());
    }
    let (dis_code, dis_out) = run_adb(
        &["-s", &target, "shell", "pm", "list", "packages", "-d"],
        15,
    )
    .await?;
    if dis_code != 0 || dis_out.trim_start().starts_with("error:") {
        bail!(
            "Failed to list disabled packages on {target}: {}",
            dis_out.trim()
        );
    }

    let parse_pkgs = |raw: &str| -> Vec<String> {
        let mut pkgs: Vec<String> = raw
            .lines()
            .filter_map(|l| {
                l.trim()
                    .strip_prefix("package:")
                    .map(|s| s.trim().to_string())
            })
            .collect();
        pkgs.sort();
        pkgs
    };

    Ok((parse_pkgs(&all_out), parse_pkgs(&dis_out)))
}

pub fn analyze_packages_from_lists(
    all_pkgs: &[String],
    disabled_pkgs: &[String],
    facts: &HashMap<String, PackageFact>,
) -> AnalysisReport {
    let disabled_set: HashSet<&str> = disabled_pkgs.iter().map(String::as_str).collect();
    let protected_set: HashSet<&str> = PROTECTED_PACKAGES.iter().copied().collect();
    let disable_cats: HashSet<&str> = SAFE_DISABLE_CATEGORIES.iter().copied().collect();

    let mut protected_count = 0usize;
    let mut to_disable = Vec::new();
    let mut summary_by_category: BTreeMap<String, usize> = BTreeMap::new();

    for pkg in all_pkgs {
        if protected_set.contains(pkg.as_str()) {
            protected_count += 1;
            continue;
        }
        let fact_opt = facts.get(pkg).cloned().or_else(|| builtin_device_fact(pkg));
        if let Some(fact) = fact_opt {
            *summary_by_category
                .entry(fact.category.clone())
                .or_insert(0) += 1;
            if disable_cats.contains(fact.category.as_str()) {
                to_disable.push(DisableCandidate {
                    package: pkg.clone(),
                    name: fact.name,
                    category: fact.category,
                    description: fact.description,
                    already_disabled: disabled_set.contains(pkg.as_str()),
                });
            }
        }
    }

    AnalysisReport {
        total_packages: all_pkgs.len(),
        currently_disabled: disabled_pkgs.len(),
        protected_count,
        to_disable,
        summary_by_category,
    }
}

async fn write_snapshot_atomic(
    snapshot_file: &Path,
    host_ip: &str,
    timestamp: &str,
    all_pkgs: &[String],
    disabled_pkgs: &[String],
    newly_disabled: &[String],
) -> Result<()> {
    let snapshot = TvSnapshot {
        tv_ip: host_ip.to_string(),
        timestamp: timestamp.to_string(),
        all_packages: all_pkgs.to_vec(),
        originally_disabled: disabled_pkgs.to_vec(),
        newly_disabled: newly_disabled.to_vec(),
    };
    let json = serde_json::to_string_pretty(&snapshot)?;
    atomic_write_with_mode(snapshot_file, json.as_bytes(), Some(0o600)).await
}

async fn write_rollback_script_atomic(
    restore_sh_file: &Path,
    host_ip: &str,
    adb_target: &str,
    timestamp: &str,
    target_disable: &[String],
) -> Result<()> {
    for pkg in target_disable {
        validate_pkg_name(pkg)?;
    }

    let mut lines = vec![
        "#!/bin/sh".to_string(),
        format!("# Standalone Rollback Script for Smart TV at {host_ip}"),
        format!("# Generated by HomeShield on {timestamp}"),
        "# Usage: sh restore.sh [TV_IP[:PORT]]".to_string(),
        String::new(),
        format!("RAW_TARGET=\"${{1:-{adb_target}}}\""),
        "case \"$RAW_TARGET\" in".to_string(),
        "    \\[*\\]:*) TV_TARGET=\"$RAW_TARGET\" ;;".to_string(),
        "    \\[*\\]) TV_TARGET=\"${RAW_TARGET}:5555\" ;;".to_string(),
        "    *:*:*) TV_TARGET=\"[${RAW_TARGET}]:5555\" ;;".to_string(),
        "    *:*) TV_TARGET=\"$RAW_TARGET\" ;;".to_string(),
        "    *) TV_TARGET=\"${RAW_TARGET}:5555\" ;;".to_string(),
        "esac".to_string(),
        "echo \"Connecting to ${TV_TARGET}...\"".to_string(),
        "adb connect \"${TV_TARGET}\"".to_string(),
        "echo \"Re-enabling packages...\"".to_string(),
    ];
    for pkg in target_disable {
        let quoted_pkg = shell_quote_posix(pkg);
        lines.push(format!(
            "adb -s \"${{TV_TARGET}}\" shell pm enable {quoted_pkg}"
        ));
    }
    lines.push(String::new());
    lines.push("echo \"Rollback complete! All packages restored.\"".to_string());
    lines.push(String::new());

    atomic_write_with_mode(restore_sh_file, lines.join("\n").as_bytes(), Some(0o700)).await
}

async fn cmd_discover(router_ip: &str) -> Result<()> {
    println!("[*] Discovering Smart TVs, Smartphones, Cameras & IoT devices on LAN via Router ({router_ip})...");
    let leases_output = match connect_router(router_ip).await {
        Ok(mut session) => session
            .run_cmd(
                "cat /tmp/dhcp.leases 2>/dev/null || \
                     cat /var/lib/misc/dnsmasq.leases 2>/dev/null || \
                     cat /var/tmp/dnsmasq.leases 2>/dev/null || \
                     cat /proc/net/arp 2>/dev/null",
                Duration::from_secs(10),
            )
            .await
            .unwrap_or_else(|err| {
                eprintln!("[!] Failed to read DHCP/ARP leases from router {router_ip}: {err}");
                String::new()
            }),
        Err(err) => {
            eprintln!("[!] Failed to connect to router {router_ip}: {err}");
            String::new()
        }
    };

    let candidates = parse_router_leases(&leases_output);

    // Scatter-Gather Pattern: bounded concurrency (max 32 simultaneous probes) over private/link-local LAN hosts.
    let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(32));
    let mut probe_set = JoinSet::new();
    for (idx, (ip, mac, hostname, is_device)) in candidates.into_iter().enumerate() {
        let sem = std::sync::Arc::clone(&sem);
        probe_set.spawn(async move {
            let adb_ready = if is_private_or_link_local(&ip) {
                let _permit = sem.acquire_owned().await.ok();
                is_port_open(&ip, 5555, 800).await
            } else {
                false
            };
            (idx, ip, mac, hostname, is_device, adb_ready)
        });
    }

    let mut probed = Vec::new();
    while let Some(Ok(item)) = probe_set.join_next().await {
        probed.push(item);
    }
    probed.sort_by_key(|item| item.0);

    let mut found = Vec::new();
    for (_idx, ip, mac, hostname, is_device, adb_ready) in probed {
        if adb_ready || is_device {
            let safe_hostname = sanitize_terminal_text(&hostname);
            let category = classify_device(&safe_hostname, None, None);
            found.push((ip, mac, safe_hostname, category, adb_ready));
        }
    }

    if found.is_empty() {
        println!("[-] No candidate IoT/Android devices found in router DHCP/ARP table.");
        println!(
            "    Note: Network-wide DNS telemetry shielding is already active on all LAN devices."
        );
        println!("    For deep package debloating, enable 'Network Debugging' (ADB) on Android TVs/devices.");
        return Ok(());
    }

    println!("\nFound {} device(s):", found.len());
    println!(
        "{:<16} {:<18} {:<22} {:<22} {:<12}",
        "IP Address", "MAC Address", "Hostname", "Device Type", "ADB (5555)"
    );
    println!("{}", "-".repeat(94));
    for (ip, mac, hostname, category, adb_ready) in found {
        let adb_str = if adb_ready {
            "READY (OPEN)"
        } else {
            "DNS SHIELDED"
        };
        println!(
            "{ip:<16} {mac:<18} {hostname:<22} {:<22} {adb_str:<12}",
            category.to_string()
        );
    }
    Ok(())
}

async fn cmd_analyze(tv_ip: &str) -> Result<()> {
    let category = connect_and_verify_device(tv_ip).await?;
    println!("[*] Fetching package facts (CleanYourTV + built-in OEM telemetry rules)...");
    let facts = fetch_facts(Path::new(CACHE_FILE), false).await?;
    println!("[*] Analyzing installed packages on {tv_ip} ({category})...");
    let (all_pkgs, dis_pkgs) = get_installed_packages(tv_ip).await?;
    let report = analyze_packages_from_lists(&all_pkgs, &dis_pkgs, &facts);

    println!("\n=== DEVICE TELEMETRY & PACKAGE AUDIT REPORT ({category}) ===");
    println!("Total Installed Packages: {}", report.total_packages);
    println!("Currently Disabled:       {}", report.currently_disabled);
    println!("Protected System Core:    {}", report.protected_count);
    println!("Candidates to Debloat:    {}", report.to_disable.len());
    println!("\nBreakdown by Category (Candidates):");
    for (cat, cnt) in &report.summary_by_category {
        println!("  - {cat:<15}: {cnt} package(s)");
    }

    println!("\nTop Candidates to Disable:");
    for item in report.to_disable.iter().take(15) {
        let status = if item.already_disabled {
            "(already disabled)"
        } else {
            ""
        };
        println!(
            "  [{}] {} - {} {}",
            item.category.to_ascii_uppercase(),
            item.package,
            item.name,
            status
        );
        if !item.description.is_empty() {
            println!("       Info: {}", item.description);
        }
    }
    if report.to_disable.len() > 15 {
        println!("  ... and {} more packages.", report.to_disable.len() - 15);
    }
    Ok(())
}

async fn cmd_clean(tv_ip: &str, dry_run: bool) -> Result<()> {
    let (host_ip, target, safe_ip) = validate_tv_target(tv_ip)?;
    let category = connect_and_verify_device(tv_ip).await?;
    println!("[*] Running Safe Debloat on {tv_ip} ({category}, Dry Run: {dry_run})...");
    let facts = fetch_facts(Path::new(CACHE_FILE), false).await?;
    let (all_pkgs, dis_pkgs) = get_installed_packages(tv_ip).await?;
    let report = analyze_packages_from_lists(&all_pkgs, &dis_pkgs, &facts);

    let to_disable: Vec<String> = report
        .to_disable
        .into_iter()
        .filter(|c| !c.already_disabled)
        .filter(|c| validate_pkg_name(&c.package).is_ok())
        .map(|c| c.package)
        .collect();

    if dry_run {
        println!("\n=== CLEAN OPERATION SUMMARY ===");
        println!("Target Packages to Disable: {}", to_disable.len());
        println!("Successfully Disabled:      0");
        println!("Snapshot Backup Created:    (skipped in dry-run)");
        println!("Standalone Rollback Script: (skipped in dry-run)");
        return Ok(());
    }

    if to_disable.is_empty() {
        println!("\n=== CLEAN OPERATION SUMMARY ===");
        println!("Target Packages to Disable: 0");
        println!("Successfully Disabled:      0");
        println!("Snapshot Backup Created:    (skipped - nothing to disable)");
        println!("Standalone Rollback Script: (skipped - nothing to disable)");
        return Ok(());
    }

    let backup_dir = Path::new(BACKUP_DIR);
    tokio::fs::create_dir_all(backup_dir).await?;
    let timestamp = Local::now().format("%Y%m%d_%H%M%S_%3f").to_string();
    let snapshot_file = backup_dir.join(format!("tv_snapshot_{safe_ip}_{timestamp}.json"));
    let rollback_script = backup_dir.join(format!("restore_{safe_ip}_{timestamp}.sh"));

    // Write pre-execution snapshot before mutating device package state.
    write_snapshot_atomic(
        &snapshot_file,
        &host_ip,
        &timestamp,
        &all_pkgs,
        &dis_pkgs,
        &[],
    )
    .await?;

    let mut disabled_count = 0usize;
    let mut actually_disabled = Vec::new();
    let mut failed = Vec::new();

    for pkg in &to_disable {
        match run_adb(
            &[
                "-s",
                &target,
                "shell",
                "pm",
                "disable-user",
                "--user",
                "0",
                pkg,
            ],
            15,
        )
        .await
        {
            Ok((code, out)) => {
                if is_adb_action_success(code, &out, "new state: disabled") {
                    disabled_count += 1;
                    actually_disabled.push(pkg.clone());
                } else {
                    failed.push((pkg.clone(), out.trim().to_string()));
                }
            }
            Err(err) => {
                failed.push((pkg.clone(), err.to_string()));
            }
        }
    }

    if actually_disabled.is_empty() {
        let _ = tokio::fs::remove_file(&snapshot_file).await;
        println!("\n=== CLEAN OPERATION SUMMARY ===");
        println!("Target Packages to Disable: {}", to_disable.len());
        println!("Successfully Disabled:      0");
        println!("Snapshot Backup Created:    (none - no packages disabled)");
        println!("Standalone Rollback Script: (none - no packages disabled)");
    } else {
        write_snapshot_atomic(
            &snapshot_file,
            &host_ip,
            &timestamp,
            &all_pkgs,
            &dis_pkgs,
            &actually_disabled,
        )
        .await?;
        write_rollback_script_atomic(
            &rollback_script,
            &host_ip,
            &target,
            &timestamp,
            &actually_disabled,
        )
        .await?;

        println!("\n=== CLEAN OPERATION SUMMARY ===");
        println!("Target Packages to Disable: {}", to_disable.len());
        println!("Successfully Disabled:      {disabled_count}");
        println!("Snapshot Backup Created:    {}", snapshot_file.display());
        println!("Standalone Rollback Script: {}", rollback_script.display());
        println!("\nNote: You can rollback anytime with:");
        println!("  homeshield device restore --target {tv_ip}");
        println!("  OR directly on host: sh {}", rollback_script.display());
    }
    if !failed.is_empty() {
        println!("\nFailed to disable ({}):", failed.len());
        for (pkg, err) in failed {
            println!("  - {pkg}: {err}");
        }
    }
    Ok(())
}

fn is_valid_snapshot_suffix(suffix: &str) -> bool {
    let Some(stem) = suffix.strip_suffix(".json") else {
        return false;
    };
    let mut parts = stem.split('_');
    let Some(date) = parts.next() else {
        return false;
    };
    let Some(time) = parts.next() else {
        return false;
    };
    if date.len() != 8
        || !date.bytes().all(|b| b.is_ascii_digit())
        || time.len() != 6
        || !time.bytes().all(|b| b.is_ascii_digit())
    {
        return false;
    }
    match (parts.next(), parts.next()) {
        (None, None) => true,
        (Some(ms), None) => !ms.is_empty() && ms.bytes().all(|b| b.is_ascii_digit()),
        _ => false,
    }
}

fn find_latest_snapshot(backup_dir: &Path, safe_ip: &str) -> Result<PathBuf> {
    let prefix = format!("tv_snapshot_{safe_ip}_");
    let mut matches: Vec<PathBuf> = std::fs::read_dir(backup_dir)
        .with_context(|| format!("Failed to read backup dir {}", backup_dir.display()))?
        .filter_map(|e| e.ok().map(|entry| entry.path()))
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .and_then(|n| n.strip_prefix(&prefix))
                .is_some_and(is_valid_snapshot_suffix)
        })
        .collect();
    matches.sort();
    matches.pop().with_context(|| {
        format!(
            "No snapshots found for {safe_ip} in {}",
            backup_dir.display()
        )
    })
}

async fn cmd_restore(tv_ip: &str, snapshot: Option<PathBuf>) -> Result<()> {
    let (_, target, safe_ip) = validate_tv_target(tv_ip)?;
    let _category = connect_and_verify_device(tv_ip).await?;
    println!("[*] Restoring disabled packages on {tv_ip}...");
    let snap_path = match snapshot {
        Some(p) => p,
        None => find_latest_snapshot(Path::new(BACKUP_DIR), &safe_ip)?,
    };

    let raw = tokio::fs::read_to_string(&snap_path).await?;
    let snap: TvSnapshot = serde_json::from_str(&raw)?;
    let mut restored = 0usize;
    let mut failed = Vec::new();

    for pkg in &snap.newly_disabled {
        if let Err(err) = validate_pkg_name(pkg) {
            failed.push((pkg.clone(), err.to_string()));
            continue;
        }
        let (code, out) = run_adb(&["-s", &target, "shell", "pm", "enable", pkg], 15).await?;
        if is_adb_action_success(code, &out, "new state: enabled") {
            restored += 1;
        } else {
            failed.push((pkg.clone(), out.trim().to_string()));
        }
    }

    println!("[+] Successfully restored {restored} package(s)!");
    println!("    Snapshot used: {}", snap_path.display());
    if !failed.is_empty() {
        eprintln!("\n[!] Failed to restore {} package(s):", failed.len());
        for (pkg, err) in &failed {
            eprintln!("  - {pkg}: {err}");
        }
        bail!("{} package(s) failed during restore", failed.len());
    }
    Ok(())
}

/// Dispatch `homeshield tv` subcommands.
pub async fn run(action: TvCommands) -> Result<()> {
    match action {
        TvCommands::Discover { ip } => cmd_discover(ip.as_deref().unwrap_or("192.168.1.1")).await,
        TvCommands::Analyze { target } => cmd_analyze(&target).await,
        TvCommands::Clean { target, dry_run } => cmd_clean(&target, dry_run).await,
        TvCommands::Restore { target, snapshot } => cmd_restore(&target, snapshot).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_router_leases_filters_tv_candidates() {
        let leases = "\
1700000000 aa:bb:cc:dd:ee:01 192.168.1.50 MiBox4\x1b[31m!\x1b[0m *
1700000000 aa:bb:cc:dd:ee:02 192.168.1.51 MacBook-Pro *
1700000000 aa:bb:cc:dd:ee:03 8.8.8.8 PublicDns *
1700000000 00:11:22:33:44:55 127.0.0.1 localhost *
";
        let parsed = parse_router_leases(leases);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].0, "192.168.1.50");
        assert_eq!(parsed[0].2, "MiBox4!");
        assert!(parsed[0].3);
        assert_eq!(parsed[1].0, "192.168.1.51");
        assert!(!parsed[1].3);
    }

    #[test]
    fn test_analyze_protects_core_and_targets_ads() {
        let tsv = "com.android.systemui\tSystem UI\tCore UI\tads\ncom.example.adservice\tAd Service\tTracks ads\tads\ncom.example.player\tMedia Player\tVideo\tmedia\n";
        let facts = parse_facts_tsv(tsv);
        let all = vec![
            "com.android.systemui".to_string(),
            "com.example.adservice".to_string(),
            "com.example.player".to_string(),
        ];
        let disabled = vec![];
        let report = analyze_packages_from_lists(&all, &disabled, &facts);
        assert_eq!(report.protected_count, 1);
        assert_eq!(report.to_disable.len(), 1);
        assert_eq!(report.to_disable[0].package, "com.example.adservice");
    }

    #[test]
    fn test_classify_device_all_iot_types() {
        assert_eq!(
            classify_device("MiBox4", None, None),
            DeviceCategory::SmartTv
        );
        assert_eq!(
            classify_device("Redmi-Note-12", None, None),
            DeviceCategory::SmartphoneTablet
        );
        assert_eq!(
            classify_device("Reolink-Cam-01", None, None),
            DeviceCategory::IpCamera
        );
        assert_eq!(
            classify_device("Amazon-Echo-Dot", None, None),
            DeviceCategory::SmartSpeaker
        );
        assert_eq!(
            classify_device("PS5-LivingRoom", None, None),
            DeviceCategory::GamingConsole
        );
        assert_eq!(
            classify_device("unknown", Some("Pixel 8"), Some("tv,leanback")),
            DeviceCategory::SmartTv
        );
    }

    #[test]
    fn test_analyze_protects_phone_core_and_catches_builtin_oem_telemetry() {
        let facts = HashMap::new();
        let all = vec![
            "com.android.phone".to_string(),
            "com.miui.home".to_string(),
            "com.miui.analytics".to_string(),
            "com.miui.msa.global".to_string(),
            "com.samsung.android.da.daagent".to_string(),
        ];
        let report = analyze_packages_from_lists(&all, &[], &facts);
        assert_eq!(report.protected_count, 2);
        assert_eq!(report.to_disable.len(), 3);
    }

    #[test]
    fn test_validate_tv_target() {
        assert_eq!(
            validate_tv_target("192.168.1.50").unwrap(),
            (
                "192.168.1.50".to_string(),
                "192.168.1.50:5555".to_string(),
                "192_168_1_50".to_string()
            )
        );
        assert_eq!(
            validate_tv_target("[fe80::1]:5556").unwrap(),
            (
                "fe80::1".to_string(),
                "[fe80::1]:5556".to_string(),
                "fe80__1_5556".to_string()
            )
        );
        assert!(validate_tv_target("-evil").is_err());
        assert!(validate_tv_target("192.168.1.50;id").is_err());
        assert!(validate_tv_target("192.168.1.50:0").is_err());
        assert!(validate_tv_target("not-an-ip").is_err());
    }

    #[test]
    fn test_validate_pkg_name() {
        assert_eq!(
            validate_pkg_name("com.miui.analytics").unwrap(),
            "com.miui.analytics"
        );
        assert!(validate_pkg_name("com.example.app_1").is_ok());
        assert!(validate_pkg_name("").is_err());
        assert!(validate_pkg_name("com.example;rm -rf /").is_err());
        assert!(validate_pkg_name("123.bad.pkg").is_err());
        assert!(validate_pkg_name("com..bad").is_err());
    }

    #[test]
    fn test_shell_quote_posix() {
        assert_eq!(
            shell_quote_posix("com.miui.analytics"),
            "com.miui.analytics"
        );
        assert_eq!(shell_quote_posix("a b"), "'a b'");
        assert_eq!(shell_quote_posix("a'b"), "'a'\\''b'");
    }

    #[test]
    fn test_protected_packages_unique_and_sanitization() {
        let unique: HashSet<&str> = PROTECTED_PACKAGES.iter().copied().collect();
        assert_eq!(unique.len(), PROTECTED_PACKAGES.len());
        assert!(unique.contains("com.google.android.packageinstaller"));
        assert!(unique.contains("com.google.android.permissioncontroller"));

        assert_eq!(
            sanitize_terminal_text("MiBox4\x1b[31mEvil\x1b[0m\n"),
            "MiBox4Evil"
        );
        assert!(is_private_or_link_local("192.168.1.50"));
        assert!(is_private_or_link_local("169.254.1.2"));
        assert!(!is_private_or_link_local("8.8.8.8"));
    }

    #[test]
    fn test_verify_adb_devices_output_fails_closed() {
        assert!(verify_adb_devices_output(
            "192.168.1.50:5555",
            0,
            "List of devices attached\n192.168.1.50:5555\tdevice\n"
        )
        .is_ok());
        assert!(verify_adb_devices_output(
            "192.168.1.50:5555",
            1,
            "List of devices attached\n192.168.1.50:5555\tdevice\n"
        )
        .is_err());
        assert!(
            verify_adb_devices_output("192.168.1.50:5555", 0, "List of devices attached\n")
                .is_err()
        );
        assert!(verify_adb_devices_output("192.168.1.50:5555", 0, "").is_err());
        assert!(verify_adb_devices_output(
            "192.168.1.50:5555",
            0,
            "List of devices attached\n192.168.1.50:5555\tunauthorized\n"
        )
        .is_err());
        assert!(verify_adb_devices_output(
            "192.168.1.50:5555",
            0,
            "List of devices attached\n192.168.1.50:5555\toffline\n"
        )
        .is_err());
        assert!(verify_adb_devices_output(
            "192.168.1.50:5555",
            0,
            "List of devices attached\n192.168.1.50:5555\n"
        )
        .is_err());
    }

    #[tokio::test]
    async fn test_atomic_write_find_snapshot_and_ipv6_restore_script() {
        let dir = std::env::temp_dir().join(format!(
            "hs_tv_test_{}_{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let snap_5555 = dir.join("tv_snapshot_192_168_1_50_20261201_120000_123.json");
        let snap_5556 = dir.join("tv_snapshot_192_168_1_50_5556_20261201_120001_456.json");
        atomic_write_with_mode(&snap_5555, b"{}", Some(0o600))
            .await
            .unwrap();
        atomic_write_with_mode(&snap_5556, b"{}", Some(0o600))
            .await
            .unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&snap_5555).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        assert_eq!(
            find_latest_snapshot(&dir, "192_168_1_50").unwrap(),
            snap_5555
        );
        assert_eq!(
            find_latest_snapshot(&dir, "192_168_1_50_5556").unwrap(),
            snap_5556
        );

        let restore_path = dir.join("restore_fe80__1.sh");
        write_rollback_script_atomic(
            &restore_path,
            "fe80::1",
            "[fe80::1]:5555",
            "20261201_120000_123",
            &["com.miui.analytics".to_string()],
        )
        .await
        .unwrap();
        let script = std::fs::read_to_string(&restore_path).unwrap();
        assert!(script.contains("\\[*\\]:*) TV_TARGET=\"$RAW_TARGET\" ;;"));
        assert!(script.contains("\\[*\\]) TV_TARGET=\"${RAW_TARGET}:5555\" ;;"));
        assert!(script.contains("*:*:*) TV_TARGET=\"[${RAW_TARGET}]:5555\" ;;"));
        assert!(script.contains("*:*) TV_TARGET=\"$RAW_TARGET\" ;;"));
        assert!(script.contains("*) TV_TARGET=\"${RAW_TARGET}:5555\" ;;"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
