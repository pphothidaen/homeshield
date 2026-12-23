use crate::engine::{
    file_len, is_nonempty_file, min_applied_hosts_len_for, write_atomic, AdblockEngine,
    MIN_VALID_NTP_EPOCH,
};
use crate::system::SystemOps;
use homeshield_core::recorder::{
    seal_open_record_json, BlackboxLedStat, BlackboxRecord, BlackboxRecoveryMeta,
    BlackboxSnapshotState, BlackboxStore, BlackboxWifiStat, IncidentRecorder, StoreAndForwardQueue,
    TelemetrySample,
};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

pub const DEFAULT_CHECK_INTERVAL_SECS: u64 = 1800;
pub const DEFAULT_WATCHDOG_SLEEP_SECS: u64 = 5;
/// Re-verify iptables/routing every 6 ticks (6 * 5s = 30s) to slash fork/exec load by 6x
/// while keeping zero-fork RAM hosts & display checks responsive every 5s.
pub const DEFAULT_FIREWALL_TICK_STRIDE: u64 = 6;
/// Check for stuck ZTE Deceive Mode / DNS poisoning every 12 ticks (12 * 5s = 60s).
pub const DEFAULT_HEAL_TICK_STRIDE: u64 = 12;
/// Log memory telemetry & check memory guard every 60 ticks (60 * 5s = 300s).
pub const DEFAULT_MEM_TICK_STRIDE: u64 = 60;
pub const DEFAULT_MEM_LOG_PATH: &str = "/var/tmp/hs-mem.log";
pub const MAX_MEM_LOG_LINES: usize = 288;
pub const DEFAULT_DECEIVE_CONF_PATH: &str = "/var/tmp/deceive.conf";
pub const DEFAULT_HEAL_LOG_PATH: &str = "/var/tmp/homeshield-heal.log";
pub const DEFAULT_LAST_AUTOREBOOT_PATH: &str = "/userconfig/homeshield.last_autoreboot";
pub const DEFAULT_KILL_SWITCH_PATH: &str = "/userconfig/homeshield.disable";
pub const DEFAULT_FORENSICS_DIR: &str = "/var/tmp/hs-forensics";
pub const MAX_BLACKBOX_FILES: usize = 3;
pub const MAX_BLACKBOX_HISTORY: usize = 5;
pub const BLACKBOX_COOLDOWN_SECS: u64 = 600;
pub const BLACKBOX_NEW_REASON_MIN_COOLDOWN_SECS: u64 = 60;
pub const MAX_BLACKBOX_WRITES_PER_DAY: usize = 12;
pub const BLACKBOX_WIFI_ERR_ONLY_COOLDOWN_SECS: u64 = 3_600;
pub const MAX_WIFI_ERR_ONLY_BLACKBOX_PER_DAY: usize = 3;
pub const BLACKBOX_CONNTRACK_HIGH_PCT: u64 = 85;
pub const BLACKBOX_WIFI_ERR_SPIKE_DELTA: u64 = 500;
pub const BLACKBOX_WAN_BOOT_GRACE_SECS: u64 = 180;
pub const BLACKBOX_WIFI_BOOT_GRACE_SECS: u64 = 120;
pub const AUTO_REBOOT_COOLDOWN_SECS: u64 = 21_600;
pub const STALE_BLOCKLIST_AGE_SECS: u64 = 172_800;
pub const STALE_WARN_RATE_LIMIT_SECS: u64 = 3_600;
const MAX_HEAL_LOG_BYTES: usize = 32 * 1024;
const MAX_FORENSIC_COMMAND_OUTPUT_CHARS: usize = 2048;
const MAX_FORENSIC_LOG_LINES: usize = 40;
const MAX_FORENSIC_LOG_LINE_CHARS: usize = 256;

pub struct Supervisor<S: SystemOps> {
    pub engine: AdblockEngine<S>,
    pub secs_since_last_check: u64,
    pub checked_once: bool,
    pub check_interval_secs: u64,
    pub sleep_secs: u64,
    pub tick_count: u64,
    pub firewall_tick_stride: u64,
    pub heal_tick_stride: u64,
    pub mem_tick_stride: u64,
    pub mem_log_path: PathBuf,
    pub meminfo_path: PathBuf,
    pub mem_guard_active: bool,
    pub deceive_conf_path: PathBuf,
    pub ip_forward_path: PathBuf,
    pub lan_ip_forward_path: PathBuf,
    pub heal_log_path: PathBuf,
    pub last_autoreboot_path: PathBuf,
    pub kill_switch_path: PathBuf,
    pub forensics_dir: PathBuf,
    pub deceive_consecutive_hits: u8,
    pub heal_fail_count: u8,
    pub last_stale_warn_epoch: u64,
    pub last_dnsmasq_reclaim_epoch: u64,
    pub resolv_proxy_path: PathBuf,
    pub vm_min_free_kbytes_path: PathBuf,
    pub vm_vfs_cache_pressure_path: PathBuf,
    pub incident_recorder: IncidentRecorder,
    pub blackbox_dir: PathBuf,
    pub proc_stat_path: PathBuf,
    pub proc_uptime_path: PathBuf,
    pub proc_net_dev_path: PathBuf,
    pub proc_loadavg_path: PathBuf,
    pub sys_net_dir: PathBuf,
    pub sys_leds_dir: PathBuf,
    pub conntrack_count_path: PathBuf,
    pub conntrack_max_path: PathBuf,
    pub last_blackbox_epoch: u64,
    pub last_blackbox_reasons: Vec<String>,
    pub blackbox_seq: u64,
    pub blackbox_writes_24h: Vec<u64>,
    pub blackbox_wifi_err_only_writes_24h: Vec<u64>,
    pub wan_seen_up: bool,
    pub wan_fail_streak: u8,
    pub wifi_seen_up: bool,
    pub last_wifi_err_totals: Vec<(String, u64)>,
    pub last_axiom_heartbeat_epoch: u64,
}

impl<S: SystemOps> Supervisor<S> {
    pub fn new(engine: AdblockEngine<S>) -> Self {
        let blackbox_dir = engine.config.blackbox_dir.clone();
        let lan_ip_forward_path = PathBuf::from(format!(
            "/proc/sys/net/ipv4/conf/{}/forwarding",
            engine.config.lan_bridge_iface
        ));
        Self {
            engine,
            secs_since_last_check: 0,
            checked_once: false,
            check_interval_secs: DEFAULT_CHECK_INTERVAL_SECS,
            sleep_secs: DEFAULT_WATCHDOG_SLEEP_SECS,
            tick_count: 0,
            firewall_tick_stride: DEFAULT_FIREWALL_TICK_STRIDE,
            heal_tick_stride: DEFAULT_HEAL_TICK_STRIDE,
            mem_tick_stride: DEFAULT_MEM_TICK_STRIDE,
            mem_log_path: PathBuf::from(DEFAULT_MEM_LOG_PATH),
            meminfo_path: PathBuf::from("/proc/meminfo"),
            mem_guard_active: false,
            deceive_conf_path: PathBuf::from(DEFAULT_DECEIVE_CONF_PATH),
            ip_forward_path: PathBuf::from("/proc/sys/net/ipv4/ip_forward"),
            lan_ip_forward_path,
            heal_log_path: PathBuf::from(DEFAULT_HEAL_LOG_PATH),
            last_autoreboot_path: PathBuf::from(DEFAULT_LAST_AUTOREBOOT_PATH),
            kill_switch_path: PathBuf::from(DEFAULT_KILL_SWITCH_PATH),
            forensics_dir: PathBuf::from(DEFAULT_FORENSICS_DIR),
            deceive_consecutive_hits: 0,
            heal_fail_count: 0,
            last_stale_warn_epoch: 0,
            last_dnsmasq_reclaim_epoch: 0,
            resolv_proxy_path: PathBuf::from("/var/tmp/default_resolv_proxy.conf"),
            vm_min_free_kbytes_path: PathBuf::from("/proc/sys/vm/min_free_kbytes"),
            vm_vfs_cache_pressure_path: PathBuf::from("/proc/sys/vm/vfs_cache_pressure"),
            incident_recorder: IncidentRecorder::new(12, 20, 3),
            blackbox_dir,
            proc_stat_path: PathBuf::from("/proc/stat"),
            proc_uptime_path: PathBuf::from("/proc/uptime"),
            proc_net_dev_path: PathBuf::from("/proc/net/dev"),
            proc_loadavg_path: PathBuf::from("/proc/loadavg"),
            sys_net_dir: PathBuf::from("/sys/class/net"),
            sys_leds_dir: PathBuf::from("/sys/class/leds"),
            conntrack_count_path: PathBuf::from("/proc/sys/net/netfilter/nf_conntrack_count"),
            conntrack_max_path: PathBuf::from("/proc/sys/net/netfilter/nf_conntrack_max"),
            last_blackbox_epoch: 0,
            last_blackbox_reasons: Vec::new(),
            blackbox_seq: 0,
            blackbox_writes_24h: Vec::new(),
            blackbox_wifi_err_only_writes_24h: Vec::new(),
            wan_seen_up: false,
            wan_fail_streak: 0,
            wifi_seen_up: false,
            last_wifi_err_totals: Vec::new(),
            last_axiom_heartbeat_epoch: 0,
        }
    }

    /// Ensure an iptables or ip6tables rule exists in the given chain; insert at index 1 if absent.
    pub fn ensure_firewall_rule(
        &self,
        program: &str,
        table: Option<&str>,
        chain: &str,
        rule_args: &[&str],
    ) {
        let mut check_args: Vec<&str> = Vec::with_capacity(rule_args.len() + 4);
        if let Some(t) = table {
            check_args.push("-t");
            check_args.push(t);
        }
        check_args.push("-C");
        check_args.push(chain);
        check_args.extend_from_slice(rule_args);

        let exists = self
            .engine
            .sys
            .run_command(program, &check_args)
            .map(|o| o.status_code == 0)
            .unwrap_or(false);

        if !exists {
            let mut insert_args: Vec<&str> = Vec::with_capacity(rule_args.len() + 5);
            if let Some(t) = table {
                insert_args.push("-t");
                insert_args.push(t);
            }
            insert_args.push("-I");
            insert_args.push(chain);
            insert_args.push("1");
            insert_args.extend_from_slice(rule_args);

            let _ = self.engine.sys.run_command(program, &insert_args);
        }
    }

    pub fn ensure_iptables_rule(&self, table: Option<&str>, chain: &str, rule_args: &[&str]) {
        self.ensure_firewall_rule("iptables", table, chain, rule_args);
    }

    /// Remove an iptables or ip6tables rule while present (bounded against infinite loops).
    pub fn remove_firewall_rule(
        &self,
        program: &str,
        table: Option<&str>,
        chain: &str,
        rule_args: &[&str],
    ) {
        let mut del_args: Vec<&str> = Vec::with_capacity(rule_args.len() + 4);
        if let Some(t) = table {
            del_args.push("-t");
            del_args.push(t);
        }
        del_args.push("-D");
        del_args.push(chain);
        del_args.extend_from_slice(rule_args);

        for _ in 0..8 {
            let deleted = self
                .engine
                .sys
                .run_command(program, &del_args)
                .map(|o| o.status_code == 0)
                .unwrap_or(false);
            if !deleted {
                break;
            }
        }
    }

    /// Enforce Layer 4 Anti-Bypass and Layer 3/7 Transparent DNS Interception rules (IPv4 & IPv6).
    /// Fails open on port-53 interception if `dnsmasq` is not alive so LAN clients do not lose internet.
    pub fn ensure_firewall_and_routing(&self) {
        let iface = self.engine.config.lan_bridge_iface.as_str();

        // 1. Optional USB serial display hook (if enabled and attached)
        if self.engine.config.enable_tty_display_hook {
            self.handle_display_hook();
        }

        // 2. Optional legacy subnet bridge routing / hairpin hook (explicit opt-in)
        if self.engine.config.enable_legacy_subnet_bridge {
            self.ensure_bridge_routing();
        }

        let udp53_redir = [
            "-i",
            iface,
            "-p",
            "udp",
            "--dport",
            "53",
            "-j",
            "REDIRECT",
            "--to-ports",
            "53",
        ];
        let tcp53_redir = [
            "-i",
            iface,
            "-p",
            "tcp",
            "--dport",
            "53",
            "-j",
            "REDIRECT",
            "--to-ports",
            "53",
        ];
        let ipv6_udp53 = ["-i", iface, "-p", "udp", "--dport", "53", "-j", "REJECT"];
        let ipv6_tcp53 = ["-i", iface, "-p", "tcp", "--dport", "53", "-j", "REJECT"];

        if !self.engine.sys.is_dnsmasq_alive() {
            eprintln!(
                "[warn] dnsmasq process not detected; failing open by removing port-53 interception rules"
            );
            self.remove_firewall_rule("iptables", Some("nat"), "PREROUTING", &udp53_redir);
            self.remove_firewall_rule("iptables", Some("nat"), "PREROUTING", &tcp53_redir);
            self.remove_firewall_rule("ip6tables", None, "FORWARD", &ipv6_udp53);
            self.remove_firewall_rule("ip6tables", None, "FORWARD", &ipv6_tcp53);
            return;
        }

        // 3. Transparent DNS Interception (LAN IPv4 port 53 -> local dnsmasq)
        self.ensure_iptables_rule(Some("nat"), "PREROUTING", &udp53_redir);
        self.ensure_iptables_rule(Some("nat"), "PREROUTING", &tcp53_redir);

        // 4. IPv6 DNS Anti-Bypass: reject external LAN IPv6 DNS (ISP RDNSS/8.8.8.8v6) so clients
        // fall back instantaneously to local router dnsmasq (192.168.1.1 / [fe80::1]).
        self.ensure_firewall_rule("ip6tables", None, "FORWARD", &ipv6_udp53);
        self.ensure_firewall_rule("ip6tables", None, "FORWARD", &ipv6_tcp53);

        // 5. Layer 4 Anti-Bypass: Reject DNS-over-TLS (TCP 853, tcp-reset) and DNS-over-QUIC (UDP 853)
        if self.engine.config.block_dot {
            self.ensure_iptables_rule(
                None,
                "FORWARD",
                &[
                    "-p",
                    "tcp",
                    "--dport",
                    "853",
                    "-j",
                    "REJECT",
                    "--reject-with",
                    "tcp-reset",
                ],
            );
            self.ensure_firewall_rule(
                "ip6tables",
                None,
                "FORWARD",
                &[
                    "-p",
                    "tcp",
                    "--dport",
                    "853",
                    "-j",
                    "REJECT",
                    "--reject-with",
                    "tcp-reset",
                ],
            );
            self.ensure_iptables_rule(
                None,
                "FORWARD",
                &["-p", "udp", "--dport", "853", "-j", "REJECT"],
            );
            self.ensure_firewall_rule(
                "ip6tables",
                None,
                "FORWARD",
                &["-p", "udp", "--dport", "853", "-j", "REJECT"],
            );
        }
    }

    fn handle_display_hook(&self) {
        if !self.engine.config.enable_tty_display_hook {
            return;
        }
        let tty_path = Path::new("/dev/ttyACM0");
        if !tty_path.exists() {
            return;
        }
        let active_conn = fs::read_to_string("/proc/net/tcp")
            .map(|tcp| {
                tcp.lines()
                    .any(|l| l.contains(":1D97 ") && l.contains(" 01 "))
            })
            .unwrap_or(false);
        if !active_conn {
            if let Ok(mut f) = fs::OpenOptions::new().write(true).open(tty_path) {
                let _ = f.write_all(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x6c]);
            }
        }
    }

    fn ensure_bridge_routing(&self) {
        if !self.engine.config.enable_legacy_subnet_bridge {
            return;
        }
        let iface = self.engine.config.lan_bridge_iface.as_str();
        if let Ok(out) = self
            .engine
            .sys
            .run_command("ip", &["addr", "show", "dev", iface])
        {
            if out.status_code == 0 && !out.stdout.contains("192.168.168.1") {
                let _ = self
                    .engine
                    .sys
                    .run_command("ip", &["addr", "add", "192.168.168.1/24", "dev", iface]);
            }
        }
        if let Ok(out) = self
            .engine
            .sys
            .run_command("ip", &["route", "show", "table", "250"])
        {
            if out.status_code == 0 && !out.stdout.contains("192.168.168.0") {
                let _ = self.engine.sys.run_command(
                    "ip",
                    &[
                        "route",
                        "add",
                        "192.168.168.0/24",
                        "dev",
                        iface,
                        "table",
                        "250",
                    ],
                );
            }
        }

        ensure_sysfs_one(&self.ip_forward_path);
        let hairpin_path = format!("/sys/class/net/{iface}/brif/wlan0/hairpin_mode");
        ensure_sysfs_one(Path::new(&hairpin_path));

        self.ensure_iptables_rule(
            Some("nat"),
            "POSTROUTING",
            &[
                "-o",
                iface,
                "-s",
                "192.168.1.0/24",
                "-d",
                "192.168.168.0/24",
                "-j",
                "MASQUERADE",
            ],
        );
        self.ensure_iptables_rule(
            Some("nat"),
            "POSTROUTING",
            &[
                "-o",
                iface,
                "-s",
                "192.168.168.0/24",
                "-d",
                "192.168.1.0/24",
                "-j",
                "MASQUERADE",
            ],
        );
    }

    /// Detect and heal stuck ZTE Deceive Mode, captive DNAT rules, and ICMP DROP
    /// while WAN (`ppp0` + `8.8.8.8` ICMP) is confirmed up.
    ///
    /// G4 Multi-Signal Decision Rule:
    /// Requires `WAN_UP && (S1 || S2 || S3) && deceive_consecutive_hits >= 2`.
    /// `S4` (UDP DNS probe `127.0.0.1:53` returning `10.10.10.10` or error) alone
    /// without `(S1 || S2 || S3)` logs a warning only and never heals, HUPs, or reboots.
    pub fn heal_deceive_mode(&mut self) {
        if self.kill_switch_path.exists() {
            return;
        }

        if !self.is_wan_up() {
            self.deceive_consecutive_hits = 0;
            self.heal_fail_count = 0;
            return;
        }

        let conf_raw = fs::read_to_string(&self.deceive_conf_path).ok();
        let conf_enabled = conf_raw
            .as_deref()
            .map(is_deceive_conf_enabled)
            .unwrap_or(false);
        let ip_forward_disabled =
            self.is_ip_forward_disabled() || self.is_lan_ip_forward_disabled();
        let (nat_prerouting_stdout, dnat_rules) = self.read_deceive_dnat_rules();
        let (input_stdout, icmp_drop_rules) = self.read_deceive_icmp_drop_rules();
        let firmware_deceive = conf_enabled
            || !dnat_rules.is_empty()
            || !icmp_drop_rules.is_empty()
            || ip_forward_disabled;

        if firmware_deceive {
            self.deceive_consecutive_hits = self.deceive_consecutive_hits.saturating_add(1);
            if self.deceive_consecutive_hits < 2 {
                return;
            }

            self.write_forensic_snapshot(
                conf_raw.as_deref(),
                &nat_prerouting_stdout,
                &input_stdout,
            );

            if self.engine.config.dry_run {
                self.deceive_consecutive_hits = 0;
                let planned = self.describe_planned_heal(
                    conf_enabled,
                    dnat_rules.len(),
                    icmp_drop_rules.len(),
                    ip_forward_disabled,
                );
                self.append_heal_log(&format!("[DRY_RUN] would heal deceive mode: {planned}"));
                self.maybe_auto_reboot();
                return;
            }

            let primary_ok = self.run_primary_deceive_heal(
                conf_raw.as_deref(),
                conf_enabled,
                &dnat_rules,
                &icmp_drop_rules,
                ip_forward_disabled,
            );
            self.deceive_consecutive_hits = 0;

            if primary_ok {
                match self.verify_primary_deceive_state() {
                    Ok(()) => {
                        self.heal_fail_count = 0;
                        match self.engine.sys.probe_local_dns_a("google.com") {
                            Ok(Some(ip)) if ip == "10.10.10.10" => {
                                self.append_heal_log(
                                    "[warn] post-heal S4 DNS probe at 127.0.0.1:53 returned 10.10.10.10; primary repair succeeded, not counted as a heal failure",
                                );
                            }
                            Err(err) => {
                                self.append_heal_log(&format!(
                                    "[warn] post-heal S4 loopback DNS probe failed ({err}); primary repair succeeded, not counted as a heal failure"
                                ));
                            }
                            Ok(Some(_)) | Ok(None) => {}
                        }
                    }
                    Err(reason) => {
                        self.heal_fail_count = self.heal_fail_count.saturating_add(1);
                        self.append_heal_log(&format!("post-heal verification failed: {reason}"));
                    }
                }
            } else {
                self.heal_fail_count = self.heal_fail_count.saturating_add(1);
            }

            self.maybe_auto_reboot();
        } else {
            self.deceive_consecutive_hits = 0;
            self.heal_fail_count = 0;
            match self.engine.sys.probe_local_dns_a("google.com") {
                Ok(Some(ip)) if ip == "10.10.10.10" => {
                    self.append_heal_log(
                        "[warn] S4 DNS probe returned 10.10.10.10 without S1/S2/S3 firmware signals; skipping heal/HUP/reboot",
                    );
                }
                Err(err) => {
                    self.append_heal_log(&format!(
                        "[warn] S4 DNS probe failed ({err}) without S1/S2/S3 firmware signals; skipping heal/HUP/reboot"
                    ));
                }
                Ok(Some(_)) | Ok(None) => {
                    self.heal_fail_count = 0;
                }
            }
        }
    }

    fn is_wan_up(&self) -> bool {
        let Ok(route_out) = self.engine.sys.run_command("ip", &["route"]) else {
            return false;
        };
        if route_out.status_code != 0 || !has_default_ppp0_route(&route_out.stdout) {
            return false;
        }
        self.engine
            .sys
            .run_command("ping", &["-c", "1", "-T", "2", "8.8.8.8"])
            .map(|o| o.status_code == 0)
            .unwrap_or(false)
    }

    fn read_deceive_dnat_rules(&self) -> (String, Vec<Vec<String>>) {
        let Ok(out) = self
            .engine
            .sys
            .run_command("iptables", &["-t", "nat", "-S", "PREROUTING"])
        else {
            return (String::new(), Vec::new());
        };
        if out.status_code != 0 {
            return (out.stdout, Vec::new());
        }
        let rules = out
            .stdout
            .lines()
            .filter_map(parse_deceive_prerouting_rule)
            .collect();
        (out.stdout, rules)
    }

    fn read_deceive_icmp_drop_rules(&self) -> (String, Vec<Vec<String>>) {
        let iface = self.engine.config.lan_bridge_iface.as_str();
        if let Ok(out) = self.engine.sys.run_command("iptables", &["-S", "INPUT"]) {
            if out.status_code == 0 {
                let rules = out
                    .stdout
                    .lines()
                    .filter_map(|line| parse_deceive_input_icmp_drop(line, iface))
                    .collect();
                return (out.stdout, rules);
            }
        }
        let icmp_check = [
            "-C",
            "INPUT",
            "-i",
            iface,
            "-p",
            "icmp",
            "--icmp-type",
            "8",
            "-j",
            "DROP",
        ];
        let present = self
            .engine
            .sys
            .run_command("iptables", &icmp_check)
            .map(|o| o.status_code == 0)
            .unwrap_or(false);
        if present {
            (
                String::new(),
                vec![icmp_check[2..].iter().map(|s| (*s).to_string()).collect()],
            )
        } else {
            (String::new(), Vec::new())
        }
    }

    fn verify_primary_deceive_state(&self) -> Result<(), String> {
        let mut remaining = Vec::new();

        match fs::read_to_string(&self.deceive_conf_path) {
            Ok(content) if is_deceive_conf_enabled(&content) => {
                remaining.push("deceive.conf Enable=1".to_string());
            }
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => remaining.push(format!("deceive.conf read error: {err}")),
        }

        match self
            .engine
            .sys
            .run_command("iptables", &["-t", "nat", "-S", "PREROUTING"])
        {
            Ok(out) if out.status_code == 0 => {
                let dnat_count = out
                    .stdout
                    .lines()
                    .filter(|line| parse_deceive_prerouting_rule(line).is_some())
                    .count();
                if dnat_count > 0 {
                    remaining.push(format!("{dnat_count} captive DNAT rule(s) remain"));
                }
            }
            Ok(out) => remaining.push(format!(
                "unable to verify captive DNAT rules (iptables status {})",
                out.status_code
            )),
            Err(err) => remaining.push(format!("unable to verify captive DNAT rules: {err}")),
        }

        let iface = self.engine.config.lan_bridge_iface.as_str();
        match self.engine.sys.run_command("iptables", &["-S", "INPUT"]) {
            Ok(out) if out.status_code == 0 => {
                let icmp_count = out
                    .stdout
                    .lines()
                    .filter(|line| parse_deceive_input_icmp_drop(line, iface).is_some())
                    .count();
                if icmp_count > 0 {
                    remaining.push(format!("{icmp_count} LAN ICMP DROP rule(s) remain"));
                }
            }
            Ok(out) => remaining.push(format!(
                "unable to verify LAN ICMP rules (iptables status {})",
                out.status_code
            )),
            Err(err) => remaining.push(format!("unable to verify LAN ICMP rules: {err}")),
        }

        match fs::read_to_string(&self.ip_forward_path) {
            Ok(value) if value.trim() == "1" => {}
            Ok(value) => remaining.push(format!("ip_forward is not 1 ({})", value.trim())),
            Err(err) => remaining.push(format!("unable to verify ip_forward: {err}")),
        }

        match fs::read_to_string(&self.lan_ip_forward_path) {
            Ok(value) if value.trim() == "1" => {}
            Ok(value) => remaining.push(format!("lan_ip_forward is not 1 ({})", value.trim())),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => remaining.push(format!("unable to verify lan_ip_forward: {err}")),
        }

        if remaining.is_empty() {
            Ok(())
        } else {
            Err(remaining.join("; "))
        }
    }

    fn is_ip_forward_disabled(&self) -> bool {
        fs::read_to_string(&self.ip_forward_path)
            .ok()
            .map(|s| s.trim() == "0")
            .unwrap_or(false)
    }

    fn is_lan_ip_forward_disabled(&self) -> bool {
        fs::read_to_string(&self.lan_ip_forward_path)
            .ok()
            .map(|s| s.trim() == "0")
            .unwrap_or(false)
    }

    pub(crate) fn ensure_ip_forward_enabled(&mut self) {
        if self.kill_switch_path.exists() {
            return;
        }

        match fs::read_to_string(&self.ip_forward_path) {
            Ok(value) if value.trim() == "0" => {
                if self.engine.config.dry_run {
                    self.append_heal_log("[DRY_RUN] ip_forward=0; would restore ip_forward=1");
                } else if let Err(err) = fs::write(&self.ip_forward_path, b"1") {
                    self.append_heal_log(&format!("[warn] unable to restore ip_forward=1: {err}"));
                } else {
                    match fs::read_to_string(&self.ip_forward_path) {
                        Ok(v) if v.trim() == "1" => {
                            self.append_heal_log("ip_forward self-heal verified: 0 -> 1");
                        }
                        Ok(v) => self.append_heal_log(&format!(
                            "[warn] ip_forward verification failed after write (observed {})",
                            v.trim()
                        )),
                        Err(err) => self.append_heal_log(&format!(
                            "[warn] unable to verify ip_forward after write: {err}"
                        )),
                    }
                }
            }
            Ok(_) => {}
            Err(err) => {
                self.append_heal_log(&format!("[warn] unable to inspect ip_forward: {err}"));
            }
        }

        let iface = self.engine.config.lan_bridge_iface.clone();
        match fs::read_to_string(&self.lan_ip_forward_path) {
            Ok(value) if value.trim() == "0" => {
                if self.engine.config.dry_run {
                    self.append_heal_log(&format!(
                        "[DRY_RUN] lan_ip_forward ({iface})=0; would restore 1"
                    ));
                } else if let Err(err) = fs::write(&self.lan_ip_forward_path, b"1") {
                    self.append_heal_log(&format!(
                        "[warn] unable to restore lan_ip_forward ({iface})=1: {err}"
                    ));
                } else {
                    match fs::read_to_string(&self.lan_ip_forward_path) {
                        Ok(v) if v.trim() == "1" => {
                            self.append_heal_log(&format!(
                                "lan_ip_forward ({iface}) self-heal verified: 0 -> 1"
                            ));
                        }
                        Ok(v) => self.append_heal_log(&format!(
                            "[warn] lan_ip_forward ({iface}) verification failed after write (observed {})",
                            v.trim()
                        )),
                        Err(err) => self.append_heal_log(&format!(
                            "[warn] unable to verify lan_ip_forward ({iface}) after write: {err}"
                        )),
                    }
                }
            }
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                self.append_heal_log(&format!(
                    "[warn] unable to inspect lan_ip_forward ({iface}): {err}"
                ));
            }
        }
    }

    fn describe_planned_heal(
        &self,
        conf_enabled: bool,
        dnat_count: usize,
        icmp_drop_count: usize,
        ip_forward_disabled: bool,
    ) -> String {
        let mut actions: Vec<String> = Vec::new();
        if conf_enabled {
            actions.push("deceive.conf Enable=0".to_string());
        }
        if dnat_count > 0 {
            actions.push(format!("delete {dnat_count} DNAT rule(s)"));
        }
        if icmp_drop_count > 0 {
            actions.push(format!(
                "delete {icmp_drop_count} INPUT icmp DROP rule(s) on {}",
                self.engine.config.lan_bridge_iface
            ));
        }
        if ip_forward_disabled {
            actions.push("ip_forward=1".to_string());
        }
        actions.push("dnsmasq HUP".to_string());
        actions.join("; ")
    }

    fn write_forensic_snapshot(
        &self,
        conf_raw: Option<&str>,
        nat_prerouting_stdout: &str,
        input_stdout: &str,
    ) {
        if self.forensics_dir.starts_with("/userconfig") {
            return;
        }
        if fs::create_dir_all(&self.forensics_dir).is_err() {
            return;
        }
        let snap1 = self.forensics_dir.join("snap-1");
        let snap2 = self.forensics_dir.join("snap-2");
        let snap3 = self.forensics_dir.join("snap-3");
        if snap2.exists() {
            let _ = fs::rename(&snap2, &snap3);
        }
        if snap1.exists() {
            let _ = fs::rename(&snap1, &snap2);
        }

        let now = self.engine.sys.now_epoch();
        let ts = self.engine.sys.format_timestamp(now);
        let hosts_path = &self.engine.config.system_hosts_file;
        let hosts_meta = match fs::metadata(hosts_path) {
            Ok(m) => {
                let mod_epoch = m
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                format!(
                    "exists=true is_file={} len={} modified_epoch={mod_epoch}",
                    m.is_file(),
                    m.len()
                )
            }
            Err(err) => format!("exists=false err={err}"),
        };
        let conf_section = conf_raw.unwrap_or("<absent>");
        let ip_forward_section =
            fs::read_to_string(&self.ip_forward_path).unwrap_or_else(|_| "<absent>".to_string());
        let route_state = self.forensic_command_output("ip", &["route"]);
        let forward_rules =
            self.forensic_command_output("iptables", &["-L", "FORWARD", "-n", "-v"]);
        let postrouting_rules = self
            .forensic_command_output("iptables", &["-t", "nat", "-L", "POSTROUTING", "-n", "-v"]);
        let nat_for_if_rules = self
            .forensic_command_output("iptables", &["-t", "nat", "-L", "nat_for_if", "-n", "-v"]);
        let dns_udp_sockets = read_dns_udp_socket_state();
        let system_logs = self.forensic_system_logs();
        let snapshot = format!(
            "timestamp_utc={ts} UTC epoch={now}\n\
             system_hosts_path={} {hosts_meta}\n\
             dnsmasq_alive={}\n\
             === DNS UDP sockets (:53) ===\n\
             {dns_udp_sockets}\n\
             === recent system logs (filtered) ===\n\
             {system_logs}\n\
             === deceive.conf ===\n\
             {conf_section}\n\
             === iptables -t nat -S PREROUTING ===\n\
             {nat_prerouting_stdout}\n\
             === iptables -S INPUT ===\n\
             {input_stdout}\n\
             === ip route ===\n\
             {route_state}\n\
             === iptables -L FORWARD -n -v ===\n\
             {forward_rules}\n\
             === iptables -t nat -L POSTROUTING -n -v ===\n\
             {postrouting_rules}\n\
             === iptables -t nat -L nat_for_if -n -v ===\n\
             {nat_for_if_rules}\n\
             === ip_forward ===\n\
             {ip_forward_section}\n",
            hosts_path.display(),
            self.engine.sys.is_dnsmasq_alive()
        );
        let _ = write_atomic(&snap1, snapshot.as_bytes());
    }

    fn forensic_system_logs(&self) -> String {
        match self.engine.sys.run_command("logread", &["-l", "80"]) {
            Ok(output) => {
                let mut lines: Vec<String> = output
                    .stdout
                    .lines()
                    .filter(|line| {
                        let lower = line.to_ascii_lowercase();
                        [
                            "cspd",
                            "deceive",
                            "ip_forward",
                            "iptables",
                            "ppp0",
                            "wan",
                            "dnsmasq",
                            "firewall",
                        ]
                        .iter()
                        .any(|needle| lower.contains(needle))
                    })
                    .map(|line| line.chars().take(MAX_FORENSIC_LOG_LINE_CHARS).collect())
                    .collect();
                if lines.len() > MAX_FORENSIC_LOG_LINES {
                    lines.drain(..lines.len() - MAX_FORENSIC_LOG_LINES);
                }
                if lines.is_empty() {
                    if output.status_code == 0 {
                        "no matching entries in the latest 80 system log lines".to_string()
                    } else {
                        let stderr: String = output
                            .stderr
                            .chars()
                            .take(MAX_FORENSIC_COMMAND_OUTPUT_CHARS)
                            .collect();
                        format!("logread status={} stderr={stderr}", output.status_code)
                    }
                } else {
                    format!("status={}\n{}", output.status_code, lines.join("\n"))
                }
            }
            Err(err) => format!("logread unavailable: {err}"),
        }
    }

    fn forensic_command_output(&self, program: &str, args: &[&str]) -> String {
        match self.engine.sys.run_command(program, args) {
            Ok(output) => {
                let stdout: String = output
                    .stdout
                    .chars()
                    .take(MAX_FORENSIC_COMMAND_OUTPUT_CHARS)
                    .collect();
                let stderr: String = output
                    .stderr
                    .chars()
                    .take(MAX_FORENSIC_COMMAND_OUTPUT_CHARS)
                    .collect();
                format!(
                    "status={}\nstdout:\n{}\nstderr:\n{}",
                    output.status_code, stdout, stderr
                )
            }
            Err(err) => format!("command error: {err}"),
        }
    }

    fn delete_deceive_dnat_by_line_numbers(&self) -> Result<usize, ()> {
        let out = self
            .engine
            .sys
            .run_command(
                "iptables",
                &["-t", "nat", "-L", "PREROUTING", "-n", "--line-numbers"],
            )
            .map_err(|_| ())?;
        if out.status_code != 0 {
            return Err(());
        }
        let line_nums = parse_deceive_prerouting_line_numbers(&out.stdout);
        if line_nums.is_empty() {
            return Err(());
        }
        let mut deleted = 0usize;
        for num in line_nums {
            let num_str = num.to_string();
            let res = self
                .engine
                .sys
                .run_command("iptables", &["-t", "nat", "-D", "PREROUTING", &num_str]);
            match res {
                Ok(r) if r.status_code == 0 => deleted += 1,
                _ => return Err(()),
            }
        }
        Ok(deleted)
    }

    fn run_primary_deceive_heal(
        &self,
        conf_raw: Option<&str>,
        conf_enabled: bool,
        dnat_rules: &[Vec<String>],
        icmp_drop_rules: &[Vec<String>],
        ip_forward_disabled: bool,
    ) -> bool {
        let mut ok = true;
        let mut actions: Vec<String> = Vec::new();

        if conf_enabled {
            if let Some(raw) = conf_raw {
                let rewritten = disable_deceive_conf_content(raw);
                match write_atomic(&self.deceive_conf_path, rewritten.as_bytes()) {
                    Ok(()) => actions.push("deceive.conf Enable=0".to_string()),
                    Err(err) => {
                        ok = false;
                        actions.push(format!("deceive.conf write err: {err}"));
                    }
                }
            }
        }

        let mut deleted_dnat = 0usize;
        let mut dnat_spec_failed = false;
        for rule_tokens in dnat_rules {
            let mut del_args: Vec<&str> = Vec::with_capacity(rule_tokens.len() + 4);
            del_args.extend_from_slice(&["-t", "nat", "-D", "PREROUTING"]);
            del_args.extend(rule_tokens.iter().map(String::as_str));
            match self.engine.sys.run_command("iptables", &del_args) {
                Ok(out) if out.status_code == 0 => deleted_dnat += 1,
                _ => dnat_spec_failed = true,
            }
        }
        if deleted_dnat > 0 {
            actions.push(format!("deleted {deleted_dnat} DNAT rule(s)"));
        }
        if dnat_spec_failed {
            match self.delete_deceive_dnat_by_line_numbers() {
                Ok(n) if n > 0 => {
                    actions.push(format!("deleted {n} DNAT rule(s) via line-numbers"));
                }
                _ => {
                    ok = false;
                    actions.push("DNAT rule deletion failed".to_string());
                }
            }
        }

        let iface = self.engine.config.lan_bridge_iface.as_str();
        let mut deleted_icmp = 0usize;
        for rule_tokens in icmp_drop_rules {
            let mut del_args: Vec<&str> = Vec::with_capacity(rule_tokens.len() + 2);
            del_args.extend_from_slice(&["-D", "INPUT"]);
            del_args.extend(rule_tokens.iter().map(String::as_str));
            match self.engine.sys.run_command("iptables", &del_args) {
                Ok(out) if out.status_code == 0 => deleted_icmp += 1,
                _ => ok = false,
            }
        }
        if deleted_icmp > 0 {
            actions.push(format!("deleted INPUT icmp DROP on {iface}"));
        }

        if ip_forward_disabled {
            let mut restored_any = false;
            if self.is_ip_forward_disabled() {
                match fs::write(&self.ip_forward_path, b"1") {
                    Ok(()) => restored_any = true,
                    Err(err) => {
                        ok = false;
                        actions.push(format!("ip_forward write err: {err}"));
                    }
                }
            }
            if self.is_lan_ip_forward_disabled() {
                match fs::write(&self.lan_ip_forward_path, b"1") {
                    Ok(()) => restored_any = true,
                    Err(err) => {
                        ok = false;
                        actions.push(format!("lan_ip_forward write err: {err}"));
                    }
                }
            }
            if restored_any {
                actions.push("ip_forward=1".to_string());
            }
        }

        if self.engine.sys.signal_dnsmasq_hup().is_ok() {
            actions.push("dnsmasq HUP".to_string());
        } else {
            ok = false;
            actions.push("dnsmasq HUP failed".to_string());
        }

        self.append_heal_log(&format!(
            "primary deceive heal (ok={ok}): {}",
            actions.join("; ")
        ));
        ok
    }

    fn maybe_auto_reboot(&mut self) {
        if self.heal_fail_count < 3 {
            return;
        }
        if !self.engine.config.auto_reboot {
            if self.heal_fail_count == 3 {
                self.append_heal_log(
                    "recovery failed after 3 consecutive heal cycles; auto-reboot is disabled, manual approval is required",
                );
            }
            return;
        }
        let now = self.engine.sys.now_epoch();
        let last_reboot = fs::read_to_string(&self.last_autoreboot_path)
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok());
        if let Some(prev) = last_reboot {
            if now.saturating_sub(prev) < AUTO_REBOOT_COOLDOWN_SECS {
                return;
            }
        }

        if self.engine.config.dry_run {
            self.append_heal_log(&format!(
                "[DRY_RUN] would trigger auto-reboot after {} consecutive failed heal cycles",
                self.heal_fail_count
            ));
            return;
        }

        if let Err(err) = write_atomic(&self.last_autoreboot_path, format!("{now}\n").as_bytes()) {
            self.append_heal_log(&format!(
                "auto-reboot aborted: failed writing {}: {err}",
                self.last_autoreboot_path.display()
            ));
            return;
        }

        self.append_heal_log(&format!(
            "auto-reboot triggered after {} consecutive failed heal cycles",
            self.heal_fail_count
        ));
        self.heal_fail_count = 0;

        let reboot_ok = self
            .engine
            .sys
            .run_command("reboot", &[])
            .map(|o| o.status_code == 0)
            .unwrap_or(false);
        if !reboot_ok {
            let _ = self.engine.sys.run_command("/sbin/reboot", &[]);
        }
    }

    /// Warn to `heal_log_path` (rate-limited) if `last_epoch_file` is older than 48 hours.
    pub fn check_stale_blocklist(&mut self) {
        let now = self.engine.sys.now_epoch();
        if now < MIN_VALID_NTP_EPOCH {
            return;
        }
        let Some(last_epoch) = fs::read_to_string(&self.engine.config.last_epoch_file)
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
        else {
            return;
        };
        if last_epoch < MIN_VALID_NTP_EPOCH {
            return;
        }
        let age = now.saturating_sub(last_epoch);
        if age > STALE_BLOCKLIST_AGE_SECS
            && now.saturating_sub(self.last_stale_warn_epoch) >= STALE_WARN_RATE_LIMIT_SECS
        {
            self.last_stale_warn_epoch = now;
            self.append_heal_log(&format!(
                "[warn] Stale blocklist detected: last_epoch={last_epoch} age={age}s (> {STALE_BLOCKLIST_AGE_SECS}s)"
            ));
        }
    }

    /// Check `/var/tmp` tmpfs usage via `df -k /var/tmp`.
    /// If usage > 85%, prunes old `snap-*` entries in `forensics_dir` (never `/userconfig`).
    /// Returns `false` if usage > 95% so callers skip telemetry writes temporarily.
    pub fn check_tmpfs_guard(&self) -> bool {
        let Ok(out) = self.engine.sys.run_command("df", &["-k", "/var/tmp"]) else {
            return true;
        };
        if out.status_code != 0 {
            return true;
        }
        let Some(pct) = parse_df_use_pct(&out.stdout) else {
            return true;
        };
        if pct > 85 {
            if !self.forensics_dir.starts_with("/userconfig") {
                if let Ok(entries) = fs::read_dir(&self.forensics_dir) {
                    for entry in entries.flatten() {
                        if let Some(name) = entry.file_name().to_str() {
                            if name.starts_with("snap-") {
                                let p = entry.path();
                                if p.is_dir() {
                                    let _ = fs::remove_dir_all(&p);
                                } else {
                                    let _ = fs::remove_file(&p);
                                }
                            }
                        }
                    }
                }
            }
            self.append_heal_log(&format!(
                "[warn] tmpfs usage at {pct}% (>85%); pruned old forensics in {}",
                self.forensics_dir.display()
            ));
        }
        if pct > 95 {
            self.append_heal_log(&format!(
                "[warn] tmpfs usage critical ({pct}% >95%); pausing telemetry writes to preserve heal headroom"
            ));
            return false;
        }
        true
    }

    /// Read `meminfo_path` for `MemFree`/`MemAvailable` and append 1 telemetry line
    /// (`<epoch> MemFree=<kb> MemAvailable=<kb>`) to `mem_log_path`, capped at `MAX_MEM_LOG_LINES`.
    /// Never writes to `/userconfig` to avoid flash wear.
    pub fn log_mem_telemetry(&self) {
        if self.mem_log_path.starts_with("/userconfig") {
            return;
        }
        let Ok(content) = fs::read_to_string(&self.meminfo_path) else {
            return;
        };
        let (mem_free, mem_available) = parse_meminfo_kb(&content);
        if mem_free.is_none() && mem_available.is_none() {
            return;
        }

        if let Some(parent) = self.mem_log_path.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = fs::create_dir_all(parent);
            }
        }

        let now = self.engine.sys.now_epoch();
        let free_kb = mem_free.unwrap_or(0);
        let avail_kb = mem_available.unwrap_or(0);
        let entry = format!("{now} MemFree={free_kb} MemAvailable={avail_kb}");

        let mut lines: Vec<String> = fs::read_to_string(&self.mem_log_path)
            .unwrap_or_default()
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(str::to_string)
            .collect();
        lines.push(entry);
        if lines.len() > MAX_MEM_LOG_LINES {
            let drain_count = lines.len() - MAX_MEM_LOG_LINES;
            lines.drain(..drain_count);
        }
        let mut body = lines.join("\n");
        body.push('\n');
        let _ = write_atomic(&self.mem_log_path, body.as_bytes());
    }

    /// Tune Linux VM watermarks (`min_free_kbytes=4096`, `vfs_cache_pressure=150`) to prevent
    /// kernel allocation stalls during traffic bursts or `dnsmasq` reloads on 218 MB routers.
    pub fn ensure_kernel_vm_tuning(&self) {
        if !self.engine.config.tune_kernel_vm || self.kill_switch_path.exists() {
            return;
        }
        for (path, desired) in [
            (&self.vm_min_free_kbytes_path, "4096"),
            (&self.vm_vfs_cache_pressure_path, "150"),
        ] {
            let Ok(cur) = fs::read_to_string(path) else {
                continue;
            };
            if cur.trim() == desired {
                continue;
            }
            if self.engine.config.dry_run {
                self.append_heal_log(&format!(
                    "[DRY_RUN] would tune {} ({} -> {desired})",
                    path.display(),
                    cur.trim()
                ));
                continue;
            }
            if fs::write(path, desired.as_bytes()).is_ok() {
                self.append_heal_log(&format!(
                    "kernel VM tuned: {} ({} -> {desired})",
                    path.display(),
                    cur.trim()
                ));
            }
        }
    }

    /// Opt-in Layer 2 Upstream Security DNS (`UPSTREAM_SECURITY_DNS=1`):
    /// Prepends Cloudflare Malware (`1.1.1.2`) and Quad9 (`9.9.9.9`) + IPv6 equivalents into
    /// ZTE `/var/tmp/default_resolv_proxy.conf` while preserving the ZTE header (`wancid`,
    /// `IPMode`, `ifname`) and retaining ISP DNS (e.g. AIS `115.178.58.10`) as 3rd fallback.
    pub fn ensure_upstream_security_dns(&self) {
        if !self.engine.config.upstream_security_dns || self.kill_switch_path.exists() {
            return;
        }
        let Ok(current) = fs::read_to_string(&self.resolv_proxy_path) else {
            return;
        };
        if current.contains("1.1.1.2") && current.contains("9.9.9.9") {
            return;
        }
        let updated = build_security_resolv_proxy(&current);
        if updated == current {
            return;
        }
        if self.engine.config.dry_run {
            self.append_heal_log(&format!(
                "[DRY_RUN] would prepend Layer 2 security DNS (1.1.1.2, 9.9.9.9) to {}",
                self.resolv_proxy_path.display()
            ));
            return;
        }
        if write_atomic(&self.resolv_proxy_path, updated.as_bytes()).is_ok() {
            let _ = self.engine.sys.signal_dnsmasq_hup();
            self.append_heal_log(
                "upstream security DNS applied: 1.1.1.2 + 9.9.9.9 (ISP DNS preserved as fallback)",
            );
        }
    }

    /// Standalone Router -> Axiom Direct Shipper using firmware `curl` (0 KB ROM/TLS overhead).
    /// Ships queued incident JSON files from tmpfs when `AXIOM_INGEST_URL` & `AXIOM_TOKEN` are set.
    pub fn ship_pending_incidents(&self) {
        if self.kill_switch_path.exists() {
            return;
        }
        let queue = StoreAndForwardQueue::new(self.forensics_dir.join("incidents"), 5);
        let Ok(files) = queue.pending() else {
            return;
        };
        if files.is_empty() {
            return;
        }
        if self.engine.config.dry_run {
            self.append_heal_log(&format!(
                "[DRY_RUN] would ship {} queued incident(s) to Axiom",
                files.len()
            ));
            return;
        }
        for path in files {
            let Ok(raw) = fs::read_to_string(&path) else {
                continue;
            };
            let payload = format!("[{raw}]");
            if self.post_axiom_payload(&payload) {
                let _ = queue.ack(&path);
            } else {
                break;
            }
        }
    }

    fn post_axiom_payload(&self, payload: &str) -> bool {
        if self.kill_switch_path.exists() || self.engine.config.dry_run {
            return false;
        }
        let (Some(url), Some(token)) = (
            self.engine.config.axiom_ingest_url.as_deref(),
            self.engine.config.axiom_token.as_deref(),
        ) else {
            return false;
        };
        let insecure_tls = match self
            .engine
            .config
            .tls_verify
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "0" | "false" | "no" => true,
            "1" | "true" | "yes" => false,
            _ => {
                !Path::new("/etc/ssl/certs/ca-certificates.crt").exists()
                    && !Path::new("/etc/ssl/cert.pem").exists()
            }
        };
        let auth_header = format!("Authorization: Bearer {token}");
        let mut args: Vec<&str> = Vec::with_capacity(18);
        if insecure_tls {
            args.push("-k");
        }
        args.extend_from_slice(&[
            "-sS",
            "--connect-timeout",
            "5",
            "--max-time",
            "10",
            "-o",
            "/dev/null",
            "-w",
            "%{http_code}",
            "-X",
            "POST",
            "-H",
            &auth_header,
            "-H",
            "Content-Type: application/json",
            "-d",
            payload,
            url,
        ]);
        self.engine
            .sys
            .run_command("curl", &args)
            .map(|o| o.status_code == 0 && o.stdout.trim().starts_with('2'))
            .unwrap_or(false)
    }

    /// Ship any pending `open` or `complete` blackbox records in `/userconfig/hs-blackbox`
    /// to Axiom Cloud while retaining the 3-slot full files and 5-slot history on Flash.
    pub fn ship_pending_blackbox(&self) {
        if self.kill_switch_path.exists() || self.engine.config.dry_run {
            return;
        }
        if self.engine.config.axiom_ingest_url.is_none() || self.engine.config.axiom_token.is_none()
        {
            return;
        }
        let store = BlackboxStore::with_history(
            &self.blackbox_dir,
            MAX_BLACKBOX_FILES,
            MAX_BLACKBOX_HISTORY,
        );
        let Ok(records) = store.list_records() else {
            return;
        };
        for path in records {
            let Some(id) = path
                .file_stem()
                .and_then(|s| s.to_str())
                .map(str::to_string)
            else {
                continue;
            };
            let Ok(raw) = fs::read_to_string(&path) else {
                continue;
            };
            if raw.contains("\"status\":\"open\"") {
                if !store.is_stage_shipped(&id, "open") {
                    let payload = format!("[{raw}]");
                    if self.post_axiom_payload(&payload) {
                        let _ = store.mark_stage_shipped(&id, "open");
                    } else {
                        break;
                    }
                }
            } else if raw.contains("\"status\":\"complete\"")
                && !raw.contains("\"cloud_backed_up\":true")
                && !store.is_stage_shipped(&id, "complete")
            {
                let updated =
                    raw.replacen("\"cloud_backed_up\":false", "\"cloud_backed_up\":true", 1);
                let payload = format!("[{updated}]");
                if self.post_axiom_payload(&payload) {
                    let _ = store.write_raw_record(&id, &updated);
                    let _ = store.mark_stage_shipped(&id, "complete");
                } else {
                    break;
                }
            }
        }
    }

    fn seal_open_blackbox_records(
        &self,
        now: u64,
        boot_epoch: u64,
        uptime_secs: u64,
        after: &BlackboxSnapshotState,
    ) {
        let store = BlackboxStore::with_history(
            &self.blackbox_dir,
            MAX_BLACKBOX_FILES,
            MAX_BLACKBOX_HISTORY,
        );
        let Ok(open_list) = store.open_records() else {
            return;
        };
        if open_list.is_empty() {
            return;
        }
        let after_heal_tail = read_recent_heal_tail(&self.heal_log_path, 5);
        let after_dmesg_tail = self.read_filtered_dmesg_tail(6);
        let recovered_ts_utc = self.engine.sys.format_timestamp(now);

        for (id, _path, open_raw) in open_list {
            let open_epoch = extract_top_u64(&open_raw, "epoch").unwrap_or(now);
            let open_boot = extract_top_u64(&open_raw, "boot_epoch").unwrap_or(0);
            let recovery_mode = if open_boot > 0 && boot_epoch > open_boot {
                "reboot_or_manual_power_cycle"
            } else {
                "in_place_recovery"
            };
            let meta = BlackboxRecoveryMeta {
                recovery_mode: recovery_mode.to_string(),
                recovered_epoch: now,
                recovered_ts_utc: recovered_ts_utc.clone(),
                post_boot_epoch: boot_epoch,
                post_uptime_secs: uptime_secs,
                duration_secs: now.saturating_sub(open_epoch),
                after: after.clone(),
                after_heal_tail: after_heal_tail.clone(),
                after_dmesg_tail: after_dmesg_tail.clone(),
            };

            let Some((sealed_cloud, hist_cloud)) = seal_open_record_json(&open_raw, &meta, true)
            else {
                continue;
            };
            let backed_up = self.post_axiom_payload(&format!("[{sealed_cloud}]"));
            if backed_up {
                let _ = store.write_raw_record(&id, &sealed_cloud);
                let _ = store.upsert_history(&hist_cloud);
                let _ = store.mark_stage_shipped(&id, "complete");
                self.append_heal_log(&format!(
                    "blackbox sealed & backed up: {id} mode={recovery_mode}"
                ));
            } else if let Some((sealed_local, hist_local)) =
                seal_open_record_json(&open_raw, &meta, false)
            {
                let _ = store.write_raw_record(&id, &sealed_local);
                let _ = store.upsert_history(&hist_local);
                self.append_heal_log(&format!(
                    "blackbox sealed (cloud retry pending): {id} mode={recovery_mode}"
                ));
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn maybe_ship_axiom_heartbeat(
        &mut self,
        now: u64,
        boot_epoch: u64,
        uptime_secs: u64,
        ip_forward: Option<u8>,
        ppp0_route: bool,
        wan_ping_ok: bool,
        dnsmasq_alive: bool,
        dnsmasq_rss_kb: Option<u64>,
        mem_free_kb: Option<u64>,
        mem_avail_kb: Option<u64>,
        conntrack_count: Option<u64>,
        wifi_iface_count: usize,
    ) {
        let interval = self.engine.config.axiom_heartbeat_secs;
        if interval == 0 || self.kill_switch_path.exists() || self.engine.config.dry_run {
            return;
        }
        if self.engine.config.axiom_ingest_url.is_none() || self.engine.config.axiom_token.is_none()
        {
            return;
        }
        if self.last_axiom_heartbeat_epoch > 0
            && now.saturating_sub(self.last_axiom_heartbeat_epoch) < interval
        {
            return;
        }
        let opt_u64 = |v: Option<u64>| v.map_or_else(|| "null".to_string(), |x| x.to_string());
        let opt_u8 = |v: Option<u8>| v.map_or_else(|| "null".to_string(), |x| x.to_string());
        let payload = format!(
            "[{{\"event\":\"ROUTER_HEARTBEAT\",\"source\":\"homeshield-daemon\",\"epoch\":{now},\"boot_epoch\":{boot_epoch},\"uptime_secs\":{uptime_secs},\"ip_forward\":{},\"ppp0_route\":{ppp0_route},\"wan_ping_ok\":{wan_ping_ok},\"dnsmasq_alive\":{dnsmasq_alive},\"dnsmasq_rss_kb\":{},\"mem_free_kb\":{},\"mem_avail_kb\":{},\"conntrack_count\":{},\"wifi_ifaces\":{wifi_iface_count}}}]",
            opt_u8(ip_forward),
            opt_u64(dnsmasq_rss_kb),
            opt_u64(mem_free_kb),
            opt_u64(mem_avail_kb),
            opt_u64(conntrack_count),
        );
        if self.post_axiom_payload(&payload) {
            self.last_axiom_heartbeat_epoch = now;
        }
    }

    /// Collect pre-heal router telemetry, update the RAM DVR ring buffer, persist an
    /// anomaly-only power-loss-surviving blackbox record to Flash when triggered, and ship
    /// any pending blackbox records / periodic heartbeats to Axiom when WAN is up.
    pub fn probe_and_record_blackbox(&mut self) {
        if self.kill_switch_path.exists() {
            return;
        }

        let now = self.engine.sys.now_epoch();
        let uptime_secs = fs::read_to_string(&self.proc_uptime_path)
            .ok()
            .and_then(|s| parse_proc_uptime_secs(&s))
            .unwrap_or(0);
        let boot_epoch = fs::read_to_string(&self.proc_stat_path)
            .ok()
            .and_then(|s| parse_proc_btime(&s))
            .unwrap_or_else(|| now.saturating_sub(uptime_secs));

        let ip_forward = fs::read_to_string(&self.ip_forward_path)
            .ok()
            .and_then(|s| s.trim().parse::<u8>().ok());
        let lan_ip_forward = fs::read_to_string(&self.lan_ip_forward_path)
            .ok()
            .and_then(|s| s.trim().parse::<u8>().ok());
        let deceive_conf_enabled = fs::read_to_string(&self.deceive_conf_path)
            .ok()
            .map(|s| is_deceive_conf_enabled(&s))
            .unwrap_or(false);
        let (mem_free_kb, mem_avail_kb) = fs::read_to_string(&self.meminfo_path)
            .ok()
            .map(|s| parse_meminfo_kb(&s))
            .unwrap_or((None, None));
        let dnsmasq_alive = self.engine.sys.is_dnsmasq_alive();
        let dnsmasq_rss_kb = find_dnsmasq_rss_kb().map(|(_, kb)| kb);
        let conntrack_count = fs::read_to_string(&self.conntrack_count_path)
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok());
        let conntrack_max = fs::read_to_string(&self.conntrack_max_path)
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok());
        let loadavg = read_loadavg(&self.proc_loadavg_path);
        let tmpfs_use_pct = self
            .engine
            .sys
            .run_command("df", &["-k", "/var/tmp"])
            .ok()
            .filter(|o| o.status_code == 0)
            .and_then(|o| parse_df_use_pct(&o.stdout));
        let hosts_file_bytes = fs::metadata(&self.engine.config.system_hosts_file)
            .ok()
            .map(|m| m.len());
        let resolv_nameservers = read_resolv_nameservers(&self.resolv_proxy_path);
        let wifi = fs::read_to_string(&self.proc_net_dev_path)
            .ok()
            .map(|s| parse_proc_net_dev_tracked(&s, &self.sys_net_dir))
            .unwrap_or_default();
        let leds = read_router_leds(&self.sys_leds_dir);

        let route_stdout = self
            .engine
            .sys
            .run_command("ip", &["route"])
            .ok()
            .filter(|o| o.status_code == 0)
            .map(|o| o.stdout)
            .unwrap_or_default();
        let ppp0_route = has_default_ppp0_route(&route_stdout);
        let default_route = sanitize_default_route(&route_stdout);
        let wan_ping_ok = if ppp0_route {
            self.engine
                .sys
                .run_command("ping", &["-c", "1", "-T", "2", "8.8.8.8"])
                .map(|o| o.status_code == 0)
                .unwrap_or(false)
        } else {
            false
        };

        let (captive_dnat_count, icmp_drop_count) =
            if ppp0_route || deceive_conf_enabled || ip_forward == Some(0) {
                let (_, dnat) = self.read_deceive_dnat_rules();
                let (_, icmp) = self.read_deceive_icmp_drop_rules();
                (dnat.len(), icmp.len())
            } else {
                (0, 0)
            };

        if ppp0_route && wan_ping_ok {
            self.wan_seen_up = true;
            self.wan_fail_streak = 0;
        } else {
            self.wan_fail_streak = self.wan_fail_streak.saturating_add(1);
        }
        let wifi_only: Vec<&BlackboxWifiStat> = wifi
            .iter()
            .filter(|w| is_wifi_only_iface(&w.iface))
            .collect();
        if wifi_only.iter().any(|w| w.carrier == Some(1)) {
            self.wifi_seen_up = true;
        }

        let mut reasons: Vec<String> = Vec::new();
        if ip_forward == Some(0) {
            reasons.push("ip_forward_zero".to_string());
        }
        if lan_ip_forward == Some(0) {
            reasons.push("lan_ip_forward_zero".to_string());
        }
        if deceive_conf_enabled {
            reasons.push("deceive_enabled".to_string());
        }
        if captive_dnat_count > 0 {
            reasons.push("captive_dnat".to_string());
        }
        if icmp_drop_count > 0 {
            reasons.push("lan_icmp_drop".to_string());
        }
        if !dnsmasq_alive {
            reasons.push("dnsmasq_dead".to_string());
        }
        if let Some(avail) = mem_avail_kb.or(mem_free_kb) {
            if avail < self.engine.config.mem_guard_low_kb {
                reasons.push("mem_low".to_string());
            }
        }
        if let (Some(cnt), Some(max)) = (conntrack_count, conntrack_max) {
            if max > 0 && cnt.saturating_mul(100) >= max.saturating_mul(BLACKBOX_CONNTRACK_HIGH_PCT)
            {
                reasons.push("conntrack_high".to_string());
            }
        }
        let wan_ready = self.wan_seen_up || uptime_secs >= BLACKBOX_WAN_BOOT_GRACE_SECS;
        if wan_ready && !ppp0_route {
            reasons.push("wan_route_missing".to_string());
        } else if wan_ready && ppp0_route && !wan_ping_ok && self.wan_fail_streak >= 2 {
            reasons.push("wan_ping_fail".to_string());
        }
        let wifi_ready = self.wifi_seen_up || uptime_secs >= BLACKBOX_WIFI_BOOT_GRACE_SECS;
        if wifi_ready && !wifi_only.is_empty() && wifi_only.iter().any(|w| w.carrier == Some(0)) {
            reasons.push("wifi_carrier_down".to_string());
        }
        let mut wifi_spike = false;
        let mut new_totals: Vec<(String, u64)> = Vec::with_capacity(wifi_only.len());
        for w in &wifi_only {
            let total_err = w.rx_errors.saturating_add(w.rx_drops);
            if let Some((_, prev)) = self
                .last_wifi_err_totals
                .iter()
                .find(|(iface, _)| iface == &w.iface)
            {
                if total_err.saturating_sub(*prev) >= BLACKBOX_WIFI_ERR_SPIKE_DELTA {
                    wifi_spike = true;
                }
            }
            new_totals.push((w.iface.clone(), total_err));
        }
        self.last_wifi_err_totals = new_totals;
        if wifi_spike {
            reasons.push("wifi_err_spike".to_string());
        }

        let current_state = BlackboxSnapshotState {
            ip_forward,
            lan_ip_forward,
            deceive_conf_enabled,
            captive_dnat_count,
            icmp_drop_count,
            ppp0_route,
            default_route,
            wan_ping_ok,
            dnsmasq_alive,
            dnsmasq_rss_kb,
            mem_free_kb,
            mem_avail_kb,
            conntrack_count,
            conntrack_max,
            loadavg,
            tmpfs_use_pct,
            hosts_file_bytes,
            resolv_nameservers,
            wifi: wifi.clone(),
            leds,
        };

        let dvr_sample = TelemetrySample {
            epoch_secs: now,
            gw_ok: true,
            dns_ok: dnsmasq_alive,
            wan_ok: ppp0_route && wan_ping_ok && ip_forward != Some(0) && lan_ip_forward != Some(0),
            https_ok: ppp0_route
                && wan_ping_ok
                && ip_forward != Some(0)
                && lan_ip_forward != Some(0),
            mem_avail_kb,
            mem_usage_pct: None,
            ip_forward: match (ip_forward, lan_ip_forward) {
                (Some(0), _) | (_, Some(0)) => Some(0),
                _ => ip_forward,
            },
            note: if reasons.is_empty() {
                None
            } else {
                Some(reasons.join(","))
            },
        };
        if let Some(snapshot) = self.incident_recorder.record(dvr_sample) {
            let queue = StoreAndForwardQueue::new(self.forensics_dir.join("incidents"), 5);
            let _ = queue.enqueue(&snapshot);
            self.ship_pending_incidents();
        }

        if !reasons.is_empty() && self.engine.config.blackbox_persist {
            let wifi_err_only = reasons.len() == 1 && reasons[0] == "wifi_err_spike";
            let elapsed = now.saturating_sub(self.last_blackbox_epoch);
            let same_reasons = reasons == self.last_blackbox_reasons;
            let cooldown_ok = if self.last_blackbox_epoch == 0 {
                true
            } else if wifi_err_only {
                elapsed >= BLACKBOX_WIFI_ERR_ONLY_COOLDOWN_SECS
            } else if same_reasons {
                elapsed >= BLACKBOX_COOLDOWN_SECS
            } else {
                elapsed >= BLACKBOX_NEW_REASON_MIN_COOLDOWN_SECS
            };

            self.blackbox_writes_24h
                .retain(|&ep| ep <= now && now.saturating_sub(ep) <= 86_400);
            self.blackbox_wifi_err_only_writes_24h
                .retain(|&ep| ep <= now && now.saturating_sub(ep) <= 86_400);
            let store = BlackboxStore::with_history(
                &self.blackbox_dir,
                MAX_BLACKBOX_FILES,
                MAX_BLACKBOX_HISTORY,
            );
            let disk_recent = store.recent_count(now, 86_400);
            let budget_ok = if wifi_err_only {
                self.blackbox_wifi_err_only_writes_24h.len() < MAX_WIFI_ERR_ONLY_BLACKBOX_PER_DAY
                    && self.blackbox_writes_24h.len().max(disk_recent) < MAX_BLACKBOX_WRITES_PER_DAY
            } else {
                self.blackbox_writes_24h.len() < MAX_BLACKBOX_WRITES_PER_DAY
            };

            if cooldown_ok && budget_ok {
                if self.engine.config.dry_run {
                    self.append_heal_log(&format!(
                        "[DRY_RUN] would persist blackbox reasons=[{}]",
                        reasons.join(",")
                    ));
                } else {
                    self.blackbox_seq = self.blackbox_seq.saturating_add(1);
                    let id = format!("bb-{now:012}-{:04}", self.blackbox_seq);
                    let record = BlackboxRecord {
                        id: id.clone(),
                        cloud_slot: store.next_cloud_slot(),
                        cloud_backed_up: false,
                        epoch: now,
                        ts_utc: self.engine.sys.format_timestamp(now),
                        boot_epoch,
                        uptime_secs,
                        reasons: reasons.clone(),
                        before: current_state.clone(),
                        pre_samples: self.incident_recorder.recent_samples(6),
                        recent_heal_tail: read_recent_heal_tail(&self.heal_log_path, 5),
                        dmesg_tail: self.read_filtered_dmesg_tail(6),
                        recovery: None,
                        diff: Vec::new(),
                    };
                    if store.persist(&record).is_ok() {
                        self.last_blackbox_epoch = now;
                        self.last_blackbox_reasons = reasons.clone();
                        if wifi_err_only {
                            self.blackbox_wifi_err_only_writes_24h.push(now);
                        } else {
                            self.blackbox_writes_24h.push(now);
                        }
                        self.append_heal_log(&format!(
                            "blackbox persisted: {id} reasons=[{}]",
                            reasons.join(",")
                        ));
                    }
                }
            }
            // Attempt immediate OPEN alert shipping if WAN can get out
            self.ship_pending_blackbox();
        } else if reasons.is_empty() && ppp0_route && wan_ping_ok {
            if self.engine.config.blackbox_persist && !self.engine.config.dry_run {
                self.seal_open_blackbox_records(now, boot_epoch, uptime_secs, &current_state);
            }
            self.ship_pending_blackbox();
            self.maybe_ship_axiom_heartbeat(
                now,
                boot_epoch,
                uptime_secs,
                ip_forward,
                ppp0_route,
                wan_ping_ok,
                dnsmasq_alive,
                dnsmasq_rss_kb,
                mem_free_kb,
                mem_avail_kb,
                conntrack_count,
                wifi_only.len(),
            );
        }
    }

    fn read_filtered_dmesg_tail(&self, max_lines: usize) -> String {
        let Ok(out) = self.engine.sys.run_command("dmesg", &[]) else {
            return String::new();
        };
        if out.status_code != 0 {
            return String::new();
        }
        let needles = [
            "oom", "kill", "ppp", "pon", "wlan", "dfs", "radar", "eth", "br0", "link", "drop",
            "err", "fail", "watchdog", "panic", "reset", "deceive",
        ];
        let matched: Vec<&str> = out
            .stdout
            .lines()
            .filter(|line| {
                let lower = line.to_ascii_lowercase();
                needles.iter().any(|n| lower.contains(n))
            })
            .collect();
        let start = matched.len().saturating_sub(max_lines);
        matched[start..].join("\n").chars().take(512).collect()
    }

    /// Render all persisted `/userconfig/hs-blackbox` records, 5-slot history, and boot metadata.
    pub fn dump_blackbox_json(&self) -> String {
        let now = self.engine.sys.now_epoch();
        let uptime_secs = fs::read_to_string(&self.proc_uptime_path)
            .ok()
            .and_then(|s| parse_proc_uptime_secs(&s))
            .unwrap_or(0);
        let boot_epoch = fs::read_to_string(&self.proc_stat_path)
            .ok()
            .and_then(|s| parse_proc_btime(&s))
            .unwrap_or_else(|| now.saturating_sub(uptime_secs));
        let store = BlackboxStore::with_history(
            &self.blackbox_dir,
            MAX_BLACKBOX_FILES,
            MAX_BLACKBOX_HISTORY,
        );
        let shipped_json = store
            .shipped_ids()
            .into_iter()
            .map(|id| format!("\"{}\"", id.replace('"', "\\\"")))
            .collect::<Vec<_>>()
            .join(",");
        let records_json = store
            .list_records()
            .unwrap_or_default()
            .into_iter()
            .filter_map(|p| fs::read_to_string(p).ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(",");
        let history_json = store.read_history_lines().join(",");
        format!(
            "{{\"current_epoch\":{now},\"current_boot_epoch\":{boot_epoch},\"current_uptime_secs\":{uptime_secs},\"max_local_records\":{MAX_BLACKBOX_FILES},\"max_history\":{MAX_BLACKBOX_HISTORY},\"blackbox_dir\":\"{}\",\"shipped_ids\":[{shipped_json}],\"records\":[{records_json}],\"history\":[{history_json}]}}",
            self.blackbox_dir.display()
        )
    }

    /// Auto-reclaim `dnsmasq` heap when `VmRSS` exceeds `dnsmasq_max_rss_kb` (e.g. after shrinking
    /// blocklist where SIGHUP does not return freed heap pages to the OS). Rate-limited to 1/hour.
    pub fn check_dnsmasq_rss_reclaim(&mut self) {
        let max_rss_kb = self.engine.config.dnsmasq_max_rss_kb;
        if max_rss_kb == 0 || self.kill_switch_path.exists() {
            return;
        }
        let now = self.engine.sys.now_epoch();
        if now.saturating_sub(self.last_dnsmasq_reclaim_epoch) < 3600 {
            return;
        }
        let Some((pid, rss_kb)) = find_dnsmasq_rss_kb() else {
            return;
        };
        if rss_kb <= max_rss_kb {
            return;
        }
        if self.engine.config.dry_run {
            self.append_heal_log(&format!(
                "[DRY_RUN] dnsmasq PID {pid} VmRSS={rss_kb}kB > {max_rss_kb}kB; would reclaim heap via SIGTERM"
            ));
            return;
        }
        self.last_dnsmasq_reclaim_epoch = now;
        let pid_str = pid.to_string();
        let _ = self.engine.sys.run_command("kill", &["-TERM", &pid_str]);
        self.append_heal_log(&format!(
            "dnsmasq heap reclaim triggered: PID {pid} VmRSS={rss_kb}kB > {max_rss_kb}kB (SIGTERM sent; firmware respawns)"
        ));
    }

    /// Enforce low-memory guard with hysteresis (`mem_guard_low_kb` -> `mem_guard_recover_kb`).
    pub fn check_mem_guard(&mut self) {
        if self.kill_switch_path.exists() {
            return;
        }
        let Ok(content) = fs::read_to_string(&self.meminfo_path) else {
            return;
        };
        let (mem_free, mem_available) = parse_meminfo_kb(&content);
        let Some(avail_kb) = mem_available.or(mem_free) else {
            return;
        };

        let low_kb = self.engine.config.mem_guard_low_kb;
        let recover_kb = self.engine.config.mem_guard_recover_kb;

        if !self.mem_guard_active && avail_kb < low_kb {
            if self.engine.config.dry_run {
                self.append_heal_log(&format!(
                    "[DRY_RUN] mem_guard would stop sinkhole: avail={avail_kb}kB < low={low_kb}kB"
                ));
            } else {
                self.mem_guard_active = true;
                match self.engine.do_stop() {
                    Ok(()) => self.append_heal_log(&format!(
                        "mem_guard activated: stopped sinkhole (avail={avail_kb}kB < low={low_kb}kB)"
                    )),
                    Err(err) => self.append_heal_log(&format!(
                        "mem_guard activated: do_stop failed ({err}) (avail={avail_kb}kB < low={low_kb}kB)"
                    )),
                }
            }
        } else if self.mem_guard_active && avail_kb >= recover_kb {
            if self.engine.config.dry_run {
                self.append_heal_log(&format!(
                    "[DRY_RUN] mem_guard would recover sinkhole: avail={avail_kb}kB >= recover={recover_kb}kB"
                ));
            } else {
                self.mem_guard_active = false;
                match self.engine.do_start() {
                    Ok(_) => self.append_heal_log(&format!(
                        "mem_guard recovered: started sinkhole (avail={avail_kb}kB >= recover={recover_kb}kB)"
                    )),
                    Err(err) => self.append_heal_log(&format!(
                        "mem_guard recovered: do_start failed ({err}) (avail={avail_kb}kB >= recover={recover_kb}kB)"
                    )),
                }
            }
        }
    }

    fn append_heal_log(&self, msg: &str) {
        if let Some(parent) = self.heal_log_path.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = fs::create_dir_all(parent);
            }
        }
        let ts = self
            .engine
            .sys
            .format_timestamp(self.engine.sys.now_epoch());
        let entry = format!("[{ts}] {msg}\n");
        let existing_len = file_len(&self.heal_log_path) as usize;
        if existing_len.saturating_add(entry.len()) > MAX_HEAL_LOG_BYTES {
            let mut kept = fs::read_to_string(&self.heal_log_path).unwrap_or_default();
            let keep_target = MAX_HEAL_LOG_BYTES / 2;
            if kept.len() > keep_target {
                let start = kept.len() - keep_target;
                let aligned = kept[start..]
                    .find('\n')
                    .map(|rel| start + rel + 1)
                    .unwrap_or(kept.len());
                kept = kept[aligned..].to_string();
            }
            kept.push_str(&entry);
            let _ = write_atomic(&self.heal_log_path, kept.as_bytes());
        } else if let Ok(mut f) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.heal_log_path)
        {
            let _ = f.write_all(entry.as_bytes());
        }
    }

    /// Execute one watchdog supervision cycle.
    pub fn tick(&mut self) {
        if self.kill_switch_path.exists() {
            self.tick_count = self.tick_count.wrapping_add(1);
            self.secs_since_last_check = self.secs_since_last_check.saturating_add(self.sleep_secs);
            return;
        }

        #[allow(clippy::manual_is_multiple_of)]
        // MSRV 1.83 compatibility in cross-compile container
        if self.firewall_tick_stride <= 1 || self.tick_count % self.firewall_tick_stride == 0 {
            self.ensure_firewall_and_routing();
        } else if self.engine.config.enable_tty_display_hook {
            self.handle_display_hook();
        }
        #[allow(clippy::manual_is_multiple_of)]
        if self.heal_tick_stride <= 1 || self.tick_count % self.heal_tick_stride == 0 {
            self.probe_and_record_blackbox();
            self.ensure_ip_forward_enabled();
            self.heal_deceive_mode();
        }
        #[allow(clippy::manual_is_multiple_of)]
        if self.mem_tick_stride <= 1 || self.tick_count % self.mem_tick_stride == 0 {
            self.ensure_kernel_vm_tuning();
            self.ensure_upstream_security_dns();
            if self.check_tmpfs_guard() {
                self.log_mem_telemetry();
            }
            self.check_mem_guard();
            self.check_dnsmasq_rss_reclaim();
            self.ship_pending_incidents();
            self.ship_pending_blackbox();
        }
        self.tick_count = self.tick_count.wrapping_add(1);

        // Self-healing guard: restore sinkhole immediately if RAM cache vanished OR if firmware
        // (e.g. ZTE cspd during WAN reconnect) wiped /var/tmp/hosts smaller than active blocklist.
        let cfg = &self.engine.config;
        if !self.mem_guard_active && !cfg.paused_file.exists() {
            let active_src = if is_nonempty_file(&cfg.ram_hosts_file) {
                Some(&cfg.ram_hosts_file)
            } else if is_nonempty_file(&cfg.backup_file) {
                Some(&cfg.backup_file)
            } else {
                None
            };
            if let Some(src) = active_src {
                let sys_len = file_len(&cfg.system_hosts_file);
                let min_applied_len =
                    min_applied_hosts_len_for(&cfg.base_hosts_file, src, cfg.hosts_pack_size);
                if sys_len < min_applied_len {
                    if let Err(err) = self.engine.do_start() {
                        eprintln!("[warn] Self-healing do_start failed: {err}");
                    }
                }
            }
        }

        if !self.mem_guard_active
            && (!self.checked_once || self.secs_since_last_check >= self.check_interval_secs)
        {
            if let Err(err) = self.engine.do_check() {
                eprintln!("[warn] Periodic do_check failed: {err}");
            }
            self.checked_once = true;
            self.secs_since_last_check = 0;
        }
        self.check_stale_blocklist();
        self.secs_since_last_check = self.secs_since_last_check.saturating_add(self.sleep_secs);
    }

    /// Run indefinitely as the single resident HomeShield daemon.
    pub fn run_forever(&mut self) -> ! {
        loop {
            self.tick();
            self.engine.sys.sleep_seconds(self.sleep_secs);
        }
    }
}

fn parse_meminfo_kb(content: &str) -> (Option<u64>, Option<u64>) {
    let mut mem_free: Option<u64> = None;
    let mut mem_available: Option<u64> = None;
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("MemFree:") {
            if let Some(val) = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse::<u64>().ok())
            {
                mem_free = Some(val);
            }
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            if let Some(val) = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse::<u64>().ok())
            {
                mem_available = Some(val);
            }
        }
    }
    (mem_free, mem_available)
}

pub(crate) fn parse_proc_btime(content: &str) -> Option<u64> {
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("btime ") {
            if let Ok(val) = rest.trim().parse::<u64>() {
                return Some(val);
            }
        }
    }
    None
}

pub(crate) fn parse_proc_uptime_secs(content: &str) -> Option<u64> {
    let first = content.split_whitespace().next()?;
    let int_part = first.split('.').next().unwrap_or(first);
    int_part.parse::<u64>().ok()
}

fn is_wifi_only_iface(iface: &str) -> bool {
    ["wlan", "ra", "rai", "apcli", "ath", "wl"]
        .iter()
        .any(|prefix| iface.starts_with(prefix))
}

fn is_tracked_net_iface(iface: &str) -> bool {
    is_wifi_only_iface(iface) || iface == "ppp0" || iface == "br0"
}

fn read_loadavg(path: &Path) -> String {
    fs::read_to_string(path)
        .unwrap_or_default()
        .split_whitespace()
        .take(3)
        .collect::<Vec<_>>()
        .join(" ")
}

fn read_resolv_nameservers(path: &Path) -> Vec<String> {
    fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .filter_map(|line| {
            let trimmed = line.trim();
            if trimmed.starts_with("nameserver") {
                trimmed.split_whitespace().nth(1).map(str::to_string)
            } else {
                None
            }
        })
        .take(6)
        .collect()
}

fn sanitize_default_route(ip_route_stdout: &str) -> String {
    for line in ip_route_stdout.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.first() == Some(&"default") {
            if let Some(dev_pair) = tokens.windows(2).find(|w| w[0] == "dev") {
                return format!("default dev {}", dev_pair[1]);
            }
            return "default".to_string();
        }
    }
    "none".to_string()
}

fn extract_top_u64(json: &str, key: &str) -> Option<u64> {
    let needle = format!("\"{key}\":");
    let idx = json.find(&needle)?;
    let rest = json[idx + needle.len()..].trim_start();
    let end = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    if end == 0 {
        None
    } else {
        rest[..end].parse::<u64>().ok()
    }
}

fn parse_proc_net_dev_tracked(content: &str, sys_net_dir: &Path) -> Vec<BlackboxWifiStat> {
    let mut stats = Vec::new();
    for line in content.lines().skip(2) {
        let Some((raw_iface, raw_rest)) = line.split_once(':') else {
            continue;
        };
        let iface = raw_iface.trim();
        if !is_tracked_net_iface(iface) {
            continue;
        }
        let cols: Vec<u64> = raw_rest
            .split_whitespace()
            .filter_map(|t| t.parse::<u64>().ok())
            .collect();
        if cols.len() < 12 {
            continue;
        }
        let iface_dir = sys_net_dir.join(iface);
        let carrier = fs::read_to_string(iface_dir.join("carrier"))
            .ok()
            .and_then(|s| s.trim().parse::<u8>().ok());
        let operstate = fs::read_to_string(iface_dir.join("operstate"))
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|_| "unknown".to_string());
        stats.push(BlackboxWifiStat {
            iface: iface.to_string(),
            carrier,
            operstate,
            rx_packets: cols[1],
            rx_errors: cols[2],
            rx_drops: cols[3],
            tx_packets: cols[9],
            tx_errors: cols[10],
            tx_drops: cols[11],
        });
    }
    stats
}

fn read_router_leds(sys_leds_dir: &Path) -> Vec<BlackboxLedStat> {
    let Ok(entries) = fs::read_dir(sys_leds_dir) else {
        return Vec::new();
    };
    let mut leds = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let lower = name.to_ascii_lowercase();
        let relevant = [
            "pon", "los", "net", "inet", "internet", "wan", "wlan", "wifi", "sys", "power",
        ]
        .iter()
        .any(|k| lower.contains(k));
        if !relevant {
            continue;
        }
        if let Ok(raw) = fs::read_to_string(entry.path().join("brightness")) {
            if let Ok(brightness) = raw.trim().parse::<u32>() {
                leds.push(BlackboxLedStat { name, brightness });
            }
        }
        if leds.len() >= 12 {
            break;
        }
    }
    leds.sort_by(|a, b| a.name.cmp(&b.name));
    leds
}

fn read_recent_heal_tail(path: &Path, max_lines: usize) -> String {
    let Ok(content) = fs::read_to_string(path) else {
        return String::new();
    };
    let lines: Vec<&str> = content.lines().filter(|l| !l.trim().is_empty()).collect();
    let start = lines.len().saturating_sub(max_lines);
    lines[start..].join("\n")
}

fn parse_df_use_pct(stdout: &str) -> Option<u64> {
    for line in stdout.lines().skip(1) {
        for tok in line.split_whitespace() {
            if let Some(num_str) = tok.strip_suffix('%') {
                if !num_str.is_empty() && num_str.bytes().all(|b| b.is_ascii_digit()) {
                    if let Ok(val) = num_str.parse::<u64>() {
                        return Some(val);
                    }
                }
            }
        }
    }
    None
}

fn ensure_sysfs_one(path: &Path) {
    if !path.exists() {
        return;
    }
    if let Ok(val) = fs::read_to_string(path) {
        if val.trim() != "1" {
            let _ = fs::write(path, b"1");
        }
    }
}

fn read_dns_udp_socket_state() -> String {
    let mut entries = Vec::new();
    for path in ["/proc/net/udp", "/proc/net/udp6"] {
        match fs::read_to_string(path) {
            Ok(contents) => {
                entries.extend(
                    contents
                        .lines()
                        .filter(|line| {
                            line.split_whitespace()
                                .nth(1)
                                .is_some_and(|local_addr| local_addr.ends_with(":0035"))
                        })
                        .map(|line| format!("{path}: {line}")),
                );
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => entries.push(format!("{path}: read error: {err}")),
        }
    }

    if entries.is_empty() {
        "(no local UDP/53 socket entries found)".to_string()
    } else {
        entries.join("\n")
    }
}

fn has_default_ppp0_route(ip_route_stdout: &str) -> bool {
    ip_route_stdout.lines().any(|line| {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        tokens.first() == Some(&"default") && tokens.windows(2).any(|w| w == ["dev", "ppp0"])
    })
}

fn is_deceive_enable_line(line: &str) -> bool {
    let mut parts = line.split_whitespace();
    parts.next() == Some("Enable") && parts.next() == Some("1") && parts.next().is_none()
}

fn is_deceive_conf_enabled(content: &str) -> bool {
    content.lines().any(is_deceive_enable_line)
}

fn disable_deceive_conf_content(content: &str) -> String {
    let mut out = String::with_capacity(content.len() + 4);
    for line in content.lines() {
        if is_deceive_enable_line(line) {
            out.push_str("Enable  0");
        } else {
            out.push_str(line);
        }
        out.push('\n');
    }
    out
}

fn parse_deceive_prerouting_rule(line: &str) -> Option<Vec<String>> {
    let tokens: Vec<String> = line.split_whitespace().map(str::to_string).collect();
    if tokens.first().map(String::as_str) != Some("-A")
        || tokens.get(1).map(String::as_str) != Some("PREROUTING")
    {
        return None;
    }
    let has_dnat = tokens.windows(2).any(|w| w[0] == "-j" && w[1] == "DNAT");
    let has_router_dest = tokens.windows(2).any(|w| {
        w[0] == "--to-destination" && (w[1] == "192.168.1.1" || w[1].starts_with("192.168.1.1:"))
    });
    let has_captive_port = tokens
        .windows(2)
        .any(|w| w[0] == "--dport" && matches!(w[1].as_str(), "53" | "80" | "443"));
    if has_dnat && has_router_dest && has_captive_port {
        Some(tokens[2..].to_vec())
    } else {
        None
    }
}

fn parse_deceive_prerouting_line_numbers(stdout: &str) -> Vec<u32> {
    let mut logical_lines: Vec<String> = Vec::new();
    for raw in stdout.lines() {
        let line = raw.trim_end_matches('\r');
        if (line.starts_with(' ') || line.starts_with('\t')) && !logical_lines.is_empty() {
            if let Some(prev) = logical_lines.last_mut() {
                prev.push(' ');
                prev.push_str(line.trim());
            }
        } else if !line.trim().is_empty() {
            logical_lines.push(line.to_string());
        }
    }

    let mut nums: Vec<u32> = logical_lines
        .iter()
        .filter_map(|line| {
            let tokens: Vec<&str> = line.split_whitespace().collect();
            let num = tokens.first()?.parse::<u32>().ok()?;
            if tokens.get(1).copied() != Some("DNAT") {
                return None;
            }
            let has_router_dest = tokens
                .iter()
                .any(|t| *t == "to:192.168.1.1" || t.starts_with("to:192.168.1.1:"))
                || tokens.windows(2).any(|w| {
                    w[0] == "--to-destination"
                        && (w[1] == "192.168.1.1" || w[1].starts_with("192.168.1.1:"))
                });
            let has_captive_port = tokens
                .iter()
                .any(|t| matches!(*t, "dpt:53" | "dpt:80" | "dpt:443"))
                || tokens
                    .windows(2)
                    .any(|w| w[0] == "--dport" && matches!(w[1], "53" | "80" | "443"));
            if has_router_dest && has_captive_port {
                Some(num)
            } else {
                None
            }
        })
        .collect();
    nums.sort_unstable_by(|a, b| b.cmp(a));
    nums
}

fn parse_deceive_input_icmp_drop(line: &str, iface: &str) -> Option<Vec<String>> {
    let tokens: Vec<String> = line.split_whitespace().map(str::to_string).collect();
    if tokens.first().map(String::as_str) != Some("-A")
        || tokens.get(1).map(String::as_str) != Some("INPUT")
    {
        return None;
    }
    let has_iface = tokens.windows(2).any(|w| w[0] == "-i" && w[1] == iface);
    let has_icmp = tokens.windows(2).any(|w| w[0] == "-p" && w[1] == "icmp");
    let has_echo = tokens
        .windows(2)
        .any(|w| w[0] == "--icmp-type" && w[1] == "8");
    let has_drop = tokens.windows(2).any(|w| w[0] == "-j" && w[1] == "DROP");
    if has_iface && has_icmp && has_echo && has_drop {
        Some(tokens[2..].to_vec())
    } else {
        None
    }
}

/// Locate the running `dnsmasq` process and return `(pid, VmRSS_kB)` from `/proc`.
fn find_dnsmasq_rss_kb() -> Option<(u32, u64)> {
    let entries = fs::read_dir("/proc").ok()?;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Ok(pid) = name.to_string_lossy().parse::<u32>() else {
            continue;
        };
        let comm = fs::read_to_string(entry.path().join("comm")).unwrap_or_default();
        if comm.trim() != "dnsmasq" {
            continue;
        }
        let status = fs::read_to_string(entry.path().join("status")).unwrap_or_default();
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("VmRSS:") {
                if let Some(kb) = rest
                    .split_whitespace()
                    .next()
                    .and_then(|v| v.parse::<u64>().ok())
                {
                    return Some((pid, kb));
                }
            }
        }
    }
    None
}

/// Prepend Cloudflare Malware (`1.1.1.2`) and Quad9 (`9.9.9.9`) + IPv6 equivalents into
/// ZTE's `/var/tmp/default_resolv_proxy.conf` while preserving the header (`wancid`, `IPMode`,
/// `ifname`) and retaining the original ISP DNS servers at the end as fallback.
pub(crate) fn build_security_resolv_proxy(current: &str) -> String {
    let mut header_lines: Vec<&str> = Vec::new();
    let mut existing_ns: Vec<&str> = Vec::new();
    let mut saw_ns = false;

    for line in current.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("nameserver") {
            saw_ns = true;
            if let Some(ip) = trimmed.split_whitespace().nth(1) {
                if !matches!(
                    ip,
                    "1.1.1.2" | "9.9.9.9" | "2606:4700:4700::1112" | "2620:fe::fe"
                ) {
                    existing_ns.push(line);
                }
            }
        } else if !saw_ns {
            header_lines.push(line);
        } else if !trimmed.is_empty() {
            existing_ns.push(line);
        }
    }

    let mut out = String::with_capacity(current.len() + 128);
    for h in header_lines {
        out.push_str(h);
        out.push('\n');
    }
    out.push_str("nameserver      1.1.1.2\n");
    out.push_str("nameserver      9.9.9.9\n");
    out.push_str("nameserver      2606:4700:4700::1112\n");
    out.push_str("nameserver      2620:fe::fe\n");
    for ns in existing_ns {
        out.push_str(ns);
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod v150_tests {
    use super::build_security_resolv_proxy;

    #[test]
    fn test_build_security_resolv_proxy_preserves_zte_header_and_ais_fallback() {
        let input = "wancid  DEV.IP.IF3\nIPMode  .:\nifname  ppp0\nnameserver      115.178.58.10\nnameserver      115.178.58.26\n";
        let out = build_security_resolv_proxy(input);
        assert!(out.starts_with("wancid  DEV.IP.IF3\nIPMode  .:\nifname  ppp0\n"));
        let idx_cf = out.find("1.1.1.2").unwrap();
        let idx_q9 = out.find("9.9.9.9").unwrap();
        let idx_ais = out.find("115.178.58.10").unwrap();
        assert!(idx_cf < idx_q9 && idx_q9 < idx_ais);
    }
}
