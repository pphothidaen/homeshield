use crate::engine::AdblockEngine;
use crate::supervisor::{Supervisor, MAX_MEM_LOG_LINES};
use crate::system::{format_utc_timestamp, CommandOutput, SystemOps};
use homeshield_core::blocklist::BlocklistCompiler;
use homeshield_core::config::HomeShieldConfig;
use std::cell::RefCell;
use std::collections::HashMap;
use std::fs;
use std::io::{self, Cursor};
use std::path::PathBuf;
use std::rc::Rc;

#[derive(Default)]
struct MockState {
    epoch: u64,
    connected: bool,
    dnsmasq_alive: bool,
    hup_count: usize,
    feeds: HashMap<String, String>,
    existing_iptables_rules: Vec<Vec<String>>,
    recorded_commands: Vec<(String, Vec<String>)>,
    daemon_pids: Vec<u32>,
    wan_ip_route_stdout: String,
    logread_stdout: String,
    ping_ok: bool,
    dns_probe_result: Option<Result<Option<String>, io::ErrorKind>>,
    reboot_succeeds: bool,
    df_stdout: String,
    reject_dnat_spec_delete: bool,
    reassert_dnat_after_delete: bool,
    curl_http_status: Option<String>,
    dmesg_stdout: String,
}

#[derive(Clone)]
struct MockSystem {
    state: Rc<RefCell<MockState>>,
}

impl MockSystem {
    fn new(epoch: u64, connected: bool) -> Self {
        Self {
            state: Rc::new(RefCell::new(MockState {
                epoch,
                connected,
                dnsmasq_alive: true,
                ..Default::default()
            })),
        }
    }
}

impl SystemOps for MockSystem {
    fn now_epoch(&self) -> u64 {
        self.state.borrow().epoch
    }

    fn format_timestamp(&self, epoch: u64) -> String {
        format_utc_timestamp(epoch)
    }

    fn run_command(&self, program: &str, args: &[&str]) -> io::Result<CommandOutput> {
        let arg_vec: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
        let mut st = self.state.borrow_mut();
        st.recorded_commands
            .push((program.to_string(), arg_vec.clone()));

        if program == "iptables" || program == "ip6tables" {
            if let Some(s_pos) = arg_vec.iter().position(|a| a == "-S") {
                let table = if s_pos >= 2 && arg_vec[0] == "-t" {
                    arg_vec[1].as_str()
                } else {
                    "filter"
                };
                let chain = arg_vec.get(s_pos + 1).map(String::as_str).unwrap_or("");
                let mut lines = String::new();
                for rule in &st.existing_iptables_rules {
                    if rule.first().map(String::as_str) == Some(program)
                        && rule.get(1).map(String::as_str) == Some(table)
                        && rule.get(2).map(String::as_str) == Some(chain)
                    {
                        lines.push_str("-A ");
                        lines.push_str(chain);
                        for tok in &rule[3..] {
                            lines.push(' ');
                            lines.push_str(tok);
                        }
                        lines.push('\n');
                    }
                }
                return Ok(CommandOutput {
                    status_code: 0,
                    stdout: lines,
                    stderr: String::new(),
                });
            }
            if let Some(l_pos) = arg_vec.iter().position(|a| a == "-L") {
                let table = if l_pos >= 2 && arg_vec[0] == "-t" {
                    arg_vec[1].as_str()
                } else {
                    "filter"
                };
                let chain = arg_vec.get(l_pos + 1).map(String::as_str).unwrap_or("");
                let mut lines = format!(
                    "Chain {chain} (policy ACCEPT)\nnum  target     prot opt source               destination\n"
                );
                let mut num = 1usize;
                for rule in &st.existing_iptables_rules {
                    if rule.first().map(String::as_str) == Some(program)
                        && rule.get(1).map(String::as_str) == Some(table)
                        && rule.get(2).map(String::as_str) == Some(chain)
                    {
                        let target = rule
                            .windows(2)
                            .find(|w| w[0] == "-j")
                            .map(|w| w[1].as_str())
                            .unwrap_or("ACCEPT");
                        let proto = rule
                            .windows(2)
                            .find(|w| w[0] == "-p")
                            .map(|w| w[1].as_str())
                            .unwrap_or("all");
                        let dport = rule
                            .windows(2)
                            .find(|w| w[0] == "--dport")
                            .map(|w| format!("dpt:{}", w[1]))
                            .unwrap_or_default();
                        let to_dest = rule
                            .windows(2)
                            .find(|w| w[0] == "--to-destination")
                            .map(|w| format!("to:{}", w[1]))
                            .unwrap_or_default();
                        let to_ports = rule
                            .windows(2)
                            .find(|w| w[0] == "--to-ports")
                            .map(|w| format!("redir ports {}", w[1]))
                            .unwrap_or_default();
                        if rule.iter().any(|t| t == "devwl") {
                            lines.push_str(&format!(
                                "{num:<4} {target:<10} {proto:<4} --  0.0.0.0/0           !192.168.1.1          {proto} {dport} DEVWL match:LANDEV\n {to_dest}\n"
                            ));
                        } else {
                            lines.push_str(&format!(
                                "{num:<4} {target:<10} {proto:<4} --  0.0.0.0/0            0.0.0.0/0            {proto} {dport} {to_dest} {to_ports}\n"
                            ));
                        }
                        num += 1;
                    }
                }
                return Ok(CommandOutput {
                    status_code: 0,
                    stdout: lines,
                    stderr: String::new(),
                });
            }
            // Simulate -C rule check vs -I rule insertion
            if let Some(c_pos) = arg_vec.iter().position(|a| a == "-C") {
                let mut check_sig = vec![program.to_string()];
                if c_pos >= 2 && arg_vec[0] == "-t" {
                    check_sig.push(arg_vec[1].clone());
                } else {
                    check_sig.push("filter".to_string());
                }
                check_sig.extend(arg_vec[c_pos + 1..].iter().cloned());
                let exists = st.existing_iptables_rules.contains(&check_sig);
                return Ok(CommandOutput {
                    status_code: if exists { 0 } else { 1 },
                    stdout: String::new(),
                    stderr: String::new(),
                });
            }
            if let Some(i_pos) = arg_vec.iter().position(|a| a == "-I") {
                let mut rule_sig = vec![program.to_string()];
                if i_pos >= 2 && arg_vec[0] == "-t" {
                    rule_sig.push(arg_vec[1].clone());
                } else {
                    rule_sig.push("filter".to_string());
                }
                rule_sig.push(arg_vec[i_pos + 1].clone()); // chain
                rule_sig.extend(arg_vec[i_pos + 3..].iter().cloned()); // skip index "1"
                st.existing_iptables_rules.push(rule_sig);
                return Ok(CommandOutput {
                    status_code: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                });
            }
            if let Some(d_pos) = arg_vec.iter().position(|a| a == "-D") {
                let table = if d_pos >= 2 && arg_vec[0] == "-t" {
                    arg_vec[1].clone()
                } else {
                    "filter".to_string()
                };
                let chain = arg_vec[d_pos + 1].clone();
                if arg_vec.len() == d_pos + 3 {
                    if let Ok(line_num) = arg_vec[d_pos + 2].parse::<usize>() {
                        let matching_indices: Vec<usize> = st
                            .existing_iptables_rules
                            .iter()
                            .enumerate()
                            .filter(|(_, r)| {
                                r.first().map(String::as_str) == Some(program)
                                    && r.get(1).map(String::as_str) == Some(table.as_str())
                                    && r.get(2).map(String::as_str) == Some(chain.as_str())
                            })
                            .map(|(idx, _)| idx)
                            .collect();
                        let status_code = if line_num >= 1 && line_num <= matching_indices.len() {
                            st.existing_iptables_rules
                                .remove(matching_indices[line_num - 1]);
                            0
                        } else {
                            1
                        };
                        return Ok(CommandOutput {
                            status_code,
                            stdout: String::new(),
                            stderr: String::new(),
                        });
                    }
                }
                if st.reject_dnat_spec_delete && arg_vec.iter().any(|a| a == "DNAT") {
                    return Ok(CommandOutput {
                        status_code: 1,
                        stdout: String::new(),
                        stderr: String::new(),
                    });
                }
                if st.reassert_dnat_after_delete && arg_vec.iter().any(|a| a == "DNAT") {
                    return Ok(CommandOutput {
                        status_code: 0,
                        stdout: String::new(),
                        stderr: String::new(),
                    });
                }
                let mut del_sig = vec![program.to_string(), table, chain];
                del_sig.extend(arg_vec[d_pos + 2..].iter().cloned());
                let status_code = if let Some(idx) = st
                    .existing_iptables_rules
                    .iter()
                    .position(|r| r == &del_sig)
                {
                    st.existing_iptables_rules.remove(idx);
                    0
                } else {
                    1
                };
                return Ok(CommandOutput {
                    status_code,
                    stdout: String::new(),
                    stderr: String::new(),
                });
            }
        }

        if program == "df" {
            return Ok(CommandOutput {
                status_code: if st.df_stdout.is_empty() { 1 } else { 0 },
                stdout: st.df_stdout.clone(),
                stderr: String::new(),
            });
        }
        if program == "logread" {
            return Ok(CommandOutput {
                status_code: 0,
                stdout: st.logread_stdout.clone(),
                stderr: String::new(),
            });
        }
        if program == "ip" && arg_vec == ["route"] {
            return Ok(CommandOutput {
                status_code: if st.wan_ip_route_stdout.is_empty() {
                    1
                } else {
                    0
                },
                stdout: st.wan_ip_route_stdout.clone(),
                stderr: String::new(),
            });
        }
        if program == "ping" {
            return Ok(CommandOutput {
                status_code: if st.ping_ok { 0 } else { 1 },
                stdout: String::new(),
                stderr: String::new(),
            });
        }
        if program == "reboot" || program == "/sbin/reboot" {
            return Ok(CommandOutput {
                status_code: if st.reboot_succeeds { 0 } else { 1 },
                stdout: String::new(),
                stderr: String::new(),
            });
        }
        if program == "curl" {
            if let Some(ref code) = st.curl_http_status {
                return Ok(CommandOutput {
                    status_code: 0,
                    stdout: code.clone(),
                    stderr: String::new(),
                });
            }
            return Ok(CommandOutput {
                status_code: 7,
                stdout: String::new(),
                stderr: "mock curl connection failed".to_string(),
            });
        }
        if program == "dmesg" {
            return Ok(CommandOutput {
                status_code: if st.dmesg_stdout.is_empty() { 1 } else { 0 },
                stdout: st.dmesg_stdout.clone(),
                stderr: String::new(),
            });
        }

        Ok(CommandOutput {
            status_code: 1,
            stdout: String::new(),
            stderr: String::new(),
        })
    }

    fn fetch_url_lines(&self, url: &str, compiler: &mut BlocklistCompiler) -> io::Result<usize> {
        let body = self.state.borrow().feeds.get(url).cloned();
        match body {
            Some(content) => compiler.process_reader(Cursor::new(content)),
            None => Err(io::Error::new(io::ErrorKind::NotFound, "mock 404")),
        }
    }

    fn signal_dnsmasq_hup(&self) -> io::Result<()> {
        self.state.borrow_mut().hup_count += 1;
        Ok(())
    }

    fn find_process_pids(&self, _name_substr: &str) -> Vec<u32> {
        self.state.borrow().daemon_pids.clone()
    }

    fn is_dnsmasq_alive(&self) -> bool {
        self.state.borrow().dnsmasq_alive
    }

    fn probe_local_dns_a(&self, _domain: &str) -> io::Result<Option<String>> {
        match &self.state.borrow().dns_probe_result {
            None => Ok(None),
            Some(Ok(val)) => Ok(val.clone()),
            Some(Err(kind)) => Err(io::Error::new(*kind, "mock dns probe error")),
        }
    }

    fn check_connectivity(&self) -> bool {
        self.state.borrow().connected
    }

    fn sleep_seconds(&self, _secs: u64) {}
}

struct TempWorkspace {
    dir: PathBuf,
}

impl TempWorkspace {
    fn new(name: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("homeshield_test_{name}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp workspace");
        Self { dir }
    }

    fn config(&self) -> HomeShieldConfig {
        HomeShieldConfig {
            primary_cdn_url: None,
            blocklist_urls: vec![
                "https://mock.local/hosts".to_string(),
                "https://mock.local/yt".to_string(),
            ],
            update_interval_seconds: 604_800,
            whitelist_file: self.dir.join("whitelist.txt"),
            backup_file: self.dir.join("backup_adblock.hosts"),
            last_update_file: self.dir.join("last_update"),
            last_epoch_file: self.dir.join("last_epoch"),
            paused_file: self.dir.join("adblock.paused"),
            ram_hosts_file: self.dir.join("ram_adblock.hosts"),
            base_hosts_file: self.dir.join("hosts.base"),
            system_hosts_file: self.dir.join("hosts"),
            block_dot: true,
            block_canary_doh: true,
            block_apple_private_relay: true,
            min_valid_lines: 5,
            blackbox_dir: self.dir.join("hs-blackbox"),
            ..HomeShieldConfig::default()
        }
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn test_update_pause_resume_and_status_lifecycle() {
    let ws = TempWorkspace::new("lifecycle");
    let cfg = ws.config();
    fs::write(&cfg.whitelist_file, "kasikornbank.com\naisplay.ais.co.th\n").unwrap();
    fs::write(&cfg.system_hosts_file, "127.0.0.1 localhost\n").unwrap();

    let sys = MockSystem::new(1_750_000_000, true);
    {
        let mut st = sys.state.borrow_mut();
        st.feeds.insert(
            "https://mock.local/hosts".to_string(),
            "0.0.0.0 doubleclick.net\n\
             0.0.0.0 kasikornbank.com\n\
             0.0.0.0 ads.yahoo.com\n\
             127.0.0.1 tracker.example.com\n"
                .to_string(),
        );
        st.feeds.insert(
            "https://mock.local/yt".to_string(),
            "||s.youtube.com^\n\
             ||aisplay.ais.co.th^\n\
             r1---sn-ad.googlevideo.com\n"
                .to_string(),
        );
        st.daemon_pids = vec![4242];
    }

    let engine = AdblockEngine::new(cfg.clone(), sys.clone());
    assert!(engine.do_update().expect("do_update"));

    // Verify RAM & Backup created, dual-stack written, and dnsmasq reloaded
    let sys_hosts = fs::read_to_string(&cfg.system_hosts_file).unwrap();
    assert!(sys_hosts.contains("127.0.0.1 localhost"));
    assert!(sys_hosts.contains("0.0.0.0 doubleclick.net"));
    assert!(sys_hosts.contains(":: doubleclick.net"));
    assert!(sys_hosts.contains("0.0.0.0 s.youtube.com"));
    assert!(sys_hosts.contains("0.0.0.0 use-application-dns.net"));
    assert!(sys_hosts.contains("0.0.0.0 mask.icloud.com"));
    assert!(!sys_hosts.contains("kasikornbank.com"));
    assert!(!sys_hosts.contains("aisplay.ais.co.th"));
    assert_eq!(sys.state.borrow().hup_count, 1);

    // Status should report ACTIVE, 9 domains (5 parsed + 1 canary + 3 apple relay), and PID 4242
    let status = engine.do_status().unwrap();
    assert!(status.active);
    assert_eq!(status.blocked_domains, 9);
    let report = status.format_report();
    assert!(report.contains("STATUS: ACTIVE"));
    assert!(report.contains("BLOCKED_DOMAINS: 9"));
    assert!(report.contains("Rust Daemon PID 4242"));

    // Pause should clear adblock entries from system hosts
    engine.do_stop().unwrap();
    let paused_hosts = fs::read_to_string(&cfg.system_hosts_file).unwrap();
    assert!(!paused_hosts.contains("doubleclick.net"));
    assert!(paused_hosts.contains("127.0.0.1 localhost"));
    assert_eq!(sys.state.borrow().hup_count, 2);
    assert!(!engine.do_status().unwrap().active);

    // Resume should immediately re-apply from RAM
    assert!(engine.do_start().unwrap());
    let resumed_hosts = fs::read_to_string(&cfg.system_hosts_file).unwrap();
    assert!(resumed_hosts.contains("0.0.0.0 doubleclick.net"));
    assert_eq!(sys.state.borrow().hup_count, 3);
}

#[test]
fn test_fail_closed_preserves_existing_blocklist() {
    let ws = TempWorkspace::new("failclosed");
    let cfg = ws.config();
    fs::write(&cfg.ram_hosts_file, "0.0.0.0 preserved-ad.com\n").unwrap();
    fs::write(&cfg.backup_file, "0.0.0.0 preserved-ad.com\n").unwrap();

    // Feeds return 20 comment lines + 1 domain (< min_valid_lines=5 unique domains)
    let sys = MockSystem::new(1_750_000_000, true);
    let mut padded = "# comment\n".repeat(20);
    padded.push_str("0.0.0.0 tiny.ad.com\n");
    sys.state
        .borrow_mut()
        .feeds
        .insert("https://mock.local/hosts".to_string(), padded);

    let engine = AdblockEngine::new(cfg.clone(), sys);
    assert!(!engine.do_update().expect("fail-closed returns false"));
    let ram = fs::read_to_string(&cfg.ram_hosts_file).unwrap();
    assert_eq!(ram, "0.0.0.0 preserved-ad.com\n");
}

#[test]
fn test_check_pre_ntp_and_reboot_ram_recovery() {
    let ws = TempWorkspace::new("recovery");
    let cfg = ws.config();
    fs::write(&cfg.backup_file, "0.0.0.0 recovered-ad.com\n").unwrap();

    // Clock < 1_700_000_000 (pre-NTP): must recover from flash without calling update
    let sys = MockSystem::new(1000, true);
    let engine = AdblockEngine::new(cfg.clone(), sys.clone());
    assert!(engine.do_check().unwrap());
    assert!(cfg.ram_hosts_file.exists());
    let sys_hosts = fs::read_to_string(&cfg.system_hosts_file).unwrap();
    assert!(sys_hosts.contains("0.0.0.0 recovered-ad.com"));
    assert!(sys_hosts.contains(":: recovered-ad.com"));
}

#[test]
fn test_supervisor_enforces_iptables_idempotently() {
    let ws = TempWorkspace::new("supervisor");
    let cfg = ws.config();
    fs::write(&cfg.backup_file, "0.0.0.0 recovered-ad.com\n").unwrap();
    fs::write(&cfg.last_epoch_file, "1750000000\n").unwrap();

    let sys = MockSystem::new(1_750_000_100, false);
    let engine = AdblockEngine::new(cfg.clone(), sys.clone());
    let mut sup = Supervisor::new(engine);

    sup.tick();

    let st = sys.state.borrow();
    // Should have inserted IPv4 NAT/DoT + IPv6 DNS/DoT anti-bypass rules
    assert!(st.existing_iptables_rules.iter().any(|r| {
        r == &vec![
            "iptables",
            "filter",
            "FORWARD",
            "-p",
            "tcp",
            "--dport",
            "853",
            "-j",
            "REJECT",
            "--reject-with",
            "tcp-reset",
        ]
    }));
    assert!(st.existing_iptables_rules.iter().any(|r| {
        r == &vec![
            "ip6tables",
            "filter",
            "FORWARD",
            "-i",
            "br0",
            "-p",
            "udp",
            "--dport",
            "53",
            "-j",
            "REJECT",
        ]
    }));
    assert!(st.existing_iptables_rules.iter().any(|r| {
        r == &vec![
            "ip6tables",
            "filter",
            "FORWARD",
            "-p",
            "tcp",
            "--dport",
            "853",
            "-j",
            "REJECT",
            "--reject-with",
            "tcp-reset",
        ]
    }));
    assert!(st.existing_iptables_rules.iter().any(|r| {
        r == &vec![
            "iptables",
            "nat",
            "PREROUTING",
            "-i",
            "br0",
            "-p",
            "udp",
            "--dport",
            "53",
            "-j",
            "REDIRECT",
            "--to-ports",
            "53",
        ]
    }));
    assert!(st.existing_iptables_rules.iter().any(|r| {
        r == &vec![
            "iptables",
            "nat",
            "PREROUTING",
            "-i",
            "br0",
            "-p",
            "tcp",
            "--dport",
            "53",
            "-j",
            "REDIRECT",
            "--to-ports",
            "53",
        ]
    }));
    drop(st);

    // Ticks 1..5 must skip iptables forks (stride=6); tick 6 re-checks -C without -I duplicates
    let cmds_before = sys.state.borrow().recorded_commands.len();
    for _ in 1..6 {
        sup.tick();
    }
    {
        let st = sys.state.borrow();
        let mid_cmds = &st.recorded_commands[cmds_before..];
        assert!(
            !mid_cmds
                .iter()
                .any(|(prog, _)| prog == "iptables" || prog == "ip6tables"),
            "intermediate ticks within stride must not spawn firewall subprocesses"
        );
    }

    let cmds_before_stride = sys.state.borrow().recorded_commands.len();
    sup.tick();
    {
        let st = sys.state.borrow();
        let stride_cmds = &st.recorded_commands[cmds_before_stride..];
        assert!(
            stride_cmds
                .iter()
                .any(|(prog, args)| prog == "iptables" && args.contains(&"-C".to_string())),
            "stride tick must re-verify iptables rules with -C"
        );
        assert!(
            !stride_cmds
                .iter()
                .any(|(prog, args)| (prog == "iptables" || prog == "ip6tables")
                    && args.contains(&"-I".to_string())),
            "firewall rules should be idempotent on stride tick"
        );
    }
}

#[test]
fn test_tier0_cdn_primary_and_automatic_fallback() {
    let ws = TempWorkspace::new("tier0cdn");
    let mut cfg = ws.config();
    cfg.primary_cdn_url = Some("https://cdn.local/hosts.txt".to_string());
    cfg.min_valid_lines = 2;

    // 1. Primary CDN succeeds -> skips direct fallback feeds
    let sys_cdn_ok = MockSystem::new(1_750_000_000, true);
    sys_cdn_ok.state.borrow_mut().feeds.insert(
        "https://cdn.local/hosts.txt".to_string(),
        "0.0.0.0 cdn-ad1.com\n0.0.0.0 cdn-ad2.com\n0.0.0.0 cdn-ad3.com\n".to_string(),
    );
    let eng_ok = AdblockEngine::new(cfg.clone(), sys_cdn_ok);
    assert!(eng_ok.do_update().unwrap());
    let hosts_ok = fs::read_to_string(&cfg.system_hosts_file).unwrap();
    assert!(hosts_ok.contains("0.0.0.0 cdn-ad1.com"));

    // 2. Primary CDN down -> automatically falls back to direct blocklist_urls
    let sys_fallback = MockSystem::new(1_750_000_000, true);
    sys_fallback.state.borrow_mut().feeds.insert(
        "https://mock.local/hosts".to_string(),
        "0.0.0.0 direct-ad1.com\n0.0.0.0 direct-ad2.com\n0.0.0.0 direct-ad3.com\n".to_string(),
    );
    let eng_fb = AdblockEngine::new(cfg.clone(), sys_fallback);
    assert!(eng_fb.do_update().unwrap());
    let hosts_fb = fs::read_to_string(&cfg.system_hosts_file).unwrap();
    assert!(hosts_fb.contains("0.0.0.0 direct-ad1.com"));
}

#[test]
fn test_toggle_zero_wear_delta_and_self_healing_hosts_wipe() {
    let ws = TempWorkspace::new("autonomous_enhancements");
    let mut cfg = ws.config();
    cfg.min_valid_lines = 2;

    let sys = MockSystem::new(1_750_000_000, true);
    sys.state.borrow_mut().feeds.insert(
        "https://mock.local/hosts".to_string(),
        "0.0.0.0 ad-one.com\n0.0.0.0 ad-two.com\n0.0.0.0 ad-three.com\n".to_string(),
    );

    let engine = AdblockEngine::new(cfg.clone(), sys.clone());
    assert!(engine.do_update().unwrap());
    assert_eq!(sys.state.borrow().hup_count, 1);

    // 1. Zero-wear delta check: second identical update must NOT rewrite flash or HUP dnsmasq
    fs::remove_file(&cfg.backup_file).unwrap();
    // Recreate backup with exact same content, then remove write permission to prove it is NOT opened for write
    fs::copy(&cfg.ram_hosts_file, &cfg.backup_file).unwrap();
    let mut perms = fs::metadata(&cfg.backup_file).unwrap().permissions();
    perms.set_readonly(true);
    fs::set_permissions(&cfg.backup_file, perms).unwrap();

    assert!(engine.do_update().unwrap());
    assert_eq!(
        sys.state.borrow().hup_count,
        1,
        "identical update must skip redundant dnsmasq HUP"
    );

    // 2. Toggle ACTIVE -> PAUSED -> ACTIVE
    let st_paused = engine.do_toggle().unwrap();
    assert!(!st_paused.active);
    assert_eq!(st_paused.blocked_domains, 0);

    let st_active = engine.do_toggle().unwrap();
    assert!(st_active.active);
    assert!(st_active.blocked_domains >= 3);

    // 3. Self-healing: firmware wipes system_hosts_file back to localhost while ram_hosts_file exists
    fs::write(&cfg.system_hosts_file, "127.0.0.1 localhost\n").unwrap();
    let st_wiped = engine.do_status().unwrap();
    assert_eq!(
        st_wiped.blocked_domains, 0,
        "status must not return stale sidecar count when system_hosts_file was wiped"
    );
    let mut sup = Supervisor::new(AdblockEngine::new(cfg.clone(), sys.clone()));
    sup.tick();
    let healed = fs::read_to_string(&cfg.system_hosts_file).unwrap();
    assert!(
        healed.contains("0.0.0.0 ad-one.com"),
        "supervisor must heal wiped system_hosts_file within 1 tick"
    );
    let st_healed = engine.do_status().unwrap();
    assert!(
        st_healed.blocked_domains >= 3,
        "status must report restored domain count after supervisor heals hosts"
    );

    // Cleanup readonly perm for TempWorkspace Drop
    let mut rw_perms = fs::metadata(&cfg.backup_file).unwrap().permissions();
    #[allow(clippy::permissions_set_readonly_false)]
    rw_perms.set_readonly(false);
    let _ = fs::set_permissions(&cfg.backup_file, rw_perms);
}

#[test]
fn test_large_base_hosts_wipe_and_stale_sidecar_invalidation() {
    let ws = TempWorkspace::new("large_base_and_sidecar");
    let mut cfg = ws.config();
    cfg.min_valid_lines = 2;
    cfg.block_canary_doh = false;
    cfg.block_apple_private_relay = false;

    // Seed a base hosts file LARGER than the 2-domain blocklist (~400 bytes vs ~40 bytes)
    let mut large_base = String::from("127.0.0.1 localhost\n");
    for i in 10..25 {
        large_base.push_str(&format!("192.168.1.{i} lan-device-{i}.home.arpa\n"));
    }
    fs::write(&cfg.system_hosts_file, &large_base).unwrap();

    let sys = MockSystem::new(1_750_000_000, true);
    sys.state.borrow_mut().feeds.insert(
        "https://mock.local/hosts".to_string(),
        "0.0.0.0 ad-alpha.com\n0.0.0.0 ad-beta.com\n".to_string(),
    );

    let engine = AdblockEngine::new(cfg.clone(), sys.clone());
    assert!(engine.do_update().unwrap());
    assert!(
        fs::metadata(&cfg.base_hosts_file).unwrap().len()
            > fs::metadata(&cfg.backup_file).unwrap().len(),
        "precondition: base_hosts_file must be larger than backup_file"
    );
    assert_eq!(engine.do_status().unwrap().blocked_domains, 2);

    // 1. Firmware wipes system_hosts_file back to large_base (still > backup_file.len())
    fs::write(&cfg.system_hosts_file, &large_base).unwrap();
    assert_eq!(
        engine.do_status().unwrap().blocked_domains,
        0,
        "do_status must detect wipe even when base_hosts_file > backup_file"
    );

    // 2. Identical do_update() (flash_changed == false) must still re-apply wiped hosts
    assert!(engine.do_update().unwrap());
    assert_eq!(engine.do_status().unwrap().blocked_domains, 2);

    // 3. Wipe again and verify Supervisor::tick() heals it even when base_hosts_file > ram_hosts_file
    fs::write(&cfg.system_hosts_file, &large_base).unwrap();
    let mut sup = Supervisor::new(AdblockEngine::new(cfg.clone(), sys.clone()));
    sup.tick();
    assert_eq!(engine.do_status().unwrap().blocked_domains, 2);

    // 4. External tool (e.g. adblock.sh) overwrites backup/ram/system hosts with 3 domains
    // without updating the .domain_count sidecar -> do_status() must reject stale sidecar (2)
    let external_hosts = "0.0.0.0 ext-one.com\n0.0.0.0 ext-two.com\n0.0.0.0 ext-three.com\n";
    fs::write(&cfg.backup_file, external_hosts).unwrap();
    fs::write(&cfg.ram_hosts_file, external_hosts).unwrap();
    assert!(engine.apply_hosts().unwrap());
    assert_eq!(
        engine.do_status().unwrap().blocked_domains,
        3,
        "do_status must invalidate stale sidecar when backup_file length changed externally"
    );
}

#[test]
fn test_low_tmpfs_mode_without_ram_copy_stays_healthy_and_heals_wipe() {
    let ws = TempWorkspace::new("low_tmpfs_mode");
    let mut cfg = ws.config();
    cfg.min_valid_lines = 2;
    cfg.block_canary_doh = false;
    cfg.block_apple_private_relay = false;

    let sys = MockSystem::new(1_750_000_000, true);
    sys.state.borrow_mut().feeds.insert(
        "https://mock.local/hosts".to_string(),
        "0.0.0.0 low-one.com\n0.0.0.0 low-two.com\n".to_string(),
    );

    let engine = AdblockEngine::new(cfg.clone(), sys.clone());
    assert!(engine.do_update().unwrap());
    assert_eq!(engine.do_status().unwrap().blocked_domains, 2);

    // Simulate ENOSPC fallback dropping redundant ram_hosts_file while backup_file & system_hosts_file remain intact
    fs::remove_file(&cfg.ram_hosts_file).unwrap();
    assert_eq!(engine.do_status().unwrap().blocked_domains, 2);

    // Supervisor::tick() and do_check() must NOT thrash by recreating ram_hosts_file when system_hosts_file is healthy
    let mut sup = Supervisor::new(AdblockEngine::new(cfg.clone(), sys.clone()));
    sup.tick();
    assert!(
        !cfg.ram_hosts_file.exists(),
        "healthy low-tmpfs state must not needlessly recreate ram_hosts_file"
    );

    // If firmware wipes system_hosts_file, Supervisor::tick() must still heal from backup_file
    fs::write(&cfg.system_hosts_file, "127.0.0.1 localhost\n").unwrap();
    sup.tick();
    assert_eq!(engine.do_status().unwrap().blocked_domains, 2);
}

#[test]
fn test_supervisor_hardening_defaults_doq_udp853_and_custom_iface() {
    let ws = TempWorkspace::new("sup_hardening");
    let mut cfg = ws.config();
    cfg.min_valid_lines = 1;
    fs::write(&cfg.backup_file, "0.0.0.0 ad.example.com\n").unwrap();
    fs::write(&cfg.last_epoch_file, "1750000000\n").unwrap();

    // 1. Default config: no legacy bridge/subnet 192.168.168.1 commands, and enforces UDP/853 DoQ REJECT
    let sys = MockSystem::new(1_750_000_100, false);
    let mut sup = Supervisor::new(AdblockEngine::new(cfg.clone(), sys.clone()));
    sup.tick();

    {
        let st = sys.state.borrow();
        assert!(
            !st.recorded_commands.iter().any(
                |(prog, args)| prog == "ip" && args.iter().any(|a| a.contains("192.168.168.1"))
            ),
            "default config must not run legacy 192.168.168.1 ip addr hook"
        );
        assert!(
            !st.existing_iptables_rules
                .iter()
                .any(|r| r.contains(&"POSTROUTING".to_string())),
            "default config must not inject legacy POSTROUTING masquerade rules"
        );
        assert!(st.existing_iptables_rules.iter().any(|r| {
            r == &vec![
                "iptables", "filter", "FORWARD", "-p", "udp", "--dport", "853", "-j", "REJECT",
            ]
        }));
        assert!(st.existing_iptables_rules.iter().any(|r| {
            r == &vec![
                "ip6tables",
                "filter",
                "FORWARD",
                "-p",
                "udp",
                "--dport",
                "853",
                "-j",
                "REJECT",
            ]
        }));
    }

    // 2. Custom lan_bridge_iface + explicit enable_legacy_subnet_bridge opt-in
    let mut custom_cfg = ws.config();
    custom_cfg.lan_bridge_iface = "br-lan".to_string();
    custom_cfg.enable_legacy_subnet_bridge = true;
    let sys_custom = MockSystem::new(1_750_000_100, false);
    let mut sup_custom = Supervisor::new(AdblockEngine::new(custom_cfg, sys_custom.clone()));
    sup_custom.tick();

    let st_custom = sys_custom.state.borrow();
    assert!(st_custom.existing_iptables_rules.iter().any(|r| {
        r == &vec![
            "iptables",
            "nat",
            "PREROUTING",
            "-i",
            "br-lan",
            "-p",
            "udp",
            "--dport",
            "53",
            "-j",
            "REDIRECT",
            "--to-ports",
            "53",
        ]
    }));
    assert!(st_custom.existing_iptables_rules.iter().any(|r| {
        r == &vec![
            "ip6tables",
            "filter",
            "FORWARD",
            "-i",
            "br-lan",
            "-p",
            "udp",
            "--dport",
            "53",
            "-j",
            "REJECT",
        ]
    }));
    assert!(st_custom
        .recorded_commands
        .iter()
        .any(|(prog, args)| { prog == "ip" && args == &vec!["addr", "show", "dev", "br-lan"] }));
    assert!(st_custom
        .existing_iptables_rules
        .iter()
        .any(|r| { r.contains(&"POSTROUTING".to_string()) && r.contains(&"br-lan".to_string()) }));
}

#[test]
fn test_supervisor_monotonic_do_check_survives_backward_ntp_jump() {
    let ws = TempWorkspace::new("monotonic_check");
    let mut cfg = ws.config();
    cfg.min_valid_lines = 1;
    cfg.update_interval_seconds = 100;
    cfg.block_canary_doh = false;
    cfg.block_apple_private_relay = false;

    fs::write(&cfg.backup_file, "0.0.0.0 initial-ad.com\n").unwrap();
    fs::write(&cfg.last_epoch_file, "1750000500\n").unwrap();
    fs::write(&cfg.last_update_file, "2025-06-15 00:00:00\n").unwrap();

    let sys = MockSystem::new(1_750_000_500, true);
    sys.state.borrow_mut().feeds.insert(
        "https://mock.local/hosts".to_string(),
        "0.0.0.0 refreshed-after-jump.com\n".to_string(),
    );

    let mut sup = Supervisor::new(AdblockEngine::new(cfg.clone(), sys.clone()));
    sup.check_interval_secs = 10;
    sup.sleep_secs = 5;

    // Tick 0: initial do_check runs; elapsed=0 < 100 so no update yet.
    sup.tick();
    assert!(!fs::read_to_string(&cfg.system_hosts_file)
        .unwrap()
        .contains("refreshed-after-jump.com"));

    // Backward NTP clock jump while update is due relative to last_epoch_file.
    sys.state.borrow_mut().epoch = 1_750_000_000;
    fs::write(&cfg.last_epoch_file, "1749999800\n").unwrap();

    // Tick 1 (5s elapsed < 10s): periodic check waits for interval.
    sup.tick();
    assert!(!fs::read_to_string(&cfg.system_hosts_file)
        .unwrap()
        .contains("refreshed-after-jump.com"));

    // Tick 2 (10s elapsed >= 10s): monotonic counter fires do_check despite backward NTP jump!
    sup.tick();
    assert!(fs::read_to_string(&cfg.system_hosts_file)
        .unwrap()
        .contains("refreshed-after-jump.com"));
}

#[test]
fn test_lock_guard_stale_recovery_and_zero_wear_last_update_skip() {
    let ws = TempWorkspace::new("lock_and_zerowear");
    let mut cfg = ws.config();
    cfg.min_valid_lines = 2;
    cfg.block_canary_doh = false;
    cfg.block_apple_private_relay = false;

    let sys = MockSystem::new(1_750_000_000, true);
    sys.state.borrow_mut().feeds.insert(
        "https://mock.local/hosts".to_string(),
        "0.0.0.0 lock-ad1.com\n0.0.0.0 lock-ad2.com\n".to_string(),
    );

    // 1. Seed a stale lock directory owned by a dead PID (999999)
    let lock_dir = cfg.paused_file.parent().unwrap().join("homeshield.lock");
    fs::create_dir_all(&lock_dir).unwrap();
    fs::write(lock_dir.join("pid"), "999999\n").unwrap();

    let engine = AdblockEngine::new(cfg.clone(), sys.clone());
    assert!(engine.do_update().expect("stale lock should be recovered"));
    assert!(
        !lock_dir.exists(),
        "LockGuard Drop must clean up lock directory"
    );
    assert_eq!(
        fs::read_to_string(&cfg.last_epoch_file).unwrap(),
        "1750000000\n"
    );

    // 2. Zero-wear Flash: when flash_changed == false and last_update/last_epoch already exist,
    //    do_update() must NOT rewrite last_update_file or last_epoch_file.
    sys.state.borrow_mut().epoch = 1_750_003_600;
    let mut lu_ro = fs::metadata(&cfg.last_update_file).unwrap().permissions();
    lu_ro.set_readonly(true);
    fs::set_permissions(&cfg.last_update_file, lu_ro).unwrap();
    let mut le_ro = fs::metadata(&cfg.last_epoch_file).unwrap().permissions();
    le_ro.set_readonly(true);
    fs::set_permissions(&cfg.last_epoch_file, le_ro).unwrap();

    assert!(engine.do_update().unwrap());
    assert_eq!(
        fs::read_to_string(&cfg.last_epoch_file).unwrap(),
        "1750000000\n",
        "flash_changed == false must skip rewriting existing last_epoch_file"
    );

    // Restore write permissions and confirm flash_changed == true DOES update timestamps
    let mut lu_rw = fs::metadata(&cfg.last_update_file).unwrap().permissions();
    #[allow(clippy::permissions_set_readonly_false)]
    lu_rw.set_readonly(false);
    let _ = fs::set_permissions(&cfg.last_update_file, lu_rw);
    let mut le_rw = fs::metadata(&cfg.last_epoch_file).unwrap().permissions();
    #[allow(clippy::permissions_set_readonly_false)]
    le_rw.set_readonly(false);
    let _ = fs::set_permissions(&cfg.last_epoch_file, le_rw);

    sys.state.borrow_mut().feeds.insert(
        "https://mock.local/hosts".to_string(),
        "0.0.0.0 lock-ad1.com\n0.0.0.0 lock-ad2.com\n0.0.0.0 lock-ad3.com\n".to_string(),
    );
    assert!(engine.do_update().unwrap());
    assert_eq!(
        fs::read_to_string(&cfg.last_epoch_file).unwrap(),
        "1750003600\n"
    );

    // 3. Active lock held by a live PID returns WouldBlock instead of clobbering
    fs::create_dir_all(&lock_dir).unwrap();
    fs::write(lock_dir.join("pid"), format!("{}\n", std::process::id())).unwrap();
    let err = engine
        .do_stop()
        .expect_err("live lock should block do_stop");
    assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
    let _ = fs::remove_dir_all(&lock_dir);
}

#[test]
fn test_zero_wear_24h_unchanged_update_prevents_check_loop_and_due_now() {
    let ws = TempWorkspace::new("zerowear_24h");
    let mut cfg = ws.config();
    cfg.update_interval_seconds = 86_400;
    cfg.min_valid_lines = 2;
    cfg.block_canary_doh = false;
    cfg.block_apple_private_relay = false;

    let sys = MockSystem::new(1_750_000_000, true);
    sys.state.borrow_mut().feeds.insert(
        "https://mock.local/hosts".to_string(),
        "0.0.0.0 steady-ad1.com\n0.0.0.0 steady-ad2.com\n".to_string(),
    );

    let engine = AdblockEngine::new(cfg.clone(), sys.clone());
    assert!(engine.do_update().unwrap());
    assert_eq!(
        fs::read_to_string(&cfg.last_epoch_file).unwrap(),
        "1750000000\n"
    );

    // Make Flash timestamp files read-only to prove 25h unchanged check does zero Flash writes
    let mut lu_ro = fs::metadata(&cfg.last_update_file).unwrap().permissions();
    lu_ro.set_readonly(true);
    fs::set_permissions(&cfg.last_update_file, lu_ro).unwrap();
    let mut le_ro = fs::metadata(&cfg.last_epoch_file).unwrap().permissions();
    le_ro.set_readonly(true);
    fs::set_permissions(&cfg.last_epoch_file, le_ro).unwrap();

    // 25 hours later: do_check triggers do_update_inner(), payload unchanged
    sys.state.borrow_mut().epoch = 1_750_090_000;
    assert!(engine.do_check().unwrap());
    assert_eq!(
        fs::read_to_string(&cfg.last_epoch_file).unwrap(),
        "1750000000\n",
        "Flash last_epoch_file must stay untouched on unchanged 24h+ refresh"
    );

    // 30 minutes later: replace feed with a sentinel domain; do_check must NOT re-fetch
    sys.state.borrow_mut().epoch = 1_750_091_800;
    sys.state.borrow_mut().feeds.insert(
        "https://mock.local/hosts".to_string(),
        "0.0.0.0 should-not-fetch1.com\n0.0.0.0 should-not-fetch2.com\n".to_string(),
    );
    assert!(engine.do_check().unwrap());
    let sys_hosts = fs::read_to_string(&cfg.system_hosts_file).unwrap();
    assert!(!sys_hosts.contains("should-not-fetch1.com"));

    let status = engine.do_status().unwrap();
    assert_ne!(status.next_update, "DUE_NOW");
    assert_eq!(status.next_update, "IN 0d 23h (autonomous)");

    let mut lu_rw = fs::metadata(&cfg.last_update_file).unwrap().permissions();
    #[allow(clippy::permissions_set_readonly_false)]
    lu_rw.set_readonly(false);
    let _ = fs::set_permissions(&cfg.last_update_file, lu_rw);
    let mut le_rw = fs::metadata(&cfg.last_epoch_file).unwrap().permissions();
    #[allow(clippy::permissions_set_readonly_false)]
    le_rw.set_readonly(false);
    let _ = fs::set_permissions(&cfg.last_epoch_file, le_rw);
}

#[test]
fn test_lock_guard_path_parity_self_pid_instant_wouldblock_and_safe_drop() {
    use crate::engine::LockGuard;
    use std::time::Instant;

    let ws = TempWorkspace::new("lock_parity_drop");
    let cfg = ws.config();
    let expected_lock_dir = ws.dir.join("homeshield.lock");

    // 1. Lock path matches scripts/adblock.sh (<parent>/homeshield.lock)
    {
        let guard = LockGuard::acquire(&cfg.paused_file).expect("acquire lock");
        assert!(expected_lock_dir.is_dir());
        assert_eq!(
            fs::read_to_string(expected_lock_dir.join("pid")).unwrap(),
            format!("{}\n", std::process::id())
        );

        // 2. Self-PID re-entry returns WouldBlock immediately (does not sleep 30s)
        let started = Instant::now();
        let err = match LockGuard::acquire(&cfg.paused_file) {
            Ok(_) => panic!("self-PID lock re-entry must fail with WouldBlock"),
            Err(err) => err,
        };
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(1),
            "self-PID lock conflict must return immediately"
        );
        drop(guard);
    }
    assert!(
        !expected_lock_dir.exists(),
        "normal Drop with matching PID must remove lock dir"
    );

    // 3. Safe Drop: if pid file is missing or owned by another PID, Drop must NOT delete lock_dir
    {
        let guard = LockGuard::acquire(&cfg.paused_file).expect("acquire lock");
        fs::remove_file(expected_lock_dir.join("pid")).unwrap();
        drop(guard);
    }
    assert!(
        expected_lock_dir.exists(),
        "Drop must NOT delete lock_dir when pid file is missing"
    );
    let _ = fs::remove_dir_all(&expected_lock_dir);

    {
        let guard = LockGuard::acquire(&cfg.paused_file).expect("acquire lock");
        fs::write(expected_lock_dir.join("pid"), "123456\n").unwrap();
        drop(guard);
    }
    assert!(
        expected_lock_dir.exists(),
        "Drop must NOT delete lock_dir when pid file belongs to another PID"
    );
    let _ = fs::remove_dir_all(&expected_lock_dir);
}

#[test]
fn test_do_check_flash_restore_fallthrough_when_update_fails_closed() {
    let ws = TempWorkspace::new("check_fallthrough");
    let mut cfg = ws.config();
    cfg.min_valid_lines = 5;
    cfg.block_canary_doh = false;
    cfg.block_apple_private_relay = false;

    fs::write(&cfg.backup_file, "0.0.0.0 fallback-ad.com\n").unwrap();
    fs::write(&cfg.system_hosts_file, "127.0.0.1 localhost\n").unwrap();

    // Connected + epoch=0 forces do_update_inner() attempt, which fails closed (empty feeds)
    let sys = MockSystem::new(1_750_000_000, true);
    let engine = AdblockEngine::new(cfg.clone(), sys.clone());
    assert!(engine.do_check().unwrap());

    let sys_hosts = fs::read_to_string(&cfg.system_hosts_file).unwrap();
    assert!(
        sys_hosts.contains("0.0.0.0 fallback-ad.com"),
        "do_check must fall through to Flash backup restore when update fails closed"
    );
    assert_eq!(sys.state.borrow().hup_count, 1);
}

#[test]
fn test_do_restart_force_applies_hosts_and_hup_when_already_active() {
    let ws = TempWorkspace::new("restart_force");
    let mut cfg = ws.config();
    cfg.min_valid_lines = 2;
    cfg.block_canary_doh = false;
    cfg.block_apple_private_relay = false;

    let sys = MockSystem::new(1_750_000_000, true);
    sys.state.borrow_mut().feeds.insert(
        "https://mock.local/hosts".to_string(),
        "0.0.0.0 restart-one.com\n0.0.0.0 restart-two.com\n".to_string(),
    );

    let engine = AdblockEngine::new(cfg.clone(), sys.clone());
    assert!(engine.do_update().unwrap());
    assert_eq!(sys.state.borrow().hup_count, 1);

    // do_start() when already active is a no-op
    assert!(engine.do_start().unwrap());
    assert_eq!(sys.state.borrow().hup_count, 1);

    // do_restart() must force-apply hosts and signal dnsmasq HUP even when already active
    assert!(engine.do_restart().unwrap());
    assert_eq!(sys.state.borrow().hup_count, 2);
}

#[test]
fn test_supervisor_fails_open_dns_rules_when_dnsmasq_is_down() {
    let ws = TempWorkspace::new("dnsmasq_fail_open");
    let cfg = ws.config();
    let sys = MockSystem::new(1_750_000_000, true);
    let mut sup = Supervisor::new(AdblockEngine::new(cfg, sys.clone()));
    sup.check_interval_secs = 999999;

    // 1. When dnsmasq is alive, transparent port-53 interception rules are installed
    sup.tick();
    assert!(!sys.state.borrow().existing_iptables_rules.is_empty());
    assert!(sys
        .state
        .borrow()
        .existing_iptables_rules
        .iter()
        .any(|r| r.contains(&"REDIRECT".to_string()) && r.contains(&"53".to_string())));

    // 2. When dnsmasq crashes/stops, port-53 REDIRECT & IPv6 port-53 REJECT rules are removed (fail-open)
    sys.state.borrow_mut().dnsmasq_alive = false;
    sup.ensure_firewall_and_routing();
    assert!(
        !sys.state
            .borrow()
            .existing_iptables_rules
            .iter()
            .any(|r| r.contains(&"REDIRECT".to_string()) && r.contains(&"53".to_string())),
        "port-53 REDIRECT must be removed when dnsmasq is down"
    );

    // 3. When dnsmasq recovers, rules are automatically re-installed
    sys.state.borrow_mut().dnsmasq_alive = true;
    sup.ensure_firewall_and_routing();
    assert!(sys
        .state
        .borrow()
        .existing_iptables_rules
        .iter()
        .any(|r| r.contains(&"REDIRECT".to_string()) && r.contains(&"53".to_string())));
}

#[test]
fn test_large_ram_hosts_reclaimed_when_backup_valid_on_start() {
    let ws = TempWorkspace::new("ram_reclaim_on_start");
    let cfg = ws.config();
    fs::write(&cfg.base_hosts_file, "127.0.0.1 localhost\n").unwrap();
    let big_payload = "0.0.0.0 a.test.example.com\n".repeat(45_000); // > 1 MiB
    assert!(big_payload.len() as u64 >= 1_048_576);
    fs::write(&cfg.backup_file, &big_payload).unwrap();
    fs::write(&cfg.ram_hosts_file, &big_payload).unwrap();
    fs::write(&cfg.paused_file, "\n").unwrap();

    let sys = MockSystem::new(1_750_000_000, true);
    let engine = AdblockEngine::new(cfg.clone(), sys);
    assert!(engine.do_start().unwrap());
    assert!(!cfg.ram_hosts_file.exists());
    assert!(cfg.system_hosts_file.exists());
    assert!(
        fs::metadata(&cfg.system_hosts_file).unwrap().len() >= big_payload.len() as u64,
        "system_hosts_file must keep active dual-stack entries after ram reclaim"
    );
}

fn configure_test_supervisor(sup: &mut Supervisor<MockSystem>, ws: &TempWorkspace) {
    sup.deceive_conf_path = ws.dir.join("deceive.conf");
    sup.ip_forward_path = ws.dir.join("ip_forward");
    if !sup.ip_forward_path.exists() {
        fs::write(&sup.ip_forward_path, "1\n").unwrap();
    }
    sup.heal_log_path = ws.dir.join("homeshield-heal.log");
    sup.last_autoreboot_path = ws.dir.join("homeshield.last_autoreboot");
    sup.kill_switch_path = ws.dir.join("homeshield.disable");
    sup.forensics_dir = ws.dir.join("hs-forensics");
    sup.mem_log_path = ws.dir.join("hs-mem.log");
    sup.meminfo_path = ws.dir.join("meminfo");
    sup.blackbox_dir = ws.dir.join("hs-blackbox");
    sup.proc_stat_path = ws.dir.join("proc_stat");
    sup.proc_uptime_path = ws.dir.join("proc_uptime");
    sup.proc_net_dev_path = ws.dir.join("proc_net_dev");
    sup.proc_loadavg_path = ws.dir.join("proc_loadavg");
    sup.sys_net_dir = ws.dir.join("sys_net");
    sup.sys_leds_dir = ws.dir.join("sys_leds");
    sup.conntrack_count_path = ws.dir.join("nf_conntrack_count");
    sup.conntrack_max_path = ws.dir.join("nf_conntrack_max");
    sup.check_interval_secs = 999_999;
}

#[test]
fn test_deceive_heal_requires_two_hits_and_cleans_only_matching_rules() {
    let ws = TempWorkspace::new("deceive_two_hits");
    let cfg = ws.config();
    let sys = MockSystem::new(1_750_000_000, true);
    {
        let mut st = sys.state.borrow_mut();
        st.wan_ip_route_stdout = "default via 100.98.107.1 dev ppp0\n".to_string();
        st.ping_ok = true;
        // Stuck firmware DNAT rules (443, 80, 53) + HomeShield REDIRECT 53 + unrelated DNAT 8080 + INPUT ICMP DROP
        st.existing_iptables_rules.push(vec![
            "iptables".into(),
            "nat".into(),
            "PREROUTING".into(),
            "-i".into(),
            "br0".into(),
            "-p".into(),
            "tcp".into(),
            "--dport".into(),
            "443".into(),
            "-j".into(),
            "DNAT".into(),
            "--to-destination".into(),
            "192.168.1.1".into(),
        ]);
        st.existing_iptables_rules.push(vec![
            "iptables".into(),
            "nat".into(),
            "PREROUTING".into(),
            "-i".into(),
            "br0".into(),
            "-p".into(),
            "tcp".into(),
            "--dport".into(),
            "80".into(),
            "-j".into(),
            "DNAT".into(),
            "--to-destination".into(),
            "192.168.1.1".into(),
        ]);
        st.existing_iptables_rules.push(vec![
            "iptables".into(),
            "nat".into(),
            "PREROUTING".into(),
            "-i".into(),
            "br0".into(),
            "-p".into(),
            "udp".into(),
            "--dport".into(),
            "53".into(),
            "-j".into(),
            "DNAT".into(),
            "--to-destination".into(),
            "192.168.1.1".into(),
        ]);
        st.existing_iptables_rules.push(vec![
            "iptables".into(),
            "nat".into(),
            "PREROUTING".into(),
            "-i".into(),
            "br0".into(),
            "-p".into(),
            "udp".into(),
            "--dport".into(),
            "53".into(),
            "-j".into(),
            "REDIRECT".into(),
            "--to-ports".into(),
            "53".into(),
        ]);
        st.existing_iptables_rules.push(vec![
            "iptables".into(),
            "nat".into(),
            "PREROUTING".into(),
            "-p".into(),
            "tcp".into(),
            "--dport".into(),
            "8080".into(),
            "-j".into(),
            "DNAT".into(),
            "--to-destination".into(),
            "192.168.1.50".into(),
        ]);
        st.existing_iptables_rules.push(vec![
            "iptables".into(),
            "filter".into(),
            "INPUT".into(),
            "-i".into(),
            "br0".into(),
            "-p".into(),
            "icmp".into(),
            "--icmp-type".into(),
            "8".into(),
            "-j".into(),
            "DROP".into(),
        ]);
    }

    let mut sup = Supervisor::new(AdblockEngine::new(cfg, sys.clone()));
    configure_test_supervisor(&mut sup, &ws);
    fs::write(
        &sup.deceive_conf_path,
        "Enable  1\nIPv4Addr 10.10.10.10\nIPv6Addr fe80::1\n",
    )
    .unwrap();

    // 1st detection: records hit=1, does NOT heal yet
    sup.heal_deceive_mode();
    assert_eq!(sup.deceive_consecutive_hits, 1);
    assert_eq!(sys.state.borrow().hup_count, 0);
    assert!(fs::read_to_string(&sup.deceive_conf_path)
        .unwrap()
        .contains("Enable  1"));
    assert!(!sup.heal_log_path.exists());

    // 2nd consecutive detection: runs primary heal
    sup.heal_deceive_mode();
    assert_eq!(sup.deceive_consecutive_hits, 0);
    assert_eq!(sys.state.borrow().hup_count, 1);

    let healed_conf = fs::read_to_string(&sup.deceive_conf_path).unwrap();
    assert!(healed_conf.contains("Enable  0"));
    assert!(!healed_conf.contains("Enable  1"));
    assert!(healed_conf.contains("IPv4Addr 10.10.10.10"));
    assert!(healed_conf.contains("IPv6Addr fe80::1"));

    let st = sys.state.borrow();
    // Matching captive DNAT + ICMP DROP rules deleted
    assert!(!st
        .existing_iptables_rules
        .iter()
        .any(|r| r.contains(&"192.168.1.1".to_string())));
    assert!(!st
        .existing_iptables_rules
        .iter()
        .any(|r| r.contains(&"icmp".to_string()) && r.contains(&"DROP".to_string())));
    // HomeShield REDIRECT 53 and unrelated 8080 DNAT remain untouched
    assert!(st
        .existing_iptables_rules
        .iter()
        .any(|r| r.contains(&"REDIRECT".to_string()) && r.contains(&"53".to_string())));
    assert!(st
        .existing_iptables_rules
        .iter()
        .any(|r| r.contains(&"192.168.1.50".to_string()) && r.contains(&"8080".to_string())));
    drop(st);

    let log = fs::read_to_string(&sup.heal_log_path).unwrap();
    assert!(log.contains("primary deceive heal"));
}

#[test]
fn test_deceive_heal_wan_down_resets_and_never_reboots() {
    let ws = TempWorkspace::new("deceive_wan_down");
    let mut cfg = ws.config();
    cfg.auto_reboot = true;
    let sys = MockSystem::new(1_750_000_000, false);
    sys.state.borrow_mut().dns_probe_result = Some(Ok(Some("10.10.10.10".to_string())));

    let mut sup = Supervisor::new(AdblockEngine::new(cfg, sys.clone()));
    configure_test_supervisor(&mut sup, &ws);
    fs::write(&sup.deceive_conf_path, "Enable 1\n").unwrap();
    sup.deceive_consecutive_hits = 1;
    sup.heal_fail_count = 3;

    // Case 1: no default ppp0 route -> WAN down
    sup.heal_deceive_mode();
    assert_eq!(sup.deceive_consecutive_hits, 0);
    assert_eq!(sys.state.borrow().hup_count, 0);
    assert!(
        !sup.deceive_conf_path.exists()
            || fs::read_to_string(&sup.deceive_conf_path)
                .unwrap()
                .contains("Enable 1")
    );
    assert!(!sys
        .state
        .borrow()
        .recorded_commands
        .iter()
        .any(|(p, _)| p == "reboot" || p == "/sbin/reboot"));

    // Case 2: ppp0 default route present, but ping to 8.8.8.8 fails -> WAN down
    {
        let mut st = sys.state.borrow_mut();
        st.wan_ip_route_stdout = "default via 100.98.107.1 dev ppp0\n".to_string();
        st.ping_ok = false;
    }
    sup.deceive_consecutive_hits = 1;
    sup.heal_fail_count = 5;
    sup.heal_deceive_mode();
    assert_eq!(sup.deceive_consecutive_hits, 0);
    assert_eq!(sys.state.borrow().hup_count, 0);
    assert!(!sys
        .state
        .borrow()
        .recorded_commands
        .iter()
        .any(|(p, _)| p == "reboot" || p == "/sbin/reboot"));
}

#[test]
fn test_g4_s4_only_does_not_heal_hup_or_reboot_and_s3_alone_heals() {
    let ws = TempWorkspace::new("g4_s4_only");
    let mut cfg = ws.config();
    cfg.auto_reboot = true;
    let sys = MockSystem::new(1_750_000_000, true);
    {
        let mut st = sys.state.borrow_mut();
        st.wan_ip_route_stdout = "default dev ppp0\n".to_string();
        st.ping_ok = true;
        st.dns_probe_result = Some(Ok(Some("10.10.10.10".to_string())));
    }

    let mut sup = Supervisor::new(AdblockEngine::new(cfg, sys.clone()));
    configure_test_supervisor(&mut sup, &ws);
    sup.heal_fail_count = 2;

    // S4 alone (10.10.10.10) without S1/S2/S3 must NOT heal, HUP, increment fail count, or reboot
    for _ in 0..4 {
        sup.heal_deceive_mode();
    }
    assert_eq!(sys.state.borrow().hup_count, 0);
    assert_eq!(sup.heal_fail_count, 0);
    assert!(!sup.forensics_dir.exists());
    assert!(!sys
        .state
        .borrow()
        .recorded_commands
        .iter()
        .any(|(p, _)| p == "reboot" || p == "/sbin/reboot"));
    let log = fs::read_to_string(&sup.heal_log_path).unwrap();
    assert!(log.contains("[warn]"));
    assert!(log.contains("10.10.10.10"));

    // S4 alone returning Err(TimedOut) also logs warning only without HUP/fail_count/reboot
    sys.state.borrow_mut().dns_probe_result = Some(Err(io::ErrorKind::TimedOut));
    sup.heal_deceive_mode();
    assert_eq!(sys.state.borrow().hup_count, 0);
    assert_eq!(sup.heal_fail_count, 0);

    // S3 alone (INPUT icmp DROP) + WAN_UP + 2 consecutive hits DOES trigger heal
    sys.state.borrow_mut().dns_probe_result = Some(Ok(Some("142.250.204.238".to_string())));
    sys.state.borrow_mut().existing_iptables_rules.push(vec![
        "iptables".into(),
        "filter".into(),
        "INPUT".into(),
        "-i".into(),
        "br0".into(),
        "-p".into(),
        "icmp".into(),
        "--icmp-type".into(),
        "8".into(),
        "-j".into(),
        "DROP".into(),
    ]);
    sup.heal_deceive_mode();
    assert_eq!(sup.deceive_consecutive_hits, 1);
    assert_eq!(sys.state.borrow().hup_count, 0);

    sup.heal_deceive_mode();
    assert_eq!(sup.deceive_consecutive_hits, 0);
    assert_eq!(sys.state.borrow().hup_count, 1);
    assert_eq!(sup.heal_fail_count, 0);
    assert!(!sys
        .state
        .borrow()
        .existing_iptables_rules
        .iter()
        .any(|r| r.contains(&"icmp".to_string()) && r.contains(&"DROP".to_string())));
}

#[test]
fn test_g2_post_heal_dns_probe_warnings_do_not_mark_primary_repair_failed() {
    let ws = TempWorkspace::new("g2_post_heal_dns");
    let mut cfg = ws.config();
    cfg.auto_reboot = true;
    let sys = MockSystem::new(1_750_000_000, true);
    {
        let mut st = sys.state.borrow_mut();
        st.wan_ip_route_stdout = "default via 100.98.107.1 dev ppp0\n".to_string();
        st.ping_ok = true;
    }

    let mut sup = Supervisor::new(AdblockEngine::new(cfg, sys.clone()));
    configure_test_supervisor(&mut sup, &ws);

    // 1. A poisoned loopback probe is diagnostic only after the primary signals clear.
    sys.state.borrow_mut().dns_probe_result = Some(Ok(Some("10.10.10.10".to_string())));
    fs::write(&sup.deceive_conf_path, "Enable  1\n").unwrap();
    sup.heal_deceive_mode();
    sup.heal_deceive_mode();
    assert_eq!(sup.heal_fail_count, 0);
    assert!(!sys
        .state
        .borrow()
        .recorded_commands
        .iter()
        .any(|(p, _)| p == "reboot" || p == "/sbin/reboot"));
    let log1 = fs::read_to_string(&sup.heal_log_path).unwrap();
    assert!(log1.contains("post-heal S4 DNS probe"));
    assert!(log1.contains("10.10.10.10"));

    // 2. A loopback socket error is not treated as a failed firewall/forwarding repair.
    sys.state.borrow_mut().dns_probe_result = Some(Err(io::ErrorKind::TimedOut));
    fs::write(&sup.deceive_conf_path, "Enable  1\n").unwrap();
    sup.heal_deceive_mode();
    sup.heal_deceive_mode();
    assert_eq!(sup.heal_fail_count, 0);
    let log2 = fs::read_to_string(&sup.heal_log_path).unwrap();
    assert!(log2.contains("loopback DNS probe failed"));

    // 3. A healthy loopback probe leaves the primary recovery counter clear.
    sup.heal_fail_count = 2;
    sys.state.borrow_mut().dns_probe_result = Some(Ok(Some("142.250.204.238".to_string())));
    fs::write(&sup.deceive_conf_path, "Enable  1\n").unwrap();
    sup.heal_deceive_mode();
    sup.heal_deceive_mode();
    assert_eq!(sup.heal_fail_count, 0);

    // 4. Post-heal DNS returns Ok(None) (mock unimplemented) -> resets heal_fail_count = 0
    sup.heal_fail_count = 2;
    sys.state.borrow_mut().dns_probe_result = None;
    fs::write(&sup.deceive_conf_path, "Enable  1\n").unwrap();
    sup.heal_deceive_mode();
    sup.heal_deceive_mode();
    assert_eq!(sup.heal_fail_count, 0);
}

#[test]
fn test_tick_captures_ip_forward_zero_in_blackbox_before_self_heal() {
    let ws = TempWorkspace::new("bb_pre_heal");
    let cfg = ws.config();
    let sys = MockSystem::new(1_798_000_000, true);
    {
        let mut st = sys.state.borrow_mut();
        st.wan_ip_route_stdout = "default via 100.98.0.1 dev ppp0\n".to_string();
        st.ping_ok = true;
    }

    let mut sup = Supervisor::new(AdblockEngine::new(cfg.clone(), sys));
    configure_test_supervisor(&mut sup, &ws);
    fs::write(&sup.proc_stat_path, "btime 1797999000\n").unwrap();
    fs::write(&sup.proc_uptime_path, "1000.50 900.00\n").unwrap();
    fs::write(&sup.deceive_conf_path, "Enable  0\n").unwrap();
    fs::write(&sup.ip_forward_path, "0\n").unwrap();
    fs::write(&cfg.paused_file, "1\n").unwrap();
    sup.tick_count = 0;
    sup.firewall_tick_stride = 100;
    sup.heal_tick_stride = 12;
    sup.mem_tick_stride = 60;
    sup.checked_once = true;

    sup.tick();

    // Self-heal restored ip_forward=1
    assert_eq!(
        fs::read_to_string(&sup.ip_forward_path).unwrap().trim(),
        "1"
    );
    // Blackbox captured the pre-heal ip_forward=0 state BEFORE self-heal mutated it
    let bb_files: Vec<_> = fs::read_dir(&sup.blackbox_dir)
        .unwrap()
        .filter_map(|e| e.ok().map(|d| d.path()))
        .filter(|p| {
            let n = p.file_name().and_then(|x| x.to_str()).unwrap_or("");
            n.starts_with("bb-") && n.ends_with(".json")
        })
        .collect();
    assert_eq!(bb_files.len(), 1);
    let raw = fs::read_to_string(&bb_files[0]).unwrap();
    assert!(raw.contains("\"status\":\"open\""), "raw={raw}");
    assert!(raw.contains("\"ip_forward\":0"), "raw={raw}");
    assert!(raw.contains("\"ip_forward_zero\""), "raw={raw}");

    // Next healthy heal tick seals the open record with AFTER state & diff (in_place_recovery)
    sup.tick_count = 12;
    sup.tick();
    let sealed = fs::read_to_string(&bb_files[0]).unwrap();
    assert!(
        sealed.contains("\"status\":\"complete\""),
        "sealed={sealed}"
    );
    assert!(
        sealed.contains("\"recovery_mode\":\"in_place_recovery\""),
        "sealed={sealed}"
    );
    assert!(sealed.contains("\"ip_forward: 0 -> 1\""), "sealed={sealed}");
}

#[test]
fn test_blackbox_survives_simulated_reboot_and_seals_before_after_to_axiom() {
    let ws = TempWorkspace::new("bb_reboot_ship");
    let mut cfg = ws.config();
    cfg.axiom_ingest_url = Some("https://axiom.local/v1/ingest/test".to_string());
    cfg.axiom_token = Some("xaat-test-token".to_string());
    let sys = MockSystem::new(1_798_000_500, false);
    {
        let mut st = sys.state.borrow_mut();
        st.wan_ip_route_stdout.clear();
        st.ping_ok = false;
        st.curl_http_status = None; // offline during outage
    }

    // 1. Pre-reboot: WAN is down after uptime > 180s -> persists OPEN blackbox to Flash
    let mut sup1 = Supervisor::new(AdblockEngine::new(cfg.clone(), sys.clone()));
    configure_test_supervisor(&mut sup1, &ws);
    fs::write(&sup1.proc_stat_path, "btime 1798000000\n").unwrap();
    fs::write(&sup1.proc_uptime_path, "500.00 400.00\n").unwrap();
    fs::write(&sup1.ip_forward_path, "1\n").unwrap();
    sup1.probe_and_record_blackbox();

    // 2. Simulated manual power-cycle reboot: new Supervisor, newer boot_epoch, WAN restored, curl 200
    {
        let mut st = sys.state.borrow_mut();
        st.epoch = 1_798_000_700;
        st.wan_ip_route_stdout = "default via 100.98.0.1 dev ppp0\n".to_string();
        st.ping_ok = true;
        st.curl_http_status = Some("200".to_string());
        st.recorded_commands.clear();
    }
    let mut sup2 = Supervisor::new(AdblockEngine::new(cfg, sys.clone()));
    configure_test_supervisor(&mut sup2, &ws);
    fs::write(&sup2.proc_stat_path, "btime 1798000650\n").unwrap();
    fs::write(&sup2.proc_uptime_path, "50.00 40.00\n").unwrap();
    fs::write(&sup2.ip_forward_path, "1\n").unwrap();

    sup2.probe_and_record_blackbox();

    // Verify curl shipped COMPLETE bundle, file is retained on disk, and history5.jsonl updated
    assert!(sys
        .state
        .borrow()
        .recorded_commands
        .iter()
        .any(|(p, _)| p == "curl"));
    let dump = sup2.dump_blackbox_json();
    assert!(dump.contains("\"status\":\"complete\""), "dump={dump}");
    assert!(
        dump.contains("\"recovery_mode\":\"reboot_or_manual_power_cycle\""),
        "dump={dump}"
    );
    assert!(dump.contains("\"cloud_backed_up\":true"), "dump={dump}");
    assert!(
        dump.contains("\"shipped_ids\":[\"bb-001798000500-0001:complete\"]"),
        "dump={dump}"
    );
}

#[test]
fn test_blackbox_three_full_five_history_ring_and_immediate_open_shipping() {
    let ws = TempWorkspace::new("bb_ring_3_5");
    let mut cfg = ws.config();
    cfg.axiom_ingest_url = Some("https://axiom.local/v1/ingest/test".to_string());
    cfg.axiom_token = Some("xaat-test-token".to_string());
    let sys = MockSystem::new(1_798_000_000, true);
    {
        let mut st = sys.state.borrow_mut();
        st.wan_ip_route_stdout = "default via 100.98.0.1 dev ppp0\n".to_string();
        st.ping_ok = true;
        st.curl_http_status = Some("200".to_string());
    }

    let mut sup = Supervisor::new(AdblockEngine::new(cfg, sys.clone()));
    configure_test_supervisor(&mut sup, &ws);
    fs::write(&sup.proc_stat_path, "btime 1797999000\n").unwrap();
    fs::write(&sup.proc_uptime_path, "1000.00 900.00\n").unwrap();

    for i in 0..5u64 {
        sys.state.borrow_mut().epoch = 1_798_000_000 + i * 700;
        fs::write(&sup.ip_forward_path, "0\n").unwrap();
        sup.probe_and_record_blackbox();
        // Immediate OPEN shipping while fault is active
        assert!(sys
            .state
            .borrow()
            .recorded_commands
            .iter()
            .any(|(p, _)| p == "curl"));
        // Heal and seal
        sys.state.borrow_mut().epoch = 1_798_000_060 + i * 700;
        fs::write(&sup.ip_forward_path, "1\n").unwrap();
        sup.probe_and_record_blackbox();
    }

    let bb_count = fs::read_dir(&sup.blackbox_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| {
            let n = e.file_name().to_string_lossy().into_owned();
            n.starts_with("bb-") && n.ends_with(".json")
        })
        .count();
    assert_eq!(bb_count, 3);
    let hist = fs::read_to_string(sup.blackbox_dir.join("history5.jsonl")).unwrap();
    assert_eq!(hist.lines().count(), 5);
}

#[test]
fn test_blackbox_flash_wear_guardrails_cooldown_daily_cap_and_dry_run() {
    let ws = TempWorkspace::new("bb_wear");
    let mut cfg = ws.config();
    cfg.dry_run = true;
    let sys = MockSystem::new(1_798_000_000, true);
    {
        let mut st = sys.state.borrow_mut();
        st.wan_ip_route_stdout = "default via 100.98.0.1 dev ppp0\n".to_string();
        st.ping_ok = true;
    }

    let mut sup = Supervisor::new(AdblockEngine::new(cfg, sys.clone()));
    configure_test_supervisor(&mut sup, &ws);
    fs::write(&sup.ip_forward_path, "0\n").unwrap();

    // 1. DRY_RUN=1 performs zero Flash writes
    sup.probe_and_record_blackbox();
    assert!(!sup.blackbox_dir.exists());
    assert!(fs::read_to_string(&sup.heal_log_path)
        .unwrap()
        .contains("[DRY_RUN] would persist blackbox"));

    // 2. Live mode: same reason within 600s cooldown is skipped
    sup.engine.config.dry_run = false;
    sup.probe_and_record_blackbox();
    assert_eq!(sup.blackbox_seq, 1);
    sys.state.borrow_mut().epoch = 1_798_000_120; // +120s (< 600s)
    sup.probe_and_record_blackbox();
    assert_eq!(sup.blackbox_seq, 1);

    // 3. New reason after 60s floor is persisted
    fs::write(&sup.deceive_conf_path, "Enable  1\n").unwrap();
    sup.probe_and_record_blackbox();
    assert_eq!(sup.blackbox_seq, 2);

    // 4. Daily cap of 12 writes/day blocks further writes
    sup.blackbox_writes_24h = vec![1_798_000_000; 12];
    sys.state.borrow_mut().epoch = 1_798_001_000;
    sup.probe_and_record_blackbox();
    assert_eq!(sup.blackbox_seq, 2);
}

#[test]
fn test_blackbox_detects_wifi_down_error_spike_conntrack_leds_loadavg_and_dmesg() {
    let ws = TempWorkspace::new("bb_wifi_leds");
    let cfg = ws.config();
    let sys = MockSystem::new(1_798_000_000, true);
    {
        let mut st = sys.state.borrow_mut();
        st.wan_ip_route_stdout = "default via 100.98.0.1 dev ppp0\n".to_string();
        st.ping_ok = true;
        st.dmesg_stdout = "wlan5: DFS radar detected on channel 52\nnoise line\n".to_string();
    }

    let mut sup = Supervisor::new(AdblockEngine::new(cfg.clone(), sys.clone()));
    configure_test_supervisor(&mut sup, &ws);
    fs::write(&sup.ip_forward_path, "1\n").unwrap();
    fs::write(&sup.proc_stat_path, "btime 1797999000\n").unwrap();
    fs::write(&sup.proc_uptime_path, "1000.00 900.00\n").unwrap();
    fs::write(&sup.proc_loadavg_path, "0.42 0.35 0.28 1/90 1234\n").unwrap();
    fs::write(&cfg.system_hosts_file, "127.0.0.1 localhost\n").unwrap();
    fs::write(
        &sup.resolv_proxy_path,
        "nameserver 1.1.1.2\nnameserver 9.9.9.9\n",
    )
    .unwrap();
    fs::write(&sup.conntrack_count_path, "9000\n").unwrap();
    fs::write(&sup.conntrack_max_path, "10000\n").unwrap();

    fs::create_dir_all(sup.sys_net_dir.join("wlan5")).unwrap();
    fs::write(sup.sys_net_dir.join("wlan5/carrier"), "0\n").unwrap();
    fs::write(sup.sys_net_dir.join("wlan5/operstate"), "down\n").unwrap();
    fs::create_dir_all(sup.sys_leds_dir.join("pon")).unwrap();
    fs::write(sup.sys_leds_dir.join("pon/brightness"), "1\n").unwrap();

    sup.wifi_seen_up = true;
    sup.last_wifi_err_totals = vec![("wlan5".to_string(), 0)];
    fs::write(
        &sup.proc_net_dev_path,
        "Inter-|   Receive                                                |  Transmit\n\
         face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n\
         wlan5: 1000 100 600 0 0 0 0 0 2000 200 0 0 0 0 0 0\n\
         ppp0: 5000 50 0 0 0 0 0 0 4000 40 0 0 0 0 0 0\n",
    )
    .unwrap();

    sup.probe_and_record_blackbox();
    let dump = sup.dump_blackbox_json();
    assert!(dump.contains("conntrack_high"), "dump={dump}");
    assert!(dump.contains("wifi_carrier_down"), "dump={dump}");
    assert!(dump.contains("wifi_err_spike"), "dump={dump}");
    assert!(
        dump.contains("\"name\":\"pon\",\"brightness\":1"),
        "dump={dump}"
    );
    assert!(
        dump.contains("\"loadavg\":\"0.42 0.35 0.28\""),
        "dump={dump}"
    );
    assert!(
        dump.contains("\"default_route\":\"default dev ppp0\""),
        "dump={dump}"
    );
    assert!(
        !dump.contains("100.98.0.1"),
        "gateway IP must not leak: {dump}"
    );
    assert!(dump.contains("DFS radar detected"), "dump={dump}");
}

#[test]
fn test_last_resort_autoreboot_respects_flag_threshold_and_6h_backoff() {
    let ws = TempWorkspace::new("autoreboot_policy");
    let mut cfg = ws.config();
    cfg.auto_reboot = false;

    let sys = MockSystem::new(1_750_000_000, true);
    {
        let mut st = sys.state.borrow_mut();
        st.wan_ip_route_stdout = "default via 100.98.107.1 dev ppp0\n".to_string();
        st.ping_ok = true;
        st.dns_probe_result = Some(Ok(Some("10.10.10.10".to_string())));
        st.reboot_succeeds = false; // also exercises /sbin/reboot fallback when enabled
        st.reassert_dnat_after_delete = true;
        st.existing_iptables_rules.push(vec![
            "iptables".into(),
            "nat".into(),
            "PREROUTING".into(),
            "-i".into(),
            "br0".into(),
            "-p".into(),
            "tcp".into(),
            "--dport".into(),
            "443".into(),
            "-j".into(),
            "DNAT".into(),
            "--to-destination".into(),
            "192.168.1.1:443".into(),
        ]);
    }

    // 1. auto_reboot == false: even after 4 failed G4+G2 cycles, never reboots
    let mut sup = Supervisor::new(AdblockEngine::new(cfg.clone(), sys.clone()));
    configure_test_supervisor(&mut sup, &ws);
    for _ in 0..4 {
        fs::write(&sup.deceive_conf_path, "Enable  1\n").unwrap();
        sup.heal_deceive_mode();
        sup.heal_deceive_mode();
    }
    assert_eq!(sup.heal_fail_count, 4);
    assert!(!sys
        .state
        .borrow()
        .recorded_commands
        .iter()
        .any(|(p, _)| p == "reboot" || p == "/sbin/reboot"));
    assert!(fs::read_to_string(&sup.heal_log_path)
        .unwrap()
        .contains("manual approval is required"));

    // 2. auto_reboot == true: cycles 1 & 2 do not reboot; cycle 3 triggers reboot + fallback /sbin/reboot
    cfg.auto_reboot = true;
    let sys2 = MockSystem::new(1_750_000_000, true);
    {
        let mut st = sys2.state.borrow_mut();
        st.wan_ip_route_stdout = "default via 100.98.107.1 dev ppp0\n".to_string();
        st.ping_ok = true;
        st.dns_probe_result = Some(Ok(Some("10.10.10.10".to_string())));
        st.reboot_succeeds = false;
        st.reassert_dnat_after_delete = true;
        st.existing_iptables_rules.push(vec![
            "iptables".into(),
            "nat".into(),
            "PREROUTING".into(),
            "-i".into(),
            "br0".into(),
            "-p".into(),
            "tcp".into(),
            "--dport".into(),
            "443".into(),
            "-j".into(),
            "DNAT".into(),
            "--to-destination".into(),
            "192.168.1.1:443".into(),
        ]);
    }
    let mut sup2 = Supervisor::new(AdblockEngine::new(cfg, sys2.clone()));
    configure_test_supervisor(&mut sup2, &ws);

    for _ in 0..2 {
        fs::write(&sup2.deceive_conf_path, "Enable  1\n").unwrap();
        sup2.heal_deceive_mode();
        sup2.heal_deceive_mode();
    }
    assert_eq!(sup2.heal_fail_count, 2);
    assert!(!sys2
        .state
        .borrow()
        .recorded_commands
        .iter()
        .any(|(p, _)| p == "reboot" || p == "/sbin/reboot"));

    fs::write(&sup2.deceive_conf_path, "Enable  1\n").unwrap();
    sup2.heal_deceive_mode();
    sup2.heal_deceive_mode();
    assert_eq!(sup2.heal_fail_count, 0);
    assert_eq!(
        fs::read_to_string(&sup2.last_autoreboot_path).unwrap(),
        "1750000000\n"
    );
    {
        let st = sys2.state.borrow();
        assert!(st.recorded_commands.iter().any(|(p, _)| p == "reboot"));
        assert!(st
            .recorded_commands
            .iter()
            .any(|(p, _)| p == "/sbin/reboot"));
    }

    // 3. Within 6h (21599s elapsed): even 3 more failed cycles must NOT reboot
    sys2.state.borrow_mut().recorded_commands.clear();
    sys2.state.borrow_mut().epoch = 1_750_000_000 + 21_599;
    for _ in 0..3 {
        fs::write(&sup2.deceive_conf_path, "Enable  1\n").unwrap();
        sup2.heal_deceive_mode();
        sup2.heal_deceive_mode();
    }
    assert_eq!(sup2.heal_fail_count, 3);
    assert!(!sys2
        .state
        .borrow()
        .recorded_commands
        .iter()
        .any(|(p, _)| p == "reboot" || p == "/sbin/reboot"));

    // 4. At 6h (21600s elapsed): next cycle with fail_count >= 3 DOES reboot
    sys2.state.borrow_mut().epoch = 1_750_000_000 + 21_600;
    sys2.state.borrow_mut().reboot_succeeds = true;
    fs::write(&sup2.deceive_conf_path, "Enable  1\n").unwrap();
    sup2.heal_deceive_mode();
    sup2.heal_deceive_mode();
    assert_eq!(
        fs::read_to_string(&sup2.last_autoreboot_path).unwrap(),
        "1750021600\n"
    );
    assert!(sys2
        .state
        .borrow()
        .recorded_commands
        .iter()
        .any(|(p, _)| p == "reboot"));
}

#[test]
fn test_kill_switch_skips_heal_enforcement_and_reboot() {
    let ws = TempWorkspace::new("kill_switch");
    let mut cfg = ws.config();
    cfg.auto_reboot = true;
    let sys = MockSystem::new(1_750_000_000, true);
    {
        let mut st = sys.state.borrow_mut();
        st.wan_ip_route_stdout = "default via 100.98.107.1 dev ppp0\n".to_string();
        st.ping_ok = true;
        st.existing_iptables_rules.push(vec![
            "iptables".into(),
            "nat".into(),
            "PREROUTING".into(),
            "-i".into(),
            "br0".into(),
            "-p".into(),
            "tcp".into(),
            "--dport".into(),
            "443".into(),
            "-j".into(),
            "DNAT".into(),
            "--to-destination".into(),
            "192.168.1.1".into(),
        ]);
    }

    let mut sup = Supervisor::new(AdblockEngine::new(cfg, sys.clone()));
    configure_test_supervisor(&mut sup, &ws);
    fs::write(&sup.deceive_conf_path, "Enable  1\n").unwrap();
    fs::write(&sup.kill_switch_path, "disabled by operator\n").unwrap();
    sup.deceive_consecutive_hits = 1;
    sup.heal_fail_count = 3;

    // Both direct heal_deceive_mode() and tick() must return cleanly without any changes
    sup.heal_deceive_mode();
    sup.tick();

    assert_eq!(sys.state.borrow().hup_count, 0);
    assert!(sys.state.borrow().recorded_commands.is_empty());
    assert!(fs::read_to_string(&sup.deceive_conf_path)
        .unwrap()
        .contains("Enable  1"));
    assert!(!sup.forensics_dir.exists());
    assert!(!sup.last_autoreboot_path.exists());
    assert_eq!(sup.deceive_consecutive_hits, 1);

    // Removing kill switch restores normal healing
    fs::remove_file(&sup.kill_switch_path).unwrap();
    sup.heal_deceive_mode();
    assert_eq!(sys.state.borrow().hup_count, 1);
    assert!(fs::read_to_string(&sup.deceive_conf_path)
        .unwrap()
        .contains("Enable  0"));
}

#[test]
fn test_dry_run_writes_forensics_and_logs_without_mutating() {
    let ws = TempWorkspace::new("dry_run_mode");
    let mut cfg = ws.config();
    cfg.dry_run = true;
    cfg.auto_reboot = true;
    fs::write(&cfg.system_hosts_file, "127.0.0.1 localhost\n").unwrap();

    let sys = MockSystem::new(1_750_000_000, true);
    {
        let mut st = sys.state.borrow_mut();
        st.wan_ip_route_stdout = "default via 100.98.107.1 dev ppp0\n".to_string();
        st.ping_ok = true;
        st.existing_iptables_rules.push(vec![
            "iptables".into(),
            "nat".into(),
            "PREROUTING".into(),
            "-i".into(),
            "br0".into(),
            "-p".into(),
            "tcp".into(),
            "--dport".into(),
            "443".into(),
            "-j".into(),
            "DNAT".into(),
            "--to-destination".into(),
            "192.168.1.1".into(),
        ]);
        st.existing_iptables_rules.push(vec![
            "iptables".into(),
            "filter".into(),
            "INPUT".into(),
            "-i".into(),
            "br0".into(),
            "-p".into(),
            "icmp".into(),
            "--icmp-type".into(),
            "8".into(),
            "-j".into(),
            "DROP".into(),
        ]);
    }

    let mut sup = Supervisor::new(AdblockEngine::new(cfg, sys.clone()));
    configure_test_supervisor(&mut sup, &ws);
    fs::write(&sup.deceive_conf_path, "Enable  1\nIPv4Addr 10.10.10.10\n").unwrap();
    sup.heal_fail_count = 3;

    // Hit 1: no snapshot yet
    sup.heal_deceive_mode();
    assert!(!sup.forensics_dir.exists());

    // Hit 2: triggers dry-run log + forensic snapshot, zero mutations
    sup.heal_deceive_mode();

    assert_eq!(sys.state.borrow().hup_count, 0);
    assert!(fs::read_to_string(&sup.deceive_conf_path)
        .unwrap()
        .contains("Enable  1"));
    assert!(!sup.last_autoreboot_path.exists());

    let st = sys.state.borrow();
    assert!(!st
        .recorded_commands
        .iter()
        .any(|(p, args)| p == "iptables" && args.contains(&"-D".to_string())));
    assert!(!st
        .recorded_commands
        .iter()
        .any(|(p, _)| p == "reboot" || p == "/sbin/reboot"));
    assert_eq!(st.existing_iptables_rules.len(), 2);
    drop(st);

    let log = fs::read_to_string(&sup.heal_log_path).unwrap();
    assert!(log.contains("[DRY_RUN] would heal deceive mode"));
    assert!(log.contains("[DRY_RUN] would trigger auto-reboot"));

    let snap1 = fs::read_to_string(sup.forensics_dir.join("snap-1")).unwrap();
    assert!(snap1.contains("Enable  1"));
    assert!(snap1.contains("PREROUTING"));
    assert!(snap1.contains("INPUT"));
    assert!(snap1.contains("len="));
}

#[test]
fn test_forensic_snapshot_rotation_max_three() {
    let ws = TempWorkspace::new("forensics_rotation");
    let mut cfg = ws.config();
    cfg.dry_run = true;
    fs::write(&cfg.system_hosts_file, "127.0.0.1 localhost\n").unwrap();

    let sys = MockSystem::new(1_750_000_000, true);
    {
        let mut st = sys.state.borrow_mut();
        st.wan_ip_route_stdout = "default dev ppp0\n".to_string();
        st.ping_ok = true;
    }

    let mut sup = Supervisor::new(AdblockEngine::new(cfg, sys.clone()));
    configure_test_supervisor(&mut sup, &ws);

    for i in 1..=4u64 {
        sys.state.borrow_mut().epoch = 1_750_000_000 + i * 100;
        fs::write(&sup.deceive_conf_path, format!("Enable  1\n# snap {i}\n")).unwrap();
        sup.heal_deceive_mode();
        sup.heal_deceive_mode();
    }

    let entries: Vec<String> = fs::read_dir(&sup.forensics_dir)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(entries.len(), 3, "must keep at most 3 rotated snapshots");
    assert!(sup.forensics_dir.join("snap-1").exists());
    assert!(sup.forensics_dir.join("snap-2").exists());
    assert!(sup.forensics_dir.join("snap-3").exists());
    assert!(!sup.forensics_dir.join("snap-4").exists());

    assert!(fs::read_to_string(sup.forensics_dir.join("snap-1"))
        .unwrap()
        .contains("# snap 4"));
    assert!(fs::read_to_string(sup.forensics_dir.join("snap-2"))
        .unwrap()
        .contains("# snap 3"));
    assert!(fs::read_to_string(sup.forensics_dir.join("snap-3"))
        .unwrap()
        .contains("# snap 2"));
}

#[test]
fn test_stale_blocklist_warning_and_rate_limit() {
    let ws = TempWorkspace::new("stale_blocklist");
    let cfg = ws.config();
    fs::write(&cfg.backup_file, "0.0.0.0 ad.example.com\n").unwrap();

    // 1. Pre-NTP clock (< MIN_VALID_NTP_EPOCH): must NOT warn
    let sys = MockSystem::new(5000, false);
    let mut sup = Supervisor::new(AdblockEngine::new(cfg.clone(), sys.clone()));
    configure_test_supervisor(&mut sup, &ws);
    fs::write(&cfg.last_epoch_file, "1750000000\n").unwrap();
    sup.check_stale_blocklist();
    assert!(!sup.heal_log_path.exists());

    // 2. Invalid/pre-NTP last_epoch_file: must NOT warn
    sys.state.borrow_mut().epoch = 1_750_500_000;
    fs::write(&cfg.last_epoch_file, "1000\n").unwrap();
    sup.check_stale_blocklist();
    assert!(!sup.heal_log_path.exists());

    // 3. Exactly 48h (172800s): not strictly > 48h, must NOT warn
    fs::write(&cfg.last_epoch_file, "1750000000\n").unwrap();
    sys.state.borrow_mut().epoch = 1_750_000_000 + 172_800;
    sup.check_stale_blocklist();
    assert!(!sup.heal_log_path.exists());

    // 4. > 48h (172801s) via tick(): warns once
    sys.state.borrow_mut().epoch = 1_750_000_000 + 172_801;
    sup.tick();
    let log1 = fs::read_to_string(&sup.heal_log_path).unwrap();
    let count1 = log1.matches("[warn] Stale blocklist detected").count();
    assert_eq!(count1, 1);

    // 5. Within 3600s rate-limit (3599s later): must NOT duplicate warning
    sys.state.borrow_mut().epoch = 1_750_000_000 + 172_801 + 3_599;
    sup.check_stale_blocklist();
    let log2 = fs::read_to_string(&sup.heal_log_path).unwrap();
    assert_eq!(log2.matches("[warn] Stale blocklist detected").count(), 1);

    // 6. After 3600s cooldown: warns again
    sys.state.borrow_mut().epoch = 1_750_000_000 + 172_801 + 3_600;
    sup.check_stale_blocklist();
    let log3 = fs::read_to_string(&sup.heal_log_path).unwrap();
    assert_eq!(log3.matches("[warn] Stale blocklist detected").count(), 2);
}

#[test]
fn test_log_mem_telemetry_format_cap_and_userconfig_skip() {
    let ws = TempWorkspace::new("mem_telemetry");
    let cfg = ws.config();
    let sys = MockSystem::new(1_750_000_000, true);
    let mut sup = Supervisor::new(AdblockEngine::new(cfg, sys.clone()));
    configure_test_supervisor(&mut sup, &ws);

    // 1. Append 295 lines and verify 288-line cap retains the latest 288 lines
    for i in 0..295u64 {
        sys.state.borrow_mut().epoch = 1_750_000_000 + i * 300;
        fs::write(
            &sup.meminfo_path,
            format!(
                "MemTotal:         120000 kB\nMemFree:          {} kB\nMemAvailable:     {} kB\n",
                10_000 + i,
                20_000 + i
            ),
        )
        .unwrap();
        sup.log_mem_telemetry();
    }

    let content = fs::read_to_string(&sup.mem_log_path).unwrap();
    let lines: Vec<&str> = content.lines().collect();
    assert_eq!(lines.len(), MAX_MEM_LOG_LINES);
    assert_eq!(lines.len(), 288);
    // First 7 lines (0..7) should be evicted; first remaining line is index 7
    assert_eq!(
        lines[0],
        format!(
            "{} MemFree={} MemAvailable={}",
            1_750_000_000 + 7 * 300,
            10_007,
            20_007
        )
    );
    assert_eq!(
        lines[287],
        format!(
            "{} MemFree={} MemAvailable={}",
            1_750_000_000 + 294 * 300,
            10_294,
            20_294
        )
    );

    // 2. /userconfig paths must be skipped cleanly without panic or write
    sup.mem_log_path = PathBuf::from("/userconfig/hs-mem.log");
    sup.log_mem_telemetry();
}

#[test]
fn test_mem_guard_hysteresis_tick_stride_and_self_heal_suppression() {
    let ws = TempWorkspace::new("mem_guard_hysteresis");
    let mut cfg = ws.config();
    cfg.min_valid_lines = 2;
    cfg.block_canary_doh = false;
    cfg.block_apple_private_relay = false;
    cfg.mem_guard_low_kb = 12_000;
    cfg.mem_guard_recover_kb = 20_000;

    fs::write(&cfg.system_hosts_file, "127.0.0.1 localhost\n").unwrap();
    fs::write(&cfg.last_epoch_file, "1750000000\n").unwrap();
    let sys = MockSystem::new(1_750_000_100, true);
    sys.state.borrow_mut().feeds.insert(
        "https://mock.local/hosts".to_string(),
        "0.0.0.0 ad-guard-one.com\n0.0.0.0 ad-guard-two.com\n".to_string(),
    );

    let engine = AdblockEngine::new(cfg.clone(), sys.clone());
    assert!(engine.do_update().unwrap());
    assert_eq!(engine.do_status().unwrap().blocked_domains, 2);
    let initial_hup = sys.state.borrow().hup_count;

    let mut sup = Supervisor::new(AdblockEngine::new(cfg.clone(), sys.clone()));
    configure_test_supervisor(&mut sup, &ws);
    sup.mem_tick_stride = 4;

    // 1. Healthy memory (>= low_kb): guard stays inactive
    fs::write(
        &sup.meminfo_path,
        "MemFree: 14000 kB\nMemAvailable: 15000 kB\n",
    )
    .unwrap();
    sup.check_mem_guard();
    assert!(!sup.mem_guard_active);
    assert!(engine.do_status().unwrap().active);

    // 2. Drop below mem_guard_low_kb (11_999 < 12_000): activates guard, calls do_stop(), logs
    fs::write(
        &sup.meminfo_path,
        "MemFree: 9000 kB\nMemAvailable: 11999 kB\n",
    )
    .unwrap();
    sup.check_mem_guard();
    assert!(sup.mem_guard_active);
    assert!(!engine.do_status().unwrap().active);
    assert!(cfg.paused_file.exists());
    assert_eq!(sys.state.borrow().hup_count, initial_hup + 1);
    let log = fs::read_to_string(&sup.heal_log_path).unwrap();
    assert!(log.contains("mem_guard activated"));

    // 3. Middle hysteresis band (12_000 <= 16_000 < 20_000): stays guarded, does NOT recover
    fs::write(
        &sup.meminfo_path,
        "MemFree: 12000 kB\nMemAvailable: 16000 kB\n",
    )
    .unwrap();
    sup.check_mem_guard();
    assert!(sup.mem_guard_active);
    assert!(!engine.do_status().unwrap().active);

    // Even if paused_file is absent while mem_guard_active == true, tick() self-heal must NOT re-start sinkhole
    let _ = fs::remove_file(&cfg.paused_file);
    sup.tick_count = 1; // non-stride tick for mem_tick_stride=4
    sup.tick();
    assert!(sup.mem_guard_active);
    assert!(
        !fs::read_to_string(&cfg.system_hosts_file)
            .unwrap()
            .contains("ad-guard-one.com"),
        "tick() self-heal must not re-start sinkhole while mem_guard_active is true"
    );
    // Intermediate tick (tick_count=1 before increment) must not log telemetry
    assert!(!sup.mem_log_path.exists());

    // 4. Memory recovers to >= mem_guard_recover_kb (20_000) on stride tick (tick_count == 4)
    fs::write(
        &sup.meminfo_path,
        "MemFree: 15000 kB\nMemAvailable: 20000 kB\n",
    )
    .unwrap();
    sup.tick_count = 4;
    sup.tick();
    assert!(!sup.mem_guard_active);
    assert!(engine.do_status().unwrap().active);
    assert!(!cfg.paused_file.exists());
    assert!(fs::read_to_string(&cfg.system_hosts_file)
        .unwrap()
        .contains("0.0.0.0 ad-guard-one.com"));
    assert!(sup.mem_log_path.exists());
    let log_after = fs::read_to_string(&sup.heal_log_path).unwrap();
    assert!(log_after.contains("mem_guard recovered"));

    // 5. Fallback to MemFree when MemAvailable is absent
    fs::write(&sup.meminfo_path, "MemFree: 8000 kB\n").unwrap();
    sup.check_mem_guard();
    assert!(sup.mem_guard_active);
    assert!(!engine.do_status().unwrap().active);
}

#[test]
fn test_mem_guard_dry_run_and_kill_switch() {
    let ws = TempWorkspace::new("mem_guard_dry_kill");
    let mut cfg = ws.config();
    cfg.min_valid_lines = 1;
    cfg.block_canary_doh = false;
    cfg.block_apple_private_relay = false;
    cfg.dry_run = true;
    cfg.mem_guard_low_kb = 12_000;
    cfg.mem_guard_recover_kb = 20_000;

    fs::write(&cfg.backup_file, "0.0.0.0 dry-guard.com\n").unwrap();
    let sys = MockSystem::new(1_750_000_000, true);
    let engine = AdblockEngine::new(cfg.clone(), sys.clone());
    assert!(engine.do_start().unwrap());
    let hup_before = sys.state.borrow().hup_count;

    let mut sup = Supervisor::new(AdblockEngine::new(cfg.clone(), sys.clone()));
    configure_test_supervisor(&mut sup, &ws);

    // 1. dry_run low memory logs [DRY_RUN] without calling do_stop() or mutating mem_guard_active
    fs::write(&sup.meminfo_path, "MemAvailable: 5000 kB\n").unwrap();
    sup.check_mem_guard();
    assert!(!sup.mem_guard_active);
    assert_eq!(sys.state.borrow().hup_count, hup_before);
    assert!(!cfg.paused_file.exists());
    let log1 = fs::read_to_string(&sup.heal_log_path).unwrap();
    assert!(log1.contains("[DRY_RUN]"));

    // 2. dry_run recovery when mem_guard_active is true logs [DRY_RUN] without calling do_start()
    sup.mem_guard_active = true;
    fs::write(&cfg.paused_file, "\n").unwrap();
    fs::write(&sup.meminfo_path, "MemAvailable: 25000 kB\n").unwrap();
    sup.check_mem_guard();
    assert!(sup.mem_guard_active);
    assert!(cfg.paused_file.exists());
    assert_eq!(sys.state.borrow().hup_count, hup_before);
    let log2 = fs::read_to_string(&sup.heal_log_path).unwrap();
    assert_eq!(log2.matches("[DRY_RUN]").count(), 2);

    // 3. kill_switch_path skips check_mem_guard cleanly even with dry_run = false
    sup.engine.config.dry_run = false;
    sup.mem_guard_active = false;
    let _ = fs::remove_file(&cfg.paused_file);
    fs::write(&sup.kill_switch_path, "disabled\n").unwrap();
    fs::write(&sup.meminfo_path, "MemAvailable: 1000 kB\n").unwrap();
    sup.check_mem_guard();
    assert!(!sup.mem_guard_active);
    assert!(!cfg.paused_file.exists());
    assert_eq!(sys.state.borrow().hup_count, hup_before);
}

#[test]
fn test_tmpfs_capacity_guard_80_89_and_96_thresholds() {
    let ws = TempWorkspace::new("tmpfs_guard");
    let cfg = ws.config();
    let sys = MockSystem::new(1_750_000_000, true);
    let mut sup = Supervisor::new(AdblockEngine::new(cfg, sys.clone()));
    configure_test_supervisor(&mut sup, &ws);

    fs::create_dir_all(&sup.forensics_dir).unwrap();
    let snap1 = sup.forensics_dir.join("snap-1");
    let snap2 = sup.forensics_dir.join("snap-2");
    fs::write(&snap1, "snap1\n").unwrap();
    fs::write(&snap2, "snap2\n").unwrap();

    // 1. 80%: normal, keeps snapshots and returns true
    sys.state.borrow_mut().df_stdout =
        "Filesystem 1024-blocks Used Available Use% Mounted on\ntmpfs 51200 40960 10240 80% /var\n"
            .to_string();
    assert!(sup.check_tmpfs_guard());
    assert!(snap1.exists() && snap2.exists());
    assert!(!sup.heal_log_path.exists());

    // 2. 89% (>85%): prunes snap-*, logs warning, returns true
    sys.state.borrow_mut().df_stdout =
        "Filesystem 1024-blocks Used Available Use% Mounted on\ntmpfs 51200 45416 5784 89% /var\n"
            .to_string();
    assert!(sup.check_tmpfs_guard());
    assert!(!snap1.exists() && !snap2.exists());
    let log1 = fs::read_to_string(&sup.heal_log_path).unwrap();
    assert!(log1.contains("tmpfs usage at 89% (>85%)"));

    // 3. 96% (>95%): prunes snap-* and returns false (pauses telemetry)
    fs::write(&snap1, "snap1-new\n").unwrap();
    sys.state.borrow_mut().df_stdout =
        "Filesystem 1024-blocks Used Available Use% Mounted on\ntmpfs 51200 49152 2048 96% /var\n"
            .to_string();
    assert!(!sup.check_tmpfs_guard());
    assert!(!snap1.exists());
    let log2 = fs::read_to_string(&sup.heal_log_path).unwrap();
    assert!(log2.contains("tmpfs usage critical (96% >95%)"));
}

#[test]
fn test_apply_hosts_streams_from_backup_without_recreating_ram_cache_and_aborts_on_low_tmpfs() {
    let ws = TempWorkspace::new("apply_direct_flash");
    let cfg = ws.config();
    let sys = MockSystem::new(1_750_000_000, true);
    fs::write(&cfg.backup_file, "0.0.0.0 direct-flash.example.com\n").unwrap();
    assert!(!cfg.ram_hosts_file.exists());

    let engine = AdblockEngine::new(cfg.clone(), sys.clone());

    // 1. With ample tmpfs space, apply_hosts() streams from backup_file without re-copying to ram_hosts_file
    sys.state.borrow_mut().df_stdout =
        "Filesystem 1024-blocks Used Available Use% Mounted on\ntmpfs 51200 10000 41200 20% /var\n"
            .to_string();
    assert!(engine.apply_hosts().unwrap());
    assert!(
        !cfg.ram_hosts_file.exists(),
        "apply_hosts() must not re-copy backup_file into ram_hosts_file"
    );
    let sys_hosts = fs::read_to_string(&cfg.system_hosts_file).unwrap();
    assert!(sys_hosts.contains("0.0.0.0 direct-flash.example.com"));
    assert!(sys_hosts.contains(":: direct-flash.example.com"));

    // 2. When df reports insufficient tmpfs space (< 2*src + 5120 KB), apply_hosts() aborts fail-safe
    //    and preserves existing system_hosts_file intact (R-NEW4).
    fs::write(&cfg.backup_file, "0.0.0.0 new-update.example.com\n").unwrap();
    sys.state.borrow_mut().df_stdout =
        "Filesystem 1024-blocks Used Available Use% Mounted on\ntmpfs 51200 49000 2200 96% /var\n"
            .to_string();
    assert!(!engine.apply_hosts().unwrap());
    let preserved = fs::read_to_string(&cfg.system_hosts_file).unwrap();
    assert!(preserved.contains("0.0.0.0 direct-flash.example.com"));
    assert!(!preserved.contains("0.0.0.0 new-update.example.com"));
}

#[test]
fn test_zte_f6107a_devwl_dnat_fallback_and_ip_forward_zero_incident_simulation() {
    let ws = TempWorkspace::new("zte_f6107a_incident");
    let cfg = ws.config();
    let sys = MockSystem::new(1_750_000_000, true);
    {
        let mut st = sys.state.borrow_mut();
        st.wan_ip_route_stdout = "default via 100.98.0.1 dev ppp0 src 100.98.119.195\n".to_string();
        st.ping_ok = true;
        st.logread_stdout = "unrelated startup event\ncspd: Deceive state reasserted\n".to_string();
        st.dns_probe_result = Some(Ok(Some("142.250.204.238".to_string())));
        st.reject_dnat_spec_delete = true;
        // Exact ZTE F6107A -m devwl captive DNAT rules + HomeShield REDIRECT 53 rules
        for (proto, port) in [("tcp", "443"), ("tcp", "80"), ("udp", "53")] {
            st.existing_iptables_rules.push(vec![
                "iptables".into(),
                "nat".into(),
                "PREROUTING".into(),
                "!".into(),
                "-d".into(),
                "192.168.1.1/32".into(),
                "-p".into(),
                proto.into(),
                "-m".into(),
                proto.into(),
                "--dport".into(),
                port.into(),
                "-m".into(),
                "devwl".into(),
                "-j".into(),
                "DNAT".into(),
                "--to-destination".into(),
                "192.168.1.1".into(),
            ]);
        }
        for proto in ["tcp", "udp"] {
            st.existing_iptables_rules.push(vec![
                "iptables".into(),
                "nat".into(),
                "PREROUTING".into(),
                "-i".into(),
                "br0".into(),
                "-p".into(),
                proto.into(),
                "-m".into(),
                proto.into(),
                "--dport".into(),
                "53".into(),
                "-j".into(),
                "REDIRECT".into(),
                "--to-ports".into(),
                "53".into(),
            ]);
        }
    }

    let mut sup = Supervisor::new(AdblockEngine::new(cfg, sys.clone()));
    configure_test_supervisor(&mut sup, &ws);
    fs::write(
        &sup.deceive_conf_path,
        "Enable  0\nIPv4Addr        10.10.10.10\nIPv6Addr        fe80::1\n",
    )
    .unwrap();
    fs::write(&sup.ip_forward_path, "0\n").unwrap();

    // Tick 1: 1st hit only increments deceive_consecutive_hits without mutating
    sup.heal_deceive_mode();
    assert_eq!(sup.deceive_consecutive_hits, 1);
    assert_eq!(
        fs::read_to_string(&sup.ip_forward_path).unwrap().trim(),
        "0"
    );
    assert_eq!(sys.state.borrow().existing_iptables_rules.len(), 5);

    // Tick 2: spec deletion fails -> falls back to descending line numbers 3, 2, 1 and restores ip_forward=1
    sup.heal_deceive_mode();
    assert_eq!(sup.deceive_consecutive_hits, 0);
    assert_eq!(sup.heal_fail_count, 0);
    assert_eq!(
        fs::read_to_string(&sup.ip_forward_path).unwrap().trim(),
        "1"
    );

    let st = sys.state.borrow();
    assert_eq!(st.existing_iptables_rules.len(), 2);
    assert!(!st
        .existing_iptables_rules
        .iter()
        .any(|r| r.contains(&"DNAT".to_string())));
    assert!(st
        .existing_iptables_rules
        .iter()
        .all(|r| r.contains(&"REDIRECT".to_string())));

    let line_num_dels: Vec<String> = st
        .recorded_commands
        .iter()
        .filter(|(prog, args)| {
            prog == "iptables"
                && args.len() == 5
                && args[0..4] == ["-t", "nat", "-D", "PREROUTING"]
                && args[4].chars().all(|c| c.is_ascii_digit())
        })
        .map(|(_, args)| args[4].clone())
        .collect();
    assert_eq!(line_num_dels, vec!["3", "2", "1"]);
    drop(st);

    let log = fs::read_to_string(&sup.heal_log_path).unwrap();
    assert!(log.contains("primary deceive heal (ok=true)"));
    assert!(log.contains("deleted 3 DNAT rule(s) via line-numbers"));
    assert!(log.contains("ip_forward=1"));

    let snap1 = fs::read_to_string(sup.forensics_dir.join("snap-1")).unwrap();
    assert!(snap1.contains("=== ip_forward ==="));
    assert!(snap1.contains("=== ip route ==="));
    assert!(snap1.contains("=== iptables -L FORWARD -n -v ==="));
    assert!(snap1.contains("=== iptables -t nat -L POSTROUTING -n -v ==="));
    assert!(snap1.contains("=== DNS UDP sockets (:53) ==="));
    assert!(snap1.contains("=== recent system logs (filtered) ==="));
    assert!(snap1.contains("cspd: Deceive state reasserted"));
    assert!(!snap1.contains("unrelated startup event"));
}

#[test]
fn test_tick_restores_ip_forward_even_when_wan_is_down_and_honors_dry_run() {
    let ws = TempWorkspace::new("tick_ip_forward_wan_down");
    let cfg = ws.config();
    let sys = MockSystem::new(1_750_000_000, true);
    {
        let mut st = sys.state.borrow_mut();
        st.wan_ip_route_stdout.clear();
        st.ping_ok = false;
    }

    let mut sup = Supervisor::new(AdblockEngine::new(cfg.clone(), sys));
    configure_test_supervisor(&mut sup, &ws);
    fs::write(&sup.deceive_conf_path, "Enable  0\n").unwrap();
    fs::write(&sup.ip_forward_path, "0\n").unwrap();
    fs::write(&cfg.paused_file, "1\n").unwrap();
    sup.tick_count = 1;
    sup.firewall_tick_stride = 100;
    sup.heal_tick_stride = 1;
    sup.mem_tick_stride = 100;
    sup.checked_once = true;

    sup.tick();

    assert_eq!(
        fs::read_to_string(&sup.ip_forward_path).unwrap().trim(),
        "1"
    );
    assert!(fs::read_to_string(&sup.heal_log_path)
        .unwrap()
        .contains("ip_forward self-heal verified: 0 -> 1"));

    sup.engine.config.dry_run = true;
    fs::write(&sup.ip_forward_path, "0\n").unwrap();
    sup.tick();
    assert_eq!(
        fs::read_to_string(&sup.ip_forward_path).unwrap().trim(),
        "0"
    );
    assert!(fs::read_to_string(&sup.heal_log_path)
        .unwrap()
        .contains("[DRY_RUN] ip_forward=0; would restore ip_forward=1"));
}

#[test]
fn test_ip_forward_zero_alone_heals_and_respects_dry_run_and_kill_switch() {
    let ws = TempWorkspace::new("ip_forward_alone");
    let mut cfg = ws.config();
    cfg.dry_run = true;
    let sys = MockSystem::new(1_750_000_000, true);
    {
        let mut st = sys.state.borrow_mut();
        st.wan_ip_route_stdout = "default via 100.98.0.1 dev ppp0\n".to_string();
        st.ping_ok = true;
        st.dns_probe_result = Some(Ok(Some("142.250.204.238".to_string())));
    }

    let mut sup = Supervisor::new(AdblockEngine::new(cfg, sys.clone()));
    configure_test_supervisor(&mut sup, &ws);
    fs::write(&sup.deceive_conf_path, "Enable  0\n").unwrap();
    fs::write(&sup.ip_forward_path, "0\n").unwrap();

    // 1. Kill switch blocks detection and mutation
    fs::write(&sup.kill_switch_path, "1\n").unwrap();
    sup.heal_deceive_mode();
    sup.heal_deceive_mode();
    assert_eq!(sup.deceive_consecutive_hits, 0);
    assert_eq!(
        fs::read_to_string(&sup.ip_forward_path).unwrap().trim(),
        "0"
    );
    fs::remove_file(&sup.kill_switch_path).unwrap();

    // 2. DRY_RUN=true logs planned heal without mutating ip_forward
    sup.heal_deceive_mode();
    sup.heal_deceive_mode();
    assert_eq!(
        fs::read_to_string(&sup.ip_forward_path).unwrap().trim(),
        "0"
    );
    let dry_log = fs::read_to_string(&sup.heal_log_path).unwrap();
    assert!(dry_log.contains("[DRY_RUN] would heal deceive mode: ip_forward=1"));

    // 3. Normal mode heals ip_forward=1 after 2 hits
    sup.engine.config.dry_run = false;
    sup.heal_deceive_mode();
    sup.heal_deceive_mode();
    assert_eq!(
        fs::read_to_string(&sup.ip_forward_path).unwrap().trim(),
        "1"
    );
    assert_eq!(sup.heal_fail_count, 0);
}

#[test]
fn ensure_ip_forward_enabled_heals_lan_bridge_forwarding_independently() {
    let ws = TempWorkspace::new("lan_ip_forward");
    let mut cfg = ws.config();
    cfg.dry_run = true;
    let sys = MockSystem::new(1_798_044_284, true);
    let mut sup = Supervisor::new(AdblockEngine::new(cfg, sys));
    configure_test_supervisor(&mut sup, &ws);
    sup.lan_ip_forward_path = ws.dir.join("br0_forwarding");

    fs::write(&sup.ip_forward_path, "1\n").unwrap();
    fs::write(&sup.lan_ip_forward_path, "0\n").unwrap();

    // 1. Kill switch prevents mutation
    fs::write(&sup.kill_switch_path, "1\n").unwrap();
    sup.ensure_ip_forward_enabled();
    assert_eq!(
        fs::read_to_string(&sup.lan_ip_forward_path).unwrap().trim(),
        "0"
    );
    fs::remove_file(&sup.kill_switch_path).unwrap();

    // 2. DRY_RUN logs without mutating
    sup.ensure_ip_forward_enabled();
    assert_eq!(
        fs::read_to_string(&sup.lan_ip_forward_path).unwrap().trim(),
        "0"
    );
    let dry_log = fs::read_to_string(&sup.heal_log_path).unwrap();
    assert!(dry_log.contains("[DRY_RUN] lan_ip_forward (br0)=0; would restore 1"));

    // 3. Normal mode restores br0/forwarding 0 -> 1 and verifies read-back
    sup.engine.config.dry_run = false;
    sup.ensure_ip_forward_enabled();
    assert_eq!(
        fs::read_to_string(&sup.lan_ip_forward_path).unwrap().trim(),
        "1"
    );
    let log = fs::read_to_string(&sup.heal_log_path).unwrap();
    assert!(log.contains("lan_ip_forward (br0) self-heal verified: 0 -> 1"));
}

#[test]
fn blackbox_wifi_err_spike_does_not_starve_critical_lan_ip_forward_fault() {
    let ws = TempWorkspace::new("blackbox_priority");
    let mut cfg = ws.config();
    cfg.blackbox_persist = true;
    cfg.blackbox_dir = ws.dir.join("hs-blackbox");
    let sys = MockSystem::new(1_798_044_284, true);
    let mut sup = Supervisor::new(AdblockEngine::new(cfg, sys));
    configure_test_supervisor(&mut sup, &ws);
    sup.lan_ip_forward_path = ws.dir.join("br0_forwarding");

    fs::write(&sup.ip_forward_path, "1\n").unwrap();
    fs::write(&sup.lan_ip_forward_path, "1\n").unwrap();

    // Simulate 3 wifi_err_spike-only writes already recorded today
    let now = sup.engine.sys.now_epoch();
    sup.last_blackbox_epoch = now.saturating_sub(120);
    sup.last_blackbox_reasons = vec!["wifi_err_spike".to_string()];
    sup.blackbox_wifi_err_only_writes_24h = vec![
        now.saturating_sub(10_800),
        now.saturating_sub(7_200),
        now.saturating_sub(3_600),
    ];

    // Now inject critical lan_ip_forward_zero fault: must NOT be starved!
    fs::write(&sup.lan_ip_forward_path, "0\n").unwrap();
    sup.probe_and_record_blackbox();

    let log = fs::read_to_string(&sup.heal_log_path).unwrap();
    assert!(
        log.contains("reasons=[lan_ip_forward_zero]"),
        "expected critical lan_ip_forward_zero blackbox persist, got: {log}"
    );
}
