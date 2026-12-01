use crate::telnet::client::TelnetSession;
use crate::telnet::factory_mode;
use crate::telnet::client::is_connection_refused;
use crate::WhitelistCommands;
use anyhow::{bail, Result};
use homeshield_core::blocklist::is_valid_domain;
use std::sync::OnceLock;
use std::time::Duration;
use tokio::time::sleep;

const DEFAULT_CMD_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RouterAuthOptions {
    pub telnet_user: Option<String>,
    pub telnet_pass: Option<String>,
    pub factory_user: Option<String>,
    pub factory_pass: Option<String>,
    pub skip_factory: bool,
}

static ACTIVE_AUTH_OPTIONS: OnceLock<RouterAuthOptions> = OnceLock::new();

impl RouterAuthOptions {
    pub fn from_env() -> Self {
        let skip = std::env::var("HOMESHIELD_NO_FACTORY")
            .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
            .unwrap_or(false);
        Self {
            telnet_user: std::env::var("HOMESHIELD_TELNET_USER")
                .ok()
                .filter(|s| !s.trim().is_empty()),
            telnet_pass: std::env::var("HOMESHIELD_TELNET_PASS").ok(),
            factory_user: std::env::var("HOMESHIELD_FACTORY_USER")
                .ok()
                .filter(|s| !s.trim().is_empty()),
            factory_pass: std::env::var("HOMESHIELD_FACTORY_PASS").ok(),
            skip_factory: skip,
        }
    }

    pub fn merge_with_env(cli: Self) -> Self {
        let env = Self::from_env();
        let norm_user =
            |u: Option<String>| u.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        Self {
            telnet_user: norm_user(cli.telnet_user).or(env.telnet_user),
            telnet_pass: cli.telnet_pass.or(env.telnet_pass),
            factory_user: norm_user(cli.factory_user).or(env.factory_user),
            factory_pass: cli.factory_pass.or(env.factory_pass),
            skip_factory: cli.skip_factory || env.skip_factory,
        }
    }

    pub fn set_active(opts: Self) {
        let _ = ACTIVE_AUTH_OPTIONS.set(Self::merge_with_env(opts));
    }

    pub fn active() -> Self {
        ACTIVE_AUTH_OPTIONS
            .get()
            .cloned()
            .unwrap_or_else(Self::from_env)
    }
}

/// Connect via Factory Mode first (full ZTE root), with Direct Telnet override/fallback.
pub async fn connect_router(ip: &str) -> Result<TelnetSession> {
    connect_router_with_options(ip, &RouterAuthOptions::active()).await
}

/// Connect to the router, retrying the whole Factory Mode negotiation + Telnet login cycle.
///
/// ZTE F6107A mints Factory Mode credentials on demand and they expire within seconds,
/// so a negotiation that succeeds can still lose the race with the Telnet handshake.
/// Re-running the full cycle mints a fresh credential instead of failing the operation.
pub async fn connect_router_with_retry(ip: &str, attempts: usize) -> Result<TelnetSession> {
    let attempts = attempts.max(1);
    let mut last_err: Option<anyhow::Error> = None;
    for attempt in 1..=attempts {
        match connect_router(ip).await {
            Ok(session) => return Ok(session),
            Err(err) => {
                let retryable = !crate::telnet::client::is_connection_refused(&err);
                last_err = Some(err);
                if !retryable || attempt == attempts {
                    break;
                }
                // ZTE telnetd needs a moment to release the previous PTY before the next
                // connection is accepted (see docs/HANDOFF.md: PON_2.0 telnet cooldown).
                sleep(Duration::from_secs(2)).await;
            }
        }
    }
    Err(last_err.expect("connect_router_with_retry always records an error"))
}

/// Connect using explicit `RouterAuthOptions` (backward & forward compatible).
pub async fn connect_router_with_options(
    ip: &str,
    opts: &RouterAuthOptions,
) -> Result<TelnetSession> {
    let explicit_telnet = opts.telnet_user.is_some() || opts.telnet_pass.is_some();
    let allow_default_fallbacks = !explicit_telnet;
    let t_user = opts.telnet_user.as_deref().unwrap_or("root");
    let t_pass = opts.telnet_pass.as_deref().unwrap_or("admin");

    if opts.skip_factory || explicit_telnet {
        match TelnetSession::connect_with_options(ip, t_user, t_pass, allow_default_fallbacks).await
        {
            Ok(session) => return Ok(session),
            Err(err) if opts.skip_factory => return Err(err),
            Err(_) => {}
        }
    }

    let extra_creds: Vec<(String, String)> = match (&opts.factory_user, &opts.factory_pass) {
        (Some(u), Some(p)) if !u.is_empty() => vec![(u.clone(), p.clone())],
        _ => Vec::new(),
    };
    let fac_res = if extra_creds.is_empty() {
        factory_mode::negotiate(ip, 80, 5, 3).await
    } else {
        factory_mode::negotiate_with_creds(ip, 80, 5, 3, &extra_creds).await
    };

    let (user, pass) = match fac_res {
        Ok(creds) => creds,
        Err(fac_err) => {
            if !explicit_telnet && TelnetSession::probe_telnet(ip, 1000).await {
                return TelnetSession::connect_with_options(
                    ip,
                    t_user,
                    t_pass,
                    allow_default_fallbacks,
                )
                .await;
            }
            return Err(fac_err);
        }
    };

    match TelnetSession::connect_with_options(ip, &user, &pass, allow_default_fallbacks).await {
        Ok(session) => Ok(session),
        Err(err) if crate::telnet::client::is_connection_refused(&err) => {
            bail!(
                "Hardened firmware detected on {ip} (Factory Mode succeeded, but Telnet port 23 refused). \
                 For ZTE F6107A PON_6.0 / PON_7.0+, backup config.bin from Web UI, run \
                 `python3 homeshield.py unlock-config --config config.bin`, restore via Web UI (LAN ports 2-4), \
                 then re-run deploy."
            );
        }
        Err(err) => Err(err),
    }
}

fn engine_cmd_timeout(action: &str) -> Duration {
    if matches!(action, "update" | "start" | "check") {
        Duration::from_secs(45)
    } else {
        Duration::from_secs(15)
    }
}

/// Execute an action against the active router engine (Rust daemon if present, else shell).
pub async fn run_remote_engine_cmd(session: &mut TelnetSession, action: &str) -> Result<String> {
    let chk = session
        .run_cmd(
            "test -x /userconfig/homeshield-daemon && printf 'RUST_%s\\n' 'OK'",
            DEFAULT_CMD_TIMEOUT,
        )
        .await?;
    let cmd = if chk.lines().any(|l| l.trim() == "RUST_OK") {
        format!("/userconfig/homeshield-daemon {action}")
    } else {
        format!("/userconfig/adblock.sh {action}")
    };
    session.run_cmd(&cmd, engine_cmd_timeout(action)).await
}

/// Force-stop any running Watchdog/Adblock shell loops and Rust daemons.
pub async fn stop_all_supervisors(session: &mut TelnetSession) -> Result<()> {
    session
        .run_cmd(
            "killall -9 watchdog.sh 2>/dev/null; \
             killall -9 adblock.sh 2>/dev/null; \
             killall homeshield-daemon router-guard-daemon 2>/dev/null; \
             sleep 1; \
             killall -9 homeshield-daemon router-guard-daemon 2>/dev/null",
            DEFAULT_CMD_TIMEOUT,
        )
        .await?;
    Ok(())
}

/// Run `start`, `stop`, `status`, `toggle`, `update`, or `check` on the target router.
pub async fn run_action(ip: &str, action: &str) -> Result<()> {
    let mut session = connect_router(ip).await?;
    let out = run_remote_engine_cmd(&mut session, action).await?;
    println!("{out}");
    Ok(())
}

pub fn validate_whitelist_domain(domain: &str) -> Result<String> {
    let clean = domain.trim().to_ascii_lowercase();
    if !is_valid_domain(&clean) {
        bail!("Invalid domain name for whitelist: {domain:?}");
    }
    Ok(clean)
}

fn build_whitelist_add_cmd(clean_domain: &str) -> String {
    format!(
        "awk -v d='{clean_domain}' 'BEGIN{{found=0}} {{l=$0; sub(/\\r$/,\"\",l); sub(/#.*$/,\"\",l); sub(/^[ \\t]+/,\"\",l); sub(/[ \\t]+$/,\"\",l); split(l,a,/[ \\t]+/); tok=tolower(a[1]); if(tok==d) found=1}} END{{exit !found}}' \
         /userconfig/whitelist.txt 2>/dev/null || printf '%s\\n' '{clean_domain}' >> /userconfig/whitelist.txt"
    )
}

fn build_whitelist_remove_cmd(clean_domain: &str) -> String {
    format!(
        "if [ -f /userconfig/whitelist.txt ]; then \
         awk -v d='{clean_domain}' '{{l=$0; sub(/\\r$/,\"\",l); sub(/#.*$/,\"\",l); sub(/^[ \\t]+/,\"\",l); sub(/[ \\t]+$/,\"\",l); split(l,a,/[ \\t]+/); tok=tolower(a[1]); if(tok!=d) print $0}}' /userconfig/whitelist.txt > /userconfig/whitelist.txt.tmp.$$ \
         && mv -f /userconfig/whitelist.txt.tmp.$$ /userconfig/whitelist.txt || rm -f /userconfig/whitelist.txt.tmp.$$; fi"
    )
}

/// Manage the router domain whitelist (`list`, `add`, `remove`) and reload dnsmasq.
pub async fn manage_whitelist(ip: &str, action: &WhitelistCommands) -> Result<()> {
    match action {
        WhitelistCommands::List => {
            let mut session = connect_router(ip).await?;
            let res = session
                .run_cmd(
                    "cat /userconfig/whitelist.txt 2>/dev/null",
                    DEFAULT_CMD_TIMEOUT,
                )
                .await?;
            println!("=== HOMESHIELD WHITELIST ===");
            println!("{res}");
        }
        WhitelistCommands::Add { domain } => {
            let clean_domain = validate_whitelist_domain(domain)?;
            let mut session = connect_router(ip).await?;
            println!("Adding '{clean_domain}' to router whitelist...");
            session
                .run_cmd(&build_whitelist_add_cmd(&clean_domain), DEFAULT_CMD_TIMEOUT)
                .await?;
            let out = run_remote_engine_cmd(&mut session, "update").await?;
            println!("{out}");
            println!("Updated and reloaded dnsmasq.");
        }
        WhitelistCommands::Remove { domain } => {
            let clean_domain = validate_whitelist_domain(domain)?;
            let mut session = connect_router(ip).await?;
            println!("Removing '{clean_domain}' from router whitelist...");
            session
                .run_cmd(
                    &build_whitelist_remove_cmd(&clean_domain),
                    DEFAULT_CMD_TIMEOUT,
                )
                .await?;
            let out = run_remote_engine_cmd(&mut session, "update").await?;
            println!("{out}");
            println!("Updated and reloaded dnsmasq.");
        }
    }
    Ok(())
}

fn is_valid_iface_name(iface: &str) -> bool {
    !iface.is_empty()
        && iface.len() <= 15
        && iface != "."
        && iface != ".."
        && !iface.starts_with('-')
        && iface
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'))
}

fn parse_lan_bridge_iface(conf: &str) -> String {
    let mut selected: Option<String> = None;
    for line in conf.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some(rest) = trimmed.strip_prefix("LAN_BRIDGE_IFACE=") else {
            continue;
        };
        let rest = rest.trim_start();
        let val = if let Some(inner) = rest.strip_prefix('"') {
            inner.split('"').next().unwrap_or("").trim()
        } else if let Some(inner) = rest.strip_prefix('\'') {
            inner.split('\'').next().unwrap_or("").trim()
        } else {
            rest.split('#').next().unwrap_or("").trim()
        };
        if is_valid_iface_name(val) {
            selected = Some(val.to_string());
        }
    }
    selected.unwrap_or_else(|| "br0".to_string())
}

fn build_uninstall_iptables_cmds(iface: &str) -> (String, String) {
    let mut ifaces = vec![iface];
    if iface != "br0" {
        ifaces.push("br0");
    }

    let mut v4_parts = Vec::new();
    let mut v6_parts = Vec::new();
    for i in &ifaces {
        v4_parts.push(format!(
            "while iptables -t nat -D PREROUTING -i {i} -p udp --dport 53 -j REDIRECT --to-ports 53 2>/dev/null; do :; done; \
             while iptables -t nat -D PREROUTING -i {i} -p tcp --dport 53 -j REDIRECT --to-ports 53 2>/dev/null; do :; done; \
             while iptables -t nat -D POSTROUTING -o {i} -s 192.168.1.0/24 -d 192.168.168.0/24 -j MASQUERADE 2>/dev/null; do :; done; \
             while iptables -t nat -D POSTROUTING -o {i} -s 192.168.168.0/24 -d 192.168.1.0/24 -j MASQUERADE 2>/dev/null; do :; done"
        ));
        v6_parts.push(format!(
            "while ip6tables -D FORWARD -i {i} -p udp --dport 53 -j REJECT 2>/dev/null; do :; done; \
             while ip6tables -D FORWARD -i {i} -p tcp --dport 53 -j REJECT 2>/dev/null; do :; done"
        ));
    }
    v4_parts.push(
        "while iptables -D FORWARD -p tcp --dport 853 -j REJECT --reject-with tcp-reset 2>/dev/null; do :; done; \
         while iptables -D FORWARD -p udp --dport 853 -j REJECT 2>/dev/null; do :; done"
            .to_string(),
    );
    v6_parts.push(
        "while ip6tables -D FORWARD -p tcp --dport 853 -j REJECT --reject-with tcp-reset 2>/dev/null; do :; done; \
         while ip6tables -D FORWARD -p udp --dport 853 -j REJECT 2>/dev/null; do :; done"
            .to_string(),
    );
    (v4_parts.join("; "), v6_parts.join("; "))
}

/// Level 3 Rollback: cleanly uninstall HomeShield, flush DNS rules, and restore factory state.
pub async fn uninstall(ip: &str) -> Result<()> {
    println!("[*] Uninstalling HomeShield from {ip} (Level 3 Factory Revert)...");
    let mut session = connect_router(ip).await?;

    let conf_out = session
        .run_cmd(
            "cat /userconfig/adblock.conf 2>/dev/null",
            DEFAULT_CMD_TIMEOUT,
        )
        .await
        .unwrap_or_default();
    let iface = parse_lan_bridge_iface(&conf_out);
    let (v4_cmd, v6_cmd) = build_uninstall_iptables_cmds(&iface);

    stop_all_supervisors(&mut session).await?;
    session.run_cmd(&v4_cmd, DEFAULT_CMD_TIMEOUT).await?;
    session.run_cmd(&v6_cmd, DEFAULT_CMD_TIMEOUT).await?;

    session
        .run_cmd(
            "if [ -s /var/tmp/hosts.base ]; then \
                 cp /var/tmp/hosts.base /var/tmp/hosts.restore.$$; \
             elif [ -f /var/tmp/hosts ]; then \
                 awk '$1!=\"0.0.0.0\" && $1!=\"::\"' /var/tmp/hosts > /var/tmp/hosts.restore.$$; \
                 if [ ! -s /var/tmp/hosts.restore.$$ ]; then printf '127.0.0.1 localhost\\n' > /var/tmp/hosts.restore.$$; fi; \
             else \
                 printf '127.0.0.1 localhost\\n' > /var/tmp/hosts.restore.$$; \
             fi && mv -f /var/tmp/hosts.restore.$$ /var/tmp/hosts || rm -f /var/tmp/hosts.restore.$$; \
             killall -HUP dnsmasq 2>/dev/null",
            DEFAULT_CMD_TIMEOUT,
        )
        .await?;

    session
        .run_cmd(
            "rm -rf /userconfig/homeshield-daemon /userconfig/homeshield-daemon.new /userconfig/router-guard-daemon \
             /userconfig/adblock.* /userconfig/watchdog.sh /userconfig/whitelist.txt \
             /var/tmp/adblock.* /var/tmp/adblock_*.tmp /var/tmp/homeshield-daemon.canary \
             /var/tmp/hosts.base /var/tmp/hosts.new* /var/tmp/hosts.restore.* /var/tmp/hs_dl_rc /var/tmp/homeshield.lock 2>/dev/null",
            DEFAULT_CMD_TIMEOUT,
        )
        .await?;

    println!("[+] HomeShield successfully removed. Gateway restored to clean DNS state.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_router_auth_options_merge_prefers_cli() {
        let cli = RouterAuthOptions {
            telnet_user: Some("custom_telnet".to_string()),
            telnet_pass: Some("secret".to_string()),
            factory_user: None,
            factory_pass: None,
            skip_factory: true,
        };
        let merged = RouterAuthOptions::merge_with_env(cli);
        assert_eq!(merged.telnet_user.as_deref(), Some("custom_telnet"));
        assert_eq!(merged.telnet_pass.as_deref(), Some("secret"));
        assert!(merged.skip_factory);
    }

    #[test]
    fn test_validate_whitelist_domain_accepts_valid_and_rejects_injection() {
        assert_eq!(
            validate_whitelist_domain("  Example.COM ").unwrap(),
            "example.com"
        );
        assert!(validate_whitelist_domain("sub_domain.example.co.th").is_ok());
        assert!(validate_whitelist_domain("bad';rm -rf /;.com").is_err());
        assert!(validate_whitelist_domain("localhost").is_err());
        assert!(validate_whitelist_domain("").is_err());
    }

    #[test]
    fn test_engine_cmd_timeout_values() {
        assert_eq!(engine_cmd_timeout("update"), Duration::from_secs(45));
        assert_eq!(engine_cmd_timeout("start"), Duration::from_secs(45));
        assert_eq!(engine_cmd_timeout("check"), Duration::from_secs(45));
        assert_eq!(engine_cmd_timeout("status"), Duration::from_secs(15));
        assert_eq!(engine_cmd_timeout("stop"), Duration::from_secs(15));
    }

    #[test]
    fn test_parse_lan_bridge_iface_and_validation() {
        assert_eq!(
            parse_lan_bridge_iface("LAN_BRIDGE_IFACE=\"br-lan\"\n"),
            "br-lan"
        );
        assert_eq!(
            parse_lan_bridge_iface("LAN_BRIDGE_IFACE='eth0.10'\n"),
            "eth0.10"
        );
        assert_eq!(
            parse_lan_bridge_iface("LAN_BRIDGE_IFACE=vlan:1 # comment\n"),
            "vlan:1"
        );
        assert_eq!(
            parse_lan_bridge_iface("LAN_BRIDGE_IFACE=\"br0;rm -rf /\"\n"),
            "br0"
        );
        assert_eq!(
            parse_lan_bridge_iface("LAN_BRIDGE_IFACE=\"-evil\"\n"),
            "br0"
        );
        assert_eq!(parse_lan_bridge_iface("LAN_BRIDGE_IFACE=\"..\"\n"), "br0");
        assert_eq!(
            parse_lan_bridge_iface("LAN_BRIDGE_IFACE=\"too_long_interface_name\"\n"),
            "br0"
        );
        assert_eq!(parse_lan_bridge_iface(""), "br0");
    }

    #[test]
    fn test_build_uninstall_iptables_cmds_flushes_custom_and_br0() {
        let (v4, v6) = build_uninstall_iptables_cmds("br-lan");
        assert!(v4.contains("-i br-lan"));
        assert!(v4.contains("-i br0"));
        assert!(v6.contains("-i br-lan"));
        assert!(v6.contains("-i br0"));

        let (v4_default, _) = build_uninstall_iptables_cmds("br0");
        assert_eq!(v4_default.matches("PREROUTING -i br0 -p udp").count(), 1);
    }

    #[test]
    fn test_whitelist_commands_normalize_and_stage_same_fs() {
        let add = build_whitelist_add_cmd("example.com");
        assert!(add.contains("sub(/\\r$/,\"\",l)"));
        assert!(add.contains("tok=tolower(a[1])"));
        assert!(add.contains("tok==d"));

        let rem = build_whitelist_remove_cmd("example.com");
        assert!(rem.contains("if [ -f /userconfig/whitelist.txt ]"));
        assert!(rem.contains("if(tok!=d) print $0"));
        assert!(rem.contains("/userconfig/whitelist.txt.tmp.$$"));
        assert!(rem.contains("mv -f /userconfig/whitelist.txt.tmp.$$ /userconfig/whitelist.txt"));
    }
}
