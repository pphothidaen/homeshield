use crate::telnet::client::TelnetSession;
use crate::telnet::factory_mode;
use anyhow::{bail, Result};
use std::sync::OnceLock;
use std::time::Duration;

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
        let norm_user = |u: Option<String>| u.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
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

/// Connect using explicit `RouterAuthOptions` (backward & forward compatible).
pub async fn connect_router_with_options(
    ip: &str,
    opts: &RouterAuthOptions,
) -> Result<TelnetSession> {
    let explicit_telnet = opts.telnet_user.is_some() || opts.telnet_pass.is_some();
    let t_user = opts.telnet_user.as_deref().unwrap_or("root");
    let t_pass = opts.telnet_pass.as_deref().unwrap_or("admin");

    if opts.skip_factory || explicit_telnet {
        let retries = if opts.skip_factory { 3 } else { 1 };
        match TelnetSession::connect(ip, t_user, t_pass, retries).await {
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
                return TelnetSession::connect(ip, t_user, t_pass, 1).await;
            }
            return Err(fac_err);
        }
    };

    match TelnetSession::connect(ip, &user, &pass, 3).await {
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

/// Execute an action against the active router engine (Rust daemon if present, else shell).
pub async fn run_remote_engine_cmd(session: &mut TelnetSession, action: &str) -> Result<String> {
    let chk = session
        .run_cmd(
            "test -x /userconfig/homeshield-daemon && echo RUST_OK",
            DEFAULT_CMD_TIMEOUT,
        )
        .await?;
    let cmd = if chk.contains("RUST_OK") {
        format!("/userconfig/homeshield-daemon {action}")
    } else {
        format!("/userconfig/adblock.sh {action}")
    };
    let timeout = if action == "update" {
        Duration::from_secs(45)
    } else {
        Duration::from_secs(15)
    };
    session.run_cmd(&cmd, timeout).await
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

/// Run `status`, `toggle`, or `update` on the target router.
pub async fn run_action(ip: &str, action: &str) -> Result<()> {
    let mut session = connect_router(ip).await?;
    let out = run_remote_engine_cmd(&mut session, action).await?;
    println!("{out}");
    Ok(())
}

/// Level 3 Rollback: cleanly uninstall HomeShield, flush DNS rules, and restore factory state.
pub async fn uninstall(ip: &str) -> Result<()> {
    println!("[*] Uninstalling HomeShield from {ip} (Level 3 Factory Revert)...");
    let mut session = connect_router(ip).await?;

    stop_all_supervisors(&mut session).await?;
    session
        .run_cmd(
            "iptables -t nat -D PREROUTING -i br0 -p udp --dport 53 -j REDIRECT --to-ports 53 2>/dev/null; \
             iptables -t nat -D PREROUTING -i br0 -p tcp --dport 53 -j REDIRECT --to-ports 53 2>/dev/null; \
             iptables -D FORWARD -p tcp --dport 853 -j REJECT --reject-with tcp-reset 2>/dev/null; \
             ip6tables -D FORWARD -i br0 -p udp --dport 53 -j REJECT 2>/dev/null; \
             ip6tables -D FORWARD -i br0 -p tcp --dport 53 -j REJECT 2>/dev/null; \
             ip6tables -D FORWARD -p tcp --dport 853 -j REJECT --reject-with tcp-reset 2>/dev/null",
            DEFAULT_CMD_TIMEOUT,
        )
        .await?;

    session
        .run_cmd(
            "echo '127.0.0.1 localhost' > /var/tmp/hosts && killall -HUP dnsmasq 2>/dev/null",
            DEFAULT_CMD_TIMEOUT,
        )
        .await?;

    session
        .run_cmd(
            "rm -rf /userconfig/homeshield-daemon /userconfig/router-guard-daemon \
             /userconfig/adblock.* /userconfig/watchdog.sh /userconfig/whitelist.txt \
             /var/tmp/adblock.* /var/tmp/homeshield-daemon.canary 2>/dev/null",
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
}
