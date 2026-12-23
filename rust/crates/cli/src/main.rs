mod commands;
mod server;
mod telnet;

use anyhow::{bail, Result};
use clap::{Parser, Subcommand, ValueEnum};
use std::net::IpAddr;
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "homeshield",
    version,
    about = "HomeShield CLI: Autonomous Edge Cyber-Shield & Anti-Scam Gateway"
)]
struct Cli {
    /// Direct Telnet username (overrides default / Factory Mode)
    #[arg(long, global = true)]
    telnet_user: Option<String>,
    /// Direct Telnet password (overrides default / Factory Mode)
    #[arg(long, global = true)]
    telnet_pass: Option<String>,
    /// Custom ZTE Factory Mode username (for PON_7.0+)
    #[arg(long, global = true)]
    factory_user: Option<String>,
    /// Custom ZTE Factory Mode password (for PON_7.0+)
    #[arg(long, global = true)]
    factory_pass: Option<String>,
    /// Skip ZTE Factory Mode and use Direct Telnet only
    #[arg(long, global = true)]
    no_factory: bool,
    #[command(subcommand)]
    command: Commands,
}

#[derive(Clone, Copy, ValueEnum)]
pub enum EngineMode {
    Auto,
    Rust,
    Shell,
}

fn is_valid_rfc1123_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    host.split('.').all(|label| {
        let bytes = label.as_bytes();
        !bytes.is_empty()
            && bytes.len() <= 63
            && bytes[0].is_ascii_alphanumeric()
            && bytes[bytes.len() - 1].is_ascii_alphanumeric()
            && bytes
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
    })
}

/// Validate and normalize a target router IPv4/IPv6 address or RFC-1123 hostname.
pub fn validate_router_ip(ip: &str) -> Result<String> {
    if ip.chars().any(|c| c.is_control()) {
        bail!("Invalid router address: {ip:?}");
    }
    let trimmed = ip.trim();
    if trimmed.is_empty() || trimmed.starts_with('-') || trimmed.len() > 253 {
        bail!("Invalid router address: {ip:?}");
    }
    if trimmed.chars().any(|c| {
        c.is_whitespace() || matches!(c, ';' | '&' | '|' | '$' | '`' | '\'' | '"' | '\\' | '/')
    }) {
        bail!("Invalid router address: {ip:?}");
    }
    let candidate = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    if let Ok(parsed) = candidate.parse::<IpAddr>() {
        if parsed.is_unspecified() {
            bail!("Unspecified router IP address is not allowed: {ip:?}");
        }
        return Ok(parsed.to_string());
    }
    if is_valid_rfc1123_hostname(trimmed) {
        return Ok(trimmed.to_string());
    }
    bail!("Invalid router address: {ip:?}")
}

/// Resolve target router IP: CLI `--ip` > `HOMESHIELD_IP` > `ROUTERGUARD_IP` > `192.168.1.1`.
fn resolve_router_ip(cli_ip: Option<String>) -> String {
    if let Some(ip) = cli_ip.filter(|s| !s.trim().is_empty()) {
        return ip;
    }
    if let Ok(ip) = std::env::var("HOMESHIELD_IP") {
        if !ip.trim().is_empty() {
            return ip;
        }
    }
    if let Ok(ip) = std::env::var("ROUTERGUARD_IP") {
        if !ip.trim().is_empty() {
            return ip;
        }
    }
    "192.168.1.1".to_string()
}

#[derive(Subcommand)]
enum Commands {
    /// Compile upstream blocklists into a pre-whitelisted Tier 0 hosts.txt payload
    Compile {
        /// Output directory for compiled hosts.txt and metadata.json
        #[arg(long, default_value = "dist")]
        out_dir: PathBuf,
        /// Whitelist file path
        #[arg(long, default_value = "config/whitelist.txt")]
        whitelist: PathBuf,
        /// Path to adblock.conf to read BLOCKLIST_URLS
        #[arg(long, default_value = "config/adblock.conf")]
        conf: PathBuf,
        /// Fail-closed minimum domain threshold
        #[arg(long, default_value_t = 1000)]
        min_domains: usize,
    },
    /// Deploy HomeShield engine and configuration to the router
    Deploy {
        /// Target router IP (defaults to HOMESHIELD_IP / ROUTERGUARD_IP / 192.168.1.1)
        #[arg(long)]
        ip: Option<String>,
        #[arg(long, value_enum, default_value_t = EngineMode::Auto)]
        engine: EngineMode,
    },
    /// Force an immediate blocklist update on the router
    Update {
        /// Target router IP (defaults to HOMESHIELD_IP / ROUTERGUARD_IP / 192.168.1.1)
        #[arg(long)]
        ip: Option<String>,
    },
    /// Enable HomeShield sinkhole and load hosts into RAM (`start` or `resume`)
    #[command(visible_alias = "resume")]
    Start {
        /// Target router IP (defaults to HOMESHIELD_IP / ROUTERGUARD_IP / 192.168.1.1)
        #[arg(long)]
        ip: Option<String>,
    },
    /// Pause HomeShield sinkhole and restore clean hosts (`stop` or `pause`)
    #[command(visible_alias = "pause")]
    Stop {
        /// Target router IP (defaults to HOMESHIELD_IP / ROUTERGUARD_IP / 192.168.1.1)
        #[arg(long)]
        ip: Option<String>,
    },
    /// Verify NTP time, interval expiry, and RAM cache on the router
    Check {
        /// Target router IP (defaults to HOMESHIELD_IP / ROUTERGUARD_IP / 192.168.1.1)
        #[arg(long)]
        ip: Option<String>,
    },
    /// Query current HomeShield status on the router
    Status {
        /// Target router IP (defaults to HOMESHIELD_IP / ROUTERGUARD_IP / 192.168.1.1)
        #[arg(long)]
        ip: Option<String>,
    },
    /// Toggle HomeShield between ACTIVE and PAUSED
    Toggle {
        /// Target router IP (defaults to HOMESHIELD_IP / ROUTERGUARD_IP / 192.168.1.1)
        #[arg(long)]
        ip: Option<String>,
    },
    /// Manage the router domain whitelist (`list`, `add`, `remove`)
    Whitelist {
        /// Target router IP (defaults to HOMESHIELD_IP / ROUTERGUARD_IP / 192.168.1.1)
        #[arg(long, global = true)]
        ip: Option<String>,
        #[command(subcommand)]
        action: WhitelistCommands,
    },
    /// Cleanly uninstall HomeShield from the router and restore /var/tmp/hosts
    Uninstall {
        /// Target router IP (defaults to HOMESHIELD_IP / ROUTERGUARD_IP / 192.168.1.1)
        #[arg(long)]
        ip: Option<String>,
    },
    /// Manage Smart TVs & Android/IoT device telemetry debloating via ADB (`tv` or `device`)
    #[command(visible_alias = "device")]
    Tv {
        #[command(subcommand)]
        action: TvCommands,
    },
    /// Run native Rust 24/7 LAN outage monitor with DVR ring-buffer & Axiom cloud shipper
    Monitor {
        /// Target router IP (defaults to HOMESHIELD_IP / ROUTERGUARD_IP / 192.168.1.1)
        #[arg(long)]
        ip: Option<String>,
        /// Probe interval in seconds
        #[arg(long, default_value_t = 30)]
        interval: u64,
        /// Axiom heartbeat interval in seconds (0 = incidents only)
        #[arg(long, default_value_t = 900)]
        heartbeat: u64,
        /// Local JSONL log file path
        #[arg(long, default_value = "homeshield-outage.jsonl")]
        log: PathBuf,
        /// Local store-and-forward queue directory for offline resilience
        #[arg(long, default_value = ".homeshield-axiom-queue")]
        queue_dir: PathBuf,
        /// Optional directory to auto-pull router blackbox bundles after outage/wake
        #[arg(long)]
        blackbox_dir: Option<PathBuf>,
        /// Run a single probe cycle and exit
        #[arg(long)]
        once: bool,
    },
    /// Pull and inspect power-loss-surviving router blackbox records after a manual reboot
    Blackbox {
        /// Target router IP (defaults to HOMESHIELD_IP / ROUTERGUARD_IP / 192.168.1.1)
        #[arg(long)]
        ip: Option<String>,
        /// Optional directory to save pulled blackbox JSON bundles on this Mac
        #[arg(long)]
        save_dir: Option<PathBuf>,
        /// Print raw JSON bundle instead of human-readable report
        #[arg(long)]
        json: bool,
        /// Clear router blackbox records after pulling
        #[arg(long)]
        clear: bool,
    },
}

#[derive(Subcommand)]
pub enum WhitelistCommands {
    /// List all whitelisted domains on the router
    List,
    /// Add a domain to the router whitelist and reload
    Add {
        /// Domain name to whitelist
        domain: String,
    },
    /// Remove a domain from the router whitelist and reload
    Remove {
        /// Domain name to remove from whitelist
        domain: String,
    },
}

#[derive(Subcommand)]
pub enum TvCommands {
    /// Discover Smart TVs, smartphones, cameras, & ADB-enabled IoT devices on the LAN
    Discover {
        /// Target router IP (defaults to HOMESHIELD_IP / ROUTERGUARD_IP / 192.168.1.1)
        #[arg(long)]
        ip: Option<String>,
    },
    /// Analyze installed ad/telemetry packages on a connected Android/IoT device
    Analyze {
        #[arg(long, alias = "tv-ip")]
        target: String,
    },
    /// Disable bloatware/telemetry packages on a connected Android/IoT device
    Clean {
        #[arg(long, alias = "tv-ip")]
        target: String,
        #[arg(long)]
        dry_run: bool,
    },
    /// Restore previously disabled device packages
    Restore {
        #[arg(long, alias = "tv-ip")]
        target: String,
        #[arg(long)]
        snapshot: Option<PathBuf>,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    commands::router::RouterAuthOptions::set_active(commands::router::RouterAuthOptions {
        telnet_user: cli.telnet_user,
        telnet_pass: cli.telnet_pass,
        factory_user: cli.factory_user,
        factory_pass: cli.factory_pass,
        skip_factory: cli.no_factory,
    });

    match cli.command {
        Commands::Compile {
            out_dir,
            whitelist,
            conf,
            min_domains,
        } => {
            commands::compile::run(&out_dir, &whitelist, &conf, min_domains).await?;
        }
        Commands::Deploy { ip, engine } => {
            let ip = validate_router_ip(&resolve_router_ip(ip))?;
            commands::deploy::run(&ip, engine).await?;
        }
        Commands::Update { ip } => {
            let ip = validate_router_ip(&resolve_router_ip(ip))?;
            commands::router::run_action(&ip, "update").await?;
        }
        Commands::Start { ip } => {
            let ip = validate_router_ip(&resolve_router_ip(ip))?;
            commands::router::run_action(&ip, "start").await?;
        }
        Commands::Stop { ip } => {
            let ip = validate_router_ip(&resolve_router_ip(ip))?;
            commands::router::run_action(&ip, "stop").await?;
        }
        Commands::Check { ip } => {
            let ip = validate_router_ip(&resolve_router_ip(ip))?;
            commands::router::run_action(&ip, "check").await?;
        }
        Commands::Status { ip } => {
            let ip = validate_router_ip(&resolve_router_ip(ip))?;
            commands::router::run_action(&ip, "status").await?;
        }
        Commands::Toggle { ip } => {
            let ip = validate_router_ip(&resolve_router_ip(ip))?;
            commands::router::run_action(&ip, "toggle").await?;
        }
        Commands::Whitelist { ip, action } => {
            let ip = validate_router_ip(&resolve_router_ip(ip))?;
            commands::router::manage_whitelist(&ip, &action).await?;
        }
        Commands::Uninstall { ip } => {
            let ip = validate_router_ip(&resolve_router_ip(ip))?;
            commands::router::uninstall(&ip).await?;
        }
        Commands::Tv { action } => {
            let action = match action {
                TvCommands::Discover { ip } => TvCommands::Discover {
                    ip: Some(validate_router_ip(&resolve_router_ip(ip))?),
                },
                other => other,
            };
            commands::tv::run(action).await?;
        }
        Commands::Monitor {
            ip,
            interval,
            heartbeat,
            log,
            queue_dir,
            blackbox_dir,
            once,
        } => {
            let router_ip = validate_router_ip(&resolve_router_ip(ip))?;
            commands::monitor::run(commands::monitor::MonitorOptions {
                router_ip,
                interval_secs: interval,
                heartbeat_secs: heartbeat,
                log_path: log,
                queue_dir,
                blackbox_dir,
                once,
            })
            .await?;
        }
        Commands::Blackbox {
            ip,
            save_dir,
            json,
            clear,
        } => {
            let router_ip = validate_router_ip(&resolve_router_ip(ip))?;
            commands::blackbox::run(commands::blackbox::BlackboxOptions {
                router_ip,
                save_dir,
                json_output: json,
                clear,
            })
            .await?;
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_resolve_router_ip_prefers_cli_over_env() {
        assert_eq!(resolve_router_ip(Some("10.0.0.1".to_string())), "10.0.0.1");
    }

    #[test]
    fn test_validate_router_ip() {
        assert_eq!(validate_router_ip(" 192.168.1.1 ").unwrap(), "192.168.1.1");
        assert_eq!(validate_router_ip("[fe80::1]").unwrap(), "fe80::1");
        assert_eq!(validate_router_ip("router.local").unwrap(), "router.local");
        assert_eq!(
            validate_router_ip("zte-gateway-01.home.arpa").unwrap(),
            "zte-gateway-01.home.arpa"
        );
        assert!(validate_router_ip("0.0.0.0").is_err());
        assert!(validate_router_ip("192.168.1.1;id").is_err());
        assert!(validate_router_ip("").is_err());
        assert!(validate_router_ip("-router.local").is_err());
        assert!(validate_router_ip("router..local").is_err());
        assert!(validate_router_ip("router-.local").is_err());
        assert!(validate_router_ip("router .local").is_err());
        assert!(validate_router_ip("router.local\n").is_err());
        assert!(validate_router_ip("router.local/admin").is_err());
    }

    #[test]
    fn test_cli_parses_parity_subcommands() {
        assert!(Cli::try_parse_from(["homeshield", "start"]).is_ok());
        assert!(Cli::try_parse_from(["homeshield", "resume"]).is_ok());
        assert!(Cli::try_parse_from(["homeshield", "stop"]).is_ok());
        assert!(Cli::try_parse_from(["homeshield", "pause"]).is_ok());
        assert!(Cli::try_parse_from(["homeshield", "check"]).is_ok());
        assert!(Cli::try_parse_from(["homeshield", "whitelist", "list"]).is_ok());
        assert!(Cli::try_parse_from([
            "homeshield",
            "whitelist",
            "add",
            "example.com",
            "--ip",
            "192.168.1.1"
        ])
        .is_ok());
        assert!(Cli::try_parse_from([
            "homeshield",
            "whitelist",
            "--ip",
            "192.168.1.1",
            "remove",
            "example.com"
        ])
        .is_ok());
        assert!(Cli::try_parse_from(["homeshield", "blackbox", "--json"]).is_ok());
        assert!(
            Cli::try_parse_from(["homeshield", "monitor", "--blackbox-dir", "/tmp/bb"]).is_ok()
        );
    }
}
