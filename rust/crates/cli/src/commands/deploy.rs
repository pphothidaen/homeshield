use crate::commands::router::{connect_router_with_retry, stop_all_supervisors};
use crate::server::{local_ip_for_router, EphemeralFileServer};
use crate::telnet::client::TelnetSession;
use crate::EngineMode;
use anyhow::{bail, Result};
use rand::Rng;
use sha2::{Digest, Sha256};
use std::net::IpAddr;
use std::path::Path;
use std::time::Duration;
use tokio::time::sleep;

const SCRIPT_PATH: &str = "scripts/adblock.sh";
const WATCHDOG_PATH: &str = "scripts/watchdog.sh";
const WHITELIST_PATH: &str = "config/whitelist.txt";
const CONF_PATH: &str = "config/adblock.conf";
const RUST_ARMV7_BIN: &str = "rust/target/armv7-unknown-linux-musleabi/release/homeshield-daemon";
const CANARY_PATH: &str = "/var/tmp/homeshield-daemon.canary";

pub fn generate_heredoc_delimiter(content: &str) -> String {
    let mut rng = rand::thread_rng();
    loop {
        let bytes: [u8; 6] = rng.gen();
        let delim = format!(
            "__HS_EOF_{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}__",
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]
        );
        if !content.contains(&delim) {
            return delim;
        }
    }
}

pub fn parse_download_rc(output: &str) -> Option<i32> {
    output.lines().find_map(|line| {
        let trimmed = line.trim();
        let rest = trimmed.strip_prefix("HS_DL_RC=")?;
        if rest.is_empty() {
            return None;
        }
        rest.parse::<i32>().ok()
    })
}

async fn resolve_allowed_peer(router_ip: &str, local_ip: IpAddr) -> Result<IpAddr> {
    if let Ok(ip) = router_ip.parse::<IpAddr>() {
        return Ok(ip);
    }
    let addrs: Vec<IpAddr> = tokio::net::lookup_host((router_ip, 23))
        .await
        .map_err(|e| {
            anyhow::anyhow!(
                "Failed to resolve router host {router_ip:?} for EphemeralFileServer peer check: {e}"
            )
        })?
        .map(|sa| sa.ip())
        .collect();
    addrs
        .iter()
        .copied()
        .find(|ip| ip.is_ipv4() == local_ip.is_ipv4())
        .or_else(|| addrs.into_iter().next())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "Could not resolve router host {router_ip:?} to an IP address for EphemeralFileServer"
            )
        })
}

fn verify_sha256_output(sha_out: &str, expected_sha: &str) -> Result<bool> {
    if let Some(actual_sha) = sha_out
        .lines()
        .find_map(|l| l.trim().strip_prefix("SHA256=").map(str::trim))
    {
        if actual_sha.eq_ignore_ascii_case(expected_sha) {
            return Ok(true);
        }
        bail!("SHA256 mismatch (expected {expected_sha}, got {actual_sha})");
    }
    if sha_out.lines().any(|l| l.trim() == "DIGEST_UNAVAILABLE") {
        return Ok(false);
    }
    bail!("Could not parse router sha256sum output; failing closed");
}

async fn remove_canary(session: &mut TelnetSession) {
    let _ = session
        .run_cmd(&format!("rm -f {CANARY_PATH}"), Duration::from_secs(5))
        .await;
}

async fn rollback_to_shell(session: &mut TelnetSession) -> Result<()> {
    println!(
        "  [!] Auto-Rollback triggered: reverting to shell engine (watchdog.sh + adblock.sh)..."
    );
    stop_all_supervisors(session).await?;
    session
        .run_cmd(
            "rm -f /var/tmp/homeshield-daemon.canary /userconfig/homeshield-daemon /userconfig/homeshield-daemon.new",
            Duration::from_secs(10),
        )
        .await?;
    session
        .run_cmd(
            "/userconfig/watchdog.sh </dev/null >/dev/null 2>&1 &",
            Duration::from_secs(5),
        )
        .await?;
    session
        .run_cmd("/userconfig/adblock.sh start", Duration::from_secs(15))
        .await?;
    Ok(())
}

async fn deploy_rust_canary(
    session: &mut TelnetSession,
    router_ip: &str,
    bin_path: &Path,
) -> Result<bool> {
    if !bin_path.exists() {
        println!(
            "  [-] Rust ARMv7 binary not found at {}",
            bin_path.display()
        );
        return Ok(false);
    }

    let bytes = tokio::fs::read(bin_path).await?;
    let expected_size = bytes.len();
    let expected_sha = format!("{:x}", Sha256::digest(&bytes));
    let short_sha = &expected_sha[..16.min(expected_sha.len())];

    let local_ip = local_ip_for_router(router_ip)?;
    let allowed_peer = resolve_allowed_peer(router_ip, local_ip).await?;
    let mut server = EphemeralFileServer::start(bin_path, local_ip, Some(allowed_peer)).await?;
    let filename = bin_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("homeshield-daemon");
    let url = server.url_for(local_ip);

    println!("  -> Serving {filename} ({expected_size} bytes, sha256:{short_sha}...) on {url}");

    // Launch curl in background — write exit code to marker file when done.
    // This avoids the run_cmd prompt-detection race where the shell echoes a
    // prompt before curl finishes, causing run_cmd to return early with DL_RC=28.
    session
        .run_cmd(
            &format!(
                "rm -f /var/tmp/hs_dl_rc /var/tmp/hosts.new {CANARY_PATH}; \
                 (trap '' TERM; /bin/curl -sf --connect-timeout 5 --max-time 60 '{url}' \
                   -o {CANARY_PATH}; echo $? > /var/tmp/hs_dl_rc) &"
            ),
            Duration::from_secs(10),
        )
        .await?;

    // Poll /var/tmp/hs_dl_rc until curl writes its exit code (up to 70 s).
    let mut dl_rc: Option<i32> = None;
    for _ in 0..70 {
        sleep(Duration::from_secs(1)).await;
        let poll = session
            .run_cmd(
                "printf 'HS_DL_RC=%s\\n' \"$(cat /var/tmp/hs_dl_rc 2>/dev/null)\"",
                Duration::from_secs(5),
            )
            .await?;
        if let Some(rc) = parse_download_rc(&poll) {
            dl_rc = Some(rc);
            break;
        }
    }
    let _ = session
        .run_cmd("rm -f /var/tmp/hs_dl_rc", Duration::from_secs(5))
        .await;

    server.shutdown();

    if dl_rc != Some(0) {
        println!("  [-] Router HTTP pull failed: DL_RC={:?}", dl_rc);
        remove_canary(session).await;
        return Ok(false);
    }

    let size_out = session
        .run_cmd(
            &format!("ls -l {CANARY_PATH} | awk '{{print \"SIZE=\" $5}}'"),
            Duration::from_secs(10),
        )
        .await?;
    let expected_size_line = format!("SIZE={expected_size}");
    if !size_out.lines().any(|l| l.trim() == expected_size_line) {
        println!("  [-] Size mismatch (expected {expected_size_line}), got:\n{size_out}");
        remove_canary(session).await;
        return Ok(false);
    }

    let sha_out = session
        .run_cmd(
            &format!(
                "if command -v sha256sum >/dev/null 2>&1; then \
                 sha256sum {CANARY_PATH} | awk '{{print \"SHA256=\" $1}}'; \
                 else printf 'DIGEST_%s\\n' 'UNAVAILABLE'; fi"
            ),
            Duration::from_secs(15),
        )
        .await?;
    match verify_sha256_output(&sha_out, &expected_sha) {
        Ok(true) => {}
        Ok(false) => {
            println!(
                "  [!] Warning: sha256sum unavailable on router; skipping digest verification."
            );
        }
        Err(err) => {
            println!("  [-] {err}");
            remove_canary(session).await;
            return Ok(false);
        }
    }

    println!("  -> Running RAM Canary check (--version & status)...");
    let canary_out = session
        .run_cmd(
            &format!("chmod 755 {CANARY_PATH} && {CANARY_PATH} --version && {CANARY_PATH} status; printf 'CANARY_RC=%d\\n' $?"),
            Duration::from_secs(15),
        )
        .await?;
    let canary_rc_ok = canary_out.lines().any(|l| l.trim() == "CANARY_RC=0");
    let canary_ver_ok = canary_out
        .lines()
        .any(|l| l.trim_start().starts_with("homeshield-daemon "));
    if !canary_rc_ok || !canary_ver_ok {
        println!("  [-] RAM Canary failed (ABI or runtime error):\n{canary_out}");
        remove_canary(session).await;
        return Ok(false);
    }

    println!("  -> RAM Canary PASSED! Promoting to /userconfig/homeshield-daemon...");
    let promote_out = session
        .run_cmd(
            &format!(
                "cp {CANARY_PATH} /userconfig/homeshield-daemon.new && \
                 chmod 755 /userconfig/homeshield-daemon.new && \
                 mv /userconfig/homeshield-daemon.new /userconfig/homeshield-daemon && \
                 rm -f {CANARY_PATH}; printf 'PROMOTE_RC=%d\\n' $?"
            ),
            Duration::from_secs(15),
        )
        .await?;
    if !promote_out.lines().any(|l| l.trim() == "PROMOTE_RC=0") {
        println!("  [-] Flash promotion failed:\n{promote_out}");
        let _ = session
            .run_cmd(
                &format!("rm -f /userconfig/homeshield-daemon.new {CANARY_PATH}"),
                Duration::from_secs(5),
            )
            .await;
        return Ok(false);
    }

    println!("  -> Switching supervisor from shell scripts to Rust Daemon...");
    stop_all_supervisors(session).await?;
    session
        .run_cmd(
            "/userconfig/homeshield-daemon start",
            Duration::from_secs(45),
        )
        .await?;
    session
        .run_cmd(
            "nohup /userconfig/homeshield-daemon daemon </dev/null >/dev/null 2>&1 &",
            Duration::from_secs(10),
        )
        .await?;
    sleep(Duration::from_secs(2)).await;

    let verify_out = session
        .run_cmd(
            "ps | grep 'homeshield-daemon daemon' | grep -v grep; \
             /userconfig/homeshield-daemon status; printf 'VERIFY_RC=%d\\n' $?",
            Duration::from_secs(15),
        )
        .await?;
    let verify_rc_ok = verify_out.lines().any(|l| l.trim() == "VERIFY_RC=0");
    if !verify_rc_ok || !verify_out.contains("Rust Daemon PID") {
        println!("  [-] Rust Daemon failed post-switch health check:\n{verify_out}");
        rollback_to_shell(session).await?;
        return Ok(false);
    }

    println!("\n=== HOMESHIELD RUST DAEMON STATUS ===");
    println!("{verify_out}");
    Ok(true)
}

async fn upload_heredoc(
    session: &mut TelnetSession,
    remote_path: &str,
    content: &str,
) -> Result<()> {
    let delim = generate_heredoc_delimiter(content);
    let cmd = format!("cat << '{delim}' > {remote_path}\n{content}\n{delim}\n");
    session.run_cmd(&cmd, Duration::from_secs(15)).await?;
    Ok(())
}

/// Deploy HomeShield engine and configuration to the target router.
pub async fn run(ip: &str, engine: EngineMode) -> Result<()> {
    let mode_label = match engine {
        EngineMode::Auto => "auto",
        EngineMode::Rust => "rust",
        EngineMode::Shell => "shell",
    };
    println!("[*] Deploying HomeShield Engine (mode={mode_label}) to {ip}...");

    let script_path = Path::new(SCRIPT_PATH);
    let watchdog_path = Path::new(WATCHDOG_PATH);
    if !script_path.exists() || !watchdog_path.exists() {
        bail!("Missing script templates in scripts/");
    }

    // Factory Mode credentials on ZTE F6107A are short-lived: they are minted by the
    // /webFac negotiation and expire within seconds. Read every local artifact FIRST so
    // the negotiate -> Telnet handshake happens back-to-back with no I/O in between.
    let script_content = tokio::fs::read_to_string(script_path).await?;
    let watchdog_content = tokio::fs::read_to_string(watchdog_path).await?;
    let whitelist_content = if Path::new(WHITELIST_PATH).exists() {
        Some(tokio::fs::read_to_string(WHITELIST_PATH).await?)
    } else {
        None
    };
    let conf_content = if Path::new(CONF_PATH).exists() {
        Some(tokio::fs::read_to_string(CONF_PATH).await?)
    } else {
        None
    };

    let bin_path = Path::new(RUST_ARMV7_BIN);
    let use_rust = matches!(engine, EngineMode::Rust)
        || (matches!(engine, EngineMode::Auto) && bin_path.exists());

    // The minted credential can expire between negotiation and the Telnet login, so
    // retry the full negotiate+login cycle instead of failing the whole deploy.
    let mut session = connect_router_with_retry(ip, 3).await?;

    if let Some(conf) = conf_content {
        println!("  -> Updating /userconfig/adblock.conf...");
        upload_heredoc(&mut session, "/userconfig/adblock.conf", &conf).await?;
    }

    let chk_wl = session
        .run_cmd(
            "test -f /userconfig/whitelist.txt && printf 'EX%s\\n' 'ISTS'",
            Duration::from_secs(5),
        )
        .await?;
    if !chk_wl.lines().any(|l| l.trim() == "EXISTS") {
        if let Some(wl) = whitelist_content {
            println!("  -> Creating /userconfig/whitelist.txt...");
            upload_heredoc(&mut session, "/userconfig/whitelist.txt", &wl).await?;
        }
    }

    println!("  -> Installing fallback shell engine (/userconfig/adblock.sh & watchdog.sh)...");
    upload_heredoc(&mut session, "/userconfig/adblock.sh", &script_content).await?;
    session
        .run_cmd("chmod 755 /userconfig/adblock.sh", Duration::from_secs(5))
        .await?;
    upload_heredoc(&mut session, "/userconfig/watchdog.sh", &watchdog_content).await?;
    session
        .run_cmd("chmod 755 /userconfig/watchdog.sh", Duration::from_secs(5))
        .await?;

    if use_rust {
        if deploy_rust_canary(&mut session, ip, bin_path).await? {
            return Ok(());
        }
        if matches!(engine, EngineMode::Rust) {
            bail!("Rust daemon deployment failed");
        }
        println!("  [!] Falling back to shell supervisor after Rust canary abort.");
    }

    println!("  -> Starting shell watchdog daemon...");
    stop_all_supervisors(&mut session).await?;
    session
        .run_cmd(
            "rm -f /var/tmp/homeshield-daemon.canary /userconfig/homeshield-daemon /userconfig/homeshield-daemon.new",
            Duration::from_secs(10),
        )
        .await?;
    session
        .run_cmd(
            "/userconfig/watchdog.sh </dev/null >/dev/null 2>&1 &",
            Duration::from_secs(5),
        )
        .await?;
    session
        .run_cmd("/userconfig/adblock.sh start", Duration::from_secs(15))
        .await?;
    sleep(Duration::from_secs(2)).await;

    let status = session
        .run_cmd("/userconfig/adblock.sh status", Duration::from_secs(10))
        .await?;
    println!("\n=== HOMESHIELD STATUS ===");
    println!("{status}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_heredoc_delimiter_avoids_content_collision() {
        let d = generate_heredoc_delimiter("plain script\nEOF\n");
        assert!(d.starts_with("__HS_EOF_"));
        assert!(d.ends_with("__"));
        assert_eq!(d.len(), "__HS_EOF_".len() + 12 + 2);
        assert!(!d.contains("EOF\n"));
    }

    #[test]
    fn test_parse_download_rc_handles_echo_and_partial_output() {
        let echoed_only = "printf 'HS_DL_RC=%s\\n' \"$(cat /var/tmp/hs_dl_rc 2>/dev/null)\"\r\nHS_DL_RC=\r\nroot@F6107A:~# ";
        assert_eq!(parse_download_rc(echoed_only), None);

        let completed_zero = "printf 'HS_DL_RC=%s\\n' \"$(cat /var/tmp/hs_dl_rc 2>/dev/null)\"\r\nHS_DL_RC=0\r\nroot@F6107A:~# ";
        assert_eq!(parse_download_rc(completed_zero), Some(0));

        let completed_err = "HS_DL_RC=22\r\nroot@F6107A:~# ";
        assert_eq!(parse_download_rc(completed_err), Some(22));
    }

    #[test]
    fn test_verify_sha256_output_fails_closed() {
        let expected = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        assert!(verify_sha256_output(
            &format!("  SHA256={expected}  \r\nroot@F6107A:~# "),
            expected
        )
        .unwrap());
        assert!(
            !verify_sha256_output("  DIGEST_UNAVAILABLE \r\nroot@F6107A:~# ", expected).unwrap()
        );
        assert!(verify_sha256_output("SHA256=deadbeef\r\n", expected).is_err());
        assert!(verify_sha256_output("unexpected garbage output\r\n", expected).is_err());
        assert!(verify_sha256_output("DIGEST_UNAVAILABLE_EXTRA\r\n", expected).is_err());
    }

    #[tokio::test]
    async fn test_resolve_allowed_peer_ip_and_localhost() {
        let local_v4: IpAddr = "127.0.0.1".parse().unwrap();
        assert_eq!(
            resolve_allowed_peer("192.168.1.1", local_v4).await.unwrap(),
            "192.168.1.1".parse::<IpAddr>().unwrap()
        );
        let resolved = resolve_allowed_peer("localhost", local_v4).await.unwrap();
        assert!(resolved.is_loopback());
        assert!(
            resolve_allowed_peer("nonexistent.invalid.homeshield.test", local_v4)
                .await
                .is_err()
        );
    }
}
