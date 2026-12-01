use anyhow::{bail, Result};
use std::net::IpAddr;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{sleep, timeout};

const MAX_RECV_BYTES: usize = 4 * 1024 * 1024;

pub fn is_connection_refused(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|io_err| io_err.kind() == std::io::ErrorKind::ConnectionRefused)
    }) || err.to_string().contains("Connection refused")
}

fn validate_credential_field(label: &str, val: &str) -> Result<()> {
    if val.contains('\r') || val.contains('\n') || val.contains('\0') {
        bail!("{label} contains forbidden control characters (CR, LF, or NUL)");
    }
    Ok(())
}

fn format_telnet_addr(ip: &str) -> String {
    if let Ok(IpAddr::V6(v6)) = ip.parse::<IpAddr>() {
        format!("[{v6}]:23")
    } else {
        format!("{ip}:23")
    }
}

/// Strip RFC 854 Telnet IAC (0xFF) command, option, and SB..SE subnegotiation sequences.
pub fn strip_iac(bytes: &[u8]) -> Vec<u8> {
    const IAC: u8 = 0xFF;
    const SE: u8 = 0xF0;
    const SB: u8 = 0xFA;
    const WILL: u8 = 0xFB;
    const DONT: u8 = 0xFE;

    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != IAC {
            out.push(bytes[i]);
            i += 1;
            continue;
        }
        if i + 1 >= bytes.len() {
            break;
        }
        let cmd = bytes[i + 1];
        if cmd == IAC {
            // Escaped literal 0xFF data byte
            out.push(IAC);
            i += 2;
        } else if (WILL..=DONT).contains(&cmd) {
            // 3-byte option negotiation: IAC WILL/WONT/DO/DONT <opt>
            i = (i + 3).min(bytes.len());
        } else if cmd == SB {
            // Subnegotiation: skip until IAC SE
            i += 2;
            while i < bytes.len() {
                if bytes[i] == IAC {
                    if i + 1 >= bytes.len() {
                        i = bytes.len();
                        break;
                    }
                    if bytes[i + 1] == IAC {
                        i += 2;
                        continue;
                    }
                    if bytes[i + 1] == SE {
                        i += 2;
                        break;
                    }
                    i += 2;
                } else {
                    i += 1;
                }
            }
        } else {
            // 2-byte Telnet command: IAC <cmd>
            i += 2;
        }
    }
    out
}

pub struct TelnetSession {
    stream: TcpStream,
}

pub fn candidate_credentials(username: &str, password: &str) -> Vec<(String, String)> {
    let mut creds = vec![(username.to_string(), password.to_string())];
    for &(u, p) in &[("root", "admin"), ("root", "!@#$%12345"), ("root", "root")] {
        if !creds.iter().any(|(cu, cp)| cu == u && cp == p) {
            creds.push((u.to_string(), p.to_string()));
        }
    }
    creds
}

impl TelnetSession {
    pub async fn probe_telnet(ip: &str, timeout_ms: u64) -> bool {
        let addr = format_telnet_addr(ip);
        timeout(Duration::from_millis(timeout_ms), TcpStream::connect(&addr))
            .await
            .map(|res| res.is_ok())
            .unwrap_or(false)
    }

    #[allow(dead_code)]
    pub async fn connect(
        ip: &str,
        username: &str,
        password: &str,
        max_retries: usize,
    ) -> Result<Self> {
        Self::connect_inner(ip, username, password, max_retries, true).await
    }

    pub async fn connect_with_options(
        ip: &str,
        username: &str,
        password: &str,
        allow_default_fallbacks: bool,
    ) -> Result<Self> {
        Self::connect_inner(ip, username, password, 3, allow_default_fallbacks).await
    }

    async fn connect_inner(
        ip: &str,
        username: &str,
        password: &str,
        max_retries: usize,
        allow_default_fallbacks: bool,
    ) -> Result<Self> {
        validate_credential_field("Telnet username", username)?;
        validate_credential_field("Telnet password", password)?;

        let creds = if allow_default_fallbacks {
            candidate_credentials(username, password)
        } else {
            vec![(username.to_string(), password.to_string())]
        };
        let addr = format_telnet_addr(ip);

        for attempt in 1..=max_retries {
            for (u, p) in &creds {
                match Self::try_auth(&addr, u, p).await {
                    Ok(session) => return Ok(session),
                    Err(err) => {
                        if is_connection_refused(&err) {
                            return Err(err);
                        }
                    }
                }
            }
            if attempt < max_retries {
                sleep(Duration::from_secs(1)).await;
            }
        }

        bail!("Could not connect or authenticate to Telnet at {addr}")
    }

    async fn try_auth(addr: &str, user: &str, pass: &str) -> Result<Self> {
        validate_credential_field("Telnet username", user)?;
        validate_credential_field("Telnet password", pass)?;

        let mut stream = timeout(Duration::from_secs(5), TcpStream::connect(addr)).await??;

        read_until_ci(&mut stream, b"login:", Duration::from_secs(5)).await?;
        stream.write_all(format!("{user}\r\n").as_bytes()).await?;
        sleep(Duration::from_millis(300)).await;

        read_until_ci(&mut stream, b"password:", Duration::from_secs(5)).await?;
        stream.write_all(format!("{pass}\r\n").as_bytes()).await?;
        sleep(Duration::from_millis(500)).await;

        // Send Ctrl+C to break out of ZTE PLOAM menu
        stream.write_all(b"\x03\r\n").await?;
        sleep(Duration::from_millis(300)).await;

        let mut banner = drain_available(&mut stream, Duration::from_millis(350)).await;
        if has_shell_prompt(&banner) {
            return Ok(Self { stream });
        }

        // Retry Ctrl+C once
        stream.write_all(b"\x03\r\n").await?;
        sleep(Duration::from_millis(300)).await;
        let more = drain_available(&mut stream, Duration::from_millis(350)).await;
        let remaining = MAX_RECV_BYTES.saturating_sub(banner.len());
        banner.extend_from_slice(&more[..more.len().min(remaining)]);

        if has_shell_prompt(&banner) {
            return Ok(Self { stream });
        }

        bail!("No shell prompt after login")
    }

    pub async fn run_cmd(&mut self, cmd: &str, cmd_timeout: Duration) -> Result<String> {
        let line = format!("{}\r\n", cmd.trim());
        self.stream.write_all(line.as_bytes()).await?;
        sleep(Duration::from_millis(400)).await;

        let mut resp = Vec::with_capacity(4096);
        let mut buf = [0u8; 4096];
        let deadline = tokio::time::Instant::now() + cmd_timeout;

        loop {
            let now = tokio::time::Instant::now();
            if now >= deadline {
                break;
            }
            let remaining = deadline - now;
            match timeout(remaining, self.stream.read(&mut buf)).await {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => {
                    if resp.len().saturating_add(n) > MAX_RECV_BYTES {
                        bail!("Telnet command response exceeded {MAX_RECV_BYTES} byte limit");
                    }
                    resp.extend_from_slice(&buf[..n]);
                    if has_shell_prompt(&resp) {
                        break;
                    }
                }
                Ok(Err(e)) => return Err(e.into()),
                Err(_) => break,
            }
        }

        let clean = strip_iac(&resp);
        Ok(String::from_utf8_lossy(&clean).into_owned())
    }
}

fn has_shell_prompt(buf: &[u8]) -> bool {
    let clean = strip_iac(buf);
    let lower: Vec<u8> = clean.iter().map(|b| b.to_ascii_lowercase()).collect();
    if contains_bytes(&lower, b"login incorrect") {
        return false;
    }
    let raw_last_line = match clean.iter().rposition(|&b| b == b'\n' || b == b'\r') {
        Some(idx) => &clean[idx + 1..],
        None => &clean,
    };
    let last_line = trim_horizontal_end(raw_last_line);
    if last_line.is_empty() {
        return false;
    }
    let lower_last: Vec<u8> = last_line.iter().map(|b| b.to_ascii_lowercase()).collect();
    if lower_last.ends_with(b"login:") {
        return false;
    }
    let max_len = if trim_horizontal_start(last_line).starts_with(b"root@") {
        128
    } else {
        64
    };
    if last_line.len() > max_len {
        return false;
    }
    last_line.ends_with(b"#") || last_line.ends_with(b"$")
}

fn trim_horizontal_end(mut buf: &[u8]) -> &[u8] {
    while let Some(&last) = buf.last() {
        if matches!(last, b' ' | b'\t') {
            buf = &buf[..buf.len() - 1];
        } else {
            break;
        }
    }
    buf
}

fn trim_horizontal_start(mut buf: &[u8]) -> &[u8] {
    while let Some(&first) = buf.first() {
        if matches!(first, b' ' | b'\t') {
            buf = &buf[1..];
        } else {
            break;
        }
    }
    buf
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

async fn read_until_ci(stream: &mut TcpStream, needle: &[u8], max_wait: Duration) -> Result<()> {
    let mut acc = Vec::with_capacity(1024);
    let mut buf = [0u8; 1024];
    let deadline = tokio::time::Instant::now() + max_wait;

    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            bail!(
                "Timed out waiting for {:?}",
                String::from_utf8_lossy(needle)
            );
        }
        let n = timeout(deadline - now, stream.read(&mut buf)).await??;
        if n == 0 {
            bail!(
                "EOF while waiting for {:?}",
                String::from_utf8_lossy(needle)
            );
        }
        if acc.len().saturating_add(n) > MAX_RECV_BYTES {
            bail!("Telnet negotiation buffer exceeded {MAX_RECV_BYTES} byte limit");
        }
        acc.extend_from_slice(&buf[..n]);
        let clean = strip_iac(&acc);
        let lower: Vec<u8> = clean.iter().map(|b| b.to_ascii_lowercase()).collect();
        if contains_bytes(&lower, needle) {
            return Ok(());
        }
    }
}

async fn drain_available(stream: &mut TcpStream, wait: Duration) -> Vec<u8> {
    let mut acc = Vec::new();
    let mut buf = [0u8; 4096];
    while let Ok(Ok(n)) = timeout(wait, stream.read(&mut buf)).await {
        if n == 0 {
            break;
        }
        let remaining = MAX_RECV_BYTES.saturating_sub(acc.len());
        if remaining == 0 {
            break;
        }
        acc.extend_from_slice(&buf[..n.min(remaining)]);
    }
    acc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_strip_iac_removes_options_subneg_and_unescapes() {
        let mut raw = Vec::new();
        raw.extend_from_slice(&[0xFF, 0xFD, 0x18]); // IAC DO TERMINAL-TYPE
        raw.extend_from_slice(&[0xFF, 0xFA, 0x18, 0x01, 0xFF, 0xF0]); // IAC SB ... IAC SE
        raw.extend_from_slice(b"root@F6107A:~# ");
        raw.extend_from_slice(&[0xFF, 0xF9]); // IAC GA
        raw.extend_from_slice(&[0xFF, 0xFF]); // escaped 0xFF
        let clean = strip_iac(&raw);
        assert_eq!(&clean[..15], b"root@F6107A:~# ");
        assert_eq!(clean[15], 0xFF);
        assert_eq!(clean.len(), 16);
    }

    #[test]
    fn test_has_shell_prompt_edge_cases() {
        assert!(has_shell_prompt(b"BusyBox v1.25\r\nroot@F6107A:~# "));
        assert!(has_shell_prompt(b"user@host:~$"));
        assert!(has_shell_prompt(b"\xff\xfb\x01root@F6107A:~# \xff\xf9"));
        assert!(!has_shell_prompt(
            b"root@F6107A mid-line output without prompt"
        ));
        assert!(!has_shell_prompt(b"Login incorrect\r\nroot@F6107A:~# "));
        assert!(!has_shell_prompt(b"F6107A login: "));
        assert!(!has_shell_prompt(b"   \r\n  "));
        assert!(!has_shell_prompt(b"echo hello #\r\n"));
        assert!(!has_shell_prompt(b"echo hello #\n\t "));
        assert!(has_shell_prompt(b"root@F6107A:~# \t "));

        let long_non_root = format!("{}#", "a".repeat(64));
        assert!(!has_shell_prompt(long_non_root.as_bytes()));

        let ok_root = format!("root@F6107A:/{}#", "a".repeat(80));
        assert!(ok_root.len() <= 128);
        assert!(has_shell_prompt(ok_root.as_bytes()));

        let too_long_root = format!("root@F6107A:/{}#", "a".repeat(120));
        assert!(too_long_root.len() > 128);
        assert!(!has_shell_prompt(too_long_root.as_bytes()));
    }

    #[test]
    fn test_validate_credential_field_rejects_control_chars() {
        assert!(validate_credential_field("user", "root").is_ok());
        assert!(validate_credential_field("user", "root\nid").is_err());
        assert!(validate_credential_field("pass", "abc\rdef").is_err());
        assert!(validate_credential_field("pass", "abc\0def").is_err());
    }
}
