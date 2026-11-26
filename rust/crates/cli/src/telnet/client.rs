use anyhow::{bail, Result};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{sleep, timeout};

pub fn is_connection_refused(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|io_err| io_err.kind() == std::io::ErrorKind::ConnectionRefused)
    }) || err.to_string().contains("Connection refused")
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
        let addr = format!("{ip}:23");
        timeout(Duration::from_millis(timeout_ms), TcpStream::connect(&addr))
            .await
            .map(|res| res.is_ok())
            .unwrap_or(false)
    }

    pub async fn connect(
        ip: &str,
        username: &str,
        password: &str,
        max_retries: usize,
    ) -> Result<Self> {
        let creds = candidate_credentials(username, password);
        let addr = format!("{ip}:23");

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
        banner.extend_from_slice(&more);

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
                    resp.extend_from_slice(&buf[..n]);
                    if has_shell_prompt(&resp) {
                        break;
                    }
                }
                Ok(Err(e)) => return Err(e.into()),
                Err(_) => break,
            }
        }

        Ok(String::from_utf8_lossy(&resp).into_owned())
    }
}

fn has_shell_prompt(buf: &[u8]) -> bool {
    let lower: Vec<u8> = buf.iter().map(|b| b.to_ascii_lowercase()).collect();
    if contains_bytes(&lower, b"login incorrect") {
        return false;
    }
    let trimmed = trim_ascii_end(buf);
    if trimmed.is_empty() {
        return false;
    }
    let lower_trimmed: Vec<u8> = trimmed.iter().map(|b| b.to_ascii_lowercase()).collect();
    if lower_trimmed.ends_with(b"login:") {
        return false;
    }
    let last_line = match trimmed.iter().rposition(|&b| b == b'\n' || b == b'\r') {
        Some(idx) => &trimmed[idx + 1..],
        None => trimmed,
    };
    last_line.ends_with(b"#")
        || last_line.ends_with(b"$")
        || contains_bytes(last_line, b"root@")
}

fn trim_ascii_end(mut buf: &[u8]) -> &[u8] {
    while let Some(&last) = buf.last() {
        if last.is_ascii_whitespace() {
            buf = &buf[..buf.len() - 1];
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
        acc.extend_from_slice(&buf[..n]);
        let lower: Vec<u8> = acc.iter().map(|b| b.to_ascii_lowercase()).collect();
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
        acc.extend_from_slice(&buf[..n]);
    }
    acc
}
