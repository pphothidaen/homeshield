use homeshield_core::blocklist::{stream_precompiled_hosts, BlocklistCompiler};
use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, Read};
use std::net::{Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const COMMAND_TIMEOUT_SECS: u64 = 15;
const MAX_FEED_BYTES: usize = 33_554_432;
const MAX_FEED_BYTES_ARG: &str = "33554432";
const CA_BUNDLE_CANDIDATES: &[&str] = &["/etc/ssl/certs/ca-certificates.crt", "/etc/ssl/cert.pem"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    pub status_code: i32,
    pub stdout: String,
    pub stderr: String,
}

pub trait SystemOps {
    fn now_epoch(&self) -> u64;
    fn format_timestamp(&self, epoch: u64) -> String;
    fn run_command(&self, program: &str, args: &[&str]) -> io::Result<CommandOutput>;
    fn fetch_url_lines(&self, url: &str, compiler: &mut BlocklistCompiler) -> io::Result<usize>;
    fn fetch_url_lines_with_tls(
        &self,
        url: &str,
        compiler: &mut BlocklistCompiler,
        _tls_verify: &str,
    ) -> io::Result<usize> {
        self.fetch_url_lines(url, compiler)
    }
    /// Stream a pre-compiled Tier 0 CDN URL directly to `out_path` with O(1) RAM.
    /// Returns `(cdn_domains, total_domains_with_anti_bypass)`.
    fn stream_url_to_file(
        &self,
        url: &str,
        out_path: &Path,
        whitelist: &HashSet<String>,
        block_canary_doh: bool,
        block_apple_private_relay: bool,
    ) -> io::Result<(usize, usize)> {
        let mut compiler = BlocklistCompiler::new(whitelist.clone());
        self.fetch_url_lines(url, &mut compiler)?;
        let cdn_count = compiler.unique_domains_count();
        compiler.inject_anti_bypass(block_canary_doh, block_apple_private_relay);
        let total_count = compiler.unique_domains_count();
        let f = File::create(out_path)?;
        compiler.write_hosts(f)?;
        Ok((cdn_count, total_count))
    }
    fn stream_url_to_file_with_tls(
        &self,
        url: &str,
        out_path: &Path,
        whitelist: &HashSet<String>,
        block_canary_doh: bool,
        block_apple_private_relay: bool,
        _tls_verify: &str,
    ) -> io::Result<(usize, usize)> {
        self.stream_url_to_file(
            url,
            out_path,
            whitelist,
            block_canary_doh,
            block_apple_private_relay,
        )
    }
    fn signal_dnsmasq_hup(&self) -> io::Result<()>;
    fn find_process_pids(&self, name_substr: &str) -> Vec<u32>;
    /// Single-Pass Visitor Pattern: match any of `patterns` in a single `/proc` scan.
    fn find_any_process_pids(&self, patterns: &[&str]) -> Vec<u32> {
        for &pat in patterns {
            let pids = self.find_process_pids(pat);
            if !pids.is_empty() {
                return pids;
            }
        }
        Vec::new()
    }
    fn is_dnsmasq_alive(&self) -> bool {
        !self.find_any_process_pids(&["dnsmasq"]).is_empty()
    }
    fn probe_local_dns_a(&self, _domain: &str) -> io::Result<Option<String>> {
        Ok(None)
    }
    fn check_connectivity(&self) -> bool;
    fn sleep_seconds(&self, secs: u64);
}

#[derive(Debug, Default, Clone, Copy)]
pub struct RealSystem;

impl SystemOps for RealSystem {
    fn now_epoch(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    fn format_timestamp(&self, epoch: u64) -> String {
        format_utc_timestamp(epoch)
    }

    fn run_command(&self, program: &str, args: &[&str]) -> io::Result<CommandOutput> {
        let mut child = Command::new(program)
            .args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;

        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();
        let out_handle = thread::spawn(move || read_pipe_all(stdout_pipe));
        let err_handle = thread::spawn(move || read_pipe_all(stderr_pipe));

        let timeout = Duration::from_secs(COMMAND_TIMEOUT_SECS);
        let start = Instant::now();
        let status = loop {
            match child.try_wait()? {
                Some(status) => break status,
                None => {
                    if start.elapsed() >= timeout {
                        let _ = child.kill();
                        let _ = child.wait();
                        drop(out_handle);
                        drop(err_handle);
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            format!("command '{program}' timed out after {COMMAND_TIMEOUT_SECS}s"),
                        ));
                    }
                    let poll_sleep = if start.elapsed() < Duration::from_millis(100) {
                        Duration::from_millis(5)
                    } else {
                        Duration::from_millis(25)
                    };
                    thread::sleep(poll_sleep);
                }
            }
        };

        let stdout = out_handle.join().unwrap_or_default();
        let stderr = err_handle.join().unwrap_or_default();
        Ok(CommandOutput {
            status_code: status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&stdout).into_owned(),
            stderr: String::from_utf8_lossy(&stderr).into_owned(),
        })
    }

    fn fetch_url_lines(&self, url: &str, compiler: &mut BlocklistCompiler) -> io::Result<usize> {
        self.fetch_url_lines_with_tls(url, compiler, "auto")
    }

    fn fetch_url_lines_with_tls(
        &self,
        url: &str,
        compiler: &mut BlocklistCompiler,
        tls_verify: &str,
    ) -> io::Result<usize> {
        if let Some(local_path) = url.strip_prefix("file://") {
            let file = File::open(local_path)?;
            return compiler.process_reader(BufReader::new(file));
        }

        validate_remote_url(url)?;
        for legacy_compat in [false, true] {
            let mut child = spawn_curl_child(url, tls_verify, legacy_compat)?;
            let Some(stdout) = child.stdout.take() else {
                let _ = child.kill();
                let _ = child.wait();
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "missing curl stdout",
                ));
            };
            let mut scratch =
                BlocklistCompiler::with_shared_whitelist(compiler.whitelist_arc(), 4_096);
            if let Err(err) =
                scratch.process_reader(BufReader::new(CappedReader::new(stdout, MAX_FEED_BYTES)))
            {
                let _ = child.kill();
                let _ = child.wait();
                return Err(err);
            }
            let status = child.wait()?;
            if status.success() {
                return Ok(compiler.merge_from(&scratch));
            }
            if !legacy_compat && status.code() == Some(2) {
                continue;
            }
            return Err(io::Error::other(format!(
                "curl failed for {url} with status {status}"
            )));
        }
        unreachable!()
    }

    fn stream_url_to_file(
        &self,
        url: &str,
        out_path: &Path,
        whitelist: &HashSet<String>,
        block_canary_doh: bool,
        block_apple_private_relay: bool,
    ) -> io::Result<(usize, usize)> {
        self.stream_url_to_file_with_tls(
            url,
            out_path,
            whitelist,
            block_canary_doh,
            block_apple_private_relay,
            "auto",
        )
    }

    fn stream_url_to_file_with_tls(
        &self,
        url: &str,
        out_path: &Path,
        whitelist: &HashSet<String>,
        block_canary_doh: bool,
        block_apple_private_relay: bool,
        tls_verify: &str,
    ) -> io::Result<(usize, usize)> {
        if let Some(local_path) = url.strip_prefix("file://") {
            let src = File::open(local_path)?;
            let dst = create_exclusive_file(out_path)?;
            let res = stream_precompiled_hosts(
                BufReader::with_capacity(128 * 1024, src),
                dst,
                whitelist,
                block_canary_doh,
                block_apple_private_relay,
            );
            if res.is_err() {
                let _ = fs::remove_file(out_path);
            }
            return res;
        }

        validate_remote_url(url)?;
        for legacy_compat in [false, true] {
            let dst = create_exclusive_file(out_path)?;
            let mut child = match spawn_curl_child(url, tls_verify, legacy_compat) {
                Ok(c) => c,
                Err(err) => {
                    let _ = fs::remove_file(out_path);
                    return Err(err);
                }
            };
            let Some(stdout) = child.stdout.take() else {
                let _ = child.kill();
                let _ = child.wait();
                let _ = fs::remove_file(out_path);
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "missing curl stdout",
                ));
            };
            let res = stream_precompiled_hosts(
                BufReader::with_capacity(128 * 1024, CappedReader::new(stdout, MAX_FEED_BYTES)),
                dst,
                whitelist,
                block_canary_doh,
                block_apple_private_relay,
            );
            if res.is_err() {
                let _ = child.kill();
                let _ = child.wait();
                let _ = fs::remove_file(out_path);
                return res;
            }
            let status = child.wait()?;
            if status.success() {
                return res;
            }
            let _ = fs::remove_file(out_path);
            if !legacy_compat && status.code() == Some(2) {
                continue;
            }
            return Err(io::Error::other(format!(
                "curl failed for {url} with status {status}"
            )));
        }
        unreachable!()
    }

    fn signal_dnsmasq_hup(&self) -> io::Result<()> {
        let pids = self.find_process_pids("dnsmasq");
        if !pids.is_empty() {
            let mut signaled = false;
            for pid in pids {
                let pid_str = pid.to_string();
                if let Ok(out) = self.run_command("kill", &["-HUP", &pid_str]) {
                    if out.status_code == 0 {
                        signaled = true;
                    }
                }
            }
            if signaled {
                return Ok(());
            }
        }
        // Fallback for non-proc or BusyBox compatibility
        let _ = self.run_command("killall", &["-HUP", "dnsmasq"]);
        Ok(())
    }

    fn find_process_pids(&self, name_substr: &str) -> Vec<u32> {
        self.find_any_process_pids(&[name_substr])
    }

    fn find_any_process_pids(&self, patterns: &[&str]) -> Vec<u32> {
        let mut pids = Vec::new();
        let self_pid = std::process::id();
        let Ok(entries) = fs::read_dir("/proc") else {
            return pids;
        };

        for entry in entries.flatten() {
            let file_name = entry.file_name();
            let Some(name_str) = file_name.to_str() else {
                continue;
            };
            let Ok(pid) = name_str.parse::<u32>() else {
                continue;
            };
            if pid == self_pid {
                continue;
            }

            let raw_cmd = fs::read(entry.path().join("cmdline")).unwrap_or_default();
            let comm = fs::read_to_string(entry.path().join("comm")).unwrap_or_default();
            if matches_process_pattern(&raw_cmd, &comm, patterns) {
                pids.push(pid);
            }
        }

        pids.sort_unstable();
        pids
    }

    fn check_connectivity(&self) -> bool {
        let timeout = Duration::from_secs(3);
        let targets = [
            SocketAddr::from(([8, 8, 8, 8], 53)),
            SocketAddr::from(([1, 1, 1, 1], 53)),
        ];
        for addr in targets {
            if TcpStream::connect_timeout(&addr, timeout).is_ok() {
                return true;
            }
        }
        if let Ok(out) = self.run_command("ping", &["-c", "1", "-W", "3", "8.8.8.8"]) {
            if out.status_code == 0 {
                return true;
            }
        }
        false
    }

    fn probe_local_dns_a(&self, domain: &str) -> io::Result<Option<String>> {
        let txid = ((self.now_epoch() as u16) ^ (std::process::id() as u16)).max(1);
        probe_dns_a_udp(SocketAddr::from(([127, 0, 0, 1], 53)), domain, txid)
    }

    fn sleep_seconds(&self, secs: u64) {
        thread::sleep(Duration::from_secs(secs));
    }
}

/// Convert UNIX epoch seconds into `YYYY-MM-DD HH:MM:SS` (UTC) using Howard Hinnant's
/// civil-from-days algorithm, avoiding libc/date subprocess dependencies.
pub fn format_utc_timestamp(epoch: u64) -> String {
    let secs_of_day = (epoch % 86_400) as u32;
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;

    let z = (epoch / 86_400) as i64 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };

    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        year, m, d, hour, minute, second
    )
}

fn read_pipe_all<R: Read>(pipe: Option<R>) -> Vec<u8> {
    let mut buf = Vec::new();
    if let Some(mut r) = pipe {
        let _ = r.read_to_end(&mut buf);
    }
    buf
}

fn probe_dns_a_udp(server: SocketAddr, domain: &str, txid: u16) -> io::Result<Option<String>> {
    let query = build_dns_a_query(txid, domain)?;
    let socket = UdpSocket::bind("127.0.0.1:0")?;
    let timeout = Duration::from_secs(2);
    socket.set_read_timeout(Some(timeout))?;
    socket.set_write_timeout(Some(timeout))?;
    socket.connect(server)?;
    socket.send(&query)?;
    let mut buf = [0u8; 512];
    let n = socket.recv(&mut buf)?;
    parse_dns_a_response(txid, &buf[..n])
}

fn build_dns_a_query(txid: u16, domain: &str) -> io::Result<Vec<u8>> {
    let trimmed = domain.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid DNS query domain",
        ));
    }

    let mut pkt = Vec::with_capacity(12 + trimmed.len() + 6);
    pkt.extend_from_slice(&txid.to_be_bytes());
    pkt.extend_from_slice(&[0x01, 0x00]); // Standard query, RD=1
    pkt.extend_from_slice(&[0x00, 0x01]); // QDCOUNT=1
    pkt.extend_from_slice(&[0x00, 0x00]); // ANCOUNT=0
    pkt.extend_from_slice(&[0x00, 0x00]); // NSCOUNT=0
    pkt.extend_from_slice(&[0x00, 0x00]); // ARCOUNT=0

    for label in trimmed.split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid DNS label length",
            ));
        }
        pkt.push(bytes.len() as u8);
        pkt.extend_from_slice(bytes);
    }
    pkt.push(0); // Root label
    pkt.extend_from_slice(&[0x00, 0x01]); // QTYPE=A
    pkt.extend_from_slice(&[0x00, 0x01]); // QCLASS=IN
    Ok(pkt)
}

fn skip_dns_name(pkt: &[u8], mut offset: usize) -> Option<usize> {
    for _ in 0..128 {
        if offset >= pkt.len() {
            return None;
        }
        let len = pkt[offset];
        if len == 0 {
            return Some(offset + 1);
        }
        if (len & 0xC0) == 0xC0 {
            return if offset + 1 < pkt.len() {
                Some(offset + 2)
            } else {
                None
            };
        }
        if (len & 0xC0) != 0 {
            return None;
        }
        offset = offset.checked_add(1 + len as usize)?;
    }
    None
}

fn parse_dns_a_response(expected_txid: u16, pkt: &[u8]) -> io::Result<Option<String>> {
    if pkt.len() < 12 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated DNS response header",
        ));
    }
    let txid = u16::from_be_bytes([pkt[0], pkt[1]]);
    if txid != expected_txid {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "DNS response transaction ID mismatch",
        ));
    }
    if (pkt[2] & 0x80) == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "DNS packet is not a response",
        ));
    }

    let rcode = pkt[3] & 0x0F;
    match rcode {
        0 => {}
        2 => return Err(io::Error::other("DNS SERVFAIL")),
        3 => return Err(io::Error::other("DNS NXDOMAIN")),
        other => return Err(io::Error::other(format!("DNS error rcode={other}"))),
    }

    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]);
    let mut offset = 12usize;

    for _ in 0..qdcount {
        offset = skip_dns_name(pkt, offset).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "invalid DNS question name")
        })?;
        if offset + 4 > pkt.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated DNS question",
            ));
        }
        offset += 4;
    }

    for _ in 0..ancount {
        offset = skip_dns_name(pkt, offset)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid DNS answer name"))?;
        if offset + 10 > pkt.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated DNS answer header",
            ));
        }
        let rtype = u16::from_be_bytes([pkt[offset], pkt[offset + 1]]);
        let rclass = u16::from_be_bytes([pkt[offset + 2], pkt[offset + 3]]);
        let rdlength = u16::from_be_bytes([pkt[offset + 8], pkt[offset + 9]]) as usize;
        offset += 10;
        if offset + rdlength > pkt.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated DNS answer rdata",
            ));
        }
        if rtype == 1 && rclass == 1 && rdlength == 4 {
            let ip = Ipv4Addr::new(
                pkt[offset],
                pkt[offset + 1],
                pkt[offset + 2],
                pkt[offset + 3],
            );
            return Ok(Some(ip.to_string()));
        }
        offset += rdlength;
    }

    Ok(None)
}

struct CappedReader<R> {
    inner: R,
    remaining: usize,
}

impl<R> CappedReader<R> {
    fn new(inner: R, max_bytes: usize) -> Self {
        Self {
            inner,
            remaining: max_bytes,
        }
    }
}

impl<R: Read> Read for CappedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let max_read = buf.len().min(self.remaining.saturating_add(1));
        let n = self.inner.read(&mut buf[..max_read])?;
        if n > self.remaining {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("feed response exceeded {MAX_FEED_BYTES} byte limit"),
            ));
        }
        self.remaining -= n;
        Ok(n)
    }
}

fn create_exclusive_file(path: &Path) -> io::Result<File> {
    let _ = fs::remove_file(path);
    OpenOptions::new().write(true).create_new(true).open(path)
}

fn validate_remote_url(url: &str) -> io::Result<()> {
    if url.starts_with('-') || !(url.starts_with("https://") || url.starts_with("http://")) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("unsupported or unsafe URL scheme: {url}"),
        ));
    }
    Ok(())
}

fn detect_ca_bundle() -> Option<&'static str> {
    CA_BUNDLE_CANDIDATES.iter().copied().find(|&path| {
        fs::metadata(path)
            .map(|m| m.is_file() && m.len() > 0)
            .unwrap_or(false)
    })
}

#[cfg(test)]
fn build_curl_args<'a>(url: &'a str, tls_verify: &str) -> Vec<&'a str> {
    build_curl_args_with_compat(url, tls_verify, false)
}

fn build_curl_args_with_compat<'a>(
    url: &'a str,
    tls_verify: &str,
    legacy_curl_compat: bool,
) -> Vec<&'a str> {
    let mut args = vec!["-sfL"];
    if !legacy_curl_compat {
        args.extend_from_slice(&[
            "--proto",
            "=https,http",
            "--proto-redir",
            "=https,http",
            "--max-filesize",
            MAX_FEED_BYTES_ARG,
        ]);
    }
    args.extend_from_slice(&["--connect-timeout", "10", "--max-time", "90"]);
    match tls_verify {
        "1" => {}
        "0" => args.push("-k"),
        _ => {
            if let Some(bundle) = detect_ca_bundle() {
                args.push("--cacert");
                args.push(bundle);
            } else {
                args.push("-k");
            }
        }
    }
    args.push("--");
    args.push(url);
    args
}

fn spawn_curl_child(url: &str, tls_verify: &str, legacy_curl_compat: bool) -> io::Result<Child> {
    validate_remote_url(url)?;
    // Ignore SIGTERM inside the curl child only (ZTE firmware/uClibc AsynchDNS reaper sends
    // spurious SIGTERM to curl), keeping the parent daemon itself responsive to SIGTERM.
    let curl_args = build_curl_args_with_compat(url, tls_verify, legacy_curl_compat);
    let mut sh_args = Vec::with_capacity(curl_args.len() + 3);
    sh_args.push("-c");
    sh_args.push("trap '' TERM; exec curl \"$@\"");
    sh_args.push("homeshield-curl");
    sh_args.extend(curl_args);

    Command::new("sh")
        .args(&sh_args)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
}

fn path_basename(s: &str) -> &str {
    Path::new(s)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(s)
}

fn matches_process_pattern(raw_cmdline: &[u8], comm: &str, patterns: &[&str]) -> bool {
    let tokens: Vec<String> = raw_cmdline
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect();
    let argv0_trimmed = tokens.first().map(|s| s.trim()).unwrap_or("");
    let argv0_basename = path_basename(argv0_trimmed);
    let comm_trimmed = comm.trim();
    let rest_args = tokens.get(1..).unwrap_or(&[]);

    patterns.iter().any(|&pat| {
        let pat_tokens: Vec<&str> = pat.split_whitespace().collect();
        match pat_tokens.as_slice() {
            [] => false,
            [single] => {
                (!argv0_basename.is_empty() && argv0_basename == *single)
                    || (!comm_trimmed.is_empty() && comm_trimmed == *single)
            }
            [prog, required @ ..] => {
                let direct_match = !argv0_basename.is_empty()
                    && argv0_basename == *prog
                    && required
                        .iter()
                        .all(|req| rest_args.iter().any(|arg| arg == req));
                let shell_script_match = !direct_match
                    && matches!(argv0_basename, "sh" | "ash" | "bash" | "dash")
                    && rest_args
                        .first()
                        .map(|script| path_basename(script.trim()) == *prog)
                        .unwrap_or(false)
                    && required
                        .iter()
                        .all(|req| rest_args[1..].iter().any(|arg| arg == req));
                direct_match || shell_script_match
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_format_utc_timestamp() {
        assert_eq!(format_utc_timestamp(0), "1970-01-01 00:00:00");
        assert_eq!(format_utc_timestamp(1_700_000_000), "2023-11-14 22:13:20");
    }

    #[test]
    fn test_validate_remote_url_and_curl_args() {
        assert!(validate_remote_url("https://example.com/hosts.txt").is_ok());
        assert!(validate_remote_url("http://example.com/hosts.txt").is_ok());
        assert!(validate_remote_url("-o/tmp/pwn").is_err());
        assert!(validate_remote_url("ftp://example.com/hosts.txt").is_err());
        assert!(validate_remote_url("file:///etc/passwd").is_err());

        let verified = build_curl_args("https://example.com/hosts.txt", "1");
        assert!(!verified.contains(&"-k"));
        assert!(verified.windows(2).any(|w| w == ["--proto", "=https,http"]));
        assert!(verified
            .windows(2)
            .any(|w| w == ["--proto-redir", "=https,http"]));
        assert!(verified
            .windows(2)
            .any(|w| w == ["--max-filesize", "33554432"]));
        assert!(verified
            .windows(2)
            .any(|w| w == ["--", "https://example.com/hosts.txt"]));

        let compat = build_curl_args_with_compat("https://example.com/hosts.txt", "1", true);
        assert!(!compat.contains(&"--proto"));
        assert!(!compat.contains(&"--proto-redir"));
        assert!(!compat.contains(&"--max-filesize"));
        assert!(compat
            .windows(2)
            .any(|w| w == ["--", "https://example.com/hosts.txt"]));

        let insecure = build_curl_args("https://example.com/hosts.txt", "0");
        assert!(insecure.contains(&"-k"));
    }

    #[test]
    fn test_capped_reader_enforces_exact_byte_limit() {
        let ok_data = vec![b'a'; 16];
        let mut ok_reader = CappedReader::new(io::Cursor::new(ok_data), 16);
        let mut out = Vec::new();
        ok_reader.read_to_end(&mut out).unwrap();
        assert_eq!(out.len(), 16);

        let over_data = vec![b'a'; 17];
        let mut over_reader = CappedReader::new(io::Cursor::new(over_data), 16);
        let mut over_out = Vec::new();
        let err = over_reader.read_to_end(&mut over_out).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn test_matches_process_pattern() {
        assert!(matches_process_pattern(
            b"/usr/sbin/dnsmasq\0-C\0/var/etc/dnsmasq.conf\0",
            "dnsmasq\n",
            &["dnsmasq"]
        ));
        assert!(matches_process_pattern(b"", "dnsmasq\n", &["dnsmasq"]));
        assert!(!matches_process_pattern(
            b"grep\0dnsmasq\0/var/log/messages\0",
            "grep\n",
            &["dnsmasq"]
        ));
        assert!(!matches_process_pattern(
            b"/usr/bin/dnsmasq-exporter\0--port=9153\0",
            "dnsmasq-exporter\n",
            &["dnsmasq"]
        ));
        assert!(matches_process_pattern(
            b"/userconfig/homeshield-daemon\0daemon\0",
            "homeshield-daem\n",
            &["homeshield-daemon daemon", "homeshield-daemon watchdog"]
        ));
        assert!(matches_process_pattern(
            b"/userconfig/homeshield-daemon\0--config\0/path/adblock.conf\0daemon\0",
            "homeshield-daem\n",
            &["homeshield-daemon daemon", "homeshield-daemon watchdog"]
        ));
        assert!(!matches_process_pattern(
            b"grep\0homeshield-daemon daemon\0",
            "grep\n",
            &["homeshield-daemon daemon"]
        ));
        assert!(!matches_process_pattern(
            b"/bin/sh\0-c\0grep homeshield-daemon daemon\0",
            "sh\n",
            &["homeshield-daemon daemon"]
        ));
        assert!(matches_process_pattern(
            b"/bin/sh\0/userconfig/adblock.sh\0loop\0",
            "sh\n",
            &["adblock.sh loop"]
        ));
    }

    #[test]
    fn test_dns_a_query_and_response_parser() {
        let q = build_dns_a_query(0x1234, "google.com").unwrap();
        assert_eq!(&q[0..2], &[0x12, 0x34]);
        assert_eq!(&q[12..], b"\x06google\x03com\x00\x00\x01\x00\x01");
        assert!(build_dns_a_query(1, "").is_err());

        // Valid A response returning 10.10.10.10 with compressed name pointer 0xC00C
        let mut resp = q.clone();
        resp[2] = 0x81; // QR=1, RD=1
        resp[3] = 0x80; // RA=1, RCODE=0
        resp[7] = 1; // ANCOUNT=1
        resp.extend_from_slice(&[
            0xC0, 0x0C, // Name ptr -> offset 12
            0x00, 0x01, // TYPE A
            0x00, 0x01, // CLASS IN
            0x00, 0x00, 0x00, 0x3C, // TTL 60
            0x00, 0x04, // RDLENGTH 4
            10, 10, 10, 10,
        ]);
        assert_eq!(
            parse_dns_a_response(0x1234, &resp).unwrap(),
            Some("10.10.10.10".to_string())
        );

        // NODATA (ANCOUNT=0, RCODE=0) -> Ok(None)
        let mut nodata = q.clone();
        nodata[2] = 0x81;
        nodata[3] = 0x80;
        assert_eq!(parse_dns_a_response(0x1234, &nodata).unwrap(), None);

        // NXDOMAIN (RCODE=3) -> Err
        let mut nxdomain = nodata.clone();
        nxdomain[3] = 0x83;
        assert!(parse_dns_a_response(0x1234, &nxdomain).is_err());

        // SERVFAIL (RCODE=2) -> Err
        let mut servfail = nodata;
        servfail[3] = 0x82;
        assert!(parse_dns_a_response(0x1234, &servfail).is_err());

        // Real UDP loopback roundtrip against an ephemeral mock DNS responder
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = server.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let mut req = [0u8; 512];
            let (n, peer) = server.recv_from(&mut req).unwrap();
            let mut reply = req[..n].to_vec();
            reply[2] = 0x81;
            reply[3] = 0x80;
            reply[7] = 1;
            reply.extend_from_slice(&[
                0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x1E, 0x00, 0x04, 142, 250,
                204, 238,
            ]);
            server.send_to(&reply, peer).unwrap();
        });
        assert_eq!(
            probe_dns_a_udp(addr, "google.com", 0xABCD).unwrap(),
            Some("142.250.204.238".to_string())
        );
        handle.join().unwrap();
    }
}
