use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use aes::Aes192;
use anyhow::{bail, Result};
use rand::Rng;
use reqwest::header::{HeaderMap, COOKIE, SET_COOKIE};
use reqwest::{Body, Client, Response};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv6Addr};
use std::time::Duration;
use tokio::time::sleep;
use url::Url;

const AES_KEY_POOL_V1: [u8; 96] = [
    0x7B, 0x56, 0xB0, 0xF7, 0xDA, 0x0E, 0x68, 0x52, 0xC8, 0x19, 0xF3, 0x2B, 0x84, 0x90, 0x79, 0xE5,
    0x62, 0xF8, 0xEA, 0xD2, 0x64, 0x93, 0x87, 0xDF, 0x73, 0xD7, 0xFB, 0xCC, 0xAA, 0xFE, 0x75, 0x43,
    0x1C, 0x29, 0xDF, 0x4C, 0x52, 0x2C, 0x6E, 0x7B, 0x45, 0x3D, 0x1F, 0xF1, 0xDE, 0xBC, 0x27, 0x85,
    0x8A, 0x45, 0x91, 0xBE, 0x38, 0x13, 0xDE, 0x67, 0x32, 0x08, 0x54, 0x11, 0x75, 0xF4, 0xD3, 0xB4,
    0xA4, 0xB3, 0x12, 0x86, 0x67, 0x23, 0x99, 0x4C, 0x61, 0x7F, 0xB1, 0xD2, 0x30, 0xDF, 0x47, 0xF1,
    0x76, 0x93, 0xA3, 0x8C, 0x95, 0xD3, 0x59, 0xBF, 0x87, 0x8E, 0xF3, 0xB3, 0xE4, 0x76, 0x49, 0x88,
];

const AES_KEY_POOL_V2: [u8; 96] = [
    0x8C, 0x23, 0x65, 0xD1, 0xFC, 0x32, 0x45, 0x37, 0x11, 0x28, 0x71, 0x63, 0x07, 0x20, 0x69, 0x14,
    0x73, 0xE7, 0xD4, 0x53, 0x13, 0x24, 0x36, 0xC2, 0xB5, 0xE1, 0xFC, 0xCF, 0x8A, 0x9A, 0x41, 0x89,
    0x3C, 0x49, 0xCF, 0x5C, 0x72, 0x8C, 0x9E, 0xEB, 0x75, 0x0D, 0x3F, 0xD1, 0xFE, 0xCC, 0x57, 0x65,
    0x7A, 0x35, 0x21, 0x3E, 0x68, 0x53, 0x7E, 0x97, 0x02, 0x48, 0x74, 0x71, 0x95, 0x34, 0x53, 0x84,
    0xB4, 0xC3, 0xE2, 0xD6, 0x27, 0x3D, 0xE6, 0x5D, 0x72, 0x9C, 0xBC, 0x3D, 0x03, 0xFD, 0x76, 0xC1,
    0x9C, 0x25, 0xA8, 0x92, 0x47, 0xE4, 0x18, 0x0F, 0x24, 0x3F, 0x4F, 0x67, 0xEC, 0x97, 0xF4, 0x99,
];

const CREDENTIAL_CANDIDATES: &[(&str, &str)] = &[
    ("awnfibre", "fibre@dm!n"),
    ("admin", "aisadmin"),
    ("factorymode", "nE%jA@5b"),
];

#[derive(Debug)]
struct AuthRejectedError(String);

impl std::fmt::Display for AuthRejectedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for AuthRejectedError {}

fn format_base_url(ip: &str, port: u16) -> Result<String> {
    let trimmed = ip.trim();
    if trimmed.is_empty()
        || trimmed.chars().any(|c| {
            c.is_control() || c.is_whitespace() || matches!(c, '/' | '?' | '#' | '@' | '\\')
        })
    {
        bail!("Invalid router host/IP for Factory Mode: {ip:?}");
    }
    if let Ok(parsed) = trimmed.parse::<IpAddr>() {
        return Ok(match parsed {
            IpAddr::V4(v4) => format!("http://{v4}:{port}"),
            IpAddr::V6(v6) => format!("http://[{v6}]:{port}"),
        });
    }
    if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        let v6: Ipv6Addr = inner
            .parse()
            .map_err(|_| anyhow::anyhow!("Invalid IPv6 host for Factory Mode: {ip:?}"))?;
        return Ok(format!("http://[{v6}]:{port}"));
    }
    if !trimmed.starts_with('-')
        && !trimmed.starts_with('.')
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    {
        return Ok(format!("http://{trimmed}:{port}"));
    }
    bail!("Invalid router host/IP for Factory Mode: {ip:?}")
}

fn validate_factory_param(s: &str) -> Result<&str> {
    if s.chars().any(|c| matches!(c, '&' | '\r' | '\n' | '\0')) {
        bail!("Factory Mode credentials cannot contain '&' or control characters");
    }
    Ok(s)
}

fn update_cookies(jar: &mut BTreeMap<String, String>, headers: &HeaderMap) {
    for value in headers.get_all(SET_COOKIE) {
        if let Ok(raw) = value.to_str() {
            let nv = raw.split(';').next().unwrap_or("");
            if let Some((k, v)) = nv.split_once('=') {
                let name = k.trim();
                if !name.is_empty() {
                    jar.insert(name.to_string(), v.trim().to_string());
                }
            }
        }
    }
}

fn cookie_header(jar: &BTreeMap<String, String>) -> Option<String> {
    if jar.is_empty() {
        None
    } else {
        Some(
            jar.iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join("; "),
        )
    }
}

async fn post_with_cookies(
    client: &Client,
    url: &str,
    body: impl Into<Body>,
    cookies: &mut BTreeMap<String, String>,
    timeout_override: Option<Duration>,
) -> std::result::Result<Response, reqwest::Error> {
    let mut req = client.post(url).body(body);
    if let Some(hdr) = cookie_header(cookies) {
        req = req.header(COOKIE, hdr);
    }
    if let Some(t) = timeout_override {
        req = req.timeout(t);
    }
    let resp = req.send().await?;
    update_cookies(cookies, resp.headers());
    Ok(resp)
}

fn zero_pad(data: &[u8]) -> Vec<u8> {
    let rem = data.len() % 16;
    let pad_len = 16 - rem;
    let mut out = Vec::with_capacity(data.len() + pad_len);
    out.extend_from_slice(data);
    out.resize(data.len() + pad_len, 0);
    out
}

fn zero_unpad(data: &[u8]) -> Vec<u8> {
    let mut out = data.to_vec();
    while out.last() == Some(&0) {
        out.pop();
    }
    out
}

fn ecb_encrypt(cipher: &Aes192, data: &[u8]) -> Vec<u8> {
    let padded = zero_pad(data);
    let mut out = padded.clone();
    for chunk in out.as_chunks_mut::<16>().0 {
        let block = aes::Block::from_mut_slice(chunk);
        cipher.encrypt_block(block);
    }
    out
}

fn ecb_decrypt(cipher: &Aes192, data: &[u8]) -> Option<Vec<u8>> {
    #[allow(clippy::manual_is_multiple_of)]
    if data.is_empty() || data.len() % 16 != 0 {
        return None;
    }
    let mut out = data.to_vec();
    for chunk in out.as_chunks_mut::<16>().0 {
        let block = aes::Block::from_mut_slice(chunk);
        cipher.decrypt_block(block);
    }
    Some(zero_unpad(&out))
}

pub fn build_factory_candidates(extra_creds: &[(String, String)]) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for (u, p) in extra_creds {
        if !u.is_empty() && !out.iter().any(|(eu, ep)| eu == u && ep == p) {
            out.push((u.clone(), p.clone()));
        }
    }
    if let (Ok(u), Ok(p)) = (
        std::env::var("HOMESHIELD_FACTORY_USER"),
        std::env::var("HOMESHIELD_FACTORY_PASS"),
    ) {
        let u = u.trim().to_string();
        if !u.is_empty() && !out.iter().any(|(eu, ep)| eu == &u && ep == &p) {
            out.push((u, p));
        }
    }
    for &(u, p) in CREDENTIAL_CANDIDATES {
        if !out.iter().any(|(eu, ep)| eu == u && ep == p) {
            out.push((u.to_string(), p.to_string()));
        }
    }
    out
}

/// Perform ZTE Factory Mode challenge-response negotiation and return `(username, password)`.
pub async fn negotiate(
    ip: &str,
    port: u16,
    timeout_secs: u64,
    max_retries: usize,
) -> Result<(String, String)> {
    negotiate_with_creds(ip, port, timeout_secs, max_retries, &[]).await
}

fn parse_newrand(body: &str) -> Result<Option<usize>> {
    let Some((_, after)) = body.split_once("newrand=") else {
        return Ok(None);
    };
    let digits = after
        .trim_start()
        .split(|c: char| !c.is_ascii_digit())
        .next()
        .unwrap_or("");
    if digits.is_empty() {
        bail!("Malformed newrand= value in SendSq response");
    }
    let val: usize = digits.parse()?;
    Ok(Some(val))
}

fn parse_factory_mode_creds(text: &str) -> Option<(String, String)> {
    let trimmed = text.trim();
    if !trimmed.contains("user=") || !trimmed.contains("pass=") {
        return None;
    }
    let full_url = if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        trimmed.to_string()
    } else if trimmed.contains('?') {
        format!("http://localhost/{}", trimmed.trim_start_matches('/'))
    } else {
        format!(
            "http://localhost/?{}",
            trimmed.trim_start_matches(['/', '?'])
        )
    };
    let parsed = Url::parse(&full_url).ok()?;
    let mut user = None;
    let mut pass = None;
    for (k, v) in parsed.query_pairs() {
        if k == "user" {
            user = Some(v.into_owned());
        } else if k == "pass" {
            pass = Some(v.into_owned());
        }
    }
    match (user, pass) {
        (Some(u), Some(p)) if !u.is_empty() => Some((u, p)),
        _ => None,
    }
}

/// Perform ZTE Factory Mode negotiation with optional caller-supplied candidate credentials.
pub async fn negotiate_with_creds(
    ip: &str,
    port: u16,
    timeout_secs: u64,
    max_retries: usize,
    extra_creds: &[(String, String)],
) -> Result<(String, String)> {
    let base_url = format_base_url(ip, port)?;
    let candidates = build_factory_candidates(extra_creds);
    for (u, p) in &candidates {
        validate_factory_param(u)?;
        validate_factory_param(p)?;
    }
    let mut last_err = anyhow::anyhow!("unknown error");

    for attempt in 1..=max_retries {
        match negotiate_once(&base_url, timeout_secs, &candidates).await {
            Ok(creds) => return Ok(creds),
            Err(err) => {
                if err.downcast_ref::<AuthRejectedError>().is_some() {
                    return Err(err);
                }
                last_err = err;
                if attempt < max_retries {
                    sleep(Duration::from_secs(1)).await;
                }
            }
        }
    }

    bail!("Factory Mode negotiation failed after {max_retries} attempts: {last_err}")
}

async fn negotiate_once(
    base_url: &str,
    timeout_secs: u64,
    candidates: &[(String, String)],
) -> Result<(String, String)> {
    let client = Client::builder()
        .timeout(Duration::from_secs(timeout_secs))
        .build()?;
    let web_fac = format!("{base_url}/webFac");
    let web_fac_entry = format!("{base_url}/webFacEntry");
    let mut cookies = BTreeMap::new();

    let _ = post_with_cookies(
        &client,
        &web_fac,
        "SendSq.gch",
        &mut cookies,
        Some(Duration::from_secs(2)),
    )
    .await;
    let _ = post_with_cookies(
        &client,
        &web_fac,
        "RequestFactoryMode.gch",
        &mut cookies,
        Some(Duration::from_secs(2)),
    )
    .await;

    sleep(Duration::from_millis(400)).await;

    let rand_val: usize = rand::thread_rng().gen_range(0..60);
    let resp = post_with_cookies(
        &client,
        &web_fac,
        format!("SendSq.gch?rand={rand_val}\r\n"),
        &mut cookies,
        None,
    )
    .await?;

    if !resp.status().is_success() {
        bail!("SendSq rejected with status {}", resp.status());
    }

    let body = resp.text().await?;
    let (index, key_pool, proto_ver) = if let Some(newrand) = parse_newrand(&body)? {
        let idx = ((0x1000193usize.wrapping_mul(rand_val) & 0x3F) ^ newrand) % 60;
        (idx, &AES_KEY_POOL_V2, 2u8)
    } else {
        (rand_val, &AES_KEY_POOL_V1, 1u8)
    };

    let mut key = [0u8; 24];
    for (i, &b) in key_pool[index..index + 24].iter().enumerate() {
        key[i] = b ^ 0xA5;
    }
    let cipher = Aes192::new_from_slice(&key)?;

    if proto_ver == 2 {
        let _ = post_with_cookies(
            &client,
            &web_fac_entry,
            ecb_encrypt(&cipher, b"SendInfo.gch?info=6|"),
            &mut cookies,
            None,
        )
        .await;
    }

    let mut authenticated = false;
    let mut saw_response = false;
    for (user, pwd) in candidates {
        let valid_user = validate_factory_param(user)?;
        let valid_pwd = validate_factory_param(pwd)?;
        let payload = format!("CheckLoginAuth.gch?version50&user={valid_user}&pass={valid_pwd}");
        if let Ok(r) = post_with_cookies(
            &client,
            &web_fac_entry,
            ecb_encrypt(&cipher, payload.as_bytes()),
            &mut cookies,
            None,
        )
        .await
        {
            let status = r.status();
            if status == reqwest::StatusCode::UNAUTHORIZED
                || status == reqwest::StatusCode::FORBIDDEN
            {
                saw_response = true;
            } else if status.is_success() {
                let bytes_res = r.bytes().await;
                if let Ok(bytes) = bytes_res {
                    saw_response = true;
                    if let Some(dec) = ecb_decrypt(&cipher, &bytes) {
                        if dec
                            .windows(b"FactoryMode.gch".len())
                            .any(|w| w == b"FactoryMode.gch")
                        {
                            authenticated = true;
                            break;
                        }
                    }
                }
            }
        }
    }

    if !authenticated {
        let msg = "Authentication rejected for all candidate credentials. \
             For hardened firmware (e.g. F6107A PON_7.0+), pass --factory-user/--factory-pass, \
             unlock Telnet via `python3 homeshield.py unlock-config --config config.bin`, \
             or pass --no-factory --telnet-user <user> --telnet-pass <pass> if port 23 is already open."
            .to_string();
        if saw_response {
            return Err(anyhow::Error::new(AuthRejectedError(msg)));
        }
        bail!("{msg}");
    }

    for m in [2u8, 3, 1, 0] {
        let payload = format!("FactoryMode.gch?mode={m}&user=notused");
        if let Ok(r) = post_with_cookies(
            &client,
            &web_fac_entry,
            ecb_encrypt(&cipher, payload.as_bytes()),
            &mut cookies,
            None,
        )
        .await
        {
            if r.status().is_success() {
                if let Ok(bytes) = r.bytes().await {
                    if let Some(dec) = ecb_decrypt(&cipher, &bytes) {
                        let text = String::from_utf8_lossy(&dec);
                        if let Some(creds) = parse_factory_mode_creds(&text) {
                            return Ok(creds);
                        }
                    }
                }
            }
        }
    }

    bail!("Failed to obtain Telnet credentials from FactoryMode.")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_aes192_ecb_roundtrip() {
        let key = [0x42u8; 24];
        let cipher = Aes192::new_from_slice(&key).unwrap();
        let msg = b"FactoryMode.gch?mode=2&user=notused";
        let enc = ecb_encrypt(&cipher, msg);
        let dec = ecb_decrypt(&cipher, &enc).unwrap();
        assert_eq!(dec, msg);
    }

    #[test]
    fn test_build_factory_candidates_prioritizes_and_dedups() {
        let extra = vec![
            ("pon7admin".to_string(), "newpass".to_string()),
            ("admin".to_string(), "aisadmin".to_string()),
        ];
        let cands = build_factory_candidates(&extra);
        assert_eq!(cands[0], ("pon7admin".to_string(), "newpass".to_string()));
        assert_eq!(cands.iter().filter(|(u, _)| u == "admin").count(), 1);
        assert!(cands.iter().any(|(u, _)| u == "awnfibre"));
        assert!(cands.iter().any(|(u, _)| u == "factorymode"));
    }

    #[test]
    fn test_format_base_url_and_param_validation() {
        assert_eq!(
            format_base_url("192.168.1.1", 80).unwrap(),
            "http://192.168.1.1:80"
        );
        assert_eq!(
            format_base_url("fe80::1", 80).unwrap(),
            "http://[fe80::1]:80"
        );
        assert!(format_base_url("192.168.1.1/evil", 80).is_err());
        assert!(format_base_url("user@192.168.1.1", 80).is_err());
        assert_eq!(validate_factory_param("fibre@dm!n").unwrap(), "fibre@dm!n");
        assert!(validate_factory_param("bad&user=1").is_err());
        assert!(validate_factory_param("bad\nline").is_err());
    }

    #[test]
    fn test_manual_cookie_jar_roundtrip() {
        let mut headers = HeaderMap::new();
        headers.append(SET_COOKIE, "SID=abc123; Path=/; HttpOnly".parse().unwrap());
        headers.append(SET_COOKIE, "TOKEN=xyz; SameSite=Lax".parse().unwrap());
        let mut jar = BTreeMap::new();
        update_cookies(&mut jar, &headers);
        let hdr = cookie_header(&jar).unwrap();
        assert!(hdr.contains("SID=abc123"));
        assert!(hdr.contains("TOKEN=xyz"));
    }

    #[test]
    fn test_parse_newrand_and_factory_mode_creds() {
        assert_eq!(parse_newrand("OK").unwrap(), None);
        assert_eq!(parse_newrand("newrand= 42&status=ok").unwrap(), Some(42));
        assert_eq!(parse_newrand("newrand=17\r\n").unwrap(), Some(17));
        assert!(parse_newrand("newrand=abc").is_err());

        assert_eq!(
            parse_factory_mode_creds("user=root&pass=fibre@dm!n"),
            Some(("root".to_string(), "fibre@dm!n".to_string()))
        );
        assert_eq!(
            parse_factory_mode_creds("FactoryMode.gch?user=admin&pass=aisadmin"),
            Some(("admin".to_string(), "aisadmin".to_string()))
        );
        assert_eq!(
            parse_factory_mode_creds("http://192.168.1.1/FactoryMode.gch?user=u1&pass=p1"),
            Some(("u1".to_string(), "p1".to_string()))
        );
    }

    #[tokio::test]
    async fn test_negotiate_with_creds_validates_before_retry_and_retries_5xx() {
        // Invalid credential rejected immediately without waiting for retries
        let bad = vec![("bad&user".to_string(), "pass".to_string())];
        let err = negotiate_with_creds("127.0.0.1", 1, 1, 3, &bad)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("Factory Mode credentials"));

        // Mock router HTTP server: attempt 1 returns 503 on CheckLoginAuth, attempt 2 succeeds with bare user=..&pass=..
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let auth_calls = Arc::new(AtomicUsize::new(0));
        let auth_calls_srv = Arc::clone(&auth_calls);

        let srv_handle = tokio::spawn(async move {
            let mut active_key = [0u8; 24];
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    continue;
                }
                let req = &buf[..n];
                let header_end = req
                    .windows(4)
                    .position(|w| w == b"\r\n\r\n")
                    .map(|p| p + 4)
                    .unwrap_or(n);
                let head = String::from_utf8_lossy(&req[..header_end]);
                let first_line = head.lines().next().unwrap_or("");
                let path = first_line.split_whitespace().nth(1).unwrap_or("");
                let body = &req[header_end..];

                let (status, resp_body): (&str, Vec<u8>) = if path == "/webFac" {
                    let body_str = String::from_utf8_lossy(body);
                    if let Some((_, r_str)) = body_str.split_once("rand=") {
                        let r_val: usize = r_str.trim().parse().unwrap_or(0);
                        for (i, &b) in AES_KEY_POOL_V1[r_val..r_val + 24].iter().enumerate() {
                            active_key[i] = b ^ 0xA5;
                        }
                    }
                    ("200 OK", b"OK".to_vec())
                } else {
                    let cipher = Aes192::new_from_slice(&active_key).unwrap();
                    let dec = ecb_decrypt(&cipher, body).unwrap_or_default();
                    let dec_str = String::from_utf8_lossy(&dec);
                    if dec_str.starts_with("CheckLoginAuth.gch") {
                        let call_num = auth_calls_srv.fetch_add(1, Ordering::SeqCst);
                        if call_num < CREDENTIAL_CANDIDATES.len() {
                            ("503 Service Unavailable", b"busy".to_vec())
                        } else {
                            ("200 OK", ecb_encrypt(&cipher, b"FactoryMode.gch?ok=1"))
                        }
                    } else if dec_str.starts_with("FactoryMode.gch") {
                        ("200 OK", ecb_encrypt(&cipher, b"user=root&pass=fibre@dm!n"))
                    } else {
                        ("404 Not Found", Vec::new())
                    }
                };
                let hdr = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    resp_body.len()
                );
                let _ = stream.write_all(hdr.as_bytes()).await;
                let _ = stream.write_all(&resp_body).await;
                let _ = stream.shutdown().await;
            }
        });

        let (u, p) = negotiate("127.0.0.1", port, 3, 2).await.unwrap();
        assert_eq!(u, "root");
        assert_eq!(p, "fibre@dm!n");
        assert!(auth_calls.load(Ordering::SeqCst) > CREDENTIAL_CANDIDATES.len());
        srv_handle.abort();
    }
}
