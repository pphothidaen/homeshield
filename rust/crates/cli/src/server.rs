use anyhow::Result;
use rand::Rng;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

/// Determine local LAN IP address on the same interface that reaches `router_ip`.
pub fn local_ip_for_router(router_ip: &str) -> Result<IpAddr> {
    if let Ok(ip) = router_ip.parse::<IpAddr>() {
        let bind_addr = match ip {
            IpAddr::V4(_) => "0.0.0.0:0",
            IpAddr::V6(_) => "[::]:0",
        };
        let sock = UdpSocket::bind(bind_addr)?;
        sock.connect(SocketAddr::new(ip, 23))?;
        return Ok(sock.local_addr()?.ip());
    }
    let sock = UdpSocket::bind("0.0.0.0:0")?;
    sock.connect(format!("{router_ip}:23"))?;
    Ok(sock.local_addr()?.ip())
}

pub struct EphemeralFileServer {
    pub port: u16,
    #[allow(dead_code)]
    pub token: String,
    pub url_path: String,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl EphemeralFileServer {
    /// Start an ephemeral HTTP/1.1 server bound to `bind_ip:0` serving a single file under a random token path.
    pub async fn start(
        file_path: &Path,
        bind_ip: IpAddr,
        allowed_peer_ip: Option<IpAddr>,
    ) -> Result<Self> {
        let filename = file_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("payload")
            .to_string();
        let data = Arc::new(tokio::fs::read(file_path).await?);

        let token_bytes: [u8; 16] = rand::thread_rng().gen();
        let mut token = String::with_capacity(32);
        for b in token_bytes {
            use std::fmt::Write;
            let _ = write!(token, "{b:02x}");
        }
        let url_path = format!("/{token}/{filename}");

        let listener = TcpListener::bind(SocketAddr::new(bind_ip, 0)).await?;
        let port = listener.local_addr()?.port();
        let (tx, mut rx) = oneshot::channel::<()>();
        let expected_path = Arc::new(url_path.clone());
        let allowed_peer = allowed_peer_ip.map(normalize_ip);
        let token_consumed = Arc::new(AtomicBool::new(false));

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut rx => break,
                    accept_res = listener.accept() => {
                        let Ok((mut stream, peer_addr)) = accept_res else { break; };
                        let data = Arc::clone(&data);
                        let expected_path = Arc::clone(&expected_path);
                        let token_consumed = Arc::clone(&token_consumed);
                        tokio::spawn(async move {
                            if allowed_peer.is_some_and(|allowed| normalize_ip(peer_addr.ip()) != allowed) {
                                let body = b"Forbidden";
                                let header = format!(
                                    "HTTP/1.1 403 Forbidden\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    body.len()
                                );
                                let _ = stream.write_all(header.as_bytes()).await;
                                let _ = stream.write_all(body).await;
                                let _ = stream.shutdown().await;
                                return;
                            }

                            let mut req_buf = [0u8; 2048];
                            let n = tokio::time::timeout(
                                std::time::Duration::from_secs(5),
                                stream.read(&mut req_buf),
                            )
                            .await
                            .ok()
                            .and_then(|r| r.ok())
                            .unwrap_or(0);

                            let req_str = String::from_utf8_lossy(&req_buf[..n]);
                            let first_line = req_str.lines().next().unwrap_or("");
                            let mut parts = first_line.split_whitespace();
                            let req_method = parts.next().unwrap_or("");
                            let req_path = parts.next().unwrap_or("");

                            if req_method != "GET" {
                                let body = b"Method Not Allowed";
                                let header = format!(
                                    "HTTP/1.1 405 Method Not Allowed\r\nAllow: GET\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    body.len()
                                );
                                let _ = stream.write_all(header.as_bytes()).await;
                                let _ = stream.write_all(body).await;
                            } else if req_path == expected_path.as_str()
                                && token_consumed
                                    .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                                    .is_ok()
                            {
                                let header = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: application/octet-stream\r\nConnection: close\r\n\r\n",
                                    data.len()
                                );
                                let _ = stream.write_all(header.as_bytes()).await;
                                let _ = stream.write_all(&data).await;
                            } else {
                                let body = b"Not Found";
                                let header = format!(
                                    "HTTP/1.1 404 Not Found\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    body.len()
                                );
                                let _ = stream.write_all(header.as_bytes()).await;
                                let _ = stream.write_all(body).await;
                            }
                            let _ = stream.shutdown().await;
                        });
                    }
                }
            }
        });

        Ok(Self {
            port,
            token,
            url_path,
            shutdown_tx: Some(tx),
        })
    }

    pub fn shutdown(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }

    pub fn url_for(&self, ip: IpAddr) -> String {
        format!("http://{}{}", SocketAddr::new(ip, self.port), self.url_path)
    }
}

impl Drop for EphemeralFileServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[tokio::test]
    async fn test_ephemeral_server_peer_ip_token_and_valid_request() {
        let dir = std::env::temp_dir().join(format!("hs_srv_test_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let file_path = dir.join("payload.bin");
        std::fs::write(&file_path, b"hello-homeshield").unwrap();

        let bind_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);

        // 1. Peer IP mismatch -> immediate 403 Forbidden (even without sending HTTP request bytes)
        let mut srv_forbidden = EphemeralFileServer::start(
            &file_path,
            bind_ip,
            Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
        )
        .await
        .unwrap();
        let mut raw_stream =
            tokio::net::TcpStream::connect(SocketAddr::new(bind_ip, srv_forbidden.port))
                .await
                .unwrap();
        let mut raw_resp = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            raw_stream.read_to_end(&mut raw_resp),
        )
        .await
        .expect("forbidden peer should receive 403 immediately without waiting for read timeout")
        .unwrap();
        assert!(String::from_utf8_lossy(&raw_resp).starts_with("HTTP/1.1 403 Forbidden"));

        let client = reqwest::Client::new();
        let resp_403 = client
            .get(srv_forbidden.url_for(bind_ip))
            .send()
            .await
            .unwrap();
        assert_eq!(resp_403.status(), reqwest::StatusCode::FORBIDDEN);
        srv_forbidden.shutdown();

        // 2. Allowed peer IP: non-GET -> 405, bad token -> 404, valid GET -> 200, replay GET -> 404
        let mut srv = EphemeralFileServer::start(&file_path, bind_ip, Some(bind_ip))
            .await
            .unwrap();
        assert_eq!(srv.token.len(), 32);
        assert!(srv.url_path.starts_with(&format!("/{}/", srv.token)));

        let resp_405 = client.post(srv.url_for(bind_ip)).send().await.unwrap();
        assert_eq!(resp_405.status(), reqwest::StatusCode::METHOD_NOT_ALLOWED);

        let bad_url = format!(
            "http://{}/wrongtoken/payload.bin",
            SocketAddr::new(bind_ip, srv.port)
        );
        let resp_404 = client.get(&bad_url).send().await.unwrap();
        assert_eq!(resp_404.status(), reqwest::StatusCode::NOT_FOUND);

        let resp_200 = client.get(srv.url_for(bind_ip)).send().await.unwrap();
        assert_eq!(resp_200.status(), reqwest::StatusCode::OK);
        assert_eq!(
            resp_200.bytes().await.unwrap().as_ref(),
            b"hello-homeshield"
        );

        let resp_replay = client.get(srv.url_for(bind_ip)).send().await.unwrap();
        assert_eq!(resp_replay.status(), reqwest::StatusCode::NOT_FOUND);

        srv.shutdown();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
