use crate::config::{RouteAction, RouterConfig};
use crate::dpi::write_with_dpi_split;
use crate::router::decide_route;
use crate::state::{LogRing, RouterStats};
use crate::tls_sni::{find_http_host, parse_tls_sni};
use crate::upstream::{connect_direct, connect_via_upstream, TargetAddr};
use parking_lot::RwLock;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;

const FIRST_PACKET_TIMEOUT_MS: u64 = 1500;
const FIRST_PACKET_MAX_BYTES: usize = 16 * 1024;

pub struct RouterContext {
    pub config: RwLock<RouterConfig>,
    pub stats: RouterStats,
    pub logs: LogRing,
}

impl RouterContext {
    pub fn new(config: RouterConfig) -> Self {
        Self {
            config: RwLock::new(config),
            stats: RouterStats::default(),
            logs: LogRing::default(),
        }
    }
}

pub async fn run_socks_server(
    ctx: Arc<RouterContext>,
    listener: TcpListener,
    cancel: CancellationToken,
) {
    let local_addr = listener
        .local_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|_| "unknown".into());
    ctx.logs.push("INFO", &format!("SOCKS5 router listening on {local_addr}"));

    loop {
        tokio::select! {
            _ = cancel.cancelled() => {
                ctx.logs.push("INFO", "SOCKS5 router stopping");
                break;
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _peer)) => {
                        let _ = stream.set_nodelay(true);
                        let ctx_clone = Arc::clone(&ctx);
                        let cancel_clone = cancel.clone();
                        tokio::spawn(async move {
                            handle_socks_client(ctx_clone, stream, cancel_clone).await;
                        });
                    }
                    Err(err) => {
                        ctx.logs.push("WARN", &format!("accept error: {err}"));
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
            }
        }
    }
}

struct ActiveGuard<'a>(&'a RouterStats);
impl Drop for ActiveGuard<'_> {
    fn drop(&mut self) {
        let prev = self.0.connections_active.load(Ordering::Relaxed);
        if prev > 0 {
            self.0.connections_active.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

async fn handle_socks_client(
    ctx: Arc<RouterContext>,
    mut client: TcpStream,
    cancel: CancellationToken,
) {
    ctx.stats.connections_total.fetch_add(1, Ordering::Relaxed);
    ctx.stats.connections_active.fetch_add(1, Ordering::Relaxed);
    let _guard = ActiveGuard(&ctx.stats);

    let target = match socks5_server_handshake(&mut client).await {
        Ok(t) => t,
        Err(err) => {
            ctx.stats.connections_failed.fetch_add(1, Ordering::Relaxed);
            ctx.logs.push("DEBUG", &format!("SOCKS5 handshake failed: {err}"));
            return;
        }
    };

    let cfg = ctx.config.read().clone();

    // If the client connected with a raw IP, sniff the first TLS ClientHello or HTTP Host
    // so domain-based routing (YouTube/Discord/Instagram) works seamlessly.
    let mut initial_buf = vec![0u8; FIRST_PACKET_MAX_BYTES];
    let initial_len = match tokio::time::timeout(
        Duration::from_millis(FIRST_PACKET_TIMEOUT_MS),
        client.read(&mut initial_buf),
    )
    .await
    {
        Ok(Ok(n)) => n,
        Ok(Err(_)) => return,
        Err(_) => 0,
    };
    let initial_data = &initial_buf[..initial_len];

    let sniffed_host = if !initial_data.is_empty() {
        parse_tls_sni(initial_data)
            .or_else(|| find_http_host(initial_data))
            .map(|info| info.host)
    } else {
        None
    };

    let domain_hint = match &target {
        TargetAddr::Domain(d, _) => Some(d.as_str()),
        TargetAddr::Ip(_, _) => sniffed_host.as_deref(),
    };

    let decision = decide_route(domain_hint, &cfg);
    let display_host = domain_hint
        .map(str::to_string)
        .unwrap_or_else(|| target.host_string());

    // Prefer domain target for upstream proxies when SNI was sniffed.
    let upstream_target = match (&target, &sniffed_host) {
        (TargetAddr::Ip(_, port), Some(host)) => TargetAddr::Domain(host.clone(), *port),
        _ => target.clone(),
    };

    let mut upstream = match decision.action {
        RouteAction::Block => {
            ctx.stats.routed_blocked.fetch_add(1, Ordering::Relaxed);
            ctx.logs.push(
                "INFO",
                &format!("BLOCK {display_host}:{} ({})", target.port(), decision.matched_rule),
            );
            return;
        }
        RouteAction::Direct => {
            ctx.stats.routed_direct.fetch_add(1, Ordering::Relaxed);
            match connect_direct(&target, cfg.direct_timeout_ms).await {
                Ok(s) => s,
                Err(err) => {
                    ctx.stats.connections_failed.fetch_add(1, Ordering::Relaxed);
                    ctx.logs.push(
                        "WARN",
                        &format!("DIRECT failed {display_host}:{}: {err}", target.port()),
                    );
                    return;
                }
            }
        }
        RouteAction::DpiBypass => {
            ctx.stats.routed_dpi_bypass.fetch_add(1, Ordering::Relaxed);
            ctx.logs.push(
                "INFO",
                &format!("DPI_BYPASS {display_host}:{} ({})", target.port(), decision.matched_rule),
            );
            match connect_direct(&target, cfg.direct_timeout_ms).await {
                Ok(s) => s,
                Err(err) => {
                    ctx.stats.connections_failed.fetch_add(1, Ordering::Relaxed);
                    ctx.logs.push(
                        "WARN",
                        &format!("DPI_BYPASS connect failed {display_host}:{}: {err}", target.port()),
                    );
                    return;
                }
            }
        }
        RouteAction::UpstreamProxy => {
            ctx.stats.routed_upstream.fetch_add(1, Ordering::Relaxed);
            ctx.logs.push(
                "INFO",
                &format!("UPSTREAM {display_host}:{} ({})", target.port(), decision.matched_rule),
            );
            match connect_via_upstream(&upstream_target, &cfg.upstream).await {
                Ok(s) => s,
                Err(err) => {
                    ctx.stats.connections_failed.fetch_add(1, Ordering::Relaxed);
                    ctx.logs.push(
                        "WARN",
                        &format!("UPSTREAM failed {display_host}:{}: {err}", target.port()),
                    );
                    return;
                }
            }
        }
    };

    if !initial_data.is_empty() {
        let write_res = if decision.action == RouteAction::DpiBypass {
            write_with_dpi_split(&mut upstream, initial_data, &cfg.dpi).await
        } else {
            let res = upstream.write_all(initial_data).await;
            if res.is_ok() {
                upstream.flush().await
            } else {
                res
            }
        };
        if let Err(err) = write_res {
            ctx.stats.connections_failed.fetch_add(1, Ordering::Relaxed);
            ctx.logs.push(
                "WARN",
                &format!("initial write failed {display_host}:{}: {err}", target.port()),
            );
            return;
        }
        ctx.stats
            .bytes_up
            .fetch_add(initial_data.len() as u64, Ordering::Relaxed);
    }

    tokio::select! {
        _ = cancel.cancelled() => {}
        res = tokio::io::copy_bidirectional(&mut client, &mut upstream) => {
            if let Ok((up, down)) = res {
                ctx.stats.bytes_up.fetch_add(up, Ordering::Relaxed);
                ctx.stats.bytes_down.fetch_add(down, Ordering::Relaxed);
            }
        }
    }
}

async fn socks5_server_handshake(stream: &mut TcpStream) -> io::Result<TargetAddr> {
    let mut head = [0u8; 2];
    stream.read_exact(&mut head).await?;
    if head[0] != 0x05 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "not SOCKS5"));
    }
    let nmethods = head[1] as usize;
    let mut methods = vec![0u8; nmethods];
    if nmethods > 0 {
        stream.read_exact(&mut methods).await?;
    }
    // Reply: NO AUTHENTICATION REQUIRED (0x00)
    stream.write_all(&[0x05, 0x00]).await?;
    stream.flush().await?;

    let mut req_head = [0u8; 4];
    stream.read_exact(&mut req_head).await?;
    if req_head[0] != 0x05 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid SOCKS5 request"));
    }
    if req_head[1] != 0x01 {
        // Only CONNECT is supported on TCP listener.
        let _ = stream
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return Err(io::Error::new(io::ErrorKind::Unsupported, "only CONNECT supported"));
    }

    let target = match req_head[3] {
        0x01 => {
            let mut buf = [0u8; 6];
            stream.read_exact(&mut buf).await?;
            let ip = IpAddr::V4(Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3]));
            let port = u16::from_be_bytes([buf[4], buf[5]]);
            TargetAddr::Ip(ip, port)
        }
        0x04 => {
            let mut buf = [0u8; 18];
            stream.read_exact(&mut buf).await?;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[..16]);
            let ip = IpAddr::V6(Ipv6Addr::from(octets));
            let port = u16::from_be_bytes([buf[16], buf[17]]);
            TargetAddr::Ip(ip, port)
        }
        0x03 => {
            let mut len_buf = [0u8; 1];
            stream.read_exact(&mut len_buf).await?;
            let len = len_buf[0] as usize;
            let mut buf = vec![0u8; len + 2];
            stream.read_exact(&mut buf).await?;
            let domain = String::from_utf8(buf[..len].to_vec())
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid domain utf8"))?;
            let port = u16::from_be_bytes([buf[len], buf[len + 1]]);
            TargetAddr::Domain(domain, port)
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported ATYP {other}"),
            ));
        }
    };

    // Send success reply immediately so client transmits its TLS ClientHello for SNI sniffing.
    stream
        .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await?;
    stream.flush().await?;
    Ok(target)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ProxyScheme;
    use crate::tls_sni::build_test_client_hello;

    async fn spawn_echo_server() -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if sock.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            }
        });
        (addr, handle)
    }

    async fn spawn_socks5_echo_upstream() -> std::net::SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                // Consume greeting & reply no-auth
                let mut head = [0u8; 2];
                sock.read_exact(&mut head).await.unwrap();
                let mut methods = vec![0u8; head[1] as usize];
                sock.read_exact(&mut methods).await.unwrap();
                sock.write_all(&[0x05, 0x00]).await.unwrap();

                // Read CONNECT request (expect domain target)
                let mut req = [0u8; 4];
                sock.read_exact(&mut req).await.unwrap();
                assert_eq!(req[1], 0x01);
                if req[3] == 0x03 {
                    let mut l = [0u8; 1];
                    sock.read_exact(&mut l).await.unwrap();
                    let mut rest = vec![0u8; l[0] as usize + 2];
                    sock.read_exact(&mut rest).await.unwrap();
                } else if req[3] == 0x01 {
                    let mut rest = [0u8; 6];
                    sock.read_exact(&mut rest).await.unwrap();
                }
                sock.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await
                    .unwrap();

                let mut buf = [0u8; 4096];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if sock.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            }
        });
        addr
    }

    #[tokio::test]
    async fn socks5_router_applies_dpi_split_on_sni() {
        let (echo_addr, _echo_handle) = spawn_echo_server().await;
        let router_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let router_addr = router_listener.local_addr().unwrap();

        let mut cfg = RouterConfig::default();
        cfg.dpi.delay_ms = 1;
        let ctx = Arc::new(RouterContext::new(cfg));
        let cancel = CancellationToken::new();

        let server_task = tokio::spawn(run_socks_server(
            Arc::clone(&ctx),
            router_listener,
            cancel.clone(),
        ));

        let mut client = TcpStream::connect(router_addr).await.unwrap();
        client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut g_reply = [0u8; 2];
        client.read_exact(&mut g_reply).await.unwrap();
        assert_eq!(g_reply, [0x05, 0x00]);

        // Connect using raw IPv4 of echo_addr so router MUST sniff SNI.
        let ip_bytes = match echo_addr.ip() {
            IpAddr::V4(v4) => v4.octets(),
            _ => panic!("expected ipv4"),
        };
        let mut req = vec![0x05, 0x01, 0x00, 0x01];
        req.extend_from_slice(&ip_bytes);
        req.extend_from_slice(&echo_addr.port().to_be_bytes());
        client.write_all(&req).await.unwrap();

        let mut c_reply = [0u8; 10];
        client.read_exact(&mut c_reply).await.unwrap();
        assert_eq!(c_reply[1], 0x00);

        let hello = build_test_client_hello("rr2---sn.googlevideo.com");
        client.write_all(&hello).await.unwrap();
        let mut echoed = vec![0u8; hello.len()];
        client.read_exact(&mut echoed).await.unwrap();
        assert_eq!(echoed, hello);

        let snap = ctx.stats.snapshot();
        assert_eq!(snap.routed_dpi_bypass, 1);

        cancel.cancel();
        let _ = server_task.await;
    }

    #[tokio::test]
    async fn socks5_router_routes_instagram_via_upstream() {
        let upstream_addr = spawn_socks5_echo_upstream().await;
        let router_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let router_addr = router_listener.local_addr().unwrap();

        let mut cfg = RouterConfig::default();
        cfg.upstream.enabled = true;
        cfg.upstream.scheme = ProxyScheme::Socks5;
        cfg.upstream.host = upstream_addr.ip().to_string();
        cfg.upstream.port = upstream_addr.port();

        let ctx = Arc::new(RouterContext::new(cfg));
        let cancel = CancellationToken::new();
        let server_task = tokio::spawn(run_socks_server(
            Arc::clone(&ctx),
            router_listener,
            cancel.clone(),
        ));

        let mut client = TcpStream::connect(router_addr).await.unwrap();
        client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut g_reply = [0u8; 2];
        client.read_exact(&mut g_reply).await.unwrap();

        let domain = b"i.instagram.com";
        let mut req = vec![0x05, 0x01, 0x00, 0x03, domain.len() as u8];
        req.extend_from_slice(domain);
        req.extend_from_slice(&443u16.to_be_bytes());
        client.write_all(&req).await.unwrap();
        let mut c_reply = [0u8; 10];
        client.read_exact(&mut c_reply).await.unwrap();
        assert_eq!(c_reply[1], 0x00);

        let hello = build_test_client_hello("i.instagram.com");
        client.write_all(&hello).await.unwrap();
        let mut echoed = vec![0u8; hello.len()];
        client.read_exact(&mut echoed).await.unwrap();
        assert_eq!(echoed, hello);

        let snap = ctx.stats.snapshot();
        assert_eq!(snap.routed_upstream, 1);

        cancel.cancel();
        let _ = server_task.await;
    }
}
