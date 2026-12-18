use crate::config::DpiConfig;
use crate::tls_sni::{find_http_host, parse_tls_sni};
use std::io;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

/// Compute sorted, unique split offsets inside `payload` based on `cfg`.
pub fn compute_split_points(payload: &[u8], cfg: &DpiConfig) -> Vec<usize> {
    if !cfg.enabled || payload.len() <= 2 {
        return Vec::new();
    }

    let mut points = Vec::new();

    if let Some(sni) = parse_tls_sni(payload) {
        if cfg.split_pos > 0 && cfg.split_pos < payload.len() {
            points.push(cfg.split_pos);
        }
        if cfg.split_sni && sni.end > sni.start + 1 {
            let mid = sni.start + (sni.end - sni.start) / 2;
            if mid > 0 && mid < payload.len() {
                points.push(mid);
            }
        }
    } else if cfg.split_http_host {
        if let Some(host) = find_http_host(payload) {
            if host.start > 0 && host.start < payload.len() {
                points.push(host.start);
            }
            if host.end > host.start + 1 {
                let mid = host.start + (host.end - host.start) / 2;
                if mid > 0 && mid < payload.len() {
                    points.push(mid);
                }
            }
        }
    }

    points.sort_unstable();
    points.dedup();
    points
}

/// Write an initial client payload using TCP segmentation (ClientHello / HTTP Host split).
/// Disables Nagle (`TCP_NODELAY`) so segments are flushed separately.
pub async fn write_with_dpi_split(
    stream: &mut TcpStream,
    payload: &[u8],
    cfg: &DpiConfig,
) -> io::Result<()> {
    let _ = stream.set_nodelay(true);
    let points = compute_split_points(payload, cfg);
    if points.is_empty() {
        stream.write_all(payload).await?;
        stream.flush().await?;
        return Ok(());
    }

    let mut start = 0usize;
    let delay = Duration::from_millis(cfg.delay_ms.min(200));
    for (idx, split_at) in points.iter().copied().enumerate() {
        if split_at <= start || split_at >= payload.len() {
            continue;
        }
        stream.write_all(&payload[start..split_at]).await?;
        stream.flush().await?;
        start = split_at;
        if cfg.delay_ms > 0 && idx < points.len() {
            tokio::time::sleep(delay).await;
        }
    }
    if start < payload.len() {
        stream.write_all(&payload[start..]).await?;
        stream.flush().await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls_sni::build_test_client_hello;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    #[test]
    fn computes_record_and_sni_splits_for_tls() {
        let hello = build_test_client_hello("rr1---sn.googlevideo.com");
        let cfg = DpiConfig::default();
        let points = compute_split_points(&hello, &cfg);
        assert_eq!(points.len(), 2);
        assert_eq!(points[0], cfg.split_pos);
        assert!(points[1] > points[0] && points[1] < hello.len());
    }

    #[test]
    fn splits_preserve_exact_bytes_over_tcp() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let hello = build_test_client_hello("www.youtube.com");
            let expected = hello.clone();

            let server = tokio::spawn(async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut received = Vec::new();
                sock.read_to_end(&mut received).await.unwrap();
                received
            });

            let mut client = TcpStream::connect(addr).await.unwrap();
            let cfg = DpiConfig {
                delay_ms: 1,
                ..DpiConfig::default()
            };
            write_with_dpi_split(&mut client, &hello, &cfg).await.unwrap();
            client.shutdown().await.unwrap();

            let received = server.await.unwrap();
            assert_eq!(received, expected);
        });
    }
}
