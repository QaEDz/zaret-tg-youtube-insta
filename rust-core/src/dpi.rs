use crate::config::DpiConfig;
use crate::tls_sni::{find_http_host, parse_tls_sni};
use std::io;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

/// Split a single TLS Handshake record (ClientHello) into two valid TLS records
/// right across the middle of the SNI hostname (`tlsrec` fragmentation, RFC 5246/8446).
/// Even if middleboxes reassemble TCP segments, the TLS record boundary inside SNI
/// breaks naive DPI SNI extractors while remaining 100% valid TLS.
pub fn fragment_tls_record_at_sni(payload: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    if payload.len() < 10 || payload[0] != 0x16 || payload[1] != 0x03 {
        return None;
    }
    let ver_minor = payload[2];
    let record_len = u16::from_be_bytes([payload[3], payload[4]]) as usize;
    let record_end = 5usize.checked_add(record_len)?;
    if record_end > payload.len() || record_len < 4 {
        return None;
    }

    let sni = parse_tls_sni(payload)?;
    if sni.start < 5 || sni.end > record_end || sni.end <= sni.start + 1 {
        return None;
    }

    let sni_mid = sni.start + (sni.end - sni.start) / 2;
    let first_body = &payload[5..sni_mid];
    let second_body = &payload[sni_mid..record_end];
    let trailing = &payload[record_end..];

    if first_body.is_empty() || second_body.is_empty() {
        return None;
    }

    let mut rec1 = Vec::with_capacity(5 + first_body.len());
    rec1.extend_from_slice(&[0x16, 0x03, ver_minor]);
    rec1.extend_from_slice(&(first_body.len() as u16).to_be_bytes());
    rec1.extend_from_slice(first_body);

    let mut rec2 = Vec::with_capacity(5 + second_body.len() + trailing.len());
    rec2.extend_from_slice(&[0x16, 0x03, ver_minor]);
    rec2.extend_from_slice(&(second_body.len() as u16).to_be_bytes());
    rec2.extend_from_slice(second_body);
    rec2.extend_from_slice(trailing);

    Some((rec1, rec2))
}

/// Compute sorted, unique TCP split offsets inside `payload` based on `cfg`.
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

/// Write an initial client payload using TLS record fragmentation (`tlsrec`) + TCP segmentation.
/// Disables Nagle (`TCP_NODELAY`) so segments are flushed separately.
pub async fn write_with_dpi_split(
    stream: &mut TcpStream,
    payload: &[u8],
    cfg: &DpiConfig,
) -> io::Result<()> {
    let _ = stream.set_nodelay(true);
    let delay = Duration::from_millis(cfg.delay_ms.min(200));

    // Primary strategy for TLS: split the TLS record itself inside SNI (`tlsrec`),
    // AND send the two records in separate TCP writes.
    if cfg.enabled && cfg.split_sni {
        if let Some((rec1, rec2)) = fragment_tls_record_at_sni(payload) {
            if cfg.split_pos > 0 && cfg.split_pos < rec1.len() {
                stream.write_all(&rec1[..cfg.split_pos]).await?;
                stream.flush().await?;
                if cfg.delay_ms > 0 {
                    tokio::time::sleep(delay).await;
                }
                stream.write_all(&rec1[cfg.split_pos..]).await?;
                stream.flush().await?;
            } else {
                stream.write_all(&rec1).await?;
                stream.flush().await?;
            }
            if cfg.delay_ms > 0 {
                tokio::time::sleep(delay).await;
            }
            stream.write_all(&rec2).await?;
            stream.flush().await?;
            return Ok(());
        }
    }

    // Fallback: pure TCP segmentation (for HTTP or when tlsrec is disabled).
    let points = compute_split_points(payload, cfg);
    if points.is_empty() {
        stream.write_all(payload).await?;
        stream.flush().await?;
        return Ok(());
    }

    let mut start = 0usize;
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
    fn fragments_tls_record_preserving_handshake_body() {
        let hello = build_test_client_hello("rr1---sn.googlevideo.com");
        let (rec1, rec2) = fragment_tls_record_at_sni(&hello).expect("expected tlsrec split");
        assert_eq!(&rec1[..3], &hello[..3]);
        assert_eq!(&rec2[..3], &hello[..3]);

        let len1 = u16::from_be_bytes([rec1[3], rec1[4]]) as usize;
        let len2 = u16::from_be_bytes([rec2[3], rec2[4]]) as usize;
        assert_eq!(len1, rec1.len() - 5);
        assert_eq!(len2, rec2.len() - 5);

        let mut reassembled = Vec::new();
        reassembled.extend_from_slice(&rec1[5..]);
        reassembled.extend_from_slice(&rec2[5..]);
        assert_eq!(reassembled, &hello[5..]);
    }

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
    fn splits_preserve_exact_bytes_when_tlsrec_disabled() {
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
                split_sni: false,
                ..DpiConfig::default()
            };
            write_with_dpi_split(&mut client, &hello, &cfg).await.unwrap();
            client.shutdown().await.unwrap();

            let received = server.await.unwrap();
            assert_eq!(received, expected);
        });
    }
}
