use crate::config::{ProxyScheme, UpstreamConfig};
use crate::state::protect_stream;
use base64::Engine;
use std::io;
use std::net::IpAddr;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetAddr {
    Ip(IpAddr, u16),
    Domain(String, u16),
}

impl TargetAddr {
    pub fn host_string(&self) -> String {
        match self {
            Self::Ip(ip, _) => ip.to_string(),
            Self::Domain(d, _) => d.clone(),
        }
    }

    pub fn port(&self) -> u16 {
        match self {
            Self::Ip(_, p) | Self::Domain(_, p) => *p,
        }
    }

    pub fn to_connect_string(&self) -> String {
        match self {
            Self::Ip(IpAddr::V6(ip), p) => format!("[{ip}]:{p}"),
            Self::Ip(ip, p) => format!("{ip}:{p}"),
            Self::Domain(d, p) => format!("{d}:{p}"),
        }
    }
}

pub async fn connect_direct(
    target: &TargetAddr,
    timeout_ms: u64,
) -> io::Result<TcpStream> {
    let addr = target.to_connect_string();
    let timeout = Duration::from_millis(timeout_ms.max(500));
    let stream = tokio::time::timeout(timeout, TcpStream::connect(&addr))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "direct connect timeout"))??;
    let _ = stream.set_nodelay(true);
    protect_stream(&stream);
    Ok(stream)
}

pub async fn connect_via_upstream(
    target: &TargetAddr,
    cfg: &UpstreamConfig,
) -> io::Result<TcpStream> {
    if !cfg.is_valid() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "upstream proxy is disabled or misconfigured",
        ));
    }
    let timeout = Duration::from_millis(cfg.connect_timeout_ms.max(500));
    tokio::time::timeout(timeout, async {
        let proxy_addr = format!("{}:{}", cfg.host.trim(), cfg.port);
        let mut stream = TcpStream::connect(&proxy_addr).await?;
        let _ = stream.set_nodelay(true);
        protect_stream(&stream);

        match cfg.scheme {
            ProxyScheme::Socks5 => {
                socks5_handshake(&mut stream, target, cfg.username.as_deref(), cfg.password.as_deref()).await?;
            }
            ProxyScheme::Http => {
                http_connect_handshake(&mut stream, target, cfg.username.as_deref(), cfg.password.as_deref()).await?;
            }
        }
        Ok(stream)
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "upstream proxy connect timeout"))?
}

async fn socks5_handshake(
    stream: &mut TcpStream,
    target: &TargetAddr,
    username: Option<&str>,
    password: Option<&str>,
) -> io::Result<()> {
    let use_auth = username.is_some_and(|u| !u.is_empty());
    if use_auth {
        stream.write_all(&[0x05, 0x02, 0x00, 0x02]).await?;
    } else {
        stream.write_all(&[0x05, 0x01, 0x00]).await?;
    }
    stream.flush().await?;

    let mut greeting_reply = [0u8; 2];
    stream.read_exact(&mut greeting_reply).await?;
    if greeting_reply[0] != 0x05 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid SOCKS5 version"));
    }

    match greeting_reply[1] {
        0x00 => {}
        0x02 => {
            let user = username.unwrap_or_default().as_bytes();
            let pass = password.unwrap_or_default().as_bytes();
            if user.len() > 255 || pass.len() > 255 {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "SOCKS5 credentials too long"));
            }
            let mut auth_req = Vec::with_capacity(3 + user.len() + pass.len());
            auth_req.push(0x01);
            auth_req.push(user.len() as u8);
            auth_req.extend_from_slice(user);
            auth_req.push(pass.len() as u8);
            auth_req.extend_from_slice(pass);
            stream.write_all(&auth_req).await?;
            stream.flush().await?;

            let mut auth_reply = [0u8; 2];
            stream.read_exact(&mut auth_reply).await?;
            if auth_reply[1] != 0x00 {
                return Err(io::Error::new(io::ErrorKind::PermissionDenied, "SOCKS5 auth failed"));
            }
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("unsupported SOCKS5 auth method: {other}"),
            ));
        }
    }

    let mut req = Vec::with_capacity(32);
    req.extend_from_slice(&[0x05, 0x01, 0x00]); // VER, CMD=CONNECT, RSV
    match target {
        TargetAddr::Ip(IpAddr::V4(v4), port) => {
            req.push(0x01);
            req.extend_from_slice(&v4.octets());
            req.extend_from_slice(&port.to_be_bytes());
        }
        TargetAddr::Ip(IpAddr::V6(v6), port) => {
            req.push(0x04);
            req.extend_from_slice(&v6.octets());
            req.extend_from_slice(&port.to_be_bytes());
        }
        TargetAddr::Domain(domain, port) => {
            let bytes = domain.as_bytes();
            if bytes.len() > 255 {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "domain too long"));
            }
            req.push(0x03);
            req.push(bytes.len() as u8);
            req.extend_from_slice(bytes);
            req.extend_from_slice(&port.to_be_bytes());
        }
    }
    stream.write_all(&req).await?;
    stream.flush().await?;

    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await?;
    if head[0] != 0x05 || head[1] != 0x00 {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("SOCKS5 CONNECT failed with code {}", head[1]),
        ));
    }

    // Consume BND.ADDR + BND.PORT
    match head[3] {
        0x01 => {
            let mut skip = [0u8; 6];
            stream.read_exact(&mut skip).await?;
        }
        0x04 => {
            let mut skip = [0u8; 18];
            stream.read_exact(&mut skip).await?;
        }
        0x03 => {
            let mut len_buf = [0u8; 1];
            stream.read_exact(&mut len_buf).await?;
            let mut skip = vec![0u8; len_buf[0] as usize + 2];
            stream.read_exact(&mut skip).await?;
        }
        _ => {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid SOCKS5 BND.ATYP"));
        }
    }
    Ok(())
}

async fn http_connect_handshake(
    stream: &mut TcpStream,
    target: &TargetAddr,
    username: Option<&str>,
    password: Option<&str>,
) -> io::Result<()> {
    let dest = target.to_connect_string();
    let mut req = format!("CONNECT {dest} HTTP/1.1\r\nHost: {dest}\r\n");
    if let Some(user) = username.filter(|u| !u.is_empty()) {
        let pass = password.unwrap_or_default();
        let creds = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
        req.push_str(&format!("Proxy-Authorization: Basic {creds}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;

    let mut resp = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    while resp.len() < 8192 {
        stream.read_exact(&mut byte).await?;
        resp.push(byte[0]);
        if resp.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let header = String::from_utf8_lossy(&resp);
    let first_line = header.lines().next().unwrap_or_default();
    if !first_line.contains(" 200") {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("HTTP CONNECT rejected: {first_line}"),
        ));
    }
    Ok(())
}
