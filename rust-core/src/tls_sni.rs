/// Minimal, bounds-checked TLS ClientHello SNI parser.
/// Returns the SNI hostname and its `(start, end)` byte range in `buf`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SniInfo {
    pub host: String,
    pub start: usize,
    pub end: usize,
}

pub fn parse_tls_sni(buf: &[u8]) -> Option<SniInfo> {
    // TLS record header: type (1) = 0x16 (Handshake), version (2), length (2)
    if buf.len() < 5 || buf[0] != 0x16 || buf[1] != 0x03 {
        return None;
    }
    let record_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    let record_end = (5usize.checked_add(record_len)?).min(buf.len());
    let mut pos = 5;

    // Handshake header: type (1) = 0x01 (ClientHello), length (3)
    if pos + 4 > record_end || buf[pos] != 0x01 {
        return None;
    }
    let hs_len = ((buf[pos + 1] as usize) << 16)
        | ((buf[pos + 2] as usize) << 8)
        | (buf[pos + 3] as usize);
    pos += 4;
    let hs_end = (pos.checked_add(hs_len)?).min(record_end);

    // Legacy version (2) + Random (32)
    pos = pos.checked_add(2 + 32)?;
    if pos >= hs_end {
        return None;
    }

    // Session ID
    let sid_len = buf[pos] as usize;
    pos = pos.checked_add(1 + sid_len)?;
    if pos + 2 > hs_end {
        return None;
    }

    // Cipher suites
    let cs_len = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
    pos = pos.checked_add(2 + cs_len)?;
    if pos + 1 > hs_end {
        return None;
    }

    // Compression methods
    let comp_len = buf[pos] as usize;
    pos = pos.checked_add(1 + comp_len)?;
    if pos + 2 > hs_end {
        return None;
    }

    // Extensions length
    let ext_total = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos.checked_add(ext_total)?).min(hs_end);

    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let ext_len = u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]) as usize;
        pos += 4;
        let next_pos = pos.checked_add(ext_len)?;
        if next_pos > ext_end {
            break;
        }
        if ext_type == 0x0000 {
            // server_name extension
            if pos + 2 > next_pos {
                return None;
            }
            let list_len = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
            let mut p = pos + 2;
            let list_end = (p.checked_add(list_len)?).min(next_pos);
            while p + 3 <= list_end {
                let name_type = buf[p];
                let name_len = u16::from_be_bytes([buf[p + 1], buf[p + 2]]) as usize;
                p += 3;
                let name_end = p.checked_add(name_len)?;
                if name_end > list_end {
                    return None;
                }
                if name_type == 0x00 {
                    let host = std::str::from_utf8(&buf[p..name_end]).ok()?.to_string();
                    return Some(SniInfo {
                        host,
                        start: p,
                        end: name_end,
                    });
                }
                p = name_end;
            }
        }
        pos = next_pos;
    }

    None
}

/// Find the byte offset of the `Host:` header value in an HTTP/1.x request.
pub fn find_http_host(buf: &[u8]) -> Option<SniInfo> {
    let text = std::str::from_utf8(buf).ok()?;
    let mut offset = 0usize;
    for line in text.split('\n') {
        let trimmed = line.trim_end_matches('\r');
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, rest)) = trimmed.split_once(':') {
            if name.eq_ignore_ascii_case("host") {
                let leading = rest.len() - rest.trim_start().len();
                let value = rest.trim();
                let host = value.split(':').next().unwrap_or(value).to_string();
                let start = offset + name.len() + 1 + leading;
                let end = start + value.len();
                if !host.is_empty() {
                    return Some(SniInfo { host, start, end });
                }
            }
        }
        offset += line.len() + 1;
    }
    None
}

/// Build a synthetic TLS ClientHello packet for unit/integration tests.
#[cfg(test)]
pub fn build_test_client_hello(sni: &str) -> Vec<u8> {
    let mut ext_sni = Vec::new();
    let name_bytes = sni.as_bytes();
    let entry_len = 1 + 2 + name_bytes.len();
    // extension_type = 0 (server_name)
    ext_sni.extend_from_slice(&0u16.to_be_bytes());
    // extension_length
    ext_sni.extend_from_slice(&((2 + entry_len) as u16).to_be_bytes());
    // server_name_list_length
    ext_sni.extend_from_slice(&(entry_len as u16).to_be_bytes());
    // host_name type
    ext_sni.push(0);
    ext_sni.extend_from_slice(&(name_bytes.len() as u16).to_be_bytes());
    ext_sni.extend_from_slice(name_bytes);

    let mut body = Vec::new();
    // legacy_version TLS 1.2
    body.extend_from_slice(&[0x03, 0x03]);
    // random (32 bytes)
    body.extend_from_slice(&[0xAA; 32]);
    // session_id len = 0
    body.push(0);
    // cipher suites: 1 suite (TLS_AES_128_GCM_SHA256)
    body.extend_from_slice(&2u16.to_be_bytes());
    body.extend_from_slice(&[0x13, 0x01]);
    // compression methods: null
    body.push(1);
    body.push(0);
    // extensions
    body.extend_from_slice(&(ext_sni.len() as u16).to_be_bytes());
    body.extend_from_slice(&ext_sni);

    let mut hs = Vec::new();
    hs.push(0x01); // ClientHello
    let len = body.len();
    hs.push(((len >> 16) & 0xFF) as u8);
    hs.push(((len >> 8) & 0xFF) as u8);
    hs.push((len & 0xFF) as u8);
    hs.extend_from_slice(&body);

    let mut record = Vec::new();
    record.extend_from_slice(&[0x16, 0x03, 0x01]);
    record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    record.extend_from_slice(&hs);
    record
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_client_hello_sni() {
        let packet = build_test_client_hello("rr3---sn-4g5ednsd.googlevideo.com");
        let sni = parse_tls_sni(&packet).expect("expected SNI");
        assert_eq!(sni.host, "rr3---sn-4g5ednsd.googlevideo.com");
        assert_eq!(&packet[sni.start..sni.end], b"rr3---sn-4g5ednsd.googlevideo.com");
    }

    #[test]
    fn returns_none_for_non_tls() {
        assert!(parse_tls_sni(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n").is_none());
        assert!(parse_tls_sni(&[]).is_none());
        assert!(parse_tls_sni(&[0x16, 0x03]).is_none());
    }

    #[test]
    fn parses_http_host_header() {
        let req = b"GET /index.html HTTP/1.1\r\nHost: www.youtube.com:80\r\nConnection: close\r\n\r\n";
        let host = find_http_host(req).expect("expected Host");
        assert_eq!(host.host, "www.youtube.com");
    }
}
