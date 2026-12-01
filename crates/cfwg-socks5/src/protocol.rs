use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

use subtle::{Choice, ConstantTimeEq};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::Socks5Error;
use crate::config::{AuthConfig, canonical_socket_addr, split_host_port};

pub const SOCKS_VERSION: u8 = 0x05;

pub const AUTH_METHOD_NONE: u8 = 0x00;
pub const AUTH_METHOD_USER_PASS: u8 = 0x02;
pub const AUTH_METHOD_NO_ACCEPTABLE: u8 = 0xFF;

pub const USER_PASS_AUTH_VERSION: u8 = 0x01;
pub const AUTH_STATUS_SUCCESS: u8 = 0x00;
pub const AUTH_STATUS_FAILURE: u8 = 0x01;

pub const CMD_CONNECT: u8 = 0x01;
pub const CMD_BIND: u8 = 0x02;
pub const CMD_UDP_ASSOCIATE: u8 = 0x03;

pub const ATYP_IPV4: u8 = 0x01;
pub const ATYP_DOMAIN: u8 = 0x03;
pub const ATYP_IPV6: u8 = 0x04;

pub const REPLY_SUCCEEDED: u8 = 0x00;
pub const REPLY_GENERAL_FAILURE: u8 = 0x01;
pub const REPLY_CONNECTION_NOT_ALLOWED: u8 = 0x02;
pub const REPLY_NETWORK_UNREACHABLE: u8 = 0x03;
pub const REPLY_HOST_UNREACHABLE: u8 = 0x04;
pub const REPLY_CONNECTION_REFUSED: u8 = 0x05;
pub const REPLY_TTL_EXPIRED: u8 = 0x06;
pub const REPLY_COMMAND_UNSUPPORTED: u8 = 0x07;
pub const REPLY_ADDR_TYPE_UNSUPPORTED: u8 = 0x08;

/// Owned SOCKS5 target address (IPv4, IPv6, or domain name + port).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum TargetAddr {
    Ip(SocketAddr),
    Domain(String, u16),
}

impl TargetAddr {
    pub fn parse(addr: &str) -> Result<Self, Socks5Error> {
        if let Ok(socket_addr) = addr.parse::<SocketAddr>() {
            return Ok(Self::Ip(canonical_socket_addr(socket_addr)));
        }

        let (host, port_str) = split_host_port(addr)?;
        if host.is_empty() {
            return Err(Socks5Error::InvalidAddress(format!(
                "empty target host in {addr:?}"
            )));
        }
        let port = port_str
            .parse::<u16>()
            .map_err(|_| Socks5Error::InvalidAddress(format!("invalid port in {addr:?}")))?;

        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(Self::Ip(canonical_socket_addr(SocketAddr::new(ip, port))));
        }

        if host.len() > u8::MAX as usize {
            return Err(Socks5Error::InvalidAddress(format!(
                "domain name exceeds 255 bytes: {}",
                host.len()
            )));
        }
        Ok(Self::Domain(host.to_string(), port))
    }

    pub fn port(&self) -> u16 {
        match self {
            Self::Ip(sa) => sa.port(),
            Self::Domain(_, port) => *port,
        }
    }
}

impl fmt::Display for TargetAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(sa) => write!(f, "{sa}"),
            Self::Domain(host, port) => write!(f, "{host}:{port}"),
        }
    }
}

/// Zero-copy borrowed SOCKS5 target address used on the UDP hot path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TargetAddrRef<'a> {
    Ip(SocketAddr),
    Domain(&'a str, u16),
}

impl TargetAddrRef<'_> {
    pub fn to_owned_target(self) -> TargetAddr {
        match self {
            Self::Ip(sa) => TargetAddr::Ip(sa),
            Self::Domain(host, port) => TargetAddr::Domain(host.to_string(), port),
        }
    }
}

/// Constant-time credential verification using `subtle::ConstantTimeEq`.
/// Evaluates both username and password without short-circuiting.
pub fn verify_credentials_ct(
    provided_user: &[u8],
    provided_pass: &[u8],
    expected: &AuthConfig,
) -> bool {
    let user_ok = ct_bytes_eq(provided_user, expected.username.as_bytes());
    let pass_ok = ct_bytes_eq(provided_pass, expected.password.as_bytes());
    bool::from(user_ok & pass_ok)
}

fn ct_bytes_eq(provided: &[u8], expected: &[u8]) -> Choice {
    let len_eq = (provided.len() as u64).ct_eq(&(expected.len() as u64));
    if provided.len() == expected.len() {
        len_eq & provided.ct_eq(expected)
    } else {
        // Perform constant-time work proportional to expected secret length.
        let _ = expected.ct_eq(expected);
        Choice::from(0u8)
    }
}

/// Perform RFC 1928 method selection and optional RFC 1929 username/password verification
/// using stack-allocated buffers and coalesced single `write_all` replies.
pub async fn negotiate_auth<S>(
    stream: &mut S,
    expected_auth: Option<&AuthConfig>,
) -> Result<(), Socks5Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut buf = [0u8; 512];
    stream.read_exact(&mut buf[..2]).await?;

    let version = buf[0];
    if version != SOCKS_VERSION {
        return Err(Socks5Error::Protocol(format!(
            "unsupported socks version {version}"
        )));
    }

    let nmethods = buf[1] as usize;
    if nmethods > 0 {
        stream.read_exact(&mut buf[2..2 + nmethods]).await?;
    }
    let methods = &buf[2..2 + nmethods];

    let required_method = if expected_auth.is_some() {
        AUTH_METHOD_USER_PASS
    } else {
        AUTH_METHOD_NONE
    };

    if !methods.contains(&required_method) {
        let _ = stream
            .write_all(&[SOCKS_VERSION, AUTH_METHOD_NO_ACCEPTABLE])
            .await;
        return Err(Socks5Error::AuthFailed(
            "no acceptable auth method".to_string(),
        ));
    }

    stream.write_all(&[SOCKS_VERSION, required_method]).await?;

    let Some(expected) = expected_auth else {
        return Ok(());
    };

    // RFC 1929 username/password subnegotiation:
    // +----+------+----------+------+----------+
    // |VER | ULEN |  UNAME   | PLEN |  PASSWD  |
    // +----+------+----------+------+----------+
    // Store UNAME in buf[0..ulen] (<=255) and PASSWD in buf[256..256+plen] (<=255).
    let mut header = [0u8; 2];
    stream.read_exact(&mut header).await?;
    if header[0] != USER_PASS_AUTH_VERSION {
        return Err(Socks5Error::Protocol(format!(
            "unsupported auth version {}",
            header[0]
        )));
    }
    let ulen = header[1] as usize;
    if ulen > 0 {
        stream.read_exact(&mut buf[..ulen]).await?;
    }

    let mut plen_buf = [0u8; 1];
    stream.read_exact(&mut plen_buf).await?;
    let plen = plen_buf[0] as usize;
    if plen > 0 {
        stream.read_exact(&mut buf[256..256 + plen]).await?;
    }

    let valid = verify_credentials_ct(&buf[..ulen], &buf[256..256 + plen], expected);
    let status = if valid {
        AUTH_STATUS_SUCCESS
    } else {
        AUTH_STATUS_FAILURE
    };
    stream.write_all(&[USER_PASS_AUTH_VERSION, status]).await?;

    if !valid {
        return Err(Socks5Error::AuthFailed(
            "invalid username or password".to_string(),
        ));
    }
    Ok(())
}

/// Read an RFC 1928 client request (`VER | CMD | RSV | ATYP | DST.ADDR | DST.PORT`)
/// into a stack buffer.
pub async fn read_request<R>(reader: &mut R) -> Result<(u8, TargetAddr), Socks5Error>
where
    R: AsyncRead + Unpin,
{
    let mut buf = [0u8; 512];
    reader.read_exact(&mut buf[..4]).await?;

    if buf[0] != SOCKS_VERSION {
        return Err(Socks5Error::Protocol(format!(
            "unsupported socks version {}",
            buf[0]
        )));
    }
    let cmd = buf[1];
    let atyp = buf[3];

    let target = match atyp {
        ATYP_IPV4 => {
            reader.read_exact(&mut buf[4..10]).await?;
            let ip = Ipv4Addr::new(buf[4], buf[5], buf[6], buf[7]);
            let port = u16::from_be_bytes([buf[8], buf[9]]);
            TargetAddr::Ip(SocketAddr::V4(SocketAddrV4::new(ip, port)))
        }
        ATYP_IPV6 => {
            reader.read_exact(&mut buf[4..22]).await?;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[4..20]);
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([buf[20], buf[21]]);
            TargetAddr::Ip(canonical_socket_addr(SocketAddr::V6(SocketAddrV6::new(
                ip, port, 0, 0,
            ))))
        }
        ATYP_DOMAIN => {
            reader.read_exact(&mut buf[4..5]).await?;
            let len = buf[4] as usize;
            if len == 0 {
                return Err(Socks5Error::Protocol("empty domain in request".to_string()));
            }
            reader.read_exact(&mut buf[5..5 + len + 2]).await?;
            let domain = std::str::from_utf8(&buf[5..5 + len])
                .map_err(|_| Socks5Error::Protocol("invalid utf-8 domain in request".to_string()))?
                .to_string();
            let port = u16::from_be_bytes([buf[5 + len], buf[5 + len + 1]]);
            TargetAddr::Domain(domain, port)
        }
        other => return Err(Socks5Error::AddressTypeUnsupported(other)),
    };

    Ok((cmd, target))
}

/// Write an RFC 1928 reply in a single coalesced `write_all` using a stack buffer.
/// Supports both IPv4 and IPv6 bind addresses (canonicalizing IPv4-mapped IPv6 to IPv4).
pub async fn write_reply<W>(
    writer: &mut W,
    reply_code: u8,
    bind_addr: SocketAddr,
) -> Result<(), Socks5Error>
where
    W: AsyncWrite + Unpin,
{
    let bind_addr = canonical_socket_addr(bind_addr);
    let mut buf = [0u8; 22];
    buf[0] = SOCKS_VERSION;
    buf[1] = reply_code;
    buf[2] = 0x00;

    let len = match bind_addr {
        SocketAddr::V4(v4) => {
            buf[3] = ATYP_IPV4;
            buf[4..8].copy_from_slice(&v4.ip().octets());
            buf[8..10].copy_from_slice(&v4.port().to_be_bytes());
            10
        }
        SocketAddr::V6(v6) => {
            buf[3] = ATYP_IPV6;
            buf[4..20].copy_from_slice(&v6.ip().octets());
            buf[20..22].copy_from_slice(&v6.port().to_be_bytes());
            22
        }
    };

    writer.write_all(&buf[..len]).await?;
    Ok(())
}

/// Perform client-side RFC 1928 greeting and optional RFC 1929 authentication.
pub async fn client_handshake<S>(
    stream: &mut S,
    auth: Option<&AuthConfig>,
) -> Result<(), Socks5Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut reply = [0u8; 2];

    let Some(auth) = auth else {
        stream
            .write_all(&[SOCKS_VERSION, 0x01, AUTH_METHOD_NONE])
            .await?;
        stream.read_exact(&mut reply).await?;
        if reply[0] != SOCKS_VERSION || reply[1] != AUTH_METHOD_NONE {
            return Err(Socks5Error::AuthFailed(format!(
                "unexpected socks5 greeting reply {reply:?}"
            )));
        }
        return Ok(());
    };

    let user = auth.username.as_bytes();
    let pass = auth.password.as_bytes();
    if user.len() > u8::MAX as usize || pass.len() > u8::MAX as usize {
        return Err(Socks5Error::InvalidConfig(
            "socks5 username and password must be at most 255 bytes".to_string(),
        ));
    }

    stream
        .write_all(&[SOCKS_VERSION, 0x01, AUTH_METHOD_USER_PASS])
        .await?;
    stream.read_exact(&mut reply).await?;
    if reply[0] != SOCKS_VERSION || reply[1] != AUTH_METHOD_USER_PASS {
        return Err(Socks5Error::AuthFailed(format!(
            "unexpected auth greeting reply {reply:?}"
        )));
    }

    let mut req = [0u8; 515];
    req[0] = USER_PASS_AUTH_VERSION;
    req[1] = user.len() as u8;
    req[2..2 + user.len()].copy_from_slice(user);
    let pass_len_idx = 2 + user.len();
    req[pass_len_idx] = pass.len() as u8;
    let pass_start = pass_len_idx + 1;
    req[pass_start..pass_start + pass.len()].copy_from_slice(pass);
    let total = pass_start + pass.len();

    stream.write_all(&req[..total]).await?;
    stream.read_exact(&mut reply).await?;
    if reply[0] != USER_PASS_AUTH_VERSION || reply[1] != AUTH_STATUS_SUCCESS {
        return Err(Socks5Error::AuthFailed(format!(
            "unexpected auth reply {reply:?}"
        )));
    }
    Ok(())
}

/// Perform client-side RFC 1928 CONNECT request and read the reply.
pub async fn client_connect<S>(
    stream: &mut S,
    target: &TargetAddr,
) -> Result<TargetAddr, Socks5Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut req = [0u8; 264];
    req[0] = SOCKS_VERSION;
    req[1] = CMD_CONNECT;
    req[2] = 0x00;

    let total = match target {
        TargetAddr::Ip(sa) => match canonical_socket_addr(*sa) {
            SocketAddr::V4(v4) => {
                req[3] = ATYP_IPV4;
                req[4..8].copy_from_slice(&v4.ip().octets());
                req[8..10].copy_from_slice(&v4.port().to_be_bytes());
                10
            }
            SocketAddr::V6(v6) => {
                req[3] = ATYP_IPV6;
                req[4..20].copy_from_slice(&v6.ip().octets());
                req[20..22].copy_from_slice(&v6.port().to_be_bytes());
                22
            }
        },
        TargetAddr::Domain(host, port) => {
            let bytes = host.as_bytes();
            if bytes.is_empty() || bytes.len() > u8::MAX as usize {
                return Err(Socks5Error::InvalidAddress(format!(
                    "invalid domain length: {}",
                    bytes.len()
                )));
            }
            req[3] = ATYP_DOMAIN;
            req[4] = bytes.len() as u8;
            req[5..5 + bytes.len()].copy_from_slice(bytes);
            let port_idx = 5 + bytes.len();
            req[port_idx..port_idx + 2].copy_from_slice(&port.to_be_bytes());
            port_idx + 2
        }
    };

    stream.write_all(&req[..total]).await?;

    let mut buf = [0u8; 264];
    stream.read_exact(&mut buf[..4]).await?;
    if buf[0] != SOCKS_VERSION {
        return Err(Socks5Error::Protocol(format!(
            "unexpected reply version {}",
            buf[0]
        )));
    }
    if buf[1] != REPLY_SUCCEEDED {
        return Err(Socks5Error::ConnectRejected(buf[1]));
    }

    match buf[3] {
        ATYP_IPV4 => {
            stream.read_exact(&mut buf[4..10]).await?;
            let ip = Ipv4Addr::new(buf[4], buf[5], buf[6], buf[7]);
            let port = u16::from_be_bytes([buf[8], buf[9]]);
            Ok(TargetAddr::Ip(SocketAddr::V4(SocketAddrV4::new(ip, port))))
        }
        ATYP_IPV6 => {
            stream.read_exact(&mut buf[4..22]).await?;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[4..20]);
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([buf[20], buf[21]]);
            Ok(TargetAddr::Ip(SocketAddr::V6(SocketAddrV6::new(
                ip, port, 0, 0,
            ))))
        }
        ATYP_DOMAIN => {
            stream.read_exact(&mut buf[4..5]).await?;
            let len = buf[4] as usize;
            stream.read_exact(&mut buf[5..5 + len + 2]).await?;
            let domain = std::str::from_utf8(&buf[5..5 + len])
                .map_err(|_| Socks5Error::Protocol("invalid utf-8 domain in reply".to_string()))?
                .to_string();
            let port = u16::from_be_bytes([buf[5 + len], buf[5 + len + 1]]);
            Ok(TargetAddr::Domain(domain, port))
        }
        other => Err(Socks5Error::AddressTypeUnsupported(other)),
    }
}

/// Parse an RFC 1928 §7 UDP datagram header with strict bounds checking and zero copies.
/// Rejects packets with `RSV != 0x0000` or `FRAG != 0x00`.
pub fn parse_udp_request(packet: &[u8]) -> Result<(TargetAddrRef<'_>, &[u8]), Socks5Error> {
    if packet.len() < 4 {
        return Err(Socks5Error::Protocol("udp packet too short".to_string()));
    }
    if packet[0] != 0x00 || packet[1] != 0x00 {
        return Err(Socks5Error::Protocol(
            "invalid udp reserved bytes".to_string(),
        ));
    }
    if packet[2] != 0x00 {
        return Err(Socks5Error::Protocol(
            "fragmented udp packets are not supported".to_string(),
        ));
    }

    match packet[3] {
        ATYP_IPV4 => {
            if packet.len() < 10 {
                return Err(Socks5Error::Protocol(
                    "truncated ipv4 udp header".to_string(),
                ));
            }
            let ip = Ipv4Addr::new(packet[4], packet[5], packet[6], packet[7]);
            let port = u16::from_be_bytes([packet[8], packet[9]]);
            let addr = SocketAddr::V4(SocketAddrV4::new(ip, port));
            Ok((TargetAddrRef::Ip(addr), &packet[10..]))
        }
        ATYP_IPV6 => {
            if packet.len() < 22 {
                return Err(Socks5Error::Protocol(
                    "truncated ipv6 udp header".to_string(),
                ));
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&packet[4..20]);
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([packet[20], packet[21]]);
            let addr = canonical_socket_addr(SocketAddr::V6(SocketAddrV6::new(ip, port, 0, 0)));
            Ok((TargetAddrRef::Ip(addr), &packet[22..]))
        }
        ATYP_DOMAIN => {
            if packet.len() < 5 {
                return Err(Socks5Error::Protocol(
                    "truncated domain length in udp header".to_string(),
                ));
            }
            let domain_len = packet[4] as usize;
            if domain_len == 0 {
                return Err(Socks5Error::Protocol(
                    "empty domain in udp header".to_string(),
                ));
            }
            let port_offset = 5 + domain_len;
            let data_offset = port_offset + 2;
            if packet.len() < data_offset {
                return Err(Socks5Error::Protocol(
                    "truncated domain udp header".to_string(),
                ));
            }
            let domain = std::str::from_utf8(&packet[5..port_offset]).map_err(|_| {
                Socks5Error::Protocol("invalid utf-8 domain in udp header".to_string())
            })?;
            let port = u16::from_be_bytes([packet[port_offset], packet[port_offset + 1]]);
            Ok((TargetAddrRef::Domain(domain, port), &packet[data_offset..]))
        }
        other => Err(Socks5Error::AddressTypeUnsupported(other)),
    }
}

/// Write a SOCKS5 UDP header (IPv4 = 10 bytes, IPv6 = 22 bytes) right-aligned into `out`,
/// returning the starting offset in `out` so a payload placed immediately after `out`
/// requires zero copying.
pub(crate) fn encode_udp_header_right_aligned(src: SocketAddr, out: &mut [u8; 22]) -> usize {
    match canonical_socket_addr(src) {
        SocketAddr::V4(v4) => {
            out[12] = 0x00;
            out[13] = 0x00;
            out[14] = 0x00;
            out[15] = ATYP_IPV4;
            out[16..20].copy_from_slice(&v4.ip().octets());
            out[20..22].copy_from_slice(&v4.port().to_be_bytes());
            12
        }
        SocketAddr::V6(v6) => {
            out[0] = 0x00;
            out[1] = 0x00;
            out[2] = 0x00;
            out[3] = ATYP_IPV6;
            out[4..20].copy_from_slice(&v6.ip().octets());
            out[20..22].copy_from_slice(&v6.port().to_be_bytes());
            0
        }
    }
}

/// Build an RFC 1928 §7 UDP reply packet for either an IPv4 or IPv6 source address.
pub fn build_udp_reply(src: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut header = [0u8; 22];
    let start = encode_udp_header_right_aligned(src, &mut header);
    let header_slice = &header[start..];
    let mut out = Vec::with_capacity(header_slice.len() + payload.len());
    out.extend_from_slice(header_slice);
    out.extend_from_slice(payload);
    out
}

/// Build an RFC 1928 §7 UDP request packet for an IPv4, IPv6, or Domain destination.
pub fn build_udp_request(dst: &TargetAddr, payload: &[u8]) -> Result<Vec<u8>, Socks5Error> {
    match dst {
        TargetAddr::Ip(sa) => Ok(build_udp_reply(*sa, payload)),
        TargetAddr::Domain(host, port) => {
            let bytes = host.as_bytes();
            if bytes.is_empty() || bytes.len() > u8::MAX as usize {
                return Err(Socks5Error::InvalidAddress(format!(
                    "invalid domain length: {}",
                    bytes.len()
                )));
            }
            let mut out = Vec::with_capacity(7 + bytes.len() + payload.len());
            out.extend_from_slice(&[0x00, 0x00, 0x00, ATYP_DOMAIN, bytes.len() as u8]);
            out.extend_from_slice(bytes);
            out.extend_from_slice(&port.to_be_bytes());
            out.extend_from_slice(payload);
            Ok(out)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_verify_credentials_constant_time() {
        let expected = AuthConfig::new("alice", "s3cr3t-pass");
        assert!(verify_credentials_ct(b"alice", b"s3cr3t-pass", &expected));
        assert!(!verify_credentials_ct(b"alice", b"s3cr3t-pas", &expected));
        assert!(!verify_credentials_ct(b"alice", b"s3cr3t-pass!", &expected));
        assert!(!verify_credentials_ct(b"alic", b"s3cr3t-pass", &expected));
        assert!(!verify_credentials_ct(b"bob", b"s3cr3t-pass", &expected));
        assert!(!verify_credentials_ct(b"", b"", &expected));
    }

    #[test]
    fn test_target_addr_parsing() {
        assert_eq!(
            TargetAddr::parse("127.0.0.1:443").unwrap(),
            TargetAddr::Ip("127.0.0.1:443".parse().unwrap())
        );
        assert_eq!(
            TargetAddr::parse("[::1]:8443").unwrap(),
            TargetAddr::Ip("[::1]:8443".parse().unwrap())
        );
        assert_eq!(
            TargetAddr::parse("example.com:53").unwrap(),
            TargetAddr::Domain("example.com".to_string(), 53)
        );
        assert!(TargetAddr::parse("example.com").is_err());
        assert!(TargetAddr::parse(":443").is_err());
        let overlong = format!("{}:80", "a".repeat(256));
        assert!(TargetAddr::parse(&overlong).is_err());
    }
}
