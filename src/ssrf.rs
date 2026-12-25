use std::fmt;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::time::Duration;
use tokio::net::TcpStream;

/// Unwraps IPv4-mapped IPv6 addresses (`::ffff:x.x.x.x`) to IPv4.
pub fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                IpAddr::V4(v4)
            } else {
                IpAddr::V6(v6)
            }
        }
        v4 => v4,
    }
}

/// Returns `true` if `ip` belongs to any private, loopback, link-local, CGNAT/Tailscale,
/// ULA, unspecified, multicast, reserved, or embedded non-public address range.
///
/// IPv4-mapped IPv6 addresses (`::ffff:x.x.x.x`) are unwrapped first.
pub fn is_blocked_ip(ip: IpAddr) -> bool {
    match normalize_ip(ip) {
        IpAddr::V4(v4) => is_blocked_ipv4(v4),
        IpAddr::V6(v6) => is_blocked_ipv6(v6),
    }
}

fn is_blocked_ipv4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    // 0.0.0.0/8 (unspecified / current network)
    if o[0] == 0 {
        return true;
    }
    // 10.0.0.0/8 (RFC1918)
    if o[0] == 10 {
        return true;
    }
    // 100.64.0.0/10 (CGNAT / Tailscale)
    if o[0] == 100 && (o[1] & 0b1100_0000) == 64 {
        return true;
    }
    // 127.0.0.0/8 (loopback)
    if o[0] == 127 {
        return true;
    }
    // 169.254.0.0/16 (link-local / cloud metadata)
    if o[0] == 169 && o[1] == 254 {
        return true;
    }
    // 172.16.0.0/12 (RFC1918)
    if o[0] == 172 && (16..=31).contains(&o[1]) {
        return true;
    }
    // 192.168.0.0/16 (RFC1918)
    if o[0] == 192 && o[1] == 168 {
        return true;
    }
    // 224.0.0.0/4 (multicast) and 240.0.0.0/4 (reserved & broadcast)
    if o[0] >= 224 {
        return true;
    }
    false
}

fn is_blocked_ipv6(v6: Ipv6Addr) -> bool {
    // Unspecified (::) and loopback (::1)
    if v6.is_unspecified() || v6.is_loopback() {
        return true;
    }
    // Multicast (ff00::/8)
    if v6.is_multicast() {
        return true;
    }

    let seg = v6.segments();

    // Link-local (fe80::/10)
    if (seg[0] & 0xffc0) == 0xfe80 {
        return true;
    }
    // Tailscale ULA (fd7a:115c:a1e0::/48)
    if seg[0] == 0xfd7a && seg[1] == 0x115c && seg[2] == 0xa1e0 {
        return true;
    }
    // Unique local address (fc00::/7)
    if (seg[0] & 0xfe00) == 0xfc00 {
        return true;
    }
    // Deprecated IPv4-compatible IPv6 (::x.x.x.x)
    if seg[0] == 0 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0 && seg[4] == 0 && seg[5] == 0 {
        return true;
    }
    // NAT64 well-known prefix (64:ff9b::/96): inspect embedded IPv4
    if seg[0] == 0x0064
        && seg[1] == 0xff9b
        && seg[2] == 0
        && seg[3] == 0
        && seg[4] == 0
        && seg[5] == 0
    {
        let embedded = Ipv4Addr::from([
            (seg[6] >> 8) as u8,
            (seg[6] & 0xff) as u8,
            (seg[7] >> 8) as u8,
            (seg[7] & 0xff) as u8,
        ]);
        return is_blocked_ipv4(embedded);
    }

    false
}

/// Enforcement policy for the forward proxy.
/// Production always uses `ProxyPolicy::strict`.
#[derive(Debug, Clone)]
pub struct ProxyPolicy {
    pub http_ports: Vec<u16>,
    pub connect_ports: Vec<u16>,
    pub block_private_ips: bool,
    pub connect_timeout: Duration,
}

impl ProxyPolicy {
    pub fn strict(connect_timeout: Duration) -> Self {
        Self::with_ports(vec![80, 443], vec![443], connect_timeout)
    }

    /// Creates a policy with custom allowed ports while always keeping SSRF blocking enabled.
    pub fn with_ports(
        http_ports: Vec<u16>,
        connect_ports: Vec<u16>,
        connect_timeout: Duration,
    ) -> Self {
        Self {
            http_ports,
            connect_ports,
            block_private_ips: true,
            connect_timeout,
        }
    }

    /// Rust-only helper for integration tests. Never exposed via environment variables.
    pub fn for_testing(
        http_ports: Vec<u16>,
        connect_ports: Vec<u16>,
        block_private_ips: bool,
    ) -> Self {
        Self {
            http_ports,
            connect_ports,
            block_private_ips,
            connect_timeout: Duration::from_secs(5),
        }
    }

    pub fn is_http_port_allowed(&self, port: u16) -> bool {
        self.http_ports.contains(&port)
    }

    pub fn is_connect_port_allowed(&self, port: u16) -> bool {
        self.connect_ports.contains(&port)
    }
}

pub type ResolveFuture<'a> = Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send + 'a>>;

/// Abstraction over hostname resolution to enable deterministic DNS-rebinding tests.
pub trait DnsResolver: Send + Sync {
    fn resolve<'a>(&'a self, host: &'a str, port: u16) -> ResolveFuture<'a>;
}

/// Production DNS resolver backed by `tokio::net::lookup_host`.
#[derive(Debug, Default)]
pub struct SystemDnsResolver;

impl DnsResolver for SystemDnsResolver {
    fn resolve<'a>(&'a self, host: &'a str, port: u16) -> ResolveFuture<'a> {
        Box::pin(async move {
            let addrs = tokio::net::lookup_host((host, port)).await?;
            Ok(addrs.collect())
        })
    }
}

#[derive(Debug)]
pub enum DialError {
    PrivateIpBlocked(IpAddr),
    DnsFailed(String),
    ConnectFailed(String),
}

impl fmt::Display for DialError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DialError::PrivateIpBlocked(ip) => write!(f, "blocked non-public ip: {ip}"),
            DialError::DnsFailed(msg) => write!(f, "dns resolution failed: {msg}"),
            DialError::ConnectFailed(msg) => write!(f, "upstream connect failed: {msg}"),
        }
    }
}

impl std::error::Error for DialError {}

/// Resolves `host:port`, validates EVERY returned IP address against `is_blocked_ip`,
/// and dials a verified `SocketAddr` directly (never re-resolving on connect).
pub async fn resolve_and_dial(
    host: &str,
    port: u16,
    policy: &ProxyPolicy,
    resolver: &dyn DnsResolver,
) -> Result<(TcpStream, SocketAddr), DialError> {
    let clean_host = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.');

    if clean_host.is_empty() {
        return Err(DialError::DnsFailed("empty hostname".to_string()));
    }

    let addrs = if let Ok(ip) = clean_host.parse::<IpAddr>() {
        vec![SocketAddr::new(ip, port)]
    } else {
        let resolved =
            tokio::time::timeout(policy.connect_timeout, resolver.resolve(clean_host, port))
                .await
                .map_err(|_| DialError::DnsFailed("timeout".to_string()))?
                .map_err(|e| DialError::DnsFailed(e.to_string()))?;

        if resolved.is_empty() {
            return Err(DialError::DnsFailed("no addresses returned".to_string()));
        }
        resolved
    };

    // Validate EVERY resolved IP address before opening any socket.
    if policy.block_private_ips {
        for addr in &addrs {
            if is_blocked_ip(addr.ip()) {
                return Err(DialError::PrivateIpBlocked(normalize_ip(addr.ip())));
            }
        }
    }

    let mut last_err = String::from("no addresses attempted");
    for addr in addrs {
        // Connect strictly to the pre-validated SocketAddr (never by hostname).
        match tokio::time::timeout(policy.connect_timeout, TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => {
                let _ = stream.set_nodelay(true);
                return Ok((stream, addr));
            }
            Ok(Err(e)) => {
                last_err = e.to_string();
            }
            Err(_) => {
                last_err = format!("timeout connecting to {addr}");
            }
        }
    }

    Err(DialError::ConnectFailed(last_err))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    struct StaticResolver {
        addrs: Vec<SocketAddr>,
    }

    impl DnsResolver for StaticResolver {
        fn resolve<'a>(&'a self, _host: &'a str, _port: u16) -> ResolveFuture<'a> {
            let addrs = self.addrs.clone();
            Box::pin(async move { Ok(addrs) })
        }
    }

    #[test]
    fn blocks_all_required_private_and_special_ranges() {
        let blocked = [
            // Unspecified & current network
            "0.0.0.0",
            "0.1.2.3",
            // Loopback
            "127.0.0.1",
            "127.255.255.254",
            "::1",
            "::",
            // RFC1918
            "10.0.0.1",
            "10.255.255.255",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.0.1",
            "192.168.255.254",
            // Link-local & cloud metadata
            "169.254.0.1",
            "169.254.169.254",
            "fe80::1",
            "febf::1",
            // CGNAT / Tailscale
            "100.64.0.1",
            "100.100.100.100",
            "100.127.255.254",
            "fd7a:115c:a1e0::1",
            // ULA
            "fc00::1",
            "fd12:3456:789a::1",
            // Multicast & reserved
            "224.0.0.1",
            "239.255.255.255",
            "240.0.0.1",
            "255.255.255.255",
            "ff02::1",
            // IPv4-mapped IPv6 wrapping blocked IPv4
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:172.20.0.5",
            "::ffff:192.168.1.1",
            "::ffff:169.254.169.254",
            "::ffff:100.64.0.1",
            "::ffff:0.0.0.0",
            "::ffff:224.0.0.1",
            // NAT64 wrapping blocked IPv4
            "64:ff9b::127.0.0.1",
            "64:ff9b::10.0.0.1",
            // Deprecated IPv4-compatible IPv6
            "::127.0.0.1",
        ];

        for raw in blocked {
            let ip = IpAddr::from_str(raw).unwrap();
            assert!(is_blocked_ip(ip), "expected {raw} to be blocked");
        }
    }

    #[test]
    fn allows_public_ipv4_ipv6_and_public_mapped_ipv6() {
        let allowed = [
            "1.1.1.1",
            "8.8.8.8",
            "93.184.216.34",
            "100.63.255.255",
            "100.128.0.0",
            "172.15.255.255",
            "172.32.0.0",
            "2606:4700:4700::1111",
            "::ffff:8.8.8.8",
            "::ffff:1.1.1.1",
            "64:ff9b::8.8.8.8",
        ];

        for raw in allowed {
            let ip = IpAddr::from_str(raw).unwrap();
            assert!(!is_blocked_ip(ip), "expected {raw} to be allowed");
        }
    }

    #[tokio::test]
    async fn rejects_mixed_dns_answer_containing_any_private_ip() {
        let resolver = StaticResolver {
            addrs: vec![
                "93.184.216.34:443".parse().unwrap(),
                "127.0.0.1:443".parse().unwrap(),
            ],
        };
        let policy = ProxyPolicy::strict(Duration::from_secs(2));
        let err = resolve_and_dial("evil.example.com", 443, &policy, &resolver)
            .await
            .expect_err("mixed public+private DNS response must be blocked");
        assert!(
            matches!(err, DialError::PrivateIpBlocked(ip) if ip == IpAddr::from([127, 0, 0, 1]))
        );
    }

    #[tokio::test]
    async fn rejects_literal_tailscale_and_mapped_ipv6() {
        let resolver = StaticResolver { addrs: vec![] };
        let policy = ProxyPolicy::strict(Duration::from_secs(2));

        let err1 = resolve_and_dial("[fd7a:115c:a1e0::1]", 443, &policy, &resolver)
            .await
            .expect_err("Tailscale IPv6 must be blocked");
        assert!(matches!(err1, DialError::PrivateIpBlocked(_)));

        let err2 = resolve_and_dial("[::ffff:100.64.0.42]", 443, &policy, &resolver)
            .await
            .expect_err("IPv4-mapped Tailscale IPv6 must be blocked");
        assert!(matches!(err2, DialError::PrivateIpBlocked(_)));
    }
}
