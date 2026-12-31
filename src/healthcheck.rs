use std::env;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::time::Duration;

pub fn resolve_healthcheck_addr(bind_addr: Option<&str>, port: u16) -> Result<SocketAddr, String> {
    let Some(raw) = bind_addr.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port));
    };

    let clean = raw.trim_start_matches('[').trim_end_matches(']').trim();
    let ip: IpAddr = clean
        .parse()
        .map_err(|e| format!("invalid admin bind address ({raw:?}): {e}"))?;

    if ip.is_unspecified() {
        Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port))
    } else {
        Ok(SocketAddr::new(ip, port))
    }
}

pub fn run_healthcheck() -> i32 {
    let port: u16 = env::var("ADMIN_PORT")
        .ok()
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(8087);

    let bind_env = env::var("ADMIN_BIND_ADDR")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .or_else(|| env::var("ADMIN_BIND").ok().filter(|v| !v.trim().is_empty()));

    let addr = match resolve_healthcheck_addr(bind_env.as_deref(), port) {
        Ok(addr) => addr,
        Err(e) => {
            eprintln!("healthcheck config error: {e}");
            return 1;
        }
    };

    let timeout_secs: u64 = env::var("HEALTHCHECK_TIMEOUT_SECS")
        .ok()
        .and_then(|v| v.trim().parse().ok())
        .filter(|&n| n >= 1)
        .unwrap_or(3);
    let timeout = Duration::from_secs(timeout_secs);

    let mut stream = match TcpStream::connect_timeout(&addr, timeout) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("healthcheck connect failed ({addr}): {e}");
            return 1;
        }
    };

    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let host_header = match addr.ip() {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => format!("[{v6}]"),
    };
    let request =
        format!("GET /api/health HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\n\r\n");
    if let Err(e) = stream.write_all(request.as_bytes()) {
        eprintln!("healthcheck write failed: {e}");
        return 1;
    }

    let mut buf = [0u8; 256];
    let n = match stream.read(&mut buf) {
        Ok(n) => n,
        Err(e) => {
            eprintln!("healthcheck read failed: {e}");
            return 1;
        }
    };

    let status_line = String::from_utf8_lossy(&buf[..n]);
    let first_line = status_line.lines().next().unwrap_or("");
    if first_line.starts_with("HTTP/1.1 200") || first_line.starts_with("HTTP/1.0 200") {
        0
    } else {
        eprintln!("healthcheck unhealthy status: {first_line:?}");
        1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_healthcheck_probe_addr() {
        assert_eq!(
            resolve_healthcheck_addr(None, 8087).unwrap(),
            "127.0.0.1:8087".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(
            resolve_healthcheck_addr(Some("0.0.0.0"), 8087).unwrap(),
            "127.0.0.1:8087".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(
            resolve_healthcheck_addr(Some("::"), 8087).unwrap(),
            "127.0.0.1:8087".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(
            resolve_healthcheck_addr(Some("127.0.0.1"), 9000).unwrap(),
            "127.0.0.1:9000".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(
            resolve_healthcheck_addr(Some("172.30.0.2"), 8087).unwrap(),
            "172.30.0.2:8087".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(
            resolve_healthcheck_addr(Some("::1"), 8087).unwrap(),
            "[::1]:8087".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(
            resolve_healthcheck_addr(Some("[fd00::2]"), 8087).unwrap(),
            "[fd00::2]:8087".parse::<SocketAddr>().unwrap()
        );
        assert!(resolve_healthcheck_addr(Some("not-an-ip"), 8087).is_err());
    }
}
