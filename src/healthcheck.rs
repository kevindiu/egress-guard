use std::env;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

pub fn run_healthcheck() -> i32 {
    let port: u16 = env::var("ADMIN_PORT")
        .ok()
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(8087);

    let timeout_secs: u64 = env::var("HEALTHCHECK_TIMEOUT_SECS")
        .ok()
        .and_then(|v| v.trim().parse().ok())
        .filter(|&n| n >= 1)
        .unwrap_or(3);
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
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

    let request = "GET /api/health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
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
