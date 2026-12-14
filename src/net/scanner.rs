use crate::state::{AppState, PortInfo};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{RwLock, Semaphore};
use tokio::time::timeout;

pub const COMMON_PORTS: &[(u16, &str)] = &[
    (21, "ftp"),
    (22, "ssh"),
    (23, "telnet"),
    (25, "smtp"),
    (53, "dns"),
    (80, "http"),
    (110, "pop3"),
    (135, "msrpc"),
    (139, "netbios"),
    (143, "imap"),
    (443, "https"),
    (445, "smb"),
    (554, "rtsp"),
    (1883, "mqtt"),
    (3000, "http-alt"),
    (3306, "mysql"),
    (3389, "rdp"),
    (5000, "upnp/http"),
    (5432, "postgres"),
    (5900, "vnc"),
    (6379, "redis"),
    (8000, "http-alt"),
    (8080, "http-proxy"),
    (8443, "https-alt"),
    (9100, "jetdirect"),
];

const CONNECT_TIMEOUT: Duration = Duration::from_millis(400);
const BANNER_TIMEOUT: Duration = Duration::from_millis(350);

pub async fn scan_host_ports(ip: Ipv4Addr, sem: Arc<Semaphore>) -> Vec<PortInfo> {
    let mut handles = Vec::with_capacity(COMMON_PORTS.len());

    for &(port, service) in COMMON_PORTS {
        let permit_sem = sem.clone();
        handles.push(tokio::spawn(async move {
            let _permit = match permit_sem.acquire_owned().await {
                Ok(p) => p,
                Err(_) => return None,
            };
            probe_port(ip, port, service).await
        }));
    }

    let mut open_ports = Vec::new();
    for handle in handles {
        if let Ok(Some(info)) = handle.await {
            open_ports.push(info);
        }
    }
    open_ports.sort_by_key(|p| p.port);
    open_ports
}

pub async fn scan_hosts_batch(state: Arc<RwLock<AppState>>, targets: Vec<Ipv4Addr>) {
    let sem = Arc::new(Semaphore::new(64));
    let mut host_tasks = Vec::with_capacity(targets.len());

    for ip in targets {
        let sem_clone = sem.clone();
        let state_clone = state.clone();
        host_tasks.push(tokio::spawn(async move {
            let ports = scan_host_ports(ip, sem_clone).await;
            if !ports.is_empty() {
                let mut guard = state_clone.write().await;
                guard.update_host_ports(ip, ports);
            }
        }));
    }

    for t in host_tasks {
        let _ = t.await;
    }
}

async fn probe_port(ip: Ipv4Addr, port: u16, service: &'static str) -> Option<PortInfo> {
    let addr = SocketAddr::new(IpAddr::V4(ip), port);
    let mut stream = match timeout(CONNECT_TIMEOUT, TcpStream::connect(addr)).await {
        Ok(Ok(s)) => s,
        _ => return None,
    };

    let banner = grab_banner(&mut stream, ip, port).await;
    Some(PortInfo {
        port,
        service: service.to_string(),
        banner,
    })
}

async fn grab_banner(stream: &mut TcpStream, ip: Ipv4Addr, port: u16) -> Option<String> {
    match port {
        80 | 3000 | 5000 | 8000 | 8080 => {
            let req = format!(
                "HEAD / HTTP/1.0\r\nHost: {}\r\nUser-Agent: netscan-hud/0.1\r\n\r\n",
                ip
            );
            let _ = timeout(BANNER_TIMEOUT, stream.write_all(req.as_bytes())).await;
            let raw = read_banner_bytes(stream).await?;
            extract_http_banner(&raw)
        }
        6379 => {
            let _ = timeout(BANNER_TIMEOUT, stream.write_all(b"PING\r\n")).await;
            read_banner_bytes(stream).await.map(|s| clean_line(&s))
        }
        21 | 22 | 23 | 25 | 110 | 143 | 554 | 3306 | 5900 => {
            read_banner_bytes(stream).await.map(|s| clean_line(&s))
        }
        _ => None,
    }
}

async fn read_banner_bytes(stream: &mut TcpStream) -> Option<String> {
    let mut buf = [0u8; 512];
    match timeout(BANNER_TIMEOUT, stream.read(&mut buf)).await {
        Ok(Ok(n)) if n > 0 => {
            let text = String::from_utf8_lossy(&buf[..n]).to_string();
            let trimmed = text.trim().to_string();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed)
            }
        }
        _ => None,
    }
}

fn extract_http_banner(raw: &str) -> Option<String> {
    let mut status_line: Option<String> = None;
    let mut server_hdr: Option<String> = None;

    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if idx == 0 && trimmed.starts_with("HTTP/") {
            status_line = Some(trimmed.to_string());
        } else if trimmed.len() > 7 && trimmed[..7].eq_ignore_ascii_case("server:") {
            server_hdr = Some(trimmed[7..].trim().to_string());
            break;
        }
    }

    match (server_hdr, status_line) {
        (Some(srv), Some(st)) => Some(format!("{} ({})", srv, st)),
        (Some(srv), None) => Some(srv),
        (None, Some(st)) => Some(st),
        (None, None) => None,
    }
}

fn clean_line(raw: &str) -> String {
    let first = raw.lines().next().unwrap_or(raw);
    let cleaned: String = first
        .chars()
        .filter(|c| !c.is_control() || *c == ' ')
        .take(96)
        .collect();
    cleaned.trim().to_string()
}
