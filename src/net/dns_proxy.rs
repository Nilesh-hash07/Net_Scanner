use crate::state::{AppState, EventSeverity};
use hickory_proto::op::{Message, MessageType, ResponseCode};
use hickory_proto::rr::RData;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{watch, RwLock};
use tokio::time::timeout;

const DOH_CANARY_DOMAINS: &[&str] = &[
    "use-application-dns.net",
    "mask.icloud.com",
    "mask-h2.icloud.com",
];

/// Runs an optional UDP + TCP DNS forwarder on `bind_addr` forwarding to `upstream`.
/// Returns NXDOMAIN for DoH canary domains and records `(client_ip, domain, resolved_ips)` in `AppState`.
pub async fn run_dns_proxy(
    state: Arc<RwLock<AppState>>,
    bind_addr: SocketAddr,
    upstream: SocketAddr,
    shutdown_rx: watch::Receiver<bool>,
) {
    let udp_state = state.clone();
    let udp_shutdown = shutdown_rx.clone();
    tokio::spawn(async move {
        run_udp_dns_proxy(udp_state, bind_addr, upstream, udp_shutdown).await;
    });

    run_tcp_dns_proxy(state, bind_addr, upstream, shutdown_rx).await;
}

async fn run_udp_dns_proxy(
    state: Arc<RwLock<AppState>>,
    bind_addr: SocketAddr,
    upstream: SocketAddr,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let socket = match UdpSocket::bind(bind_addr).await {
        Ok(s) => {
            let mut guard = state.write().await;
            guard.push_event(
                EventSeverity::Good,
                "DNS",
                format!(
                    "DNS forwarder listening on UDP {} -> {} (DoH canary block enabled)",
                    bind_addr, upstream
                ),
            );
            Arc::new(s)
        }
        Err(err) => {
            let mut guard = state.write().await;
            guard.push_event(
                EventSeverity::Warn,
                "DNS",
                format!("Failed to bind UDP DNS forwarder {}: {}", bind_addr, err),
            );
            return;
        }
    };

    let mut buf = vec![0u8; 4096];
    loop {
        let recv = tokio::select! {
            r = socket.recv_from(&mut buf) => r,
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
        };

        let Ok((len, peer)) = recv else {
            continue;
        };
        if len < 12 {
            continue;
        }

        let req_bytes = buf[..len].to_vec();
        let sock_clone = socket.clone();
        let state_clone = state.clone();
        tokio::spawn(async move {
            if let Some(resp) =
                handle_dns_query(&req_bytes, peer.ip(), upstream, &state_clone).await
            {
                let _ = sock_clone.send_to(&resp, peer).await;
            }
        });
    }
}

async fn run_tcp_dns_proxy(
    state: Arc<RwLock<AppState>>,
    bind_addr: SocketAddr,
    upstream: SocketAddr,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let listener = match TcpListener::bind(bind_addr).await {
        Ok(l) => {
            let mut guard = state.write().await;
            guard.push_event(
                EventSeverity::Info,
                "DNS",
                format!("DNS forwarder listening on TCP {} -> {}", bind_addr, upstream),
            );
            l
        }
        Err(err) => {
            let mut guard = state.write().await;
            guard.push_event(
                EventSeverity::Warn,
                "DNS",
                format!("Failed to bind TCP DNS forwarder {}: {}", bind_addr, err),
            );
            return;
        }
    };

    loop {
        let accepted = tokio::select! {
            r = listener.accept() => r,
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
        };

        let Ok((mut stream, peer)) = accepted else {
            continue;
        };
        let state_clone = state.clone();
        tokio::spawn(async move {
            let mut len_buf = [0u8; 2];
            if timeout(Duration::from_secs(3), stream.read_exact(&mut len_buf))
                .await
                .is_err()
            {
                return;
            }
            let msg_len = u16::from_be_bytes(len_buf) as usize;
            if !(12..=16384).contains(&msg_len) {
                return;
            }
            let mut req = vec![0u8; msg_len];
            if timeout(Duration::from_secs(3), stream.read_exact(&mut req))
                .await
                .is_err()
            {
                return;
            }

            if let Some(resp) = handle_dns_query_tcp(&req, peer.ip(), upstream, &state_clone).await
            {
                if resp.len() <= u16::MAX as usize {
                    let out_len = (resp.len() as u16).to_be_bytes();
                    let _ = stream.write_all(&out_len).await;
                    let _ = stream.write_all(&resp).await;
                }
            }
        });
    }
}

pub fn is_doh_canary_domain(domain: &str) -> bool {
    let norm = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    DOH_CANARY_DOMAINS.iter().any(|&canary| {
        norm == canary || norm.ends_with(&format!(".{}", canary))
    })
}

fn build_nxdomain_response(req: &Message) -> Option<Vec<u8>> {
    let mut resp = Message::new();
    resp.set_id(req.id());
    resp.set_message_type(MessageType::Response);
    resp.set_op_code(req.op_code());
    resp.set_recursion_desired(req.recursion_desired());
    resp.set_recursion_available(true);
    resp.set_response_code(ResponseCode::NXDomain);
    for q in req.queries() {
        resp.add_query(q.clone());
    }
    resp.to_vec().ok()
}

async fn handle_dns_query(
    req_bytes: &[u8],
    client_ip: IpAddr,
    upstream: SocketAddr,
    state: &Arc<RwLock<AppState>>,
) -> Option<Vec<u8>> {
    let parsed_req = Message::from_vec(req_bytes).ok()?;
    let queried_domain = parsed_req
        .queries()
        .first()
        .map(|q| q.name().to_utf8().trim_end_matches('.').to_ascii_lowercase());

    if let Some(ref dom) = queried_domain {
        if is_doh_canary_domain(dom) {
            return build_nxdomain_response(&parsed_req);
        }
    }

    // Forward over UDP to upstream resolver
    let bind_local = if upstream.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let up_sock = UdpSocket::bind(bind_local).await.ok()?;
    up_sock.send_to(req_bytes, upstream).await.ok()?;

    let mut resp_buf = vec![0u8; 4096];
    let (n, _) = timeout(Duration::from_secs(3), up_sock.recv_from(&mut resp_buf))
        .await
        .ok()?
        .ok()?;
    resp_buf.truncate(n);

    cache_dns_answers(&resp_buf, client_ip, queried_domain, state).await;
    Some(resp_buf)
}

async fn handle_dns_query_tcp(
    req_bytes: &[u8],
    client_ip: IpAddr,
    upstream: SocketAddr,
    state: &Arc<RwLock<AppState>>,
) -> Option<Vec<u8>> {
    let parsed_req = Message::from_vec(req_bytes).ok()?;
    let queried_domain = parsed_req
        .queries()
        .first()
        .map(|q| q.name().to_utf8().trim_end_matches('.').to_ascii_lowercase());

    if let Some(ref dom) = queried_domain {
        if is_doh_canary_domain(dom) {
            return build_nxdomain_response(&parsed_req);
        }
    }

    let mut up_stream = timeout(Duration::from_secs(3), TcpStream::connect(upstream))
        .await
        .ok()?
        .ok()?;
    if req_bytes.len() > u16::MAX as usize {
        return None;
    }
    let len_hdr = (req_bytes.len() as u16).to_be_bytes();
    up_stream.write_all(&len_hdr).await.ok()?;
    up_stream.write_all(req_bytes).await.ok()?;

    let mut resp_len_hdr = [0u8; 2];
    timeout(Duration::from_secs(3), up_stream.read_exact(&mut resp_len_hdr))
        .await
        .ok()?
        .ok()?;
    let resp_len = u16::from_be_bytes(resp_len_hdr) as usize;
    if !(12..=32768).contains(&resp_len) {
        return None;
    }
    let mut resp_buf = vec![0u8; resp_len];
    timeout(Duration::from_secs(3), up_stream.read_exact(&mut resp_buf))
        .await
        .ok()?
        .ok()?;

    cache_dns_answers(&resp_buf, client_ip, queried_domain, state).await;
    Some(resp_buf)
}

async fn cache_dns_answers(
    resp_bytes: &[u8],
    client_ip: IpAddr,
    fallback_domain: Option<String>,
    state: &Arc<RwLock<AppState>>,
) {
    let Ok(resp) = Message::from_vec(resp_bytes) else {
        return;
    };

    let mut records = Vec::new();
    for ans in resp.answers() {
        let ttl = ans.ttl();
        let dom = fallback_domain.clone().unwrap_or_else(|| {
            ans.name()
                .to_utf8()
                .trim_end_matches('.')
                .to_ascii_lowercase()
        });
        if dom.is_empty() {
            continue;
        }
        if let Some(rdata) = ans.data() {
            match rdata {
                RData::A(a) => records.push((IpAddr::V4(a.0), dom, ttl)),
                RData::AAAA(aaaa) => records.push((IpAddr::V6(aaaa.0), dom, ttl)),
                _ => {}
            }
        }
    }

    if !records.is_empty() {
        let mut guard = state.write().await;
        for (resolved_ip, domain, ttl) in records {
            guard.insert_client_dns(client_ip, resolved_ip, domain, ttl);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_doh_canary_domains() {
        assert!(is_doh_canary_domain("use-application-dns.net."));
        assert!(is_doh_canary_domain("USE-APPLICATION-DNS.NET"));
        assert!(is_doh_canary_domain("mask.icloud.com"));
        assert!(is_doh_canary_domain("sub.mask.icloud.com."));
        assert!(!is_doh_canary_domain("github.com"));
    }
}
