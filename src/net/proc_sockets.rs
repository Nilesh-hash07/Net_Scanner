use crate::net::geo_asn;
use crate::state::{AppState, SocketEntry};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

#[derive(Clone)]
struct ProcInfo {
    pid: u32,
    comm: String,
    exe_path: Option<String>,
}

/// Lightweight 2-second TTL cache mapping socket inode -> (PID, comm, exe_path).
pub struct InodeProcCache {
    map: HashMap<u64, ProcInfo>,
    last_refresh: Option<Instant>,
    ttl: Duration,
}

impl InodeProcCache {
    pub fn new() -> Self {
        Self {
            map: HashMap::new(),
            last_refresh: None,
            ttl: Duration::from_secs(2),
        }
    }

    pub fn refresh_if_stale(&mut self) {
        let stale = self
            .last_refresh
            .map(|t| t.elapsed() >= self.ttl)
            .unwrap_or(true);
        if !stale {
            return;
        }
        self.map.clear();
        if let Ok(entries) = std::fs::read_dir("/proc") {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let Some(name_str) = name.to_str() else {
                    continue;
                };
                let Ok(pid) = name_str.parse::<u32>() else {
                    continue;
                };
                let fd_dir = entry.path().join("fd");
                let Ok(fds) = std::fs::read_dir(&fd_dir) else {
                    continue;
                };
                let mut info_cache: Option<ProcInfo> = None;
                for fd in fds.flatten() {
                    let Ok(target) = std::fs::read_link(fd.path()) else {
                        continue;
                    };
                    let Some(tstr) = target.to_str() else {
                        continue;
                    };
                    if let Some(rest) = tstr.strip_prefix("socket:[") {
                        if let Some(inode_str) = rest.strip_suffix(']') {
                            if let Ok(inode) = inode_str.parse::<u64>() {
                                let info = info_cache.get_or_insert_with(|| {
                                    let comm = std::fs::read_to_string(entry.path().join("comm"))
                                        .map(|s| s.trim().to_string())
                                        .unwrap_or_else(|_| "unknown".to_string());
                                    let exe_path = std::fs::read_link(entry.path().join("exe"))
                                        .ok()
                                        .map(|p| p.to_string_lossy().to_string());
                                    ProcInfo {
                                        pid,
                                        comm,
                                        exe_path,
                                    }
                                });
                                self.map.insert(inode, info.clone());
                            }
                        }
                    }
                }
            }
        }
        self.last_refresh = Some(Instant::now());
    }

    fn lookup(&self, inode: u64) -> Option<&ProcInfo> {
        self.map.get(&inode)
    }
}

struct RawProcSocket {
    proto: &'static str,
    local_ip: IpAddr,
    local_port: u16,
    remote_ip: IpAddr,
    remote_port: u16,
    state: &'static str,
    inode: u64,
    queue_bytes: u64,
}

/// Collects active sockets across IPv4/IPv6 TCP & UDP, attributes each to its owning PID/comm/exe,
/// and enriches with passive TLS SNI / DNS domains, latency waterfalls, and offline ASN/GeoIP.
pub fn collect_attributed_sockets(
    cache: &mut InodeProcCache,
    state: &AppState,
) -> Vec<SocketEntry> {
    cache.refresh_if_stale();

    let mut raw = Vec::new();
    parse_proc_file("/proc/net/tcp", "TCP", false, &mut raw);
    parse_proc_file("/proc/net/tcp6", "TCP6", true, &mut raw);
    parse_proc_file("/proc/net/udp", "UDP", false, &mut raw);
    parse_proc_file("/proc/net/udp6", "UDP6", true, &mut raw);

    let mut out = Vec::with_capacity(raw.len());
    for s in raw {
        let (pid, process_name, process_path) = match cache.lookup(s.inode) {
            Some(p) => (Some(p.pid), p.comm.clone(), p.exe_path.clone()),
            None => (None, "-".to_string(), None),
        };

        let sni_or_domain = if !s.remote_ip.is_unspecified() && !s.remote_ip.is_loopback() {
            state.lookup_dns_or_sni(s.remote_ip, s.remote_port)
        } else {
            None
        };

        let key = (s.local_port, s.remote_ip, s.remote_port);
        let (bytes, packets) = state
            .flow_counters
            .get(&key)
            .map(|c| (c.bytes.max(s.queue_bytes), c.packets))
            .unwrap_or((s.queue_bytes, 0));

        let waterfall = state
            .flow_waterfalls
            .get(&key)
            .map(|(wf, _)| wf.clone());

        let l7_protocol = waterfall
            .as_ref()
            .filter(|w| !w.protocol.is_empty())
            .map(|w| w.protocol.clone())
            .unwrap_or_else(|| infer_l7_protocol(s.proto, s.local_port, s.remote_port));

        let geo = geo_asn::lookup_ip(s.remote_ip);

        out.push(SocketEntry {
            proto: s.proto.to_string(),
            l7_protocol,
            pid,
            process_name,
            process_path,
            local_ip: s.local_ip.to_string(),
            local_port: s.local_port,
            remote_ip: s.remote_ip.to_string(),
            remote_port: s.remote_port,
            sni_or_domain,
            state: s.state.to_string(),
            bytes,
            packets,
            inode: s.inode,
            waterfall,
            geo,
        });
    }

    out.sort_by(|a, b| {
        let rank = |st: &str| match st {
            "ESTABLISHED" => 0,
            "SYN_SENT" => 1,
            "SYN_RECV" => 2,
            "LISTEN" => 3,
            "TIME_WAIT" => 4,
            _ => 5,
        };
        rank(&a.state)
            .cmp(&rank(&b.state))
            .then_with(|| b.bytes.cmp(&a.bytes))
            .then_with(|| a.process_name.cmp(&b.process_name))
    });
    out.truncate(200);
    out
}

fn infer_l7_protocol(proto: &str, local_port: u16, remote_port: u16) -> String {
    let is_udp = proto.starts_with("UDP");
    if is_udp {
        if remote_port == 443 || local_port == 443 {
            return "QUIC".to_string();
        }
        if remote_port == 53 || local_port == 53 {
            return "DNS".to_string();
        }
        if remote_port == 5353 || local_port == 5353 {
            return "mDNS".to_string();
        }
        return "UDP".to_string();
    }
    match (remote_port, local_port) {
        (443, _) | (_, 443) | (8443, _) | (_, 8443) => "TLS".to_string(),
        (22, _) | (_, 22) => "SSH".to_string(),
        (53, _) | (_, 53) => "DNS".to_string(),
        (80, _) | (_, 80) | (8080, _) | (_, 8080) => "HTTP".to_string(),
        _ => "TCP".to_string(),
    }
}

fn parse_proc_file(path: &str, proto: &'static str, is_v6: bool, out: &mut Vec<RawProcSocket>) {
    let Ok(content) = std::fs::read_to_string(path) else {
        return;
    };
    let is_udp = proto.starts_with("UDP");
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        let Some((local_ip, local_port)) = parse_hex_addr(cols[1], is_v6) else {
            continue;
        };
        let Some((remote_ip, remote_port)) = parse_hex_addr(cols[2], is_v6) else {
            continue;
        };
        let state = decode_state(cols[3], is_udp);
        if state == "CLOSE" {
            continue;
        }
        let queue_bytes = parse_queue_bytes(cols[4]);
        let inode = cols[9].parse::<u64>().unwrap_or(0);

        out.push(RawProcSocket {
            proto,
            local_ip,
            local_port,
            remote_ip,
            remote_port,
            state,
            inode,
            queue_bytes,
        });
    }
}

fn parse_queue_bytes(col: &str) -> u64 {
    let Some((tx_hex, rx_hex)) = col.split_once(':') else {
        return 0;
    };
    let tx = u64::from_str_radix(tx_hex, 16).unwrap_or(0);
    let rx = u64::from_str_radix(rx_hex, 16).unwrap_or(0);
    tx.saturating_add(rx)
}

fn parse_hex_addr(s: &str, is_v6: bool) -> Option<(IpAddr, u16)> {
    let (ip_hex, port_hex) = s.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    if !is_v6 {
        let raw = u32::from_str_radix(ip_hex, 16).ok()?;
        let ip = Ipv4Addr::from(raw.to_ne_bytes());
        Some((IpAddr::V4(ip), port))
    } else {
        if ip_hex.len() != 32 {
            return None;
        }
        let mut bytes = [0u8; 16];
        for i in 0..4 {
            let word = u32::from_str_radix(&ip_hex[i * 8..(i + 1) * 8], 16).ok()?;
            let ne = word.to_ne_bytes();
            bytes[i * 4..i * 4 + 4].copy_from_slice(&ne);
        }
        let v6 = Ipv6Addr::from(bytes);
        if let Some(v4) = v6.to_ipv4_mapped() {
            Some((IpAddr::V4(v4), port))
        } else {
            Some((IpAddr::V6(v6), port))
        }
    }
}

fn decode_state(hex: &str, is_udp: bool) -> &'static str {
    if is_udp {
        return match hex {
            "01" => "ESTABLISHED",
            "07" => "LISTEN",
            _ => "OPEN",
        };
    }
    match hex {
        "01" => "ESTABLISHED",
        "02" => "SYN_SENT",
        "03" => "SYN_RECV",
        "04" => "FIN_WAIT1",
        "05" => "FIN_WAIT2",
        "06" => "TIME_WAIT",
        "07" => "CLOSE",
        "08" => "CLOSE_WAIT",
        "09" => "LAST_ACK",
        "0A" => "LISTEN",
        "0B" => "CLOSING",
        _ => "OTHER",
    }
}
