use crate::net::proc_sockets::{collect_attributed_sockets, InodeProcCache};
use crate::net::wifi;
use crate::state::{
    AppState, DnsProbeResult, EventSeverity, HopInfo, InterfaceSummary, ReplayFlowSummary,
    TelemetryPoint, WanStatus,
};
use chrono::Utc;
use pnet::packet::icmp::echo_request::MutableEchoRequestPacket;
use pnet::packet::icmp::{checksum, IcmpPacket, IcmpTypes};
use pnet::packet::ip::IpNextHeaderProtocols;
use pnet::packet::Packet;
use pnet::transport::{self, icmp_packet_iter, TransportChannelType, TransportProtocol};
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::sync::RwLock;
use tokio::time::{sleep, timeout};

const DNS_TARGETS: &[(&str, Ipv4Addr, u16)] = &[
    ("1.1.1.1:53", Ipv4Addr::new(1, 1, 1, 1), 53),
    ("8.8.8.8:53", Ipv4Addr::new(8, 8, 8, 8), 53),
    ("9.9.9.9:53", Ipv4Addr::new(9, 9, 9, 9), 53),
];

#[derive(Debug, Clone, Copy)]
struct RawIfCounters {
    rx_bytes: u64,
    rx_packets: u64,
    rx_errors: u64,
    rx_drops: u64,
    tx_bytes: u64,
    tx_packets: u64,
    tx_errors: u64,
    tx_drops: u64,
}

pub async fn run_interface_and_socket_loop(state: Arc<RwLock<AppState>>) {
    let mut prev: HashMap<String, RawIfCounters> = HashMap::new();
    let mut prev_retrans: Option<u64> = None;
    let mut prev_time = Instant::now();
    let mut proc_cache = InodeProcCache::new();

    loop {
        let now = Instant::now();
        let dt = now.duration_since(prev_time).as_secs_f64().max(0.1);
        prev_time = now;

        let current_counters = read_proc_net_dev().await;
        let cur_retrans_total = read_tcp_retrans_segs().await.unwrap_or(0);
        let retrans_delta = match prev_retrans {
            Some(old) => cur_retrans_total.saturating_sub(old),
            None => 0,
        };
        prev_retrans = Some(cur_retrans_total);

        let (primary_iface, gw_rtt, gw_jitter, dns_rtt) = {
            let guard = state.read().await;
            let avg_dns = {
                let vals: Vec<f64> = guard
                    .wan
                    .dns_probes
                    .iter()
                    .filter_map(|d| d.rtt_ms)
                    .collect();
                if vals.is_empty() {
                    None
                } else {
                    Some(vals.iter().sum::<f64>() / vals.len() as f64)
                }
            };
            (
                guard.network.interface.clone(),
                guard.wan.gateway_rtt_ms,
                guard.wan.gateway_jitter_ms,
                avg_dns,
            )
        };

        let mut summaries = Vec::new();
        let mut primary_delta_bytes: u64 = 0;
        let mut primary_delta_pkts: u64 = 0;
        let mut point = TelemetryPoint {
            timestamp: Utc::now(),
            gateway_rtt_ms: gw_rtt,
            gateway_jitter_ms: gw_jitter,
            dns_rtt_ms: dns_rtt,
            tcp_retrans: retrans_delta,
            ..Default::default()
        };

        for (name, cur) in &current_counters {
            if name == "lo" {
                continue;
            }
            if let Some(old) = prev.get(name) {
                let d_rx_b = cur.rx_bytes.saturating_sub(old.rx_bytes);
                let d_tx_b = cur.tx_bytes.saturating_sub(old.tx_bytes);
                let d_rx_p = cur.rx_packets.saturating_sub(old.rx_packets);
                let d_tx_p = cur.tx_packets.saturating_sub(old.tx_packets);

                let rx_mbps = (d_rx_b as f64 * 8.0) / (dt * 1_000_000.0);
                let tx_mbps = (d_tx_b as f64 * 8.0) / (dt * 1_000_000.0);
                let rx_pps = d_rx_p as f64 / dt;
                let tx_pps = d_tx_p as f64 / dt;

                summaries.push(InterfaceSummary {
                    name: name.clone(),
                    rx_mbps,
                    tx_mbps,
                    rx_pps,
                    tx_pps,
                    drops: cur.rx_drops + cur.tx_drops,
                    errors: cur.rx_errors + cur.tx_errors,
                });

                if *name == primary_iface || (primary_iface.is_empty() && summaries.len() == 1) {
                    point.rx_mbps = rx_mbps;
                    point.tx_mbps = tx_mbps;
                    point.rx_pps = rx_pps;
                    point.tx_pps = tx_pps;
                    point.rx_drops = cur.rx_drops;
                    point.tx_drops = cur.tx_drops;
                    point.rx_errors = cur.rx_errors;
                    point.tx_errors = cur.tx_errors;
                    primary_delta_bytes = d_rx_b.saturating_add(d_tx_b);
                    primary_delta_pkts = d_rx_p.saturating_add(d_tx_p);
                }
            }
        }
        prev = current_counters;
        summaries.sort_by(|a, b| a.name.cmp(&b.name));

        // Poll Linux wireless RF telemetry (returns None on wired Ethernet)
        let wifi_info = wifi::poll_wifi_telemetry(&primary_iface).await;
        if let Some(ref w) = wifi_info {
            point.wifi_signal_dbm = w.signal_dbm;
            point.wifi_snr_db = w.snr_db;
        }

        // Collect process-attributed sockets & enrich with passive SNI/DNS + flow counters + Geo/ASN
        let sockets = {
            let guard = state.read().await;
            collect_attributed_sockets(&mut proc_cache, &guard)
        };

        point.active_flows = sockets.len();
        point.top_flows = sockets
            .iter()
            .filter(|s| s.state == "ESTABLISHED")
            .take(6)
            .map(|s| ReplayFlowSummary {
                process: s.process_name.clone(),
                remote: format!("{}:{}", s.remote_ip, s.remote_port),
                domain: s.sni_or_domain.clone(),
                protocol: s.l7_protocol.clone(),
                bytes: s.bytes,
            })
            .collect();

        {
            let mut guard = state.write().await;
            // Fallback L7 protocol mixture in unprivileged mode when neither raw capture nor IPFIX is active
            if !guard.has_raw_cap && guard.ipfix_stats.flows_decoded == 0 {
                let active: Vec<&crate::state::SocketEntry> = sockets
                    .iter()
                    .filter(|s| {
                        (s.state == "ESTABLISHED" || s.state == "OPEN" || s.state == "SYN_SENT")
                            && s.remote_ip != "0.0.0.0"
                            && s.remote_ip != "::"
                            && s.remote_ip != "127.0.0.1"
                            && s.remote_ip != "::1"
                    })
                    .collect();
                let pool: Vec<&crate::state::SocketEntry> = if active.is_empty() {
                    sockets.iter().collect()
                } else {
                    active
                };
                if !pool.is_empty() {
                    let count = pool.len() as u64;
                    let total_b = if primary_delta_bytes > 0 {
                        primary_delta_bytes
                    } else {
                        count.saturating_mul(64)
                    };
                    let per_sock_b = (total_b / count).max(1);
                    let per_sock_p = (primary_delta_pkts / count).max(1);
                    for s in pool {
                        guard
                            .protocols
                            .record_l7_label(&s.l7_protocol, per_sock_b, per_sock_p);
                    }
                } else if primary_delta_bytes > 0 {
                    guard.protocols.other_bytes =
                        guard.protocols.other_bytes.saturating_add(primary_delta_bytes);
                    guard.protocols.other_pkts =
                        guard.protocols.other_pkts.saturating_add(primary_delta_pkts.max(1));
                }
            }

            guard.wifi = wifi_info;
            guard.current_point = point.clone();
            guard.history.push_1s(point);
            guard.interfaces = summaries;
            guard.sockets = sockets;
            guard.tcp_retrans_total = cur_retrans_total;
            guard.tick_device_sparklines();
        }

        sleep(Duration::from_secs(1)).await;
    }
}

async fn read_proc_net_dev() -> HashMap<String, RawIfCounters> {
    let mut map = HashMap::new();
    let Ok(content) = tokio::fs::read_to_string("/proc/net/dev").await else {
        return map;
    };
    for line in content.lines().skip(2) {
        let Some((name_part, stats_part)) = line.split_once(':') else {
            continue;
        };
        let name = name_part.trim().to_string();
        let cols: Vec<u64> = stats_part
            .split_whitespace()
            .filter_map(|s| s.parse::<u64>().ok())
            .collect();
        if cols.len() >= 12 {
            map.insert(
                name,
                RawIfCounters {
                    rx_bytes: cols[0],
                    rx_packets: cols[1],
                    rx_errors: cols[2],
                    rx_drops: cols[3],
                    tx_bytes: cols[8],
                    tx_packets: cols[9],
                    tx_errors: cols[10],
                    tx_drops: cols[11],
                },
            );
        }
    }
    map
}

/// Reads `RetransSegs` from `/proc/net/snmp` `Tcp:` counters.
async fn read_tcp_retrans_segs() -> Option<u64> {
    let content = tokio::fs::read_to_string("/proc/net/snmp").await.ok()?;
    let mut lines = content.lines();
    while let Some(hdr) = lines.next() {
        if hdr.starts_with("Tcp:") {
            let vals = lines.next()?;
            if !vals.starts_with("Tcp:") {
                continue;
            }
            let h_cols: Vec<&str> = hdr.split_whitespace().collect();
            let v_cols: Vec<&str> = vals.split_whitespace().collect();
            for (i, &col) in h_cols.iter().enumerate() {
                if col == "RetransSegs" {
                    return v_cols.get(i).and_then(|v| v.parse::<u64>().ok());
                }
            }
        }
    }
    None
}

struct RollingWindow {
    samples: VecDeque<Option<f64>>,
    cap: usize,
}

impl RollingWindow {
    fn new(cap: usize) -> Self {
        Self {
            samples: VecDeque::with_capacity(cap),
            cap,
        }
    }
    fn push(&mut self, val: Option<f64>) {
        if self.samples.len() >= self.cap {
            self.samples.pop_front();
        }
        self.samples.push_back(val);
    }
    fn loss_pct(&self) -> f64 {
        if self.samples.is_empty() {
            return 0.0;
        }
        let lost = self.samples.iter().filter(|v| v.is_none()).count();
        (lost as f64 / self.samples.len() as f64) * 100.0
    }
    fn jitter_ms(&self) -> Option<f64> {
        let vals: Vec<f64> = self.samples.iter().filter_map(|v| *v).collect();
        if vals.len() < 2 {
            return Some(0.0);
        }
        let mut diff_sum = 0.0;
        for w in vals.windows(2) {
            diff_sum += (w[1] - w[0]).abs();
        }
        Some(diff_sum / (vals.len() - 1) as f64)
    }
}

pub async fn run_wan_health_loop(state: Arc<RwLock<AppState>>) {
    let mut gw_win = RollingWindow::new(20);
    let mut dns_wins: Vec<RollingWindow> =
        DNS_TARGETS.iter().map(|_| RollingWindow::new(20)).collect();
    let mut hop_wins: Vec<RollingWindow> = (0..5).map(|_| RollingWindow::new(10)).collect();
    let mut cycle: u64 = 0;

    loop {
        let (gw_ip, has_raw) = {
            let guard = state.read().await;
            (guard.network.gateway_ip, guard.has_raw_cap)
        };

        // 1. Probe Default Gateway
        let gw_rtt = if let Some(gw) = gw_ip {
            probe_gateway_rtt(gw, has_raw).await
        } else {
            None
        };
        gw_win.push(gw_rtt);
        let gw_jitter = gw_win.jitter_ms();
        let gw_loss = gw_win.loss_pct();

        // 2. Probe External Anycast Resolvers in parallel
        let mut dns_futs = Vec::with_capacity(DNS_TARGETS.len());
        for &(_, ip, port) in DNS_TARGETS {
            dns_futs.push(tcp_connect_rtt(ip, port, Duration::from_millis(1200)));
        }
        let dns_results = futures::future::join_all(dns_futs).await;

        let mut dns_probes = Vec::with_capacity(DNS_TARGETS.len());
        let mut ok_count = 0usize;
        let mut max_dns_rtt = 0.0f64;

        for (i, rtt) in dns_results.into_iter().enumerate() {
            dns_wins[i].push(rtt);
            if let Some(ms) = rtt {
                ok_count += 1;
                if ms > max_dns_rtt {
                    max_dns_rtt = ms;
                }
            }
            dns_probes.push(DnsProbeResult {
                target: DNS_TARGETS[i].0.to_string(),
                rtt_ms: rtt,
                loss_pct: dns_wins[i].loss_pct(),
                ok: rtt.is_some(),
            });
        }

        let wan_status = if ok_count == 0 {
            WanStatus::Offline
        } else if ok_count < DNS_TARGETS.len() || gw_loss > 15.0 || max_dns_rtt > 250.0 {
            WanStatus::Degraded
        } else {
            WanStatus::Online
        };

        // 3. Lightweight upstream hop-trace every 30s (every 6th 5s cycle)
        let new_hops = if cycle.is_multiple_of(6) {
            if has_raw {
                let raw_hops = tokio::task::spawn_blocking(move || {
                    trace_upstream_hops_icmp(Ipv4Addr::new(1, 1, 1, 1))
                })
                .await
                .unwrap_or_default();
                let mut enriched = Vec::with_capacity(raw_hops.len());
                for (idx, mut h) in raw_hops.into_iter().enumerate() {
                    if let Some(win) = hop_wins.get_mut(idx) {
                        win.push(h.rtt_ms);
                        h.loss_pct = win.loss_pct();
                    }
                    enriched.push(h);
                }
                Some(enriched)
            } else {
                Some(fallback_hops(
                    gw_ip,
                    gw_rtt,
                    gw_loss,
                    dns_probes.first().and_then(|d| d.rtt_ms),
                    dns_probes.first().map(|d| d.loss_pct).unwrap_or(0.0),
                ))
            }
        } else {
            None
        };

        {
            let mut guard = state.write().await;
            let prev_status = guard.wan.status;
            guard.wan.status = wan_status;
            guard.wan.gateway_rtt_ms = gw_rtt;
            guard.wan.gateway_jitter_ms = gw_jitter;
            guard.wan.gateway_loss_pct = gw_loss;
            guard.wan.dns_probes = dns_probes;
            if let Some(hops) = new_hops {
                guard.wan.hops = hops;
            }
            if cycle > 0 && prev_status != wan_status {
                let sev = match wan_status {
                    WanStatus::Online => EventSeverity::Good,
                    WanStatus::Degraded | WanStatus::Offline => EventSeverity::Warn,
                };
                guard.push_event(
                    sev,
                    "WAN",
                    format!(
                        "WAN link state: {} -> {}",
                        prev_status.as_str(),
                        wan_status.as_str()
                    ),
                );
            }
        }

        cycle = cycle.wrapping_add(1);
        sleep(Duration::from_secs(5)).await;
    }
}

async fn probe_gateway_rtt(gw: Ipv4Addr, has_raw: bool) -> Option<f64> {
    if has_raw {
        if let Ok(Some(rtt)) =
            tokio::task::spawn_blocking(move || icmp_echo_once(gw, 64, 1)).await
        {
            return Some(rtt);
        }
    }
    for port in [53u16, 80, 443] {
        if let Some(rtt) = tcp_connect_rtt(gw, port, Duration::from_millis(600)).await {
            return Some(rtt);
        }
    }
    None
}

async fn tcp_connect_rtt(ip: Ipv4Addr, port: u16, limit: Duration) -> Option<f64> {
    let addr = SocketAddr::new(IpAddr::V4(ip), port);
    let start = Instant::now();
    match timeout(limit, TcpStream::connect(addr)).await {
        Ok(Ok(_)) => Some(start.elapsed().as_secs_f64() * 1000.0),
        _ => None,
    }
}

fn icmp_echo_once(target: Ipv4Addr, ttl: u8, seq: u16) -> Option<f64> {
    let proto = TransportChannelType::Layer4(TransportProtocol::Ipv4(IpNextHeaderProtocols::Icmp));
    let (mut tx, mut rx) = transport::transport_channel(1024, proto).ok()?;
    let _ = tx.set_ttl(ttl);

    let mut buf = [0u8; 16];
    let mut pkt = MutableEchoRequestPacket::new(&mut buf)?;
    pkt.set_icmp_type(IcmpTypes::EchoRequest);
    pkt.set_identifier(0x4E53);
    pkt.set_sequence_number(seq);
    let csum = checksum(&IcmpPacket::new(pkt.packet())?);
    pkt.set_checksum(csum);

    let start = Instant::now();
    tx.send_to(pkt, IpAddr::V4(target)).ok()?;

    let mut iter = icmp_packet_iter(&mut rx);
    if let Ok(Some((_reply, _addr))) = iter.next_with_timeout(Duration::from_millis(800)) {
        return Some(start.elapsed().as_secs_f64() * 1000.0);
    }
    None
}

fn trace_upstream_hops_icmp(target: Ipv4Addr) -> Vec<HopInfo> {
    let mut hops = Vec::with_capacity(5);
    let proto = TransportChannelType::Layer4(TransportProtocol::Ipv4(IpNextHeaderProtocols::Icmp));
    let Ok((mut tx, mut rx)) = transport::transport_channel(2048, proto) else {
        return hops;
    };
    let mut iter = icmp_packet_iter(&mut rx);

    for ttl in 1..=5u8 {
        let _ = tx.set_ttl(ttl);
        let mut buf = [0u8; 16];
        let Some(mut pkt) = MutableEchoRequestPacket::new(&mut buf) else {
            continue;
        };
        pkt.set_icmp_type(IcmpTypes::EchoRequest);
        pkt.set_identifier(0x4E54);
        pkt.set_sequence_number(ttl as u16);
        if let Some(immut) = IcmpPacket::new(pkt.packet()) {
            let csum = checksum(&immut);
            pkt.set_checksum(csum);
        }

        let start = Instant::now();
        if tx.send_to(pkt, IpAddr::V4(target)).is_err() {
            hops.push(HopInfo {
                ttl,
                ip: None,
                rtt_ms: None,
                loss_pct: 100.0,
            });
            continue;
        }

        match iter.next_with_timeout(Duration::from_millis(600)) {
            Ok(Some((reply, addr))) => {
                let rtt = start.elapsed().as_secs_f64() * 1000.0;
                hops.push(HopInfo {
                    ttl,
                    ip: Some(addr.to_string()),
                    rtt_ms: Some(rtt),
                    loss_pct: 0.0,
                });
                if reply.get_icmp_type() == IcmpTypes::EchoReply && addr == IpAddr::V4(target) {
                    break;
                }
            }
            _ => {
                hops.push(HopInfo {
                    ttl,
                    ip: None,
                    rtt_ms: None,
                    loss_pct: 100.0,
                });
            }
        }
    }
    hops
}

fn fallback_hops(
    gw_ip: Option<Ipv4Addr>,
    gw_rtt: Option<f64>,
    gw_loss: f64,
    wan_rtt: Option<f64>,
    wan_loss: f64,
) -> Vec<HopInfo> {
    let mut hops = Vec::new();
    if let Some(gw) = gw_ip {
        hops.push(HopInfo {
            ttl: 1,
            ip: Some(format!("{} (Gateway)", gw)),
            rtt_ms: gw_rtt,
            loss_pct: gw_loss,
        });
    }
    hops.push(HopInfo {
        ttl: 2,
        ip: Some("1.1.1.1 (Anycast Edge)".to_string()),
        rtt_ms: wan_rtt,
        loss_pct: wan_loss,
    });
    hops
}
