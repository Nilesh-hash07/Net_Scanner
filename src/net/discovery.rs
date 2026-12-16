use crate::net::scanner;
use crate::net::sniffer;
use crate::state::{AppState, EventSeverity, NetworkInfo};
use pnet::datalink::{self, Channel, Config, NetworkInterface};
use pnet::packet::arp::{ArpHardwareTypes, ArpOperations, ArpPacket, MutableArpPacket};
use pnet::packet::ethernet::{EtherTypes, EthernetPacket, MutableEthernetPacket};
use pnet::packet::Packet;
use pnet::util::MacAddr;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::{Notify, RwLock};
use tokio::time::sleep;

const OUI_DATA: &str = include_str!("../../assets/oui.tsv");
static OUI_MAP: OnceLock<HashMap<String, String>> = OnceLock::new();

pub fn has_cap_net_raw() -> bool {
    let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
        return false;
    };
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("CapEff:") {
            if let Ok(caps) = u64::from_str_radix(rest.trim(), 16) {
                return (caps & (1u64 << 13)) != 0;
            }
        }
    }
    false
}

pub fn lookup_vendor(mac: &str) -> Option<String> {
    let map = OUI_MAP.get_or_init(|| {
        let mut m = HashMap::new();
        for line in OUI_DATA.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if let Some((prefix, vendor)) = trimmed.split_once('\t') {
                m.insert(prefix.trim().to_ascii_uppercase(), vendor.trim().to_string());
            }
        }
        m
    });

    let upper = mac.trim().to_ascii_uppercase();
    if upper.len() < 8 {
        return None;
    }
    let prefix = &upper[..8];
    if let Some(vendor) = map.get(prefix) {
        return Some(vendor.clone());
    }
    if let Ok(first_byte) = u8::from_str_radix(&upper[..2], 16) {
        if (first_byte & 0x02) != 0 {
            return Some("Private / Randomized MAC".to_string());
        }
    }
    None
}

pub fn detect_default_route() -> Option<(String, Ipv4Addr)> {
    let content = std::fs::read_to_string("/proc/net/route").ok()?;
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let iface = cols[0];
        let dest = u32::from_str_radix(cols[1], 16).ok()?;
        let gw_raw = u32::from_str_radix(cols[2], 16).ok()?;
        let flags = u32::from_str_radix(cols[3], 16).ok()?;
        // Destination 0.0.0.0 with RTF_UP (0x1) and RTF_GATEWAY (0x2)
        if dest == 0 && (flags & 0x3) == 0x3 {
            let gw = Ipv4Addr::from(gw_raw.to_ne_bytes());
            return Some((iface.to_string(), gw));
        }
    }
    None
}

pub fn detect_network(override_iface: Option<&str>) -> Option<NetworkInfo> {
    let default_route = detect_default_route();
    let ifaces = datalink::interfaces();

    let selected: Option<NetworkInterface> = if let Some(name) = override_iface {
        ifaces.into_iter().find(|i| i.name == name)
    } else if let Some((ref def_name, _)) = default_route {
        ifaces
            .iter()
            .find(|i| i.name == *def_name)
            .cloned()
            .or_else(|| pick_fallback_interface(&ifaces))
    } else {
        pick_fallback_interface(&ifaces)
    };

    let iface = selected?;
    let mut local_ip: Option<Ipv4Addr> = None;
    let mut prefix_len: u8 = 24;
    let mut local_ipv6: Option<String> = None;

    for ip_net in &iface.ips {
        match ip_net.ip() {
            IpAddr::V4(v4) if !v4.is_loopback() && local_ip.is_none() => {
                local_ip = Some(v4);
                prefix_len = ip_net.prefix();
            }
            IpAddr::V6(v6) if !v6.is_loopback() && local_ipv6.is_none() => {
                local_ipv6 = Some(v6.to_string());
            }
            _ => {}
        }
    }

    let cidr = if let Some(ip) = local_ip {
        let mask = if prefix_len == 0 {
            0
        } else {
            u32::MAX << (32u32.saturating_sub(prefix_len as u32))
        };
        let net = Ipv4Addr::from(u32::from(ip) & mask);
        format!("{}/{}", net, prefix_len)
    } else {
        "N/A".to_string()
    };

    let gateway_ip = default_route.map(|(_, gw)| gw);

    Some(NetworkInfo {
        interface: iface.name,
        local_ip,
        local_ipv6,
        local_mac: iface.mac.map(|m| m.to_string().to_ascii_uppercase()),
        cidr,
        prefix_len,
        gateway_ip,
    })
}

fn pick_fallback_interface(ifaces: &[NetworkInterface]) -> Option<NetworkInterface> {
    ifaces
        .iter()
        .find(|i| {
            i.is_up()
                && !i.is_loopback()
                && i.ips
                    .iter()
                    .any(|ip| matches!(ip.ip(), IpAddr::V4(v4) if !v4.is_loopback()))
        })
        .cloned()
        .or_else(|| ifaces.iter().find(|i| !i.is_loopback()).cloned())
}

pub fn enumerate_target_ips(local_ip: Ipv4Addr, prefix_len: u8) -> Vec<Ipv4Addr> {
    // Cap active sweep to at most /22 (1022 hosts); for wider subnets, sweep the local /24.
    let eff_prefix = if prefix_len < 22 { 24 } else { prefix_len.min(30) };
    let mask = u32::MAX << (32 - eff_prefix);
    let ip_u32 = u32::from(local_ip);
    let net = ip_u32 & mask;
    let broadcast = net | !mask;
    let mut ips = Vec::new();
    for addr in (net.saturating_add(1))..broadcast {
        if addr != ip_u32 {
            ips.push(Ipv4Addr::from(addr));
        }
    }
    ips
}

pub async fn run_discovery_loop(
    state: Arc<RwLock<AppState>>,
    override_iface: Option<String>,
    rescan_notify: Arc<Notify>,
) {
    let mut last_cidr = String::new();

    loop {
        // Re-check active interface / subnet each cycle to handle disconnects & subnet changes.
        if let Some(net) = detect_network(override_iface.as_deref()) {
            let mut guard = state.write().await;
            let cidr_changed = !last_cidr.is_empty() && last_cidr != net.cidr;
            last_cidr = net.cidr.clone();
            guard.network = net.clone();

            if let Some(lip) = net.local_ip {
                let mac = net.local_mac.clone();
                let vendor = mac.as_deref().and_then(lookup_vendor);
                guard.upsert_host(
                    lip,
                    mac,
                    vendor,
                    Some("localhost".to_string()),
                    Some("Local Sensor".to_string()),
                    Some(0.0),
                    None,
                );
            }
            if cidr_changed {
                guard.push_event(
                    EventSeverity::Warn,
                    "NET_CHANGE",
                    format!("Subnet changed to {} on {}", net.cidr, net.interface),
                );
            }
        }

        // Always ingest kernel ARP table (/proc/net/arp)
        ingest_proc_arp(&state).await;

        let (passive_only, has_raw, net_info) = {
            let guard = state.read().await;
            (guard.passive_only, guard.has_raw_cap, guard.network.clone())
        };

        if !passive_only {
            {
                let mut guard = state.write().await;
                guard.scan_in_progress = true;
            }

            if let Some(local_ip) = net_info.local_ip {
                let targets = enumerate_target_ips(local_ip, net_info.prefix_len);
                if has_raw {
                    let iface_name = net_info.interface.clone();
                    let state_arp = state.clone();
                    let targets_arp = targets.clone();
                    let _ = tokio::task::spawn_blocking(move || {
                        active_arp_sweep_blocking(&iface_name, local_ip, &targets_arp, state_arp);
                    })
                    .await;
                } else {
                    unprivileged_nudge_sweep(&targets).await;
                    ingest_proc_arp(&state).await;
                }

                // Send lightweight multicast discovery probes
                send_multicast_probes().await;

                // Collect active hosts for async port & banner probing
                let active_ips: Vec<Ipv4Addr> = {
                    let guard = state.read().await;
                    guard.active_ipv4_hosts()
                };
                scanner::scan_hosts_batch(state.clone(), active_ips).await;
            }

            {
                let mut guard = state.write().await;
                guard.mark_stale_hosts(180);
                guard.scan_in_progress = false;
            }
        } else {
            let mut guard = state.write().await;
            guard.mark_stale_hosts(180);
        }

        // Between full 30s sweeps, periodically re-read /proc/net/arp every 5s so
        // new LAN IPs seen in Sophos IPFIX flows map deterministically to MACs.
        let mut triggered = false;
        for _ in 0..6 {
            tokio::select! {
                _ = sleep(Duration::from_secs(5)) => {
                    ingest_proc_arp(&state).await;
                }
                _ = rescan_notify.notified() => {
                    let mut guard = state.write().await;
                    guard.push_event(EventSeverity::Info, "SCAN", "Manual subnet sweep triggered");
                    triggered = true;
                    break;
                }
            }
        }
        if triggered {
            continue;
        }
    }
}

async fn ingest_proc_arp(state: &Arc<RwLock<AppState>>) {
    let Ok(content) = tokio::fs::read_to_string("/proc/net/arp").await else {
        return;
    };
    let mut parsed = Vec::new();
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let Ok(ip) = cols[0].parse::<Ipv4Addr>() else {
            continue;
        };
        let mac = cols[3].to_ascii_uppercase();
        if mac == "00:00:00:00:00:00" || mac.len() != 17 {
            continue;
        }
        let vendor = lookup_vendor(&mac);
        parsed.push((ip, mac, vendor));
    }

    if parsed.is_empty() {
        return;
    }
    let mut guard = state.write().await;
    for (ip, mac, vendor) in parsed {
        guard.upsert_host(ip, Some(mac), vendor, None, None, None, None);
    }
}

async fn unprivileged_nudge_sweep(targets: &[Ipv4Addr]) {
    let sem = Arc::new(tokio::sync::Semaphore::new(64));
    let mut tasks = Vec::with_capacity(targets.len());
    for &ip in targets {
        let sem_c = sem.clone();
        tasks.push(tokio::spawn(async move {
            let Ok(_permit) = sem_c.acquire_owned().await else {
                return;
            };
            // Sending a tiny UDP datagram to port 9 (discard) nudges the OS kernel to send an ARP Who-Has
            if let Ok(sock) = UdpSocket::bind("0.0.0.0:0").await {
                let _ = sock.send_to(&[0u8; 1], SocketAddrV4::new(ip, 9)).await;
            }
        }));
    }
    for t in tasks {
        let _ = t.await;
    }
    sleep(Duration::from_millis(350)).await;
}

fn active_arp_sweep_blocking(
    iface_name: &str,
    local_ip: Ipv4Addr,
    targets: &[Ipv4Addr],
    state: Arc<RwLock<AppState>>,
) {
    let Some(iface) = datalink::interfaces()
        .into_iter()
        .find(|i| i.name == iface_name)
    else {
        return;
    };
    let Some(src_mac) = iface.mac else {
        return;
    };

    let cfg = Config {
        read_timeout: Some(Duration::from_millis(60)),
        ..Default::default()
    };
    let Ok(Channel::Ethernet(mut tx, mut rx)) = datalink::channel(&iface, cfg) else {
        return;
    };

    let mut sent_times: HashMap<Ipv4Addr, Instant> = HashMap::with_capacity(targets.len());
    let mut discovered: Vec<(Ipv4Addr, String, Option<f64>)> = Vec::new();
    let mut seen: HashSet<Ipv4Addr> = HashSet::new();

    for (idx, &target_ip) in targets.iter().enumerate() {
        let mut buf = [0u8; 42];
        if build_arp_request(&mut buf, src_mac, local_ip, target_ip) {
            let _ = tx.send_to(&buf, None);
            sent_times.insert(target_ip, Instant::now());
        }
        if idx % 32 == 31 {
            std::thread::sleep(Duration::from_millis(8));
            drain_arp_replies(&mut rx, &sent_times, &mut seen, &mut discovered);
        }
    }

    let deadline = Instant::now() + Duration::from_millis(900);
    while Instant::now() < deadline {
        drain_arp_replies(&mut rx, &sent_times, &mut seen, &mut discovered);
    }

    if !discovered.is_empty() {
        let rt_handle = tokio::runtime::Handle::try_current();
        if let Ok(handle) = rt_handle {
            handle.block_on(async {
                let mut guard = state.write().await;
                for (ip, mac, rtt) in discovered {
                    let vendor = lookup_vendor(&mac);
                    guard.upsert_host(ip, Some(mac), vendor, None, None, rtt, None);
                }
            });
        }
    }
}

fn build_arp_request(
    buf: &mut [u8; 42],
    src_mac: MacAddr,
    src_ip: Ipv4Addr,
    target_ip: Ipv4Addr,
) -> bool {
    let Some(mut eth) = MutableEthernetPacket::new(&mut buf[..14]) else {
        return false;
    };
    eth.set_destination(MacAddr::broadcast());
    eth.set_source(src_mac);
    eth.set_ethertype(EtherTypes::Arp);

    let Some(mut arp) = MutableArpPacket::new(&mut buf[14..42]) else {
        return false;
    };
    arp.set_hardware_type(ArpHardwareTypes::Ethernet);
    arp.set_protocol_type(EtherTypes::Ipv4);
    arp.set_hw_addr_len(6);
    arp.set_proto_addr_len(4);
    arp.set_operation(ArpOperations::Request);
    arp.set_sender_hw_addr(src_mac);
    arp.set_sender_proto_addr(src_ip);
    arp.set_target_hw_addr(MacAddr::zero());
    arp.set_target_proto_addr(target_ip);
    true
}

fn drain_arp_replies(
    rx: &mut Box<dyn datalink::DataLinkReceiver>,
    sent_times: &HashMap<Ipv4Addr, Instant>,
    seen: &mut HashSet<Ipv4Addr>,
    discovered: &mut Vec<(Ipv4Addr, String, Option<f64>)>,
) {
    while let Ok(frame) = rx.next() {
        let Some(eth) = EthernetPacket::new(frame) else {
            continue;
        };
        if eth.get_ethertype() != EtherTypes::Arp {
            continue;
        }
        let Some(arp) = ArpPacket::new(eth.payload()) else {
            continue;
        };
        if arp.get_operation() == ArpOperations::Reply {
            let ip = arp.get_sender_proto_addr();
            if seen.insert(ip) {
                let mac = arp.get_sender_hw_addr().to_string().to_ascii_uppercase();
                let rtt = sent_times
                    .get(&ip)
                    .map(|t| t.elapsed().as_secs_f64() * 1000.0);
                discovered.push((ip, mac, rtt));
            }
        }
    }
}

pub fn spawn_multicast_listeners(state: Arc<RwLock<AppState>>) {
    // mDNS listener (224.0.0.251:5353)
    let state_mdns = state.clone();
    tokio::spawn(async move {
        let Ok(sock) = UdpSocket::bind("0.0.0.0:5353").await else {
            return;
        };
        let _ = sock.join_multicast_v4(Ipv4Addr::new(224, 0, 0, 251), Ipv4Addr::UNSPECIFIED);
        let mut buf = [0u8; 2048];
        loop {
            match sock.recv_from(&mut buf).await {
                Ok((n, SocketAddr::V4(src))) => {
                    let ip = *src.ip();
                    if let Some((hostname, dev_type, meta)) = sniffer::parse_mdns_profile(&buf[..n])
                    {
                        let mut guard = state_mdns.write().await;
                        guard.upsert_host(ip, None, None, hostname, dev_type, None, meta);
                    }
                }
                Ok(_) => {}
                Err(_) => sleep(Duration::from_secs(2)).await,
            }
        }
    });

    // SSDP listener (239.255.255.250:1900)
    let state_ssdp = state;
    tokio::spawn(async move {
        let Ok(sock) = UdpSocket::bind("0.0.0.0:1900").await else {
            return;
        };
        let _ = sock.join_multicast_v4(Ipv4Addr::new(239, 255, 255, 250), Ipv4Addr::UNSPECIFIED);
        let mut buf = [0u8; 2048];
        loop {
            match sock.recv_from(&mut buf).await {
                Ok((n, SocketAddr::V4(src))) => {
                    let ip = *src.ip();
                    let text = String::from_utf8_lossy(&buf[..n]);
                    if let Some((dev_type, meta)) = parse_ssdp_packet(&text) {
                        let mut guard = state_ssdp.write().await;
                        guard.upsert_host(ip, None, None, None, dev_type, None, Some(meta));
                    }
                }
                Ok(_) => {}
                Err(_) => sleep(Duration::from_secs(2)).await,
            }
        }
    });
}

async fn send_multicast_probes() {
    // SSDP M-SEARCH
    if let Ok(sock) = UdpSocket::bind("0.0.0.0:0").await {
        let msearch = concat!(
            "M-SEARCH * HTTP/1.1\r\n",
            "HOST: 239.255.255.250:1900\r\n",
            "MAN: \"ssdp:discover\"\r\n",
            "MX: 2\r\n",
            "ST: ssdp:all\r\n\r\n"
        );
        let _ = sock
            .send_to(
                msearch.as_bytes(),
                SocketAddrV4::new(Ipv4Addr::new(239, 255, 255, 250), 1900),
            )
            .await;

        // Minimal mDNS query for _services._dns-sd._udp.local PTR
        let mdns_query: &[u8] = &[
            0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x09, b'_',
            b's', b'e', b'r', b'v', b'i', b'c', b'e', b's', 0x07, b'_', b'd', b'n', b's', b'-',
            b's', b'd', 0x04, b'_', b'u', b'd', b'p', 0x05, b'l', b'o', b'c', b'a', b'l', 0x00,
            0x00, 0x0c, 0x00, 0x01,
        ];
        let _ = sock
            .send_to(
                mdns_query,
                SocketAddrV4::new(Ipv4Addr::new(224, 0, 0, 251), 5353),
            )
            .await;
    }
}

fn parse_ssdp_packet(text: &str) -> Option<(Option<String>, String)> {
    let mut server = None;
    let mut st = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.len() > 7 && trimmed[..7].eq_ignore_ascii_case("server:") {
            server = Some(trimmed[7..].trim().to_string());
        } else if trimmed.len() > 3 && trimmed[..3].eq_ignore_ascii_case("st:") {
            st = Some(trimmed[3..].trim().to_string());
        }
    }
    let srv = server.or(st)?;
    let lower = srv.to_ascii_lowercase();
    let dev_type = if lower.contains("windows") {
        Some("Windows".to_string())
    } else if lower.contains("sonos") {
        Some("Sonos Speaker".to_string())
    } else if lower.contains("roku") {
        Some("Roku Media".to_string())
    } else if lower.contains("linux") {
        Some("Linux / UPnP".to_string())
    } else if lower.contains("darwin") || lower.contains("mac") {
        Some("Apple / Darwin".to_string())
    } else {
        Some("UPnP Device".to_string())
    };
    Some((dev_type, format!("SSDP: {}", srv)))
}
