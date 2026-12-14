use crate::net::discovery::lookup_vendor;
use crate::net::pcap_ring::PcapRing;
use crate::state::AppState;
use etherparse::{LinkSlice, NetSlice, SlicedPacket, TransportSlice};
use pnet::datalink::{self, Channel, Config};
use pnet::packet::arp::ArpPacket;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, RwLock as StdRwLock};
use std::time::{Duration, Instant};
use tokio::sync::RwLock;

struct HandshakeTrackers {
    dns_queries: HashMap<u16, Instant>,
    syn_times: HashMap<(u16, IpAddr, u16), Instant>,
    quic_init_times: HashMap<(u16, IpAddr, u16), Instant>,
    tls_ch_times: HashMap<(u16, IpAddr, u16), Instant>,
}

impl HandshakeTrackers {
    fn new() -> Self {
        Self {
            dns_queries: HashMap::new(),
            syn_times: HashMap::new(),
            quic_init_times: HashMap::new(),
            tls_ch_times: HashMap::new(),
        }
    }

    fn prune(&mut self) {
        let now = Instant::now();
        let cutoff = Duration::from_secs(15);
        self.dns_queries.retain(|_, t| now.duration_since(*t) < cutoff);
        self.syn_times.retain(|_, t| now.duration_since(*t) < cutoff);
        self.quic_init_times.retain(|_, t| now.duration_since(*t) < cutoff);
        self.tls_ch_times.retain(|_, t| now.duration_since(*t) < cutoff);
    }
}

/// Spawns the raw L2 capture & `etherparse` dissection engine when `CAP_NET_RAW` is available.
/// Populates the 16 MB PCAP ring buffer, L7 protocol counters, DNS->TCP/QUIC->TLS waterfalls,
/// TLS SNI/ALPN cache, passive DNS cache, DHCP/mDNS profiles, and per-flow byte/packet counters.
pub fn spawn_raw_sniffer(
    state: Arc<RwLock<AppState>>,
    pcap_ring: Arc<StdRwLock<PcapRing>>,
    iface_name: String,
) {
    let rt = tokio::runtime::Handle::current();

    std::thread::spawn(move || {
        let mut last_sync = Instant::now();
        let mut trackers = HandshakeTrackers::new();

        loop {
            let Some(iface) = datalink::interfaces()
                .into_iter()
                .find(|i| i.name == iface_name)
            else {
                std::thread::sleep(Duration::from_secs(3));
                continue;
            };

            let cfg = Config {
                read_timeout: Some(Duration::from_millis(250)),
                ..Default::default()
            };
            let Ok(Channel::Ethernet(_, mut rx)) = datalink::channel(&iface, cfg) else {
                std::thread::sleep(Duration::from_secs(3));
                continue;
            };

            let local_ip = iface.ips.iter().find_map(|ipn| match ipn.ip() {
                IpAddr::V4(v4) if !v4.is_loopback() => Some(IpAddr::V4(v4)),
                _ => None,
            });

            while let Ok(frame) = rx.next() {
                if let Ok(mut ring) = pcap_ring.write() {
                    ring.push(frame);
                }

                if last_sync.elapsed() >= Duration::from_secs(1) {
                    last_sync = Instant::now();
                    trackers.prune();
                    if let Ok(ring) = pcap_ring.read() {
                        let (pkts, bytes, cap) = ring.stats();
                        if let Ok(mut guard) = state.try_write() {
                            guard.pcap_stats.packets_buffered = pkts;
                            guard.pcap_stats.bytes_buffered = bytes;
                            guard.pcap_stats.capacity_bytes = cap;
                        }
                    }
                }

                dissect_frame(frame, local_ip, &mut trackers, &state, &rt);
            }
        }
    });
}

fn dissect_frame(
    frame: &[u8],
    local_ip: Option<IpAddr>,
    trackers: &mut HandshakeTrackers,
    state: &Arc<RwLock<AppState>>,
    rt: &tokio::runtime::Handle,
) {
    let Ok(parsed) = SlicedPacket::from_ethernet(frame) else {
        return;
    };

    let src_mac = match &parsed.link {
        Some(LinkSlice::Ethernet2(eth)) => {
            let b = eth.source();
            Some(format!(
                "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
                b[0], b[1], b[2], b[3], b[4], b[5]
            ))
        }
        _ => None,
    };

    if let Some(LinkSlice::Ethernet2(eth)) = &parsed.link {
        if eth.ether_type().0 == 0x0806 && frame.len() >= 42 {
            if let Some(arp) = ArpPacket::new(&frame[14..]) {
                let ip = arp.get_sender_proto_addr();
                if !ip.is_unspecified() {
                    let mac = arp.get_sender_hw_addr().to_string().to_ascii_uppercase();
                    let vendor = lookup_vendor(&mac);
                    rt.block_on(async {
                        let mut guard = state.write().await;
                        guard.upsert_host(ip, Some(mac), vendor, None, None, None, None);
                    });
                }
            }
            return;
        }
    }

    let (src_ip, dst_ip) = match &parsed.net {
        Some(NetSlice::Ipv4(v4)) => (
            IpAddr::V4(v4.header().source_addr()),
            IpAddr::V4(v4.header().destination_addr()),
        ),
        Some(NetSlice::Ipv6(v6)) => (
            IpAddr::V6(v6.header().source_addr()),
            IpAddr::V6(v6.header().destination_addr()),
        ),
        _ => return,
    };

    let frame_len = frame.len() as u64;
    let now = Instant::now();

    match &parsed.transport {
        Some(TransportSlice::Tcp(tcp)) => {
            let sp = tcp.source_port();
            let dp = tcp.destination_port();
            let payload = tcp.payload();
            let is_outbound = local_ip.map(|l| src_ip == l).unwrap_or(false);
            let is_inbound = local_ip.map(|l| dst_ip == l).unwrap_or(false);

            // Classify L7 protocol for stacked breakdown gauge
            let is_ssh = sp == 22 || dp == 22 || payload.starts_with(b"SSH-");
            let is_dns = sp == 53 || dp == 53;
            let is_tls = sp == 443
                || dp == 443
                || sp == 8443
                || dp == 8443
                || (payload.len() >= 5 && payload[0] == 0x16 && payload[1] == 0x03);

            if let Ok(mut guard) = state.try_write() {
                if is_ssh {
                    guard.protocols.ssh_bytes += frame_len;
                    guard.protocols.ssh_pkts += 1;
                } else if is_dns {
                    guard.protocols.dns_bytes += frame_len;
                    guard.protocols.dns_pkts += 1;
                } else if is_tls {
                    guard.protocols.tls_bytes += frame_len;
                    guard.protocols.tls_pkts += 1;
                } else {
                    guard.protocols.other_bytes += frame_len;
                    guard.protocols.other_pkts += 1;
                }

                if is_outbound {
                    guard.record_flow_packet(sp, dst_ip, dp, frame_len);
                } else if is_inbound {
                    guard.record_flow_packet(dp, src_ip, sp, frame_len);
                }
            }

            // TCP SYN -> SYN-ACK handshake RTT tracking
            if is_outbound && tcp.syn() && !tcp.ack() {
                trackers.syn_times.insert((sp, dst_ip, dp), now);
            } else if is_inbound && tcp.syn() && tcp.ack() {
                let key = (dp, src_ip, sp);
                if let Some(t0) = trackers.syn_times.remove(&key) {
                    let tcp_ms = now.duration_since(t0).as_secs_f64() * 1000.0;
                    if let Ok(mut guard) = state.try_write() {
                        guard.update_waterfall(key, Some(tcp_ms), None, None, None);
                    }
                }
            }

            // TLS ClientHello (SNI + ALPN + start timer) & ServerHello (end timer)
            if payload.len() >= 6 && payload[0] == 0x16 && payload[1] == 0x03 {
                let hs_type = payload[5];
                if hs_type == 0x01 && is_outbound {
                    let key = (sp, dst_ip, dp);
                    trackers.tls_ch_times.insert(key, now);
                    let (sni, alpn) = extract_tls_client_hello(payload);
                    let proto_lbl = match alpn.as_deref() {
                        Some(a) => format!("TLS/{}", a),
                        None => "TLS".to_string(),
                    };
                    rt.block_on(async {
                        let mut guard = state.write().await;
                        if let Some(host) = sni {
                            guard.insert_sni(dst_ip, dp, host);
                        }
                        guard.update_waterfall(key, None, None, alpn, Some(&proto_lbl));
                    });
                } else if hs_type == 0x02 && is_inbound {
                    let key = (dp, src_ip, sp);
                    if let Some(t0) = trackers.tls_ch_times.remove(&key) {
                        let tls_ms = now.duration_since(t0).as_secs_f64() * 1000.0;
                        if let Ok(mut guard) = state.try_write() {
                            guard.update_waterfall(key, None, Some(tls_ms), None, None);
                        }
                    }
                }
            } else if is_ssh && (is_outbound || is_inbound) {
                let key = if is_outbound {
                    (sp, dst_ip, dp)
                } else {
                    (dp, src_ip, sp)
                };
                if let Ok(mut guard) = state.try_write() {
                    guard.update_waterfall(key, None, None, None, Some("SSH"));
                }
            }
        }
        Some(TransportSlice::Udp(udp)) => {
            let sp = udp.source_port();
            let dp = udp.destination_port();
            let payload = udp.payload();
            let is_outbound = local_ip.map(|l| src_ip == l).unwrap_or(false);
            let is_inbound = local_ip.map(|l| dst_ip == l).unwrap_or(false);

            let is_quic = (sp == 443 || dp == 443) && !payload.is_empty();
            let is_dns = sp == 53 || dp == 53;
            let is_mdns = sp == 5353 || dp == 5353;

            if let Ok(mut guard) = state.try_write() {
                if is_quic {
                    guard.protocols.quic_bytes += frame_len;
                    guard.protocols.quic_pkts += 1;
                } else if is_dns {
                    guard.protocols.dns_bytes += frame_len;
                    guard.protocols.dns_pkts += 1;
                } else if is_mdns {
                    guard.protocols.mdns_bytes += frame_len;
                    guard.protocols.mdns_pkts += 1;
                } else {
                    guard.protocols.other_bytes += frame_len;
                    guard.protocols.other_pkts += 1;
                }

                if is_outbound {
                    guard.record_flow_packet(sp, dst_ip, dp, frame_len);
                } else if is_inbound {
                    guard.record_flow_packet(dp, src_ip, sp, frame_len);
                }
            }

            // QUIC Initial (Long Header 0xC0, Initial type 0x00) -> Server Handshake RTT
            if is_quic {
                if is_outbound && dp == 443 && (payload[0] & 0xF0) == 0xC0 {
                    let key = (sp, dst_ip, dp);
                    trackers.quic_init_times.insert(key, now);
                    if let Ok(mut guard) = state.try_write() {
                        guard.update_waterfall(
                            key,
                            None,
                            None,
                            Some("h3".to_string()),
                            Some("QUIC/h3"),
                        );
                    }
                } else if is_inbound && sp == 443 {
                    let key = (dp, src_ip, sp);
                    if let Some(t0) = trackers.quic_init_times.remove(&key) {
                        let quic_ms = now.duration_since(t0).as_secs_f64() * 1000.0;
                        if let Ok(mut guard) = state.try_write() {
                            guard.update_waterfall(
                                key,
                                Some(quic_ms),
                                None,
                                Some("h3".to_string()),
                                Some("QUIC/h3"),
                            );
                        }
                    }
                }
            }

            // DNS Query timestamp + Passive DNS A/AAAA response dissection (UDP 53)
            if is_dns && payload.len() >= 12 {
                let tx_id = u16::from_be_bytes([payload[0], payload[1]]);
                let is_response = (payload[2] & 0x80) != 0;
                if !is_response && dp == 53 {
                    trackers.dns_queries.insert(tx_id, now);
                } else if is_response && sp == 53 {
                    let dns_rtt_ms = trackers
                        .dns_queries
                        .remove(&tx_id)
                        .map(|t0| now.duration_since(t0).as_secs_f64() * 1000.0);
                    let records = parse_dns_response(payload);
                    if !records.is_empty() {
                        rt.block_on(async {
                            let mut guard = state.write().await;
                            for (ip, domain, ttl) in records {
                                guard.insert_dns_cache(ip, domain, ttl, dns_rtt_ms);
                            }
                        });
                    }
                }
            }

            // DHCP Discover/Request device profiling (UDP 67/68 Options 12, 55, 60)
            if sp == 68 || dp == 67 || sp == 67 || dp == 68 {
                if let Some(profile) = parse_dhcp_profile(payload) {
                    let ip_opt = profile.requested_ip.or(match src_ip {
                        IpAddr::V4(v4) if !v4.is_unspecified() => Some(v4),
                        _ => None,
                    });
                    if let Some(ip) = ip_opt {
                        let vendor = src_mac.as_deref().and_then(lookup_vendor);
                        rt.block_on(async {
                            let mut guard = state.write().await;
                            guard.upsert_host(
                                ip,
                                src_mac.clone(),
                                vendor,
                                profile.hostname,
                                profile.os_class,
                                None,
                                profile.meta,
                            );
                        });
                    }
                }
            }

            // mDNS device profiling (UDP 5353)
            if is_mdns && payload.len() >= 12 {
                if let IpAddr::V4(v4) = src_ip {
                    if let Some((hostname, os_class, meta)) = parse_mdns_profile(payload) {
                        let vendor = src_mac.as_deref().and_then(lookup_vendor);
                        rt.block_on(async {
                            let mut guard = state.write().await;
                            guard.upsert_host(
                                v4,
                                src_mac.clone(),
                                vendor,
                                hostname,
                                os_class,
                                None,
                                meta,
                            );
                        });
                    }
                }
            }
        }
        _ => {}
    }
}

/// Safely extracts both SNI (`0x0000`) and ALPN (`0x0010`) from an unencrypted TLS ClientHello.
pub fn extract_tls_client_hello(data: &[u8]) -> (Option<String>, Option<String>) {
    if data.len() < 43 || data[0] != 0x16 || data[1] != 0x03 {
        return (None, None);
    }
    let record_len = u16::from_be_bytes([data[3], data[4]]) as usize;
    let record_end = (5 + record_len).min(data.len());
    let hs = &data[5..record_end];

    if hs.len() < 38 || hs[0] != 0x01 {
        return (None, None);
    }
    let mut pos = 38;

    // Session ID
    if pos >= hs.len() {
        return (None, None);
    }
    let sid_len = hs[pos] as usize;
    let Some(next) = pos.checked_add(1).and_then(|v| v.checked_add(sid_len)) else {
        return (None, None);
    };
    pos = next;

    // Cipher Suites
    if pos + 2 > hs.len() {
        return (None, None);
    }
    let cs_len = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
    let Some(next) = pos.checked_add(2).and_then(|v| v.checked_add(cs_len)) else {
        return (None, None);
    };
    pos = next;

    // Compression Methods
    if pos >= hs.len() {
        return (None, None);
    }
    let cm_len = hs[pos] as usize;
    let Some(next) = pos.checked_add(1).and_then(|v| v.checked_add(cm_len)) else {
        return (None, None);
    };
    pos = next;

    // Extensions
    if pos + 2 > hs.len() {
        return (None, None);
    }
    let ext_total = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
    pos += 2;
    let ext_end = pos.saturating_add(ext_total).min(hs.len());

    let mut sni: Option<String> = None;
    let mut alpn: Option<String> = None;

    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([hs[pos], hs[pos + 1]]);
        let ext_len = u16::from_be_bytes([hs[pos + 2], hs[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > ext_end {
            break;
        }
        let ext_data = &hs[pos..pos + ext_len];

        if ext_type == 0x0000 && ext_data.len() >= 5 && sni.is_none() {
            let list_len = u16::from_be_bytes([ext_data[0], ext_data[1]]) as usize;
            let list_end = (2 + list_len).min(ext_data.len());
            let mut epos = 2;
            while epos + 3 <= list_end {
                let name_type = ext_data[epos];
                let name_len =
                    u16::from_be_bytes([ext_data[epos + 1], ext_data[epos + 2]]) as usize;
                epos += 3;
                if epos + name_len > list_end {
                    break;
                }
                if name_type == 0x00 {
                    if let Ok(s) = std::str::from_utf8(&ext_data[epos..epos + name_len]) {
                        if !s.is_empty() && s.len() <= 253 {
                            sni = Some(s.to_ascii_lowercase());
                            break;
                        }
                    }
                }
                epos += name_len;
            }
        } else if ext_type == 0x0010 && ext_data.len() >= 4 && alpn.is_none() {
            let list_len = u16::from_be_bytes([ext_data[0], ext_data[1]]) as usize;
            let list_end = (2 + list_len).min(ext_data.len());
            let mut epos = 2;
            if epos < list_end {
                let plen = ext_data[epos] as usize;
                epos += 1;
                if plen > 0 && epos + plen <= list_end {
                    if let Ok(p) = std::str::from_utf8(&ext_data[epos..epos + plen]) {
                        alpn = Some(p.to_string());
                    }
                }
            }
        }
        pos += ext_len;
    }

    (sni, alpn)
}

/// Safely dissects cleartext DNS A (type 1) and AAAA (type 28) response records.
pub fn parse_dns_response(pkt: &[u8]) -> Vec<(IpAddr, String, u32)> {
    let mut results = Vec::new();
    if pkt.len() < 12 {
        return results;
    }
    if (pkt[2] & 0x80) == 0 || (pkt[3] & 0x0F) != 0 {
        return results;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    if ancount == 0 || qdcount > 16 || ancount > 64 {
        return results;
    }

    let mut pos = 12;
    let mut primary_question: Option<String> = None;

    for i in 0..qdcount {
        let Some((name, next_pos)) = read_dns_name(pkt, pos) else {
            return results;
        };
        if i == 0 && !name.is_empty() {
            primary_question = Some(name);
        }
        pos = next_pos.saturating_add(4);
        if pos > pkt.len() {
            return results;
        }
    }

    for _ in 0..ancount {
        let Some((rr_name, next_pos)) = read_dns_name(pkt, pos) else {
            break;
        };
        pos = next_pos;
        if pos + 10 > pkt.len() {
            break;
        }
        let rtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let ttl = u32::from_be_bytes([pkt[pos + 4], pkt[pos + 5], pkt[pos + 6], pkt[pos + 7]]);
        let rdlen = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > pkt.len() {
            break;
        }
        let domain = primary_question.clone().unwrap_or(rr_name);
        if rtype == 1 && rdlen == 4 {
            let ip = IpAddr::V4(Ipv4Addr::new(
                pkt[pos],
                pkt[pos + 1],
                pkt[pos + 2],
                pkt[pos + 3],
            ));
            results.push((ip, domain, ttl));
        } else if rtype == 28 && rdlen == 16 {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&pkt[pos..pos + 16]);
            results.push((IpAddr::V6(Ipv6Addr::from(octets)), domain, ttl));
        }
        pos += rdlen;
    }
    results
}

fn read_dns_name(pkt: &[u8], start: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut pos = start;
    let mut end_pos = None;
    let mut jumps = 0;

    while pos < pkt.len() && jumps < 12 {
        let len = pkt[pos];
        if len == 0 {
            if end_pos.is_none() {
                end_pos = Some(pos + 1);
            }
            break;
        }
        if (len & 0xC0) == 0xC0 {
            if pos + 1 >= pkt.len() {
                return None;
            }
            if end_pos.is_none() {
                end_pos = Some(pos + 2);
            }
            let ptr = (((len & 0x3F) as usize) << 8) | (pkt[pos + 1] as usize);
            if ptr >= pkt.len() {
                return None;
            }
            pos = ptr;
            jumps += 1;
            continue;
        }
        let l = len as usize;
        if pos + 1 + l > pkt.len() {
            return None;
        }
        if let Ok(s) = std::str::from_utf8(&pkt[pos + 1..pos + 1 + l]) {
            labels.push(s.to_ascii_lowercase());
        }
        pos += 1 + l;
    }

    let final_pos = end_pos.unwrap_or(pos);
    Some((labels.join("."), final_pos))
}

pub struct DhcpProfile {
    pub hostname: Option<String>,
    pub os_class: Option<String>,
    pub requested_ip: Option<Ipv4Addr>,
    pub meta: Option<String>,
}

pub fn parse_dhcp_profile(payload: &[u8]) -> Option<DhcpProfile> {
    if payload.len() < 244 || payload[236..240] != [99, 130, 83, 99] {
        return None;
    }
    let mut hostname: Option<String> = None;
    let mut vendor_cls: Option<String> = None;
    let mut prl: Option<Vec<u8>> = None;
    let mut requested_ip: Option<Ipv4Addr> = None;

    let mut i = 240;
    while i < payload.len() {
        let opt = payload[i];
        if opt == 255 {
            break;
        }
        if opt == 0 {
            i += 1;
            continue;
        }
        if i + 1 >= payload.len() {
            break;
        }
        let len = payload[i + 1] as usize;
        if i + 2 + len > payload.len() {
            break;
        }
        let data = &payload[i + 2..i + 2 + len];
        match opt {
            12 => {
                let s = String::from_utf8_lossy(data).trim().to_string();
                if !s.is_empty() {
                    hostname = Some(s);
                }
            }
            50 if len == 4 => {
                requested_ip = Some(Ipv4Addr::new(data[0], data[1], data[2], data[3]));
            }
            55 if !data.is_empty() => {
                prl = Some(data.to_vec());
            }
            60 => {
                let s = String::from_utf8_lossy(data).trim().to_string();
                if !s.is_empty() {
                    vendor_cls = Some(s);
                }
            }
            _ => {}
        }
        i += 2 + len;
    }

    let os_class = classify_dhcp_os(vendor_cls.as_deref(), prl.as_deref(), hostname.as_deref());
    let mut meta_parts = Vec::new();
    if let Some(ref v) = vendor_cls {
        meta_parts.push(format!("Opt60={}", v));
    }
    if let Some(ref p) = prl {
        let csv = p
            .iter()
            .take(10)
            .map(|b| b.to_string())
            .collect::<Vec<_>>()
            .join(",");
        meta_parts.push(format!("Opt55=[{}]", csv));
    }
    let meta = if meta_parts.is_empty() {
        None
    } else {
        Some(format!("DHCP {}", meta_parts.join(" ")))
    };

    if hostname.is_some() || os_class.is_some() || meta.is_some() {
        Some(DhcpProfile {
            hostname,
            os_class,
            requested_ip,
            meta,
        })
    } else {
        None
    }
}

fn classify_dhcp_os(
    vendor_cls: Option<&str>,
    prl: Option<&[u8]>,
    hostname: Option<&str>,
) -> Option<String> {
    if let Some(v) = vendor_cls {
        let vl = v.to_ascii_lowercase();
        if vl.contains("msft") {
            return Some("Windows".to_string());
        }
        if vl.contains("android") {
            return Some("Android".to_string());
        }
        if vl.contains("dhcpcd") || vl.contains("udhcp") || vl.contains("linux") {
            return Some("Linux".to_string());
        }
    }
    if let Some(h) = hostname {
        let hl = h.to_ascii_lowercase();
        if hl.contains("iphone") || hl.contains("ipad") {
            return Some("iOS".to_string());
        }
        if hl.contains("macbook") || hl.contains("imac") {
            return Some("macOS".to_string());
        }
        if hl.contains("android") || hl.contains("pixel") || hl.contains("galaxy") {
            return Some("Android".to_string());
        }
    }
    if let Some(p) = prl {
        if p.starts_with(&[1, 121, 3, 6, 15, 114, 119, 252]) {
            return Some("iOS / macOS".to_string());
        }
        if p.starts_with(&[1, 3, 6, 15, 31, 33, 43, 44, 46, 47]) {
            return Some("Windows".to_string());
        }
        if p.contains(&121) && p.contains(&33) && p.contains(&51) && p.contains(&58) {
            return Some("Android".to_string());
        }
        if p.contains(&121) && p.contains(&28) && p.contains(&42) {
            return Some("Linux".to_string());
        }
    }
    None
}

pub fn parse_mdns_profile(data: &[u8]) -> Option<(Option<String>, Option<String>, Option<String>)> {
    if data.len() < 12 {
        return None;
    }
    let mut labels = Vec::new();
    let mut i = 12;
    while i < data.len() {
        let len = data[i] as usize;
        if (2..=63).contains(&len) && i + 1 + len <= data.len() {
            let slice = &data[i + 1..i + 1 + len];
            if slice.iter().all(|b| b.is_ascii_graphic() || *b == b' ') {
                if let Ok(s) = std::str::from_utf8(slice) {
                    labels.push(s.to_string());
                }
                i += 1 + len;
                continue;
            }
        }
        i += 1;
    }
    if labels.is_empty() {
        return None;
    }

    let joined = labels.join(" ");
    let lower = joined.to_ascii_lowercase();

    let os_class = if lower.contains("iphone") || lower.contains("ipad") || lower.contains("ios") {
        Some("iOS".to_string())
    } else if lower.contains("macbook")
        || lower.contains("imac")
        || lower.contains("macos")
        || lower.contains("_companion-link")
        || lower.contains("_airplay")
    {
        Some("macOS / iOS".to_string())
    } else if lower.contains("googlecast") || lower.contains("chromecast") {
        Some("Chromecast".to_string())
    } else if lower.contains("android") {
        Some("Android".to_string())
    } else if lower.contains("_ipp") || lower.contains("_printer") {
        Some("Printer".to_string())
    } else if lower.contains("windows") || lower.contains("_rdp") {
        Some("Windows".to_string())
    } else if lower.contains("_ssh") || lower.contains("_sftp") || lower.contains("avahi") {
        Some("Linux".to_string())
    } else {
        None
    };

    let mut hostname = None;
    for w in labels.windows(2) {
        if w[1].eq_ignore_ascii_case("local") && !w[0].starts_with('_') && w[0].len() > 1 {
            hostname = Some(format!("{}.local", w[0]));
            break;
        }
    }

    let service_tags: Vec<String> = labels
        .into_iter()
        .filter(|l| l.starts_with('_') && l.len() > 2)
        .take(4)
        .collect();
    let meta = if !service_tags.is_empty() {
        Some(format!("mDNS: {}", service_tags.join(", ")))
    } else {
        hostname.as_ref().map(|h| format!("mDNS: {}", h))
    };

    if hostname.is_some() || os_class.is_some() || meta.is_some() {
        Some((hostname, os_class, meta))
    } else {
        None
    }
}
