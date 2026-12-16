use crate::state::{AppState, EventSeverity};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch, RwLock};

const MAX_TEMPLATES: usize = 2048;

// Standard NetFlow v9 / IPFIX Information Element IDs
const IE_IN_BYTES: u16 = 1;
const IE_IN_PKTS: u16 = 2;
const IE_PROTOCOL: u16 = 4;
const IE_L4_SRC_PORT: u16 = 7;
const IE_IPV4_SRC_ADDR: u16 = 8;
const IE_L4_DST_PORT: u16 = 11;
const IE_IPV4_DST_ADDR: u16 = 12;
const IE_OUT_BYTES: u16 = 23;
const IE_OUT_PKTS: u16 = 24;
const IE_IPV6_SRC_ADDR: u16 = 27;
const IE_IPV6_DST_ADDR: u16 = 28;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TemplateField {
    pub field_type: u16,
    pub field_length: u16,
    pub enterprise: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedFlow {
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
    pub proto: u8,
    pub in_bytes: u64,
    pub in_pkts: u64,
    pub out_bytes: u64,
    pub out_pkts: u64,
}

pub type TemplateKey = (IpAddr, u32, u16);
pub type TemplateCache = HashMap<TemplateKey, Vec<TemplateField>>;

/// Spawns the non-blocking UDP NetFlow v9 & IPFIX collector loop.
pub async fn run_ipfix_collector(
    state: Arc<RwLock<AppState>>,
    port: u16,
    ptr_tx: mpsc::Sender<IpAddr>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let bind_addr = SocketAddr::from(([0, 0, 0, 0], port));
    let socket = match UdpSocket::bind(bind_addr).await {
        Ok(s) => {
            let mut guard = state.write().await;
            guard.ipfix_stats.listen_port = port;
            guard.push_event(
                EventSeverity::Good,
                "IPFIX",
                format!("NetFlow v9 / IPFIX collector listening on UDP 0.0.0.0:{}", port),
            );
            s
        }
        Err(err) => {
            let mut guard = state.write().await;
            guard.push_event(
                EventSeverity::Warn,
                "IPFIX",
                format!("Failed to bind UDP 0.0.0.0:{}: {}", port, err),
            );
            return;
        }
    };

    let mut templates: TemplateCache = HashMap::new();
    let mut buf = vec![0u8; 65535];

    loop {
        let recv_res = tokio::select! {
            r = socket.recv_from(&mut buf) => r,
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
        };

        let (len, peer) = match recv_res {
            Ok(v) => v,
            Err(_) => continue,
        };

        if len < 16 {
            continue;
        }

        let packet = &buf[..len];
        let flows = decode_packet(packet, peer.ip(), &mut templates);

        let mut ptr_candidates = Vec::new();
        {
            let mut guard = state.write().await;
            guard.ipfix_stats.packets_received =
                guard.ipfix_stats.packets_received.saturating_add(1);
            guard.ipfix_stats.templates_cached = templates.len();
            guard.ipfix_stats.exporter_ip = Some(peer.ip().to_string());

            for f in flows {
                guard.ipfix_stats.flows_decoded =
                    guard.ipfix_stats.flows_decoded.saturating_add(1);
                if let Some(remote_ip) = guard.record_ipfix_flow(
                    f.src_ip,
                    f.dst_ip,
                    f.src_port,
                    f.dst_port,
                    f.proto,
                    f.in_bytes,
                    f.in_pkts,
                    f.out_bytes,
                    f.out_pkts,
                ) {
                    ptr_candidates.push(remote_ip);
                }
            }
        }

        for ip in ptr_candidates {
            let _ = ptr_tx.try_send(ip);
        }
    }
}

/// Decodes either a NetFlow v9 (`version == 9`) or IPFIX (`version == 10`) UDP payload.
pub fn decode_packet(
    packet: &[u8],
    exporter_ip: IpAddr,
    templates: &mut TemplateCache,
) -> Vec<DecodedFlow> {
    let Some(version) = read_u16_be(packet, 0) else {
        return Vec::new();
    };
    match version {
        9 => decode_netflow_v9(packet, exporter_ip, templates),
        10 => decode_ipfix(packet, exporter_ip, templates),
        _ => Vec::new(),
    }
}

fn decode_netflow_v9(
    packet: &[u8],
    exporter_ip: IpAddr,
    templates: &mut TemplateCache,
) -> Vec<DecodedFlow> {
    // NetFlow v9 header is 20 bytes:
    // 0..2 version, 2..4 count, 4..8 sys_uptime, 8..12 unix_secs, 12..16 seq_num, 16..20 source_id
    if packet.len() < 20 {
        return Vec::new();
    }
    let Some(source_id) = read_u32_be(packet, 16) else {
        return Vec::new();
    };

    let mut flows = Vec::new();
    let mut offset = 20usize;

    while offset + 4 <= packet.len() {
        let Some(flowset_id) = read_u16_be(packet, offset) else {
            break;
        };
        let Some(flowset_len) = read_u16_be(packet, offset + 2) else {
            break;
        };
        let fs_len = flowset_len as usize;
        if fs_len < 4 {
            break;
        }
        let Some(end) = offset.checked_add(fs_len) else {
            break;
        };
        if end > packet.len() {
            break;
        }

        let body = &packet[offset + 4..end];
        if flowset_id == 0 {
            parse_v9_template_flowset(body, exporter_ip, source_id, templates);
        } else if flowset_id >= 256 {
            let key = (exporter_ip, source_id, flowset_id);
            if let Some(fields) = templates.get(&key) {
                decode_data_set(body, fields, &mut flows);
            }
            // Silently ignore data records whose template has not arrived yet
        }

        offset = end;
    }

    flows
}

fn parse_v9_template_flowset(
    body: &[u8],
    exporter_ip: IpAddr,
    source_id: u32,
    templates: &mut TemplateCache,
) {
    let mut pos = 0usize;
    while pos + 4 <= body.len() {
        let Some(template_id) = read_u16_be(body, pos) else {
            break;
        };
        let Some(field_count) = read_u16_be(body, pos + 2) else {
            break;
        };
        pos += 4;

        let count = field_count as usize;
        let Some(bytes_needed) = count.checked_mul(4) else {
            break;
        };
        if pos + bytes_needed > body.len() {
            break;
        }

        let mut fields = Vec::with_capacity(count.min(256));
        for _ in 0..count {
            let Some(ftype) = read_u16_be(body, pos) else {
                return;
            };
            let Some(flen) = read_u16_be(body, pos + 2) else {
                return;
            };
            pos += 4;
            fields.push(TemplateField {
                field_type: ftype,
                field_length: flen,
                enterprise: None,
            });
        }

        if template_id >= 256 && !fields.is_empty() {
            insert_template(templates, (exporter_ip, source_id, template_id), fields);
        }
    }
}

fn decode_ipfix(
    packet: &[u8],
    exporter_ip: IpAddr,
    templates: &mut TemplateCache,
) -> Vec<DecodedFlow> {
    // IPFIX header is 16 bytes:
    // 0..2 version (10), 2..4 length, 4..8 export_time, 8..12 seq_num, 12..16 obs_domain_id
    if packet.len() < 16 {
        return Vec::new();
    }
    let Some(msg_len_u16) = read_u16_be(packet, 2) else {
        return Vec::new();
    };
    let Some(obs_domain_id) = read_u32_be(packet, 12) else {
        return Vec::new();
    };
    let msg_len = (msg_len_u16 as usize).min(packet.len());
    if msg_len < 16 {
        return Vec::new();
    }

    let mut flows = Vec::new();
    let mut offset = 16usize;

    while offset + 4 <= msg_len {
        let Some(set_id) = read_u16_be(packet, offset) else {
            break;
        };
        let Some(set_len_u16) = read_u16_be(packet, offset + 2) else {
            break;
        };
        let set_len = set_len_u16 as usize;
        if set_len < 4 {
            break;
        }
        let Some(end) = offset.checked_add(set_len) else {
            break;
        };
        if end > msg_len {
            break;
        }

        let body = &packet[offset + 4..end];
        if set_id == 2 {
            parse_ipfix_template_set(body, exporter_ip, obs_domain_id, templates);
        } else if set_id >= 256 {
            let key = (exporter_ip, obs_domain_id, set_id);
            if let Some(fields) = templates.get(&key) {
                decode_data_set(body, fields, &mut flows);
            }
            // Silently ignore data sets whose template has not arrived yet
        }

        offset = end;
    }

    flows
}

fn parse_ipfix_template_set(
    body: &[u8],
    exporter_ip: IpAddr,
    obs_domain_id: u32,
    templates: &mut TemplateCache,
) {
    let mut pos = 0usize;
    while pos + 4 <= body.len() {
        let Some(template_id) = read_u16_be(body, pos) else {
            break;
        };
        let Some(field_count) = read_u16_be(body, pos + 2) else {
            break;
        };
        pos += 4;

        // RFC 7011: field_count == 0 indicates template withdrawal
        if field_count == 0 {
            templates.remove(&(exporter_ip, obs_domain_id, template_id));
            continue;
        }

        let count = field_count as usize;
        let mut fields = Vec::with_capacity(count.min(256));
        let mut malformed = false;

        for _ in 0..count {
            let Some(raw_type) = read_u16_be(body, pos) else {
                malformed = true;
                break;
            };
            let Some(flen) = read_u16_be(body, pos + 2) else {
                malformed = true;
                break;
            };
            pos += 4;

            let is_enterprise = (raw_type & 0x8000) != 0;
            let field_type = raw_type & 0x7FFF;
            let enterprise = if is_enterprise {
                let Some(ent) = read_u32_be(body, pos) else {
                    malformed = true;
                    break;
                };
                pos += 4;
                Some(ent)
            } else {
                None
            };

            fields.push(TemplateField {
                field_type,
                field_length: flen,
                enterprise,
            });
        }

        if malformed {
            break;
        }

        if template_id >= 256 && !fields.is_empty() {
            insert_template(templates, (exporter_ip, obs_domain_id, template_id), fields);
        }
    }
}

fn insert_template(
    templates: &mut TemplateCache,
    key: TemplateKey,
    fields: Vec<TemplateField>,
) {
    if templates.len() >= MAX_TEMPLATES && !templates.contains_key(&key) {
        if let Some(evict) = templates.keys().next().copied() {
            templates.remove(&evict);
        }
    }
    templates.insert(key, fields);
}

fn decode_data_set(body: &[u8], fields: &[TemplateField], out: &mut Vec<DecodedFlow>) {
    if fields.is_empty() {
        return;
    }

    // Compute minimum fixed length to detect trailing FlowSet alignment padding
    let has_varlen = fields.iter().any(|f| f.field_length == 0xFFFF);
    let min_record_len: usize = fields
        .iter()
        .map(|f| {
            if f.field_length == 0xFFFF {
                1usize
            } else {
                f.field_length as usize
            }
        })
        .fold(0usize, |acc, v| acc.saturating_add(v));

    if min_record_len == 0 {
        return;
    }

    let mut pos = 0usize;
    while pos + min_record_len <= body.len() {
        let mut src_ip: Option<IpAddr> = None;
        let mut dst_ip: Option<IpAddr> = None;
        let mut src_port: u16 = 0;
        let mut dst_port: u16 = 0;
        let mut proto: u8 = 0;
        let mut in_bytes: u64 = 0;
        let mut in_pkts: u64 = 0;
        let mut out_bytes: u64 = 0;
        let mut out_pkts: u64 = 0;

        let mut truncated = false;
        for f in fields {
            let slice = if f.field_length == 0xFFFF {
                // RFC 7011 Variable-Length Information Element
                let Some(&first) = body.get(pos) else {
                    truncated = true;
                    break;
                };
                pos += 1;
                let vlen = if first < 255 {
                    first as usize
                } else {
                    let Some(ext) = read_u16_be(body, pos) else {
                        truncated = true;
                        break;
                    };
                    pos += 2;
                    ext as usize
                };
                let Some(end) = pos.checked_add(vlen) else {
                    truncated = true;
                    break;
                };
                if end > body.len() {
                    truncated = true;
                    break;
                }
                let s = &body[pos..end];
                pos = end;
                s
            } else {
                let flen = f.field_length as usize;
                let Some(end) = pos.checked_add(flen) else {
                    truncated = true;
                    break;
                };
                if end > body.len() {
                    truncated = true;
                    break;
                }
                let s = &body[pos..end];
                pos = end;
                s
            };

            if f.enterprise.is_some() {
                continue;
            }

            match f.field_type {
                IE_IPV4_SRC_ADDR if slice.len() == 4 => {
                    src_ip = Some(IpAddr::V4(Ipv4Addr::new(
                        slice[0], slice[1], slice[2], slice[3],
                    )));
                }
                IE_IPV4_DST_ADDR if slice.len() == 4 => {
                    dst_ip = Some(IpAddr::V4(Ipv4Addr::new(
                        slice[0], slice[1], slice[2], slice[3],
                    )));
                }
                IE_IPV6_SRC_ADDR if slice.len() == 16 => {
                    let mut octets = [0u8; 16];
                    octets.copy_from_slice(slice);
                    src_ip = Some(IpAddr::V6(Ipv6Addr::from(octets)));
                }
                IE_IPV6_DST_ADDR if slice.len() == 16 => {
                    let mut octets = [0u8; 16];
                    octets.copy_from_slice(slice);
                    dst_ip = Some(IpAddr::V6(Ipv6Addr::from(octets)));
                }
                IE_L4_SRC_PORT => {
                    src_port = read_uint_be(slice) as u16;
                }
                IE_L4_DST_PORT => {
                    dst_port = read_uint_be(slice) as u16;
                }
                IE_PROTOCOL => {
                    proto = read_uint_be(slice) as u8;
                }
                IE_IN_BYTES => {
                    in_bytes = in_bytes.saturating_add(read_uint_be(slice));
                }
                IE_IN_PKTS => {
                    in_pkts = in_pkts.saturating_add(read_uint_be(slice));
                }
                IE_OUT_BYTES => {
                    out_bytes = out_bytes.saturating_add(read_uint_be(slice));
                }
                IE_OUT_PKTS => {
                    out_pkts = out_pkts.saturating_add(read_uint_be(slice));
                }
                _ => {}
            }
        }

        if truncated {
            break;
        }

        if let (Some(sip), Some(dip)) = (src_ip, dst_ip) {
            out.push(DecodedFlow {
                src_ip: sip,
                dst_ip: dip,
                src_port,
                dst_port,
                proto,
                in_bytes,
                in_pkts,
                out_bytes,
                out_pkts,
            });
        }

        // Stop if remaining bytes are only 1..3-byte zero padding in fixed-length sets
        if !has_varlen && body.len() - pos < min_record_len {
            break;
        }
    }
}

fn read_u16_be(buf: &[u8], offset: usize) -> Option<u16> {
    let b0 = *buf.get(offset)?;
    let b1 = *buf.get(offset + 1)?;
    Some(u16::from_be_bytes([b0, b1]))
}

fn read_u32_be(buf: &[u8], offset: usize) -> Option<u32> {
    let b0 = *buf.get(offset)?;
    let b1 = *buf.get(offset + 1)?;
    let b2 = *buf.get(offset + 2)?;
    let b3 = *buf.get(offset + 3)?;
    Some(u32::from_be_bytes([b0, b1, b2, b3]))
}

fn read_uint_be(slice: &[u8]) -> u64 {
    let mut val: u64 = 0;
    for &b in slice.iter().take(8) {
        val = (val << 8) | (b as u64);
    }
    val
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_netflow_v9_template_and_data() {
        let mut cache = TemplateCache::new();
        let exporter = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1));

        // Build NetFlow v9 packet with Template FlowSet (ID 0) + Data FlowSet (ID 256)
        let mut pkt = Vec::new();
        // Header (20 bytes)
        pkt.extend_from_slice(&9u16.to_be_bytes()); // version
        pkt.extend_from_slice(&2u16.to_be_bytes()); // count
        pkt.extend_from_slice(&1000u32.to_be_bytes()); // uptime
        pkt.extend_from_slice(&1700000000u32.to_be_bytes()); // unix_secs
        pkt.extend_from_slice(&1u32.to_be_bytes()); // seq
        pkt.extend_from_slice(&42u32.to_be_bytes()); // source_id

        // Template FlowSet (ID 0): 4 hdr + 4 tmpl hdr + 7*4 fields = 36 bytes
        pkt.extend_from_slice(&0u16.to_be_bytes());
        pkt.extend_from_slice(&36u16.to_be_bytes());
        pkt.extend_from_slice(&256u16.to_be_bytes()); // template id
        pkt.extend_from_slice(&7u16.to_be_bytes()); // field count
        for &(ft, fl) in &[
            (IE_IPV4_SRC_ADDR, 4u16),
            (IE_IPV4_DST_ADDR, 4u16),
            (IE_L4_SRC_PORT, 2u16),
            (IE_L4_DST_PORT, 2u16),
            (IE_PROTOCOL, 1u16),
            (IE_IN_BYTES, 4u16),
            (IE_OUT_BYTES, 4u16),
        ] {
            pkt.extend_from_slice(&ft.to_be_bytes());
            pkt.extend_from_slice(&fl.to_be_bytes());
        }

        // Data FlowSet (ID 256): 4 hdr + 21 record + 3 padding = 28 bytes
        pkt.extend_from_slice(&256u16.to_be_bytes());
        pkt.extend_from_slice(&28u16.to_be_bytes());
        pkt.extend_from_slice(&[192, 168, 1, 50]); // src
        pkt.extend_from_slice(&[1, 1, 1, 1]); // dst
        pkt.extend_from_slice(&51234u16.to_be_bytes()); // sport
        pkt.extend_from_slice(&443u16.to_be_bytes()); // dport
        pkt.push(6u8); // TCP
        pkt.extend_from_slice(&12345u32.to_be_bytes()); // in_bytes
        pkt.extend_from_slice(&67890u32.to_be_bytes()); // out_bytes
        pkt.extend_from_slice(&[0, 0, 0]); // padding

        let flows = decode_packet(&pkt, exporter, &mut cache);
        assert_eq!(flows.len(), 1);
        assert_eq!(flows[0].src_ip, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)));
        assert_eq!(flows[0].dst_ip, IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
        assert_eq!(flows[0].dst_port, 443);
        assert_eq!(flows[0].in_bytes, 12345);
        assert_eq!(flows[0].out_bytes, 67890);
    }

    #[test]
    fn silently_ignores_missing_ipfix_template() {
        let mut cache = TemplateCache::new();
        let exporter = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));

        let mut pkt = Vec::new();
        // IPFIX header (16 bytes) + Data Set 300 (12 bytes) = 28 bytes
        pkt.extend_from_slice(&10u16.to_be_bytes());
        pkt.extend_from_slice(&28u16.to_be_bytes());
        pkt.extend_from_slice(&0u32.to_be_bytes());
        pkt.extend_from_slice(&1u32.to_be_bytes());
        pkt.extend_from_slice(&99u32.to_be_bytes());
        pkt.extend_from_slice(&300u16.to_be_bytes());
        pkt.extend_from_slice(&12u16.to_be_bytes());
        pkt.extend_from_slice(&[0u8; 8]);

        let flows = decode_packet(&pkt, exporter, &mut cache);
        assert!(flows.is_empty());
    }
}
