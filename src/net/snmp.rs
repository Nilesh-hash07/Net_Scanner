use crate::state::{AppState, EventSeverity, GatewaySnmpInterface, GatewaySnmpTelemetry};
use chrono::Utc;
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::{watch, RwLock};
use tokio::time::{sleep, timeout};

// Standard MIB-II OIDs
const OID_SYS_UPTIME: &[u32] = &[1, 3, 6, 1, 2, 1, 1, 3, 0];
const OID_SYS_NAME: &[u32] = &[1, 3, 6, 1, 2, 1, 1, 5, 0];
const OID_IF_DESCR: &[u32] = &[1, 3, 6, 1, 2, 1, 2, 2, 1, 2];
const OID_IF_OPER_STATUS: &[u32] = &[1, 3, 6, 1, 2, 1, 2, 2, 1, 8];
const OID_IF_NAME: &[u32] = &[1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 1];
const OID_IF_HC_IN_OCTETS: &[u32] = &[1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 6];
const OID_IF_HC_OUT_OCTETS: &[u32] = &[1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 10];

// ASN.1 BER tags
const TAG_INTEGER: u8 = 0x02;
const TAG_OCTET_STRING: u8 = 0x04;
const TAG_NULL: u8 = 0x05;
const TAG_OID: u8 = 0x06;
const TAG_SEQUENCE: u8 = 0x30;
const TAG_COUNTER32: u8 = 0x41;
const TAG_GAUGE32: u8 = 0x42;
const TAG_TIMETICKS: u8 = 0x43;
const TAG_COUNTER64: u8 = 0x46;
const TAG_GET_REQUEST: u8 = 0xA0;
const TAG_GET_RESPONSE: u8 = 0xA2;
const TAG_GET_BULK_REQUEST: u8 = 0xA5;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnmpValue {
    Integer(i64),
    OctetString(Vec<u8>),
    Counter32(u32),
    Gauge32(u32),
    TimeTicks(u32),
    Counter64(u64),
    Null,
    EndOfMib,
    Other,
}

#[derive(Debug, Clone)]
pub struct VarBind {
    pub oid: Vec<u32>,
    pub value: SnmpValue,
}

/// Polls Sophos / MIB-II gateway SNMP metrics every 2 seconds over UDP 161.
pub async fn run_snmp_gateway_poller(
    state: Arc<RwLock<AppState>>,
    gateway_ip: Ipv4Addr,
    community: String,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let target = SocketAddr::from((gateway_ip, 161));
    let socket = match UdpSocket::bind("0.0.0.0:0").await {
        Ok(s) => s,
        Err(err) => {
            let mut guard = state.write().await;
            guard.push_event(
                EventSeverity::Warn,
                "SNMP",
                format!("Unable to bind UDP socket for SNMP poller: {}", err),
            );
            return;
        }
    };

    {
        let mut guard = state.write().await;
        guard.push_event(
            EventSeverity::Info,
            "SNMP",
            format!("Polling Sophos/MIB-II gateway {} (UDP 161, every 2s)", gateway_ip),
        );
    }

    let mut req_id: i32 = 1;
    let mut prev_octets: HashMap<u32, (u64, u64)> = HashMap::new();
    let mut prev_time: Option<Instant> = None;
    let mut was_reachable = false;
    let mut cached_names: HashMap<u32, String> = HashMap::new();
    let mut poll_count: u64 = 0;

    loop {
        if *shutdown_rx.borrow() {
            break;
        }

        // 1. Poll scalar sysUpTime.0 & sysName.0
        let scalar_vbs = snmp_get(
            &socket,
            target,
            &community,
            next_req_id(&mut req_id),
            &[OID_SYS_UPTIME, OID_SYS_NAME],
        )
        .await;

        let now_inst = Instant::now();
        let now_utc = Utc::now();

        if let Some(vbs) = scalar_vbs {
            let mut uptime_secs: Option<u64> = None;
            let mut sys_name: Option<String> = None;

            for vb in vbs {
                if vb.oid == OID_SYS_UPTIME {
                    if let SnmpValue::TimeTicks(ticks) = vb.value {
                        uptime_secs = Some((ticks as u64) / 100);
                    }
                } else if vb.oid == OID_SYS_NAME {
                    if let SnmpValue::OctetString(bytes) = vb.value {
                        let s = String::from_utf8_lossy(&bytes).trim().to_string();
                        if !s.is_empty() {
                            sys_name = Some(s);
                        }
                    }
                }
            }

            // Refresh interface names every 15 polls (~30s) or on initial poll
            if poll_count.is_multiple_of(15) || cached_names.is_empty() {
                let mut names_walk = snmp_walk_subtree(
                    &socket,
                    target,
                    &community,
                    &mut req_id,
                    OID_IF_NAME,
                    32,
                )
                .await;
                if names_walk.is_empty() {
                    names_walk = snmp_walk_subtree(
                        &socket,
                        target,
                        &community,
                        &mut req_id,
                        OID_IF_DESCR,
                        32,
                    )
                    .await;
                }
                for vb in names_walk {
                    if let Some(&idx) = vb.oid.last() {
                        if let SnmpValue::OctetString(bytes) = vb.value {
                            let label = String::from_utf8_lossy(&bytes).trim().to_string();
                            if !label.is_empty() {
                                cached_names.insert(idx, label);
                            }
                        }
                    }
                }
            }

            // 2. Walk 64-bit ifHCInOctets, ifHCOutOctets, and ifOperStatus
            let in_vbs = snmp_walk_subtree(
                &socket,
                target,
                &community,
                &mut req_id,
                OID_IF_HC_IN_OCTETS,
                32,
            )
            .await;
            let out_vbs = snmp_walk_subtree(
                &socket,
                target,
                &community,
                &mut req_id,
                OID_IF_HC_OUT_OCTETS,
                32,
            )
            .await;
            let status_vbs = snmp_walk_subtree(
                &socket,
                target,
                &community,
                &mut req_id,
                OID_IF_OPER_STATUS,
                32,
            )
            .await;

            let mut in_map: HashMap<u32, u64> = HashMap::new();
            let mut out_map: HashMap<u32, u64> = HashMap::new();
            let mut oper_map: HashMap<u32, bool> = HashMap::new();

            for vb in in_vbs {
                if let Some(&idx) = vb.oid.last() {
                    if let Some(val) = snmp_val_u64(&vb.value) {
                        in_map.insert(idx, val);
                    }
                }
            }
            for vb in out_vbs {
                if let Some(&idx) = vb.oid.last() {
                    if let Some(val) = snmp_val_u64(&vb.value) {
                        out_map.insert(idx, val);
                    }
                }
            }
            for vb in status_vbs {
                if let Some(&idx) = vb.oid.last() {
                    if let SnmpValue::Integer(st) = vb.value {
                        oper_map.insert(idx, st == 1);
                    }
                }
            }

            let dt = prev_time
                .map(|t| now_inst.duration_since(t).as_secs_f64().max(0.2))
                .unwrap_or(2.0);
            prev_time = Some(now_inst);

            let mut indices: Vec<u32> = in_map
                .keys()
                .chain(out_map.keys())
                .copied()
                .collect();
            indices.sort_unstable();
            indices.dedup();

            let mut ifaces = Vec::new();
            let mut total_rx_mbps = 0.0f64;
            let mut total_tx_mbps = 0.0f64;
            let mut any_up = false;

            for idx in indices {
                let name = cached_names
                    .get(&idx)
                    .cloned()
                    .unwrap_or_else(|| format!("if{}", idx));
                if name.eq_ignore_ascii_case("lo") || name.starts_with("lo") {
                    continue;
                }
                let in_oct = in_map.get(&idx).copied().unwrap_or(0);
                let out_oct = out_map.get(&idx).copied().unwrap_or(0);
                let oper_up = oper_map.get(&idx).copied().unwrap_or(true);
                if oper_up {
                    any_up = true;
                }

                let (rx_mbps, tx_mbps) = if let Some(&(prev_in, prev_out)) = prev_octets.get(&idx) {
                    let d_in = in_oct.wrapping_sub(prev_in);
                    let d_out = out_oct.wrapping_sub(prev_out);
                    (
                        (d_in as f64 * 8.0) / (dt * 1_000_000.0),
                        (d_out as f64 * 8.0) / (dt * 1_000_000.0),
                    )
                } else {
                    (0.0, 0.0)
                };
                prev_octets.insert(idx, (in_oct, out_oct));

                if oper_up {
                    total_rx_mbps += rx_mbps;
                    total_tx_mbps += tx_mbps;
                }

                ifaces.push(GatewaySnmpInterface {
                    index: idx,
                    name,
                    oper_up,
                    rx_mbps,
                    tx_mbps,
                    in_octets: in_oct,
                    out_octets: out_oct,
                });
            }

            ifaces.sort_by(|a, b| {
                (b.rx_mbps + b.tx_mbps)
                    .partial_cmp(&(a.rx_mbps + a.tx_mbps))
                    .unwrap_or(std::cmp::Ordering::Equal)
            });
            ifaces.truncate(16);

            let telemetry = GatewaySnmpTelemetry {
                gateway_ip,
                sys_name: sys_name.clone(),
                uptime_secs,
                rx_mbps: total_rx_mbps,
                tx_mbps: total_tx_mbps,
                link_up: any_up || ifaces.is_empty(),
                reachable: true,
                interfaces: ifaces,
                last_poll: Some(now_utc),
            };

            let mut guard = state.write().await;
            guard.gateway_snmp = Some(telemetry);
            if !was_reachable {
                was_reachable = true;
                guard.push_event(
                    EventSeverity::Good,
                    "SNMP",
                    format!(
                        "Connected to gateway {} ({})",
                        gateway_ip,
                        sys_name.unwrap_or_else(|| "SNMPv2c".to_string())
                    ),
                );
            }
        } else {
            let mut guard = state.write().await;
            if let Some(ref mut existing) = guard.gateway_snmp {
                existing.reachable = false;
                existing.link_up = false;
            } else {
                guard.gateway_snmp = Some(GatewaySnmpTelemetry {
                    gateway_ip,
                    sys_name: None,
                    uptime_secs: None,
                    rx_mbps: 0.0,
                    tx_mbps: 0.0,
                    link_up: false,
                    reachable: false,
                    interfaces: Vec::new(),
                    last_poll: None,
                });
            }
            if was_reachable {
                was_reachable = false;
                guard.push_event(
                    EventSeverity::Warn,
                    "SNMP",
                    format!("SNMP gateway {} poll timed out", gateway_ip),
                );
            }
        }

        poll_count = poll_count.wrapping_add(1);

        tokio::select! {
            _ = sleep(Duration::from_secs(2)) => {}
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
        }
    }
}

fn next_req_id(counter: &mut i32) -> i32 {
    *counter = counter.wrapping_add(1);
    if *counter <= 0 {
        *counter = 1;
    }
    *counter
}

fn snmp_val_u64(v: &SnmpValue) -> Option<u64> {
    match *v {
        SnmpValue::Counter64(n) => Some(n),
        SnmpValue::Counter32(n) => Some(n as u64),
        SnmpValue::Gauge32(n) => Some(n as u64),
        SnmpValue::Integer(n) if n >= 0 => Some(n as u64),
        _ => None,
    }
}

async fn snmp_get(
    socket: &UdpSocket,
    target: SocketAddr,
    community: &str,
    request_id: i32,
    oids: &[&[u32]],
) -> Option<Vec<VarBind>> {
    let packet = encode_snmp_get_request(community, request_id, oids);
    if socket.send_to(&packet, target).await.is_err() {
        return None;
    }
    let mut buf = [0u8; 4096];
    let recv = timeout(Duration::from_millis(900), socket.recv_from(&mut buf)).await;
    let Ok(Ok((len, _))) = recv else {
        return None;
    };
    let (resp_id, vbs) = decode_snmp_response(&buf[..len])?;
    if resp_id != request_id {
        return None;
    }
    Some(vbs)
}

async fn snmp_walk_subtree(
    socket: &UdpSocket,
    target: SocketAddr,
    community: &str,
    req_counter: &mut i32,
    base_oid: &[u32],
    max_items: usize,
) -> Vec<VarBind> {
    let mut results = Vec::new();
    let mut cursor: Vec<u32> = base_oid.to_vec();

    // Up to 4 GetBulk rounds to avoid infinite loops on quirky agents
    for _ in 0..4 {
        if results.len() >= max_items {
            break;
        }
        let req_id = next_req_id(req_counter);
        let max_rep = (max_items - results.len()).min(16) as i32;
        let packet = encode_snmp_get_bulk_request(community, req_id, &cursor, max_rep);
        if socket.send_to(&packet, target).await.is_err() {
            break;
        }
        let mut buf = [0u8; 8192];
        let recv = timeout(Duration::from_millis(900), socket.recv_from(&mut buf)).await;
        let Ok(Ok((len, _))) = recv else {
            break;
        };
        let Some((resp_id, vbs)) = decode_snmp_response(&buf[..len]) else {
            break;
        };
        if resp_id != req_id || vbs.is_empty() {
            break;
        }

        let mut progressed = false;
        for vb in vbs {
            if matches!(vb.value, SnmpValue::EndOfMib) || !oid_has_prefix(&vb.oid, base_oid) {
                return results;
            }
            if vb.oid <= cursor {
                return results;
            }
            cursor = vb.oid.clone();
            results.push(vb);
            progressed = true;
            if results.len() >= max_items {
                break;
            }
        }
        if !progressed {
            break;
        }
    }

    results
}

fn oid_has_prefix(oid: &[u32], prefix: &[u32]) -> bool {
    oid.len() > prefix.len() && &oid[..prefix.len()] == prefix
}

// ======================= Pure-Rust ASN.1 BER Codec =======================

pub fn encode_snmp_get_request(community: &str, request_id: i32, oids: &[&[u32]]) -> Vec<u8> {
    let mut vb_list_body = Vec::new();
    for oid in oids {
        let mut vb_body = Vec::new();
        vb_body.extend_from_slice(&ber_encode_oid(oid));
        vb_body.push(TAG_NULL);
        vb_body.push(0x00);
        vb_list_body.extend_from_slice(&ber_wrap(TAG_SEQUENCE, &vb_body));
    }
    let vb_list = ber_wrap(TAG_SEQUENCE, &vb_list_body);

    let mut pdu_body = Vec::new();
    pdu_body.extend_from_slice(&ber_encode_int(request_id as i64));
    pdu_body.extend_from_slice(&ber_encode_int(0)); // error-status
    pdu_body.extend_from_slice(&ber_encode_int(0)); // error-index
    pdu_body.extend_from_slice(&vb_list);
    let pdu = ber_wrap(TAG_GET_REQUEST, &pdu_body);

    encode_snmp_v2c_envelope(community, &pdu)
}

pub fn encode_snmp_get_bulk_request(
    community: &str,
    request_id: i32,
    oid: &[u32],
    max_repetitions: i32,
) -> Vec<u8> {
    let mut vb_body = Vec::new();
    vb_body.extend_from_slice(&ber_encode_oid(oid));
    vb_body.push(TAG_NULL);
    vb_body.push(0x00);
    let vb = ber_wrap(TAG_SEQUENCE, &vb_body);
    let vb_list = ber_wrap(TAG_SEQUENCE, &vb);

    let mut pdu_body = Vec::new();
    pdu_body.extend_from_slice(&ber_encode_int(request_id as i64));
    pdu_body.extend_from_slice(&ber_encode_int(0)); // non-repeaters
    pdu_body.extend_from_slice(&ber_encode_int(max_repetitions as i64)); // max-repetitions
    pdu_body.extend_from_slice(&vb_list);
    let pdu = ber_wrap(TAG_GET_BULK_REQUEST, &pdu_body);

    encode_snmp_v2c_envelope(community, &pdu)
}

fn encode_snmp_v2c_envelope(community: &str, pdu: &[u8]) -> Vec<u8> {
    let mut msg_body = Vec::new();
    msg_body.extend_from_slice(&ber_encode_int(1)); // SNMPv2c = 1
    msg_body.extend_from_slice(&ber_wrap(TAG_OCTET_STRING, community.as_bytes()));
    msg_body.extend_from_slice(pdu);
    ber_wrap(TAG_SEQUENCE, &msg_body)
}

fn ber_wrap(tag: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 6);
    out.push(tag);
    ber_push_len(&mut out, payload.len());
    out.extend_from_slice(payload);
    out
}

fn ber_push_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push(((len >> 8) & 0xFF) as u8);
        out.push((len & 0xFF) as u8);
    }
}

fn ber_encode_int(val: i64) -> Vec<u8> {
    let bytes = val.to_be_bytes();
    let mut start = 0usize;
    while start < 7 {
        let cur = bytes[start];
        let next = bytes[start + 1];
        if (cur == 0x00 && (next & 0x80) == 0) || (cur == 0xFF && (next & 0x80) != 0) {
            start += 1;
        } else {
            break;
        }
    }
    ber_wrap(TAG_INTEGER, &bytes[start..])
}

fn ber_encode_oid(oid: &[u32]) -> Vec<u8> {
    if oid.len() < 2 {
        return ber_wrap(TAG_OID, &[]);
    }
    let mut body = Vec::with_capacity(oid.len() * 2);
    let first = oid[0].saturating_mul(40).saturating_add(oid[1]);
    push_base128(&mut body, first);
    for &arc in &oid[2..] {
        push_base128(&mut body, arc);
    }
    ber_wrap(TAG_OID, &body)
}

fn push_base128(out: &mut Vec<u8>, mut v: u32) {
    let mut tmp = [0u8; 5];
    let mut idx = 0usize;
    tmp[idx] = (v & 0x7F) as u8;
    idx += 1;
    v >>= 7;
    while v > 0 && idx < tmp.len() {
        tmp[idx] = ((v & 0x7F) as u8) | 0x80;
        idx += 1;
        v >>= 7;
    }
    while idx > 0 {
        idx -= 1;
        out.push(tmp[idx]);
    }
}

pub fn decode_snmp_response(buf: &[u8]) -> Option<(i32, Vec<VarBind>)> {
    let (tag, msg_body, _) = ber_read_tlv(buf)?;
    if tag != TAG_SEQUENCE {
        return None;
    }

    // version (INTEGER)
    let (vtag, _, rest) = ber_read_tlv(msg_body)?;
    if vtag != TAG_INTEGER {
        return None;
    }
    // community (OCTET STRING)
    let (ctag, _, rest) = ber_read_tlv(rest)?;
    if ctag != TAG_OCTET_STRING {
        return None;
    }
    // GetResponse PDU (0xA2)
    let (ptag, pdu_body, _) = ber_read_tlv(rest)?;
    if ptag != TAG_GET_RESPONSE {
        return None;
    }

    // request-id
    let (rtag, rval, rest) = ber_read_tlv(pdu_body)?;
    if rtag != TAG_INTEGER {
        return None;
    }
    let req_id = ber_decode_i64(rval)? as i32;

    // error-status & error-index
    let (_, err_val, rest) = ber_read_tlv(rest)?;
    let _err_status = ber_decode_i64(err_val)?;
    let (_, _, rest) = ber_read_tlv(rest)?;

    // variable-bindings SEQUENCE
    let (vbl_tag, mut vbl_body, _) = ber_read_tlv(rest)?;
    if vbl_tag != TAG_SEQUENCE {
        return None;
    }

    let mut out = Vec::new();
    while !vbl_body.is_empty() {
        let (vb_tag, vb_inner, next) = ber_read_tlv(vbl_body)?;
        vbl_body = next;
        if vb_tag != TAG_SEQUENCE {
            continue;
        }
        let (oid_tag, oid_bytes, val_rest) = ber_read_tlv(vb_inner)?;
        if oid_tag != TAG_OID {
            continue;
        }
        let Some(oid) = ber_decode_oid(oid_bytes) else {
            continue;
        };
        let (val_tag, val_bytes, _) = ber_read_tlv(val_rest)?;
        let value = match val_tag {
            TAG_INTEGER => ber_decode_i64(val_bytes)
                .map(SnmpValue::Integer)
                .unwrap_or(SnmpValue::Other),
            TAG_OCTET_STRING => SnmpValue::OctetString(val_bytes.to_vec()),
            TAG_COUNTER32 => ber_decode_u64(val_bytes)
                .map(|n| SnmpValue::Counter32(n as u32))
                .unwrap_or(SnmpValue::Other),
            TAG_GAUGE32 => ber_decode_u64(val_bytes)
                .map(|n| SnmpValue::Gauge32(n as u32))
                .unwrap_or(SnmpValue::Other),
            TAG_TIMETICKS => ber_decode_u64(val_bytes)
                .map(|n| SnmpValue::TimeTicks(n as u32))
                .unwrap_or(SnmpValue::Other),
            TAG_COUNTER64 => ber_decode_u64(val_bytes)
                .map(SnmpValue::Counter64)
                .unwrap_or(SnmpValue::Other),
            TAG_NULL => SnmpValue::Null,
            0x80..=0x82 => SnmpValue::EndOfMib,
            _ => SnmpValue::Other,
        };
        out.push(VarBind { oid, value });
    }

    Some((req_id, out))
}

fn ber_read_tlv(buf: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let &tag = buf.first()?;
    let &len_byte = buf.get(1)?;
    let (len, hdr_len) = if (len_byte & 0x80) == 0 {
        (len_byte as usize, 2usize)
    } else {
        let count = (len_byte & 0x7F) as usize;
        if count == 0 || count > 4 || buf.len() < 2 + count {
            return None;
        }
        let mut l = 0usize;
        for &b in &buf[2..2 + count] {
            l = (l << 8) | (b as usize);
        }
        (l, 2 + count)
    };

    let end = hdr_len.checked_add(len)?;
    if end > buf.len() {
        return None;
    }
    Some((tag, &buf[hdr_len..end], &buf[end..]))
}

fn ber_decode_i64(bytes: &[u8]) -> Option<i64> {
    if bytes.is_empty() || bytes.len() > 8 {
        return None;
    }
    let mut val: i64 = if (bytes[0] & 0x80) != 0 { -1 } else { 0 };
    for &b in bytes {
        val = (val << 8) | (b as i64);
    }
    Some(val)
}

fn ber_decode_u64(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() || bytes.len() > 9 {
        return None;
    }
    let slice = if bytes.len() == 9 && bytes[0] == 0 {
        &bytes[1..]
    } else {
        bytes
    };
    let mut val: u64 = 0;
    for &b in slice {
        val = (val << 8) | (b as u64);
    }
    Some(val)
}

fn ber_decode_oid(bytes: &[u8]) -> Option<Vec<u32>> {
    if bytes.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() + 1);
    let first = bytes[0] as u32;
    let a = (first / 40).min(2);
    let b = first.saturating_sub(a * 40);
    out.push(a);
    out.push(b);

    let mut acc: u32 = 0;
    let mut in_arc = false;
    for &byte in &bytes[1..] {
        acc = acc.checked_shl(7)?.saturating_add((byte & 0x7F) as u32);
        in_arc = true;
        if (byte & 0x80) == 0 {
            out.push(acc);
            acc = 0;
            in_arc = false;
        }
    }
    if in_arc {
        return None;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrips_oid_and_response_decoder() {
        let oid_enc = ber_encode_oid(OID_IF_HC_IN_OCTETS);
        let Some((tag, body, _)) = ber_read_tlv(&oid_enc) else {
            panic!("valid tlv");
        };
        assert_eq!(tag, TAG_OID);
        let Some(decoded) = ber_decode_oid(body) else {
            panic!("valid oid");
        };
        assert_eq!(decoded, OID_IF_HC_IN_OCTETS);

        // Construct a synthetic SNMPv2c GetResponse for sysUpTime + sysName
        let mut vb1 = Vec::new();
        vb1.extend_from_slice(&ber_encode_oid(OID_SYS_UPTIME));
        vb1.extend_from_slice(&ber_wrap(TAG_TIMETICKS, &[0x01, 0x00, 0x00])); // 65536 ticks
        let vb1 = ber_wrap(TAG_SEQUENCE, &vb1);

        let mut vb2 = Vec::new();
        vb2.extend_from_slice(&ber_encode_oid(OID_SYS_NAME));
        vb2.extend_from_slice(&ber_wrap(TAG_OCTET_STRING, b"Sophos-XG210"));
        let vb2 = ber_wrap(TAG_SEQUENCE, &vb2);

        let mut vbl = Vec::new();
        vbl.extend_from_slice(&vb1);
        vbl.extend_from_slice(&vb2);
        let vbl = ber_wrap(TAG_SEQUENCE, &vbl);

        let mut pdu = Vec::new();
        pdu.extend_from_slice(&ber_encode_int(77));
        pdu.extend_from_slice(&ber_encode_int(0));
        pdu.extend_from_slice(&ber_encode_int(0));
        pdu.extend_from_slice(&vbl);
        let pdu = ber_wrap(TAG_GET_RESPONSE, &pdu);
        let msg = encode_snmp_v2c_envelope("public", &pdu);

        let Some((id, vbs)) = decode_snmp_response(&msg) else {
            panic!("valid response");
        };
        assert_eq!(id, 77);
        assert_eq!(vbs.len(), 2);
        assert_eq!(vbs[0].value, SnmpValue::TimeTicks(65536));
        assert_eq!(vbs[1].value, SnmpValue::OctetString(b"Sophos-XG210".to_vec()));
    }
}
