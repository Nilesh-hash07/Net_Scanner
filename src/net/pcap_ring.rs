use anyhow::Result;
use chrono::Utc;
use etherparse::{NetSlice, SlicedPacket, TransportSlice};
use std::collections::VecDeque;
use std::net::IpAddr;
use std::time::{SystemTime, UNIX_EPOCH};

pub const PCAP_RING_CAPACITY_BYTES: usize = 16 * 1024 * 1024; // 16 MB
const MAX_FRAME_BYTES: usize = 65535;

#[derive(Clone)]
pub struct CapturedFrame {
    pub ts_sec: u32,
    pub ts_usec: u32,
    pub orig_len: u32,
    pub data: Vec<u8>,
}

pub struct PcapRing {
    frames: VecDeque<CapturedFrame>,
    current_bytes: usize,
    capacity_bytes: usize,
}

impl PcapRing {
    pub fn new(capacity_bytes: usize) -> Self {
        Self {
            frames: VecDeque::new(),
            current_bytes: 0,
            capacity_bytes,
        }
    }

    pub fn push(&mut self, raw: &[u8]) {
        if raw.is_empty() {
            return;
        }
        let orig_len = raw.len().min(u32::MAX as usize) as u32;
        let incl_len = raw.len().min(MAX_FRAME_BYTES);
        if incl_len > self.capacity_bytes {
            return;
        }

        let (ts_sec, ts_usec) = match SystemTime::now().duration_since(UNIX_EPOCH) {
            Ok(d) => (d.as_secs() as u32, d.subsec_micros()),
            Err(_) => (0, 0),
        };

        while self.current_bytes + incl_len > self.capacity_bytes {
            if let Some(old) = self.frames.pop_front() {
                self.current_bytes = self.current_bytes.saturating_sub(old.data.len());
            } else {
                break;
            }
        }

        let frame = CapturedFrame {
            ts_sec,
            ts_usec,
            orig_len,
            data: raw[..incl_len].to_vec(),
        };
        self.current_bytes = self.current_bytes.saturating_add(frame.data.len());
        self.frames.push_back(frame);
    }

    pub fn stats(&self) -> (usize, usize, usize) {
        (self.frames.len(), self.current_bytes, self.capacity_bytes)
    }

    /// Serialize buffered frames to valid libpcap format (24-byte global header + 16-byte packet headers).
    /// Supports optional IP and/or port filtering using `etherparse`.
    pub fn export_bytes(
        &self,
        filter_ip: Option<IpAddr>,
        filter_port: Option<u16>,
    ) -> (Vec<u8>, usize) {
        let mut out = Vec::with_capacity(self.current_bytes.min(4 * 1024 * 1024) + 64);

        // 24-byte libpcap global header (little-endian microsecond format)
        out.extend_from_slice(&0xa1b2c3d4u32.to_le_bytes()); // magic_number
        out.extend_from_slice(&2u16.to_le_bytes()); // version_major
        out.extend_from_slice(&4u16.to_le_bytes()); // version_minor
        out.extend_from_slice(&0i32.to_le_bytes()); // thiszone
        out.extend_from_slice(&0u32.to_le_bytes()); // sigfigs
        out.extend_from_slice(&(MAX_FRAME_BYTES as u32).to_le_bytes()); // snaplen
        out.extend_from_slice(&1u32.to_le_bytes()); // network = LINKTYPE_ETHERNET

        let mut count = 0usize;
        for f in &self.frames {
            if (filter_ip.is_some() || filter_port.is_some())
                && !matches_filter(&f.data, filter_ip, filter_port)
            {
                continue;
            }
            let incl_len = f.data.len() as u32;
            out.extend_from_slice(&f.ts_sec.to_le_bytes());
            out.extend_from_slice(&f.ts_usec.to_le_bytes());
            out.extend_from_slice(&incl_len.to_le_bytes());
            out.extend_from_slice(&f.orig_len.to_le_bytes());
            out.extend_from_slice(&f.data);
            count += 1;
        }
        (out, count)
    }

    pub fn dump_to_disk(
        &self,
        filter_ip: Option<IpAddr>,
        filter_port: Option<u16>,
    ) -> Result<(String, usize, usize)> {
        let ts = Utc::now().format("%Y%m%d_%H%M%S");
        let filename = match filter_ip {
            Some(ip) => format!("./capture_{}_{}.pcap", ip.to_string().replace(':', "_"), ts),
            None => format!("./capture_{}.pcap", ts),
        };
        let (bytes, pkt_count) = self.export_bytes(filter_ip, filter_port);
        std::fs::write(&filename, &bytes)?;
        Ok((filename, pkt_count, bytes.len()))
    }
}

fn matches_filter(frame: &[u8], filter_ip: Option<IpAddr>, filter_port: Option<u16>) -> bool {
    let Ok(parsed) = SlicedPacket::from_ethernet(frame) else {
        return false;
    };

    if let Some(target_ip) = filter_ip {
        let ip_hit = match &parsed.net {
            Some(NetSlice::Ipv4(v4)) => {
                let hdr = v4.header();
                let src = IpAddr::V4(hdr.source_addr());
                let dst = IpAddr::V4(hdr.destination_addr());
                src == target_ip || dst == target_ip
            }
            Some(NetSlice::Ipv6(v6)) => {
                let hdr = v6.header();
                let src = IpAddr::V6(hdr.source_addr());
                let dst = IpAddr::V6(hdr.destination_addr());
                src == target_ip || dst == target_ip
            }
            _ => false,
        };
        if !ip_hit {
            return false;
        }
    }

    if let Some(target_port) = filter_port {
        let port_hit = match &parsed.transport {
            Some(TransportSlice::Tcp(tcp)) => {
                tcp.source_port() == target_port || tcp.destination_port() == target_port
            }
            Some(TransportSlice::Udp(udp)) => {
                udp.source_port() == target_port || udp.destination_port() == target_port
            }
            _ => false,
        };
        if !port_hit {
            return false;
        }
    }

    true
}
