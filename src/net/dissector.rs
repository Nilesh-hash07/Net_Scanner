use crate::state::{AppState, EventSeverity};
use hickory_resolver::config::{ResolverConfig, ResolverOpts};
use hickory_resolver::TokioAsyncResolver;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, watch, RwLock};
use tokio::time::timeout;

/// Maximum per-flow reassembly buffer for multi-segment PQ TLS ClientHello & QUIC CRYPTO frames.
pub const MAX_FLOW_REASSEMBLY_BYTES: usize = 8 * 1024;
const MAX_TRACKED_REASSEMBLY_FLOWS: usize = 512;
const REASSEMBLY_TTL: Duration = Duration::from_secs(15);

// RFC 9001 (QUIC v1) & RFC 9369 (QUIC v2) constants
const QUIC_V1_VERSION: u32 = 0x0000_0001;
const QUIC_V2_VERSION: u32 = 0x6b33_43cf;
const QUIC_V1_INITIAL_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];
const QUIC_V2_INITIAL_SALT: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsClientHelloInfo {
    pub sni: Option<String>,
    pub alpn: Option<String>,
}

// ======================= 1. TCP ClientHello Reassembler =======================

type TcpFlowKey = (IpAddr, u16, IpAddr, u16);

struct TcpReassemblyBuf {
    base_seq: u32,
    bytes: Vec<u8>,
    written: Vec<bool>,
    last_seen: Instant,
    done: bool,
}

impl TcpReassemblyBuf {
    fn new(seq: u32, now: Instant) -> Self {
        Self {
            base_seq: seq,
            bytes: Vec::with_capacity(2048),
            written: Vec::with_capacity(2048),
            last_seen: now,
            done: false,
        }
    }

    fn insert(&mut self, seq: u32, payload: &[u8], now: Instant) {
        self.last_seen = now;
        if self.done || payload.is_empty() {
            return;
        }
        let rel = seq.wrapping_sub(self.base_seq);
        // Ignore out-of-window / wrapped retransmissions outside 8 KB
        if rel as usize >= MAX_FLOW_REASSEMBLY_BYTES {
            return;
        }
        let start = rel as usize;
        let max_copy = MAX_FLOW_REASSEMBLY_BYTES.saturating_sub(start);
        let copy_len = payload.len().min(max_copy);
        let end = start + copy_len;

        if end > self.bytes.len() {
            self.bytes.resize(end, 0);
            self.written.resize(end, false);
        }
        self.bytes[start..end].copy_from_slice(&payload[..copy_len]);
        for flag in &mut self.written[start..end] {
            *flag = true;
        }
    }

    fn contiguous_prefix_len(&self) -> usize {
        self.written.iter().take_while(|&&w| w).count()
    }
}

/// Buffers up to 8 KB per TCP flow to reassemble multi-segment (e.g. post-quantum ML-KEM)
/// TLS ClientHello handshakes before extracting SNI (`0x0000`) and ALPN (`0x0010`).
pub struct TcpClientHelloReassembler {
    flows: HashMap<TcpFlowKey, TcpReassemblyBuf>,
}

impl TcpClientHelloReassembler {
    pub fn new() -> Self {
        Self {
            flows: HashMap::new(),
        }
    }

    pub fn prune(&mut self) {
        let now = Instant::now();
        self.flows
            .retain(|_, b| now.duration_since(b.last_seen) < REASSEMBLY_TTL);
    }

    /// Feeds a TCP payload segment. Returns `Some(TlsClientHelloInfo)` once the ClientHello
    /// extensions (SNI/ALPN) are decoded.
    pub fn feed(
        &mut self,
        src_ip: IpAddr,
        src_port: u16,
        dst_ip: IpAddr,
        dst_port: u16,
        seq: u32,
        payload: &[u8],
    ) -> Option<TlsClientHelloInfo> {
        if payload.is_empty() {
            return None;
        }
        let key = (src_ip, src_port, dst_ip, dst_port);
        let now = Instant::now();

        // Fast-path: check if flow is not yet tracked and starts with a TLS Handshake record (0x16 0x03)
        if !self.flows.contains_key(&key) {
            if payload.len() < 6 || payload[0] != 0x16 || payload[1] != 0x03 {
                return None;
            }
            // Check single-packet extraction first (fast path for standard ClientHello)
            if let Some(info) = parse_tls_records_for_client_hello(payload) {
                return Some(info);
            }
            if self.flows.len() >= MAX_TRACKED_REASSEMBLY_FLOWS {
                self.prune();
                if self.flows.len() >= MAX_TRACKED_REASSEMBLY_FLOWS {
                    return None;
                }
            }
            let mut buf = TcpReassemblyBuf::new(seq, now);
            buf.insert(seq, payload, now);
            self.flows.insert(key, buf);
            return None;
        }

        let buf = self.flows.get_mut(&key)?;
        if buf.done {
            return None;
        }
        buf.insert(seq, payload, now);
        let avail = buf.contiguous_prefix_len();
        if avail < 6 {
            return None;
        }
        if let Some(info) = parse_tls_records_for_client_hello(&buf.bytes[..avail]) {
            buf.done = true;
            return Some(info);
        }
        if avail >= MAX_FLOW_REASSEMBLY_BYTES {
            buf.done = true;
        }
        None
    }
}

/// Concatenates one or more TLS handshake records (`0x16 0x03 ...`) from a reassembled TCP stream
/// and extracts SNI & ALPN from the ClientHello (`0x01`) message.
pub fn parse_tls_records_for_client_hello(stream: &[u8]) -> Option<TlsClientHelloInfo> {
    if stream.len() < 6 || stream[0] != 0x16 || stream[1] != 0x03 {
        return None;
    }

    let mut hs_bytes = Vec::with_capacity(stream.len().min(MAX_FLOW_REASSEMBLY_BYTES));
    let mut pos = 0usize;

    while pos + 5 <= stream.len() && stream[pos] == 0x16 && stream[pos + 1] == 0x03 {
        let rec_len = u16::from_be_bytes([stream[pos + 3], stream[pos + 4]]) as usize;
        pos += 5;
        let available = stream.len().saturating_sub(pos);
        let take = rec_len.min(available);
        hs_bytes.extend_from_slice(&stream[pos..pos + take]);
        pos += take;

        // If the first handshake message is complete, stop scanning further records
        if hs_bytes.len() >= 4 {
            let hs_len = ((hs_bytes[1] as usize) << 16)
                | ((hs_bytes[2] as usize) << 8)
                | (hs_bytes[3] as usize);
            if hs_bytes.len() >= 4 + hs_len {
                break;
            }
        }
        if take < rec_len {
            break;
        }
    }

    extract_client_hello_from_handshake(&hs_bytes)
}

/// Parses a raw TLS Handshake message (`hs[0] == 0x01`, ClientHello) as found either inside
/// TLS records (TCP) or inside QUIC `CRYPTO` frames (UDP/443).
pub fn extract_client_hello_from_handshake(hs: &[u8]) -> Option<TlsClientHelloInfo> {
    if hs.len() < 42 || hs[0] != 0x01 {
        return None;
    }
    let hs_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
    // Require complete ClientHello if handshake length is smaller than our max buffer
    if hs_len <= MAX_FLOW_REASSEMBLY_BYTES && hs.len() < 4 + hs_len {
        return None;
    }
    let hs_end = (4 + hs_len).min(hs.len());
    let mut pos = 38usize; // 4 hdr + 2 version + 32 random

    // Session ID
    let sid_len = *hs.get(pos)? as usize;
    pos = pos.checked_add(1)?.checked_add(sid_len)?;

    // Cipher Suites
    let cs_hi = *hs.get(pos)?;
    let cs_lo = *hs.get(pos + 1)?;
    let cs_len = u16::from_be_bytes([cs_hi, cs_lo]) as usize;
    pos = pos.checked_add(2)?.checked_add(cs_len)?;

    // Compression Methods
    let cm_len = *hs.get(pos)? as usize;
    pos = pos.checked_add(1)?.checked_add(cm_len)?;

    // Extensions total length
    let ext_hi = *hs.get(pos)?;
    let ext_lo = *hs.get(pos + 1)?;
    let ext_total = u16::from_be_bytes([ext_hi, ext_lo]) as usize;
    pos = pos.checked_add(2)?;
    let ext_end = pos.saturating_add(ext_total).min(hs_end);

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
            let mut epos = 2usize;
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
            let mut epos = 2usize;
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

    if sni.is_some() || alpn.is_some() {
        Some(TlsClientHelloInfo { sni, alpn })
    } else {
        None
    }
}

// ======================= 2. RFC 9001 / 9369 QUIC Initial Decryptor =======================

struct QuicCryptoReassembly {
    bytes: Vec<u8>,
    written: Vec<bool>,
    last_seen: Instant,
    done: bool,
}

impl QuicCryptoReassembly {
    fn new(now: Instant) -> Self {
        Self {
            bytes: Vec::with_capacity(2048),
            written: Vec::with_capacity(2048),
            last_seen: now,
            done: false,
        }
    }

    fn insert(&mut self, offset: usize, data: &[u8], now: Instant) {
        self.last_seen = now;
        if self.done || data.is_empty() || offset >= MAX_FLOW_REASSEMBLY_BYTES {
            return;
        }
        let copy_len = data
            .len()
            .min(MAX_FLOW_REASSEMBLY_BYTES.saturating_sub(offset));
        let end = offset + copy_len;
        if end > self.bytes.len() {
            self.bytes.resize(end, 0);
            self.written.resize(end, false);
        }
        self.bytes[offset..end].copy_from_slice(&data[..copy_len]);
        for f in &mut self.written[offset..end] {
            *f = true;
        }
    }

    fn contiguous_len(&self) -> usize {
        self.written.iter().take_while(|&&w| w).count()
    }
}

/// Stateful RFC 9001 (QUIC v1) & RFC 9369 (QUIC v2) Initial frame decryptor & CRYPTO reassembler.
pub struct QuicInitialDecryptor {
    streams: HashMap<Vec<u8>, QuicCryptoReassembly>,
}

impl QuicInitialDecryptor {
    pub fn new() -> Self {
        Self {
            streams: HashMap::new(),
        }
    }

    pub fn prune(&mut self) {
        let now = Instant::now();
        self.streams
            .retain(|_, s| now.duration_since(s.last_seen) < REASSEMBLY_TTL);
    }

    /// Attempts to decrypt a QUIC v1/v2 Client Initial UDP payload, reassemble its CRYPTO frames,
    /// and extract the embedded TLS 1.3 ClientHello SNI & ALPN.
    pub fn decrypt_and_extract_sni(&mut self, udp_payload: &[u8]) -> Option<TlsClientHelloInfo> {
        let (dcid, crypto_frames) = decrypt_quic_initial_packet(udp_payload)?;
        let now = Instant::now();

        // Fast path: single contiguous CRYPTO frame at offset 0
        if crypto_frames.len() == 1 && crypto_frames[0].0 == 0 {
            if let Some(info) = extract_client_hello_from_handshake(&crypto_frames[0].1) {
                return Some(info);
            }
        }

        if !self.streams.contains_key(&dcid) && self.streams.len() >= MAX_TRACKED_REASSEMBLY_FLOWS {
            self.prune();
            if self.streams.len() >= MAX_TRACKED_REASSEMBLY_FLOWS {
                return None;
            }
        }

        let entry = self
            .streams
            .entry(dcid)
            .or_insert_with(|| QuicCryptoReassembly::new(now));
        if entry.done {
            return None;
        }
        for (off, frag) in crypto_frames {
            entry.insert(off, &frag, now);
        }
        let avail = entry.contiguous_len();
        if let Some(info) = extract_client_hello_from_handshake(&entry.bytes[..avail]) {
            entry.done = true;
            return Some(info);
        }
        None
    }
}

pub type QuicCryptoChunk = (usize, Vec<u8>);
pub type DecryptedQuicInitial = (Vec<u8>, Vec<QuicCryptoChunk>);

/// Decrypts a single QUIC v1 (RFC 9001) or QUIC v2 (RFC 9369) Client Initial packet and extracts
/// `(dcid, Vec<(crypto_offset, crypto_data)>)`. Zero `.unwrap()` / `.expect()`.
pub fn decrypt_quic_initial_packet(pkt: &[u8]) -> Option<DecryptedQuicInitial> {
    if pkt.len() < 24 {
        return None;
    }
    let first_byte = pkt[0];
    // Long header (bit 7 = 1) & Fixed bit (bit 6 = 1)
    if (first_byte & 0xC0) != 0xC0 {
        return None;
    }
    let version = u32::from_be_bytes([pkt[1], pkt[2], pkt[3], pkt[4]]);
    let long_type = (first_byte >> 4) & 0x03;

    let (salt, key_label, iv_label, hp_label) = match version {
        QUIC_V1_VERSION if long_type == 0 => {
            (&QUIC_V1_INITIAL_SALT, b"quic key".as_slice(), b"quic iv".as_slice(), b"quic hp".as_slice())
        }
        QUIC_V2_VERSION if long_type == 1 => {
            (&QUIC_V2_INITIAL_SALT, b"quicv2 key".as_slice(), b"quicv2 iv".as_slice(), b"quicv2 hp".as_slice())
        }
        _ => return None,
    };

    let mut pos = 5usize;
    let dcid_len = *pkt.get(pos)? as usize;
    pos += 1;
    if dcid_len > 20 || pos + dcid_len > pkt.len() {
        return None;
    }
    let dcid = &pkt[pos..pos + dcid_len];
    pos += dcid_len;

    let scid_len = *pkt.get(pos)? as usize;
    pos += 1;
    if scid_len > 20 || pos + scid_len > pkt.len() {
        return None;
    }
    pos += scid_len;

    // Token length (QUIC varint) + token bytes
    let (token_len, used) = read_quic_varint(&pkt[pos..])?;
    pos = pos.checked_add(used)?.checked_add(token_len as usize)?;
    if pos >= pkt.len() {
        return None;
    }

    // Remaining Initial packet length (packet number + ciphertext + 16-byte GCM tag)
    let (pkt_rem_len, used) = read_quic_varint(&pkt[pos..])?;
    pos = pos.checked_add(used)?;
    let pn_offset = pos;
    let pkt_end = pn_offset.checked_add(pkt_rem_len as usize)?;
    if pkt_end > pkt.len() || pkt_rem_len < 20 {
        return None;
    }

    // Sample for header protection is 16 bytes starting at pn_offset + 4
    let sample_start = pn_offset.checked_add(4)?;
    let sample_end = sample_start.checked_add(16)?;
    if sample_end > pkt_end {
        return None;
    }
    let mut sample = [0u8; 16];
    sample.copy_from_slice(&pkt[sample_start..sample_end]);

    // Derive client Initial keys per RFC 9001 Section 5.2 / RFC 9369
    let initial_secret = hkdf_extract(salt, dcid);
    let client_initial_secret = hkdf_expand_label_32(&initial_secret, b"client in");
    let key = hkdf_expand_label_16(&client_initial_secret, key_label);
    let iv = hkdf_expand_label_12(&client_initial_secret, iv_label);
    let hp_key = hkdf_expand_label_16(&client_initial_secret, hp_label);

    // Remove header protection (AES-128-ECB)
    let mask = aes128_encrypt_block(&hp_key, &sample);
    let unprotected_first = first_byte ^ (mask[0] & 0x0F);
    let pn_len = ((unprotected_first & 0x03) as usize) + 1;
    if pn_offset + pn_len + 16 > pkt_end {
        return None;
    }

    let mut header = Vec::with_capacity(pn_offset + pn_len);
    header.push(unprotected_first);
    header.extend_from_slice(&pkt[1..pn_offset]);

    let mut pn_val: u64 = 0;
    for i in 0..pn_len {
        let b = pkt[pn_offset + i] ^ mask[1 + i];
        header.push(b);
        pn_val = (pn_val << 8) | (b as u64);
    }

    // Build 12-byte GCM nonce = IV XOR left-padded packet number
    let mut nonce = iv;
    let pn_be = pn_val.to_be_bytes();
    for i in 0..8 {
        nonce[4 + i] ^= pn_be[i];
    }

    let ct_and_tag = &pkt[pn_offset + pn_len..pkt_end];
    if ct_and_tag.len() < 16 {
        return None;
    }
    let ct_len = ct_and_tag.len() - 16;
    let ciphertext = &ct_and_tag[..ct_len];
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&ct_and_tag[ct_len..]);

    let plaintext = aes128_gcm_decrypt(&key, &nonce, &header, ciphertext, &tag)?;
    let frames = extract_quic_crypto_frames(&plaintext);
    if frames.is_empty() {
        return None;
    }
    Some((dcid.to_vec(), frames))
}

fn extract_quic_crypto_frames(plaintext: &[u8]) -> Vec<(usize, Vec<u8>)> {
    let mut out = Vec::new();
    let mut pos = 0usize;

    while pos < plaintext.len() {
        let frame_type = plaintext[pos];
        pos += 1;
        match frame_type {
            // PADDING (0x00) or PING (0x01)
            0x00 | 0x01 => continue,
            // CRYPTO (0x06): offset (varint), length (varint), data
            0x06 => {
                let Some((offset, u1)) = read_quic_varint(&plaintext[pos..]) else {
                    break;
                };
                pos += u1;
                let Some((len, u2)) = read_quic_varint(&plaintext[pos..]) else {
                    break;
                };
                pos += u2;
                let Some(end) = pos.checked_add(len as usize) else {
                    break;
                };
                if end > plaintext.len() {
                    break;
                }
                out.push((offset as usize, plaintext[pos..end].to_vec()));
                pos = end;
            }
            // ACK (0x02 / 0x03): skip safely
            0x02 | 0x03 => {
                let Some((_, u1)) = read_quic_varint(&plaintext[pos..]) else {
                    break;
                };
                pos += u1;
                let Some((_, u2)) = read_quic_varint(&plaintext[pos..]) else {
                    break;
                };
                pos += u2;
                let Some((range_count, u3)) = read_quic_varint(&plaintext[pos..]) else {
                    break;
                };
                pos += u3;
                let Some((_, u4)) = read_quic_varint(&plaintext[pos..]) else {
                    break;
                };
                pos += u4;
                for _ in 0..range_count.min(64) {
                    let Some((_, g)) = read_quic_varint(&plaintext[pos..]) else {
                        return out;
                    };
                    pos += g;
                    let Some((_, r)) = read_quic_varint(&plaintext[pos..]) else {
                        return out;
                    };
                    pos += r;
                }
                if frame_type == 0x03 {
                    for _ in 0..3 {
                        let Some((_, e)) = read_quic_varint(&plaintext[pos..]) else {
                            return out;
                        };
                        pos += e;
                    }
                }
            }
            // Unknown frame type in Initial packet -> stop safely
            _ => break,
        }
    }

    out
}

fn read_quic_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    let prefix = first >> 6;
    match prefix {
        0 => Some(((first & 0x3F) as u64, 1)),
        1 => {
            if buf.len() < 2 {
                return None;
            }
            let v = (((first & 0x3F) as u64) << 8) | (buf[1] as u64);
            Some((v, 2))
        }
        2 => {
            if buf.len() < 4 {
                return None;
            }
            let v = (((first & 0x3F) as u64) << 24)
                | ((buf[1] as u64) << 16)
                | ((buf[2] as u64) << 8)
                | (buf[3] as u64);
            Some((v, 4))
        }
        _ => {
            if buf.len() < 8 {
                return None;
            }
            let v = (((first & 0x3F) as u64) << 56)
                | ((buf[1] as u64) << 48)
                | ((buf[2] as u64) << 40)
                | ((buf[3] as u64) << 32)
                | ((buf[4] as u64) << 24)
                | ((buf[5] as u64) << 16)
                | ((buf[6] as u64) << 8)
                | (buf[7] as u64);
            Some((v, 8))
        }
    }
}

// ======================= Pure-Rust SHA-256 / HKDF / AES-128-GCM =======================

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 64];
    for chunk in padded.as_chunks::<64>().0 {
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha256(key);
        k_block[..32].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = Vec::with_capacity(64 + data.len());
    for b in k_block {
        ipad.push(b ^ 0x36);
    }
    ipad.extend_from_slice(data);
    let inner = sha256(&ipad);

    let mut opad = Vec::with_capacity(64 + 32);
    for b in k_block {
        opad.push(b ^ 0x5c);
    }
    opad.extend_from_slice(&inner);
    sha256(&opad)
}

fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    hmac_sha256(salt, ikm)
}

fn hkdf_expand_label(prk: &[u8; 32], label: &[u8], out_len: u16) -> [u8; 32] {
    let full_label_len = 6 + label.len();
    let mut info = Vec::with_capacity(2 + 1 + full_label_len + 1 + 1);
    info.extend_from_slice(&out_len.to_be_bytes());
    info.push(full_label_len as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(0); // empty context
    info.push(1); // HKDF counter byte 0x01 (out_len <= 32)
    hmac_sha256(prk, &info)
}

fn hkdf_expand_label_32(prk: &[u8; 32], label: &[u8]) -> [u8; 32] {
    hkdf_expand_label(prk, label, 32)
}

fn hkdf_expand_label_16(prk: &[u8; 32], label: &[u8]) -> [u8; 16] {
    let full = hkdf_expand_label(prk, label, 16);
    let mut out = [0u8; 16];
    out.copy_from_slice(&full[..16]);
    out
}

fn hkdf_expand_label_12(prk: &[u8; 32], label: &[u8]) -> [u8; 12] {
    let full = hkdf_expand_label(prk, label, 12);
    let mut out = [0u8; 12];
    out.copy_from_slice(&full[..12]);
    out
}

const AES_SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

const AES_RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

fn aes128_expand_key(key: &[u8; 16]) -> [[u8; 16]; 11] {
    let mut rk = [[0u8; 16]; 11];
    rk[0] = *key;
    for r in 1..=10 {
        let prev = rk[r - 1];
        let mut cur = [0u8; 16];
        cur[0] = prev[0] ^ AES_SBOX[prev[13] as usize] ^ AES_RCON[r - 1];
        cur[1] = prev[1] ^ AES_SBOX[prev[14] as usize];
        cur[2] = prev[2] ^ AES_SBOX[prev[15] as usize];
        cur[3] = prev[3] ^ AES_SBOX[prev[12] as usize];
        for i in 4..16 {
            cur[i] = prev[i] ^ cur[i - 4];
        }
        rk[r] = cur;
    }
    rk
}

fn xtime(x: u8) -> u8 {
    (x << 1) ^ (if (x & 0x80) != 0 { 0x1b } else { 0x00 })
}

fn aes128_encrypt_with_rk(rk: &[[u8; 16]; 11], input: &[u8; 16]) -> [u8; 16] {
    let mut s = *input;
    for i in 0..16 {
        s[i] ^= rk[0][i];
    }

    for (round, round_key) in rk.iter().enumerate().skip(1) {
        // SubBytes
        for b in &mut s {
            *b = AES_SBOX[*b as usize];
        }
        // ShiftRows
        let t1 = s[1];
        s[1] = s[5];
        s[5] = s[9];
        s[9] = s[13];
        s[13] = t1;

        s.swap(2, 10);
        s.swap(6, 14);

        let t3 = s[15];
        s[15] = s[11];
        s[11] = s[7];
        s[7] = s[3];
        s[3] = t3;

        // MixColumns (skip on final round)
        if round < 10 {
            for col in 0..4 {
                let i = col * 4;
                let a0 = s[i];
                let a1 = s[i + 1];
                let a2 = s[i + 2];
                let a3 = s[i + 3];
                let xor_all = a0 ^ a1 ^ a2 ^ a3;
                s[i] ^= xor_all ^ xtime(a0 ^ a1);
                s[i + 1] ^= xor_all ^ xtime(a1 ^ a2);
                s[i + 2] ^= xor_all ^ xtime(a2 ^ a3);
                s[i + 3] ^= xor_all ^ xtime(a3 ^ a0);
            }
        }

        // AddRoundKey
        for i in 0..16 {
            s[i] ^= round_key[i];
        }
    }
    s
}

fn aes128_encrypt_block(key: &[u8; 16], block: &[u8; 16]) -> [u8; 16] {
    let rk = aes128_expand_key(key);
    aes128_encrypt_with_rk(&rk, block)
}

fn gf128_mul(x: u128, y: u128) -> u128 {
    let mut z: u128 = 0;
    let mut v = y;
    for i in 0..128 {
        if ((x >> (127 - i)) & 1) != 0 {
            z ^= v;
        }
        let lsb = v & 1;
        v >>= 1;
        if lsb != 0 {
            v ^= 0xe100_0000_0000_0000_0000_0000_0000_0000u128;
        }
    }
    z
}

fn ghash(h: u128, aad: &[u8], ct: &[u8]) -> [u8; 16] {
    let mut y: u128 = 0;

    let mut feed_blocks = |data: &[u8]| {
        for chunk in data.chunks(16) {
            let mut blk = [0u8; 16];
            blk[..chunk.len()].copy_from_slice(chunk);
            y ^= u128::from_be_bytes(blk);
            y = gf128_mul(y, h);
        }
    };

    feed_blocks(aad);
    feed_blocks(ct);

    let mut len_blk = [0u8; 16];
    len_blk[..8].copy_from_slice(&((aad.len() as u64).wrapping_mul(8)).to_be_bytes());
    len_blk[8..].copy_from_slice(&((ct.len() as u64).wrapping_mul(8)).to_be_bytes());
    y ^= u128::from_be_bytes(len_blk);
    y = gf128_mul(y, h);

    y.to_be_bytes()
}

fn aes128_gcm_decrypt(
    key: &[u8; 16],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; 16],
) -> Option<Vec<u8>> {
    let rk = aes128_expand_key(key);
    let h_bytes = aes128_encrypt_with_rk(&rk, &[0u8; 16]);
    let h = u128::from_be_bytes(h_bytes);

    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[15] = 1;

    // Verify GHASH authentication tag
    let s = ghash(h, aad, ciphertext);
    let ej0 = aes128_encrypt_with_rk(&rk, &j0);
    let mut diff: u8 = 0;
    for i in 0..16 {
        diff |= (s[i] ^ ej0[i]) ^ tag[i];
    }
    if diff != 0 {
        return None;
    }

    // AES-128-CTR decryption starting at counter = 2
    let mut plaintext = Vec::with_capacity(ciphertext.len());
    let mut ctr: u32 = 2;
    let mut ctr_blk = j0;
    for chunk in ciphertext.chunks(16) {
        ctr_blk[12..16].copy_from_slice(&ctr.to_be_bytes());
        let ks = aes128_encrypt_with_rk(&rk, &ctr_blk);
        for (i, &c) in chunk.iter().enumerate() {
            plaintext.push(c ^ ks[i]);
        }
        ctr = ctr.wrapping_add(1);
    }

    Some(plaintext)
}

// ======================= 3. Background Reverse PTR Enricher =======================

/// Deduplicated non-blocking reverse PTR lookup worker backed by `hickory-resolver`.
pub async fn run_ptr_enricher(
    state: Arc<RwLock<AppState>>,
    mut rx: mpsc::Receiver<IpAddr>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let resolver = match TokioAsyncResolver::tokio_from_system_conf() {
        Ok(r) => r,
        Err(_) => {
            let mut opts = ResolverOpts::default();
            opts.timeout = Duration::from_secs(2);
            opts.attempts = 1;
            TokioAsyncResolver::tokio(ResolverConfig::cloudflare(), opts)
        }
    };

    {
        let mut guard = state.write().await;
        guard.push_event(
            EventSeverity::Info,
            "PTR",
            "Background reverse-PTR & offline ASN enricher active",
        );
    }

    let mut seen: HashMap<IpAddr, Instant> = HashMap::new();
    let cooldown = Duration::from_secs(1800);

    loop {
        let maybe_ip = tokio::select! {
            v = rx.recv() => v,
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
        };

        let Some(ip) = maybe_ip else {
            break;
        };

        let now = Instant::now();
        if let Some(&prev) = seen.get(&ip) {
            if now.duration_since(prev) < cooldown {
                continue;
            }
        }
        if seen.len() >= 4096 {
            seen.retain(|_, t| now.duration_since(*t) < cooldown);
            if seen.len() >= 4096 {
                seen.clear();
            }
        }
        seen.insert(ip, now);

        let res_clone = resolver.clone();
        let state_clone = state.clone();
        tokio::spawn(async move {
            if let Ok(Ok(lookup)) =
                timeout(Duration::from_secs(2), res_clone.reverse_lookup(ip)).await
            {
                if let Some(name) = lookup.iter().next() {
                    let host = name
                        .to_utf8()
                        .trim_end_matches('.')
                        .to_ascii_lowercase();
                    if !host.is_empty() {
                        let mut guard = state_clone.write().await;
                        guard.insert_ptr_cache(ip, host);
                    }
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_decode(s: &str) -> Vec<u8> {
        let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        let mut out = Vec::with_capacity(clean.len() / 2);
        let bytes = clean.as_bytes();
        let mut i = 0;
        while i + 1 < bytes.len() {
            let pair = std::str::from_utf8(&bytes[i..i + 2]).unwrap_or("00");
            let val = u8::from_str_radix(pair, 16).unwrap_or(0);
            out.push(val);
            i += 2;
        }
        out
    }

    #[test]
    fn rfc9001_appendix_a1_key_derivation() {
        let dcid = hex_decode("8394c8f03e515708");
        let initial_secret = hkdf_extract(&QUIC_V1_INITIAL_SALT, &dcid);
        let client_secret = hkdf_expand_label_32(&initial_secret, b"client in");
        let key = hkdf_expand_label_16(&client_secret, b"quic key");
        let iv = hkdf_expand_label_12(&client_secret, b"quic iv");
        let hp = hkdf_expand_label_16(&client_secret, b"quic hp");

        assert_eq!(key.as_slice(), hex_decode("1f369613dd76d5467730efcbe3b1a22d").as_slice());
        assert_eq!(iv.as_slice(), hex_decode("fa044b2f42a3fd3b46fb255c").as_slice());
        assert_eq!(hp.as_slice(), hex_decode("9f50449e04a0e810283a1e9933adedd2").as_slice());
    }

    #[test]
    fn reassembles_multi_segment_tls_client_hello() {
        // Synthetic TLS 1.3 ClientHello with SNI "pq.example.com" split across 2 TCP segments
        let host = b"pq.example.com";
        let mut sni_ext = Vec::new();
        let list_len = (1 + 2 + host.len()) as u16;
        sni_ext.extend_from_slice(&0x0000u16.to_be_bytes());
        sni_ext.extend_from_slice(&(2 + list_len).to_be_bytes());
        sni_ext.extend_from_slice(&list_len.to_be_bytes());
        sni_ext.push(0x00);
        sni_ext.extend_from_slice(&(host.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(host);

        let mut ch_body = Vec::new();
        ch_body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy
        ch_body.extend_from_slice(&[0u8; 32]); // random
        ch_body.push(0); // session_id_len
        ch_body.extend_from_slice(&2u16.to_be_bytes());
        ch_body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        ch_body.push(1);
        ch_body.push(0); // compression
        ch_body.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        ch_body.extend_from_slice(&sni_ext);

        let mut hs = Vec::new();
        hs.push(0x01); // ClientHello
        let hl = ch_body.len();
        hs.push(((hl >> 16) & 0xFF) as u8);
        hs.push(((hl >> 8) & 0xFF) as u8);
        hs.push((hl & 0xFF) as u8);
        hs.extend_from_slice(&ch_body);

        let mut record = Vec::new();
        record.extend_from_slice(&[0x16, 0x03, 0x01]);
        record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        record.extend_from_slice(&hs);

        let split = record.len() / 2;
        let mut reasm = TcpClientHelloReassembler::new();
        let src = IpAddr::V4(std::net::Ipv4Addr::new(192, 168, 1, 10));
        let dst = IpAddr::V4(std::net::Ipv4Addr::new(93, 184, 216, 34));

        assert!(reasm.feed(src, 50000, dst, 443, 1000, &record[..split]).is_none());
        let info = reasm.feed(src, 50000, dst, 443, 1000 + split as u32, &record[split..]);
        assert_eq!(info.and_then(|i| i.sni).as_deref(), Some("pq.example.com"));
    }
}
