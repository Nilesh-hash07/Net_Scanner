use serde::Serialize;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::OnceLock;

const GEO_ASN_ZST: &[u8] = include_bytes!("../../assets/geo_asn.tsv.zst");

#[derive(Debug, Clone, Serialize)]
pub struct GeoAsnInfo {
    pub asn: String,
    pub org: String,
    pub city: String,
    pub country: String,
    pub lat: f64,
    pub lon: f64,
}

struct RadixNode {
    children: [Option<usize>; 2],
    value: Option<GeoAsnInfo>,
}

impl RadixNode {
    fn new() -> Self {
        Self {
            children: [None, None],
            value: None,
        }
    }
}

/// Compact arena-allocated binary prefix trie for O(prefix_len) IPv4 CIDR longest-prefix-match.
struct RadixTrie {
    nodes: Vec<RadixNode>,
}

impl RadixTrie {
    fn new() -> Self {
        Self {
            nodes: vec![RadixNode::new()],
        }
    }

    fn insert(&mut self, ip: Ipv4Addr, prefix_len: u8, info: GeoAsnInfo) {
        let bits = u32::from(ip);
        let max_len = prefix_len.min(32);
        let mut cur = 0usize;
        for i in 0..max_len {
            let bit = ((bits >> (31 - i)) & 1) as usize;
            let next = match self.nodes[cur].children[bit] {
                Some(idx) => idx,
                None => {
                    let idx = self.nodes.len();
                    self.nodes.push(RadixNode::new());
                    self.nodes[cur].children[bit] = Some(idx);
                    idx
                }
            };
            cur = next;
        }
        self.nodes[cur].value = Some(info);
    }

    fn lookup(&self, ip: Ipv4Addr) -> Option<&GeoAsnInfo> {
        let bits = u32::from(ip);
        let mut cur = 0usize;
        let mut best: Option<&GeoAsnInfo> = self.nodes[0].value.as_ref();
        for i in 0..32 {
            let bit = ((bits >> (31 - i)) & 1) as usize;
            let Some(next) = self.nodes[cur].children[bit] else {
                break;
            };
            cur = next;
            if let Some(ref val) = self.nodes[cur].value {
                best = Some(val);
            }
        }
        best
    }
}

static TRIE: OnceLock<RadixTrie> = OnceLock::new();

fn get_trie() -> &'static RadixTrie {
    TRIE.get_or_init(|| {
        let mut trie = RadixTrie::new();
        let Ok(raw) = zstd::stream::decode_all(GEO_ASN_ZST) else {
            return trie;
        };
        let Ok(text) = std::str::from_utf8(&raw) else {
            return trie;
        };
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let cols: Vec<&str> = trimmed.split('\t').collect();
            if cols.len() < 7 {
                continue;
            }
            let Some((ip_s, plen_s)) = cols[0].split_once('/') else {
                continue;
            };
            let (Ok(ip), Ok(plen), Ok(lat), Ok(lon)) = (
                ip_s.parse::<Ipv4Addr>(),
                plen_s.parse::<u8>(),
                cols[5].parse::<f64>(),
                cols[6].parse::<f64>(),
            ) else {
                continue;
            };
            trie.insert(
                ip,
                plen,
                GeoAsnInfo {
                    asn: cols[1].to_string(),
                    org: cols[2].to_string(),
                    city: cols[3].to_string(),
                    country: cols[4].to_string(),
                    lat,
                    lon,
                },
            );
        }
        trie
    })
}

/// Pre-warms the offline radix trie at startup so first flow lookup is instant.
pub fn init_geo_asn() {
    let _ = get_trie();
}

pub fn lookup_ip(ip: IpAddr) -> Option<GeoAsnInfo> {
    let v4 = match ip {
        IpAddr::V4(v4) => v4,
        IpAddr::V6(v6) => v6.to_ipv4_mapped()?,
    };
    if v4.is_private()
        || v4.is_loopback()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_multicast()
        || v4.is_broadcast()
    {
        return None;
    }
    get_trie().lookup(v4).cloned()
}
