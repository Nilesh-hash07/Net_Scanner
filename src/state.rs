use crate::net::geo_asn::{self, GeoAsnInfo};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

pub const TIER_10M_CAP: usize = 600; // 1s resolution x 10 min
pub const TIER_2H_CAP: usize = 720; // 10s resolution x 2 hours
pub const TIER_24H_CAP: usize = 1440; // 60s resolution x 24 hours
pub const EVENT_CAP: usize = 200;
pub const MAX_HOSTS: usize = 1024;
pub const MAX_DNS_CACHE: usize = 2048;
pub const MAX_PTR_CACHE: usize = 2048;
pub const MAX_CLIENT_DNS_CACHE: usize = 4096;
pub const MAX_SNI_CACHE: usize = 2048;
pub const MAX_FLOW_STATS: usize = 4096;
pub const MAX_IPFIX_FLOWS: usize = 1024;
pub const MAX_DEVICE_SPARKLINE: usize = 60;
pub const MAX_DEVICE_DOMAINS: usize = 48;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeviceAlias {
    pub name: String,
    #[serde(default)]
    pub role: String,
    #[serde(default)]
    pub pinned: bool,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct NetworkInfo {
    pub interface: String,
    pub local_ip: Option<Ipv4Addr>,
    pub local_ipv6: Option<String>,
    pub local_mac: Option<String>,
    pub cidr: String,
    pub prefix_len: u8,
    pub gateway_ip: Option<Ipv4Addr>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct WifiTelemetry {
    pub interface: String,
    pub ssid: Option<String>,
    pub bssid: Option<String>,
    pub freq_mhz: Option<u32>,
    pub channel_width: Option<String>,
    pub signal_dbm: Option<f64>,
    pub noise_dbm: Option<f64>,
    pub snr_db: Option<f64>,
    pub tx_bitrate_mbps: Option<f64>,
    pub rx_bitrate_mbps: Option<f64>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct GatewaySnmpInterface {
    pub index: u32,
    pub name: String,
    pub oper_up: bool,
    pub rx_mbps: f64,
    pub tx_mbps: f64,
    pub in_octets: u64,
    pub out_octets: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct GatewaySnmpTelemetry {
    pub gateway_ip: Ipv4Addr,
    pub sys_name: Option<String>,
    pub uptime_secs: Option<u64>,
    pub rx_mbps: f64,
    pub tx_mbps: f64,
    pub link_up: bool,
    pub reachable: bool,
    pub interfaces: Vec<GatewaySnmpInterface>,
    pub last_poll: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct IpfixStats {
    pub listen_port: u16,
    pub packets_received: u64,
    pub flows_decoded: u64,
    pub templates_cached: usize,
    pub exporter_ip: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct IpfixFlowEntry {
    pub key: String,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
    pub proto: u8,
    pub proto_name: String,
    pub in_bytes: u64,
    pub in_pkts: u64,
    pub out_bytes: u64,
    pub out_pkts: u64,
    pub device_key: Option<String>,
    pub device_mac: Option<String>,
    pub device_name: Option<String>,
    pub device_role: Option<String>,
    pub lan_ip: Option<Ipv4Addr>,
    pub remote_ip: IpAddr,
    pub remote_port: u16,
    pub domain: Option<String>,
    pub ptr: Option<String>,
    pub geo: Option<GeoAsnInfo>,
    pub last_seen: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ProtocolCounters {
    pub quic_bytes: u64,
    pub tls_bytes: u64,
    pub http_bytes: u64,
    pub dns_bytes: u64,
    pub ssh_bytes: u64,
    pub mdns_bytes: u64,
    pub other_bytes: u64,
    pub quic_pkts: u64,
    pub tls_pkts: u64,
    pub http_pkts: u64,
    pub dns_pkts: u64,
    pub ssh_pkts: u64,
    pub mdns_pkts: u64,
    pub other_pkts: u64,
}

impl ProtocolCounters {
    pub fn total_bytes(&self) -> u64 {
        self.quic_bytes
            .saturating_add(self.tls_bytes)
            .saturating_add(self.http_bytes)
            .saturating_add(self.dns_bytes)
            .saturating_add(self.ssh_bytes)
            .saturating_add(self.mdns_bytes)
            .saturating_add(self.other_bytes)
    }

    pub fn merge(&mut self, other: &ProtocolCounters) {
        self.quic_bytes = self.quic_bytes.saturating_add(other.quic_bytes);
        self.tls_bytes = self.tls_bytes.saturating_add(other.tls_bytes);
        self.http_bytes = self.http_bytes.saturating_add(other.http_bytes);
        self.dns_bytes = self.dns_bytes.saturating_add(other.dns_bytes);
        self.ssh_bytes = self.ssh_bytes.saturating_add(other.ssh_bytes);
        self.mdns_bytes = self.mdns_bytes.saturating_add(other.mdns_bytes);
        self.other_bytes = self.other_bytes.saturating_add(other.other_bytes);
        self.quic_pkts = self.quic_pkts.saturating_add(other.quic_pkts);
        self.tls_pkts = self.tls_pkts.saturating_add(other.tls_pkts);
        self.http_pkts = self.http_pkts.saturating_add(other.http_pkts);
        self.dns_pkts = self.dns_pkts.saturating_add(other.dns_pkts);
        self.ssh_pkts = self.ssh_pkts.saturating_add(other.ssh_pkts);
        self.mdns_pkts = self.mdns_pkts.saturating_add(other.mdns_pkts);
        self.other_pkts = self.other_pkts.saturating_add(other.other_pkts);
    }

    pub fn record_classified(
        &mut self,
        proto: u8,
        sport: u16,
        dport: u16,
        bytes: u64,
        pkts: u64,
        payload: Option<&[u8]>,
    ) {
        let p = payload.unwrap_or(&[]);
        match proto {
            // UDP
            17 => {
                if sport == 443 || dport == 443 || sport == 8443 || dport == 8443 || sport == 853 || dport == 853 {
                    self.quic_bytes = self.quic_bytes.saturating_add(bytes);
                    self.quic_pkts = self.quic_pkts.saturating_add(pkts);
                } else if sport == 53 || dport == 53 {
                    self.dns_bytes = self.dns_bytes.saturating_add(bytes);
                    self.dns_pkts = self.dns_pkts.saturating_add(pkts);
                } else if sport == 5353 || dport == 5353 {
                    self.mdns_bytes = self.mdns_bytes.saturating_add(bytes);
                    self.mdns_pkts = self.mdns_pkts.saturating_add(pkts);
                } else {
                    self.other_bytes = self.other_bytes.saturating_add(bytes);
                    self.other_pkts = self.other_pkts.saturating_add(pkts);
                }
            }
            // TCP
            6 => {
                let is_ssh = sport == 22 || dport == 22 || p.starts_with(b"SSH-");
                let is_dns = sport == 53 || dport == 53;
                let is_tls = sport == 443
                    || dport == 443
                    || sport == 8443
                    || dport == 8443
                    || sport == 853
                    || dport == 853
                    || sport == 993
                    || dport == 993
                    || sport == 995
                    || dport == 995
                    || sport == 465
                    || dport == 465
                    || (p.len() >= 5 && (p[0] == 0x16 || p[0] == 0x17) && p[1] == 0x03);
                let is_http = sport == 80
                    || dport == 80
                    || sport == 8080
                    || dport == 8080
                    || sport == 8000
                    || dport == 8000
                    || sport == 3000
                    || dport == 3000
                    || p.starts_with(b"HTTP/")
                    || p.starts_with(b"GET ")
                    || p.starts_with(b"POST ")
                    || p.starts_with(b"HEAD ");

                if is_ssh {
                    self.ssh_bytes = self.ssh_bytes.saturating_add(bytes);
                    self.ssh_pkts = self.ssh_pkts.saturating_add(pkts);
                } else if is_dns {
                    self.dns_bytes = self.dns_bytes.saturating_add(bytes);
                    self.dns_pkts = self.dns_pkts.saturating_add(pkts);
                } else if is_tls {
                    self.tls_bytes = self.tls_bytes.saturating_add(bytes);
                    self.tls_pkts = self.tls_pkts.saturating_add(pkts);
                } else if is_http {
                    self.http_bytes = self.http_bytes.saturating_add(bytes);
                    self.http_pkts = self.http_pkts.saturating_add(pkts);
                } else {
                    self.other_bytes = self.other_bytes.saturating_add(bytes);
                    self.other_pkts = self.other_pkts.saturating_add(pkts);
                }
            }
            _ => {
                self.other_bytes = self.other_bytes.saturating_add(bytes);
                self.other_pkts = self.other_pkts.saturating_add(pkts);
            }
        }
    }

    pub fn record_l7_label(&mut self, label: &str, bytes: u64, pkts: u64) {
        let up = label.to_ascii_uppercase();
        if up.starts_with("QUIC") {
            self.quic_bytes = self.quic_bytes.saturating_add(bytes);
            self.quic_pkts = self.quic_pkts.saturating_add(pkts);
        } else if up.starts_with("TLS") || up == "HTTPS" {
            self.tls_bytes = self.tls_bytes.saturating_add(bytes);
            self.tls_pkts = self.tls_pkts.saturating_add(pkts);
        } else if up.starts_with("HTTP") {
            self.http_bytes = self.http_bytes.saturating_add(bytes);
            self.http_pkts = self.http_pkts.saturating_add(pkts);
        } else if up == "DNS" {
            self.dns_bytes = self.dns_bytes.saturating_add(bytes);
            self.dns_pkts = self.dns_pkts.saturating_add(pkts);
        } else if up == "MDNS" {
            self.mdns_bytes = self.mdns_bytes.saturating_add(bytes);
            self.mdns_pkts = self.mdns_pkts.saturating_add(pkts);
        } else if up == "SSH" {
            self.ssh_bytes = self.ssh_bytes.saturating_add(bytes);
            self.ssh_pkts = self.ssh_pkts.saturating_add(pkts);
        } else {
            self.other_bytes = self.other_bytes.saturating_add(bytes);
            self.other_pkts = self.other_pkts.saturating_add(pkts);
        }
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct FlowWaterfall {
    pub dns_ms: Option<f64>,
    pub tcp_ms: Option<f64>,
    pub tls_ms: Option<f64>,
    pub alpn: Option<String>,
    pub protocol: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReplayFlowSummary {
    pub process: String,
    pub remote: String,
    pub domain: Option<String>,
    pub protocol: String,
    pub bytes: u64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct TelemetryPoint {
    pub timestamp: DateTime<Utc>,
    pub rx_mbps: f64,
    pub tx_mbps: f64,
    pub rx_pps: f64,
    pub tx_pps: f64,
    pub rx_drops: u64,
    pub tx_drops: u64,
    pub rx_errors: u64,
    pub tx_errors: u64,
    pub gateway_rtt_ms: Option<f64>,
    pub gateway_jitter_ms: Option<f64>,
    pub dns_rtt_ms: Option<f64>,
    pub tcp_retrans: u64,
    pub wifi_signal_dbm: Option<f64>,
    pub wifi_snr_db: Option<f64>,
    pub active_flows: usize,
    pub top_flows: Vec<ReplayFlowSummary>,
}

#[derive(Debug, Clone, Default)]
struct RollupAccum {
    count: u32,
    rx_mbps: f64,
    tx_mbps: f64,
    rx_pps: f64,
    tx_pps: f64,
    rx_drops: u64,
    tx_drops: u64,
    rx_errors: u64,
    tx_errors: u64,
    gw_rtt_sum: f64,
    gw_rtt_cnt: u32,
    gw_jit_sum: f64,
    gw_jit_cnt: u32,
    dns_rtt_sum: f64,
    dns_rtt_cnt: u32,
    tcp_retrans: u64,
    wifi_sig_sum: f64,
    wifi_sig_cnt: u32,
    wifi_snr_sum: f64,
    wifi_snr_cnt: u32,
    last_active_flows: usize,
    last_top_flows: Vec<ReplayFlowSummary>,
}

impl RollupAccum {
    fn add(&mut self, p: &TelemetryPoint) {
        self.count += 1;
        self.rx_mbps += p.rx_mbps;
        self.tx_mbps += p.tx_mbps;
        self.rx_pps += p.rx_pps;
        self.tx_pps += p.tx_pps;
        self.rx_drops = p.rx_drops;
        self.tx_drops = p.tx_drops;
        self.rx_errors = p.rx_errors;
        self.tx_errors = p.tx_errors;
        if let Some(v) = p.gateway_rtt_ms {
            self.gw_rtt_sum += v;
            self.gw_rtt_cnt += 1;
        }
        if let Some(v) = p.gateway_jitter_ms {
            self.gw_jit_sum += v;
            self.gw_jit_cnt += 1;
        }
        if let Some(v) = p.dns_rtt_ms {
            self.dns_rtt_sum += v;
            self.dns_rtt_cnt += 1;
        }
        self.tcp_retrans = self.tcp_retrans.saturating_add(p.tcp_retrans);
        if let Some(v) = p.wifi_signal_dbm {
            self.wifi_sig_sum += v;
            self.wifi_sig_cnt += 1;
        }
        if let Some(v) = p.wifi_snr_db {
            self.wifi_snr_sum += v;
            self.wifi_snr_cnt += 1;
        }
        self.last_active_flows = p.active_flows;
        if !p.top_flows.is_empty() {
            self.last_top_flows = p.top_flows.clone();
        }
    }

    fn finish_and_reset(&mut self, ts: DateTime<Utc>) -> TelemetryPoint {
        let c = self.count.max(1) as f64;
        let pt = TelemetryPoint {
            timestamp: ts,
            rx_mbps: self.rx_mbps / c,
            tx_mbps: self.tx_mbps / c,
            rx_pps: self.rx_pps / c,
            tx_pps: self.tx_pps / c,
            rx_drops: self.rx_drops,
            tx_drops: self.tx_drops,
            rx_errors: self.rx_errors,
            tx_errors: self.tx_errors,
            gateway_rtt_ms: if self.gw_rtt_cnt > 0 {
                Some(self.gw_rtt_sum / self.gw_rtt_cnt as f64)
            } else {
                None
            },
            gateway_jitter_ms: if self.gw_jit_cnt > 0 {
                Some(self.gw_jit_sum / self.gw_jit_cnt as f64)
            } else {
                None
            },
            dns_rtt_ms: if self.dns_rtt_cnt > 0 {
                Some(self.dns_rtt_sum / self.dns_rtt_cnt as f64)
            } else {
                None
            },
            tcp_retrans: self.tcp_retrans,
            wifi_signal_dbm: if self.wifi_sig_cnt > 0 {
                Some(self.wifi_sig_sum / self.wifi_sig_cnt as f64)
            } else {
                None
            },
            wifi_snr_db: if self.wifi_snr_cnt > 0 {
                Some(self.wifi_snr_sum / self.wifi_snr_cnt as f64)
            } else {
                None
            },
            active_flows: self.last_active_flows,
            top_flows: std::mem::take(&mut self.last_top_flows),
        };
        *self = Self::default();
        pt
    }
}

pub struct MultiResHistory {
    pub tier_10m: VecDeque<TelemetryPoint>,
    pub tier_2h: VecDeque<TelemetryPoint>,
    pub tier_24h: VecDeque<TelemetryPoint>,
    accum_10s: RollupAccum,
    accum_60s: RollupAccum,
}

impl MultiResHistory {
    pub fn new() -> Self {
        Self {
            tier_10m: VecDeque::with_capacity(TIER_10M_CAP),
            tier_2h: VecDeque::with_capacity(TIER_2H_CAP),
            tier_24h: VecDeque::with_capacity(TIER_24H_CAP),
            accum_10s: RollupAccum::default(),
            accum_60s: RollupAccum::default(),
        }
    }

    pub fn push_1s(&mut self, pt: TelemetryPoint) {
        let ts = pt.timestamp;
        self.accum_10s.add(&pt);

        if self.tier_10m.len() >= TIER_10M_CAP {
            self.tier_10m.pop_front();
        }
        self.tier_10m.push_back(pt);

        if self.accum_10s.count >= 10 {
            let avg_10s = self.accum_10s.finish_and_reset(ts);
            self.accum_60s.add(&avg_10s);
            if self.tier_2h.len() >= TIER_2H_CAP {
                self.tier_2h.pop_front();
            }
            self.tier_2h.push_back(avg_10s);

            if self.accum_60s.count >= 6 {
                let avg_60s = self.accum_60s.finish_and_reset(ts);
                if self.tier_24h.len() >= TIER_24H_CAP {
                    self.tier_24h.pop_front();
                }
                self.tier_24h.push_back(avg_60s);
            }
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct MultiResSnapshot {
    pub tier_10m: Vec<TelemetryPoint>,
    pub tier_2h: Vec<TelemetryPoint>,
    pub tier_24h: Vec<TelemetryPoint>,
}

#[derive(Debug, Clone, Serialize)]
pub struct InterfaceSummary {
    pub name: String,
    pub rx_mbps: f64,
    pub tx_mbps: f64,
    pub rx_pps: f64,
    pub tx_pps: f64,
    pub drops: u64,
    pub errors: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct SocketEntry {
    pub proto: String,
    pub l7_protocol: String,
    pub pid: Option<u32>,
    pub process_name: String,
    pub process_path: Option<String>,
    pub local_ip: String,
    pub local_port: u16,
    pub remote_ip: String,
    pub remote_port: u16,
    pub sni_or_domain: Option<String>,
    pub state: String,
    pub bytes: u64,
    pub packets: u64,
    pub inode: u64,
    pub waterfall: Option<FlowWaterfall>,
    pub geo: Option<GeoAsnInfo>,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct FlowCounter {
    pub bytes: u64,
    pub packets: u64,
    pub last_seen: Option<Instant>,
}

#[derive(Debug, Clone)]
pub struct DnsCacheEntry {
    pub domain: String,
    pub expires_at: Instant,
}

#[derive(Debug, Clone)]
pub struct SniCacheEntry {
    pub hostname: String,
    pub last_seen: Instant,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct PortInfo {
    pub port: u16,
    pub service: String,
    pub banner: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
pub enum HostStatus {
    Active,
    Stale,
    Offline,
}

#[derive(Debug, Clone, Serialize)]
pub struct DeviceSparkPoint {
    pub timestamp: DateTime<Utc>,
    pub rx_bps: u64,
    pub tx_bps: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct DomainTraffic {
    pub domain: String,
    pub bytes: u64,
    pub asn: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct HostEntry {
    pub key: String,
    pub ip: Option<Ipv4Addr>,
    pub mac: Option<String>,
    pub name: Option<String>,
    pub role: Option<String>,
    pub pinned: bool,
    pub registered: bool,
    pub online: bool,
    pub vendor: Option<String>,
    pub hostname: Option<String>,
    pub device_type: Option<String>,
    pub ports: Vec<PortInfo>,
    pub rtt_ms: Option<f64>,
    pub status: HostStatus,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub metadata: Vec<String>,
    pub is_gateway: bool,
    pub is_local: bool,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_bps: u64,
    pub tx_bps: u64,
    pub sparkline: Vec<DeviceSparkPoint>,
    pub top_domains: Vec<DomainTraffic>,
}

impl HostEntry {
    pub fn display_name(&self) -> String {
        if let Some(ref alias) = self.name {
            if !alias.is_empty() {
                return alias.clone();
            }
        }
        if let Some(ref hn) = self.hostname {
            if !hn.is_empty() {
                return hn.clone();
            }
        }
        if !self.registered && self.mac.is_some() {
            return "[UNREGISTERED]".to_string();
        }
        self.ip
            .map(|i| i.to_string())
            .or_else(|| self.mac.clone())
            .unwrap_or_else(|| "Unknown".to_string())
    }
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq, Default)]
pub enum WanStatus {
    Online,
    Degraded,
    #[default]
    Offline,
}

impl WanStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            WanStatus::Online => "ONLINE",
            WanStatus::Degraded => "DEGRADED",
            WanStatus::Offline => "OFFLINE",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct DnsProbeResult {
    pub target: String,
    pub rtt_ms: Option<f64>,
    pub loss_pct: f64,
    pub ok: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct HopInfo {
    pub ttl: u8,
    pub ip: Option<String>,
    pub rtt_ms: Option<f64>,
    pub loss_pct: f64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct WanTelemetry {
    pub status: WanStatus,
    pub gateway_rtt_ms: Option<f64>,
    pub gateway_jitter_ms: Option<f64>,
    pub gateway_loss_pct: f64,
    pub dns_probes: Vec<DnsProbeResult>,
    pub hops: Vec<HopInfo>,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
pub enum EventSeverity {
    Info,
    Good,
    Warn,
}

#[derive(Debug, Clone, Serialize)]
pub struct TelemetryEvent {
    pub timestamp: DateTime<Utc>,
    pub severity: EventSeverity,
    pub kind: String,
    pub message: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct PcapStats {
    pub packets_buffered: usize,
    pub bytes_buffered: usize,
    pub capacity_bytes: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct StateSnapshot {
    pub network: NetworkInfo,
    pub wifi: Option<WifiTelemetry>,
    pub gateway_snmp: Option<GatewaySnmpTelemetry>,
    pub ipfix_stats: IpfixStats,
    pub ipfix_flows: Vec<IpfixFlowEntry>,
    pub protocols: ProtocolCounters,
    pub has_raw_cap: bool,
    pub passive_only: bool,
    pub web_port: u16,
    pub current_point: TelemetryPoint,
    pub history: MultiResSnapshot,
    pub interfaces: Vec<InterfaceSummary>,
    pub wan: WanTelemetry,
    pub hosts: Vec<HostEntry>,
    pub sockets: Vec<SocketEntry>,
    pub events: Vec<TelemetryEvent>,
    pub pcap_stats: PcapStats,
    pub scan_in_progress: bool,
    pub tcp_retrans_total: u64,
}

pub struct AppState {
    pub network: NetworkInfo,
    pub wifi: Option<WifiTelemetry>,
    pub gateway_snmp: Option<GatewaySnmpTelemetry>,
    pub ipfix_stats: IpfixStats,
    pub ipfix_flows: HashMap<String, IpfixFlowEntry>,
    pub protocols: ProtocolCounters,
    pub has_raw_cap: bool,
    pub passive_only: bool,
    pub web_port: u16,
    pub current_point: TelemetryPoint,
    pub history: MultiResHistory,
    pub interfaces: Vec<InterfaceSummary>,
    pub wan: WanTelemetry,
    pub hosts: BTreeMap<String, HostEntry>,
    pub ip_to_host_key: HashMap<Ipv4Addr, String>,
    pub device_registry: HashMap<String, DeviceAlias>,
    pub device_domain_totals: HashMap<String, HashMap<String, (u64, Option<String>)>>,
    pub device_interval_bytes: HashMap<String, (u64, u64)>,
    pub sockets: Vec<SocketEntry>,
    pub events: VecDeque<TelemetryEvent>,
    pub dns_cache: HashMap<IpAddr, DnsCacheEntry>,
    pub ptr_cache: HashMap<IpAddr, DnsCacheEntry>,
    pub client_dns_cache: HashMap<(IpAddr, IpAddr), DnsCacheEntry>,
    pub recent_dns_rtt: HashMap<IpAddr, (f64, Instant)>,
    pub sni_by_flow: HashMap<(IpAddr, u16), SniCacheEntry>,
    pub sni_by_ip: HashMap<IpAddr, SniCacheEntry>,
    pub flow_counters: HashMap<(u16, IpAddr, u16), FlowCounter>,
    pub flow_waterfalls: HashMap<(u16, IpAddr, u16), (FlowWaterfall, Instant)>,
    pub pcap_stats: PcapStats,
    pub scan_in_progress: bool,
    pub tcp_retrans_total: u64,
}

impl AppState {
    pub fn new(
        has_raw_cap: bool,
        passive_only: bool,
        web_port: u16,
        pcap_cap: usize,
        netflow_port: u16,
    ) -> Self {
        Self {
            network: NetworkInfo::default(),
            wifi: None,
            gateway_snmp: None,
            ipfix_stats: IpfixStats {
                listen_port: netflow_port,
                ..Default::default()
            },
            ipfix_flows: HashMap::new(),
            protocols: ProtocolCounters::default(),
            has_raw_cap,
            passive_only,
            web_port,
            current_point: TelemetryPoint {
                timestamp: Utc::now(),
                ..Default::default()
            },
            history: MultiResHistory::new(),
            interfaces: Vec::new(),
            wan: WanTelemetry::default(),
            hosts: BTreeMap::new(),
            ip_to_host_key: HashMap::new(),
            device_registry: HashMap::new(),
            device_domain_totals: HashMap::new(),
            device_interval_bytes: HashMap::new(),
            sockets: Vec::new(),
            events: VecDeque::with_capacity(EVENT_CAP),
            dns_cache: HashMap::new(),
            ptr_cache: HashMap::new(),
            client_dns_cache: HashMap::new(),
            recent_dns_rtt: HashMap::new(),
            sni_by_flow: HashMap::new(),
            sni_by_ip: HashMap::new(),
            flow_counters: HashMap::new(),
            flow_waterfalls: HashMap::new(),
            pcap_stats: PcapStats {
                packets_buffered: 0,
                bytes_buffered: 0,
                capacity_bytes: pcap_cap,
            },
            scan_in_progress: false,
            tcp_retrans_total: 0,
        }
    }

    pub fn push_event(
        &mut self,
        severity: EventSeverity,
        kind: impl Into<String>,
        message: impl Into<String>,
    ) {
        if self.events.len() >= EVENT_CAP {
            self.events.pop_front();
        }
        self.events.push_back(TelemetryEvent {
            timestamp: Utc::now(),
            severity,
            kind: kind.into(),
            message: message.into(),
        });
    }

    /// Pre-populates `AppState.hosts` with all known devices from `devices.json` marked `online: false`.
    pub fn preload_registry(&mut self, reg: HashMap<String, DeviceAlias>, vendor_fn: fn(&str) -> Option<String>) {
        let now = Utc::now();
        for (mac, alias) in reg {
            self.device_registry.insert(mac.clone(), alias.clone());
            if let Some(existing) = self.hosts.get_mut(&mac) {
                existing.name = Some(alias.name);
                existing.role = if alias.role.is_empty() {
                    None
                } else {
                    Some(alias.role)
                };
                existing.pinned = alias.pinned;
                existing.registered = true;
            } else {
                let vendor = vendor_fn(&mac);
                let role_opt = if alias.role.is_empty() {
                    None
                } else {
                    Some(alias.role.clone())
                };
                self.hosts.insert(
                    mac.clone(),
                    HostEntry {
                        key: mac.clone(),
                        ip: None,
                        mac: Some(mac),
                        name: Some(alias.name),
                        role: role_opt,
                        pinned: alias.pinned,
                        registered: true,
                        online: false,
                        vendor,
                        hostname: None,
                        device_type: None,
                        ports: Vec::new(),
                        rtt_ms: None,
                        status: HostStatus::Offline,
                        first_seen: now,
                        last_seen: now,
                        metadata: Vec::new(),
                        is_gateway: false,
                        is_local: false,
                        rx_bytes: 0,
                        tx_bytes: 0,
                        rx_bps: 0,
                        tx_bps: 0,
                        sparkline: Vec::new(),
                        top_domains: Vec::new(),
                    },
                );
            }
        }
    }

    /// Applies an inline device rename/alias update immediately to `device_registry`, `hosts`, and `ipfix_flows`.
    pub fn apply_device_alias(
        &mut self,
        mac: String,
        alias: DeviceAlias,
        vendor_fn: fn(&str) -> Option<String>,
    ) {
        self.device_registry.insert(mac.clone(), alias.clone());
        let role_opt = if alias.role.is_empty() {
            None
        } else {
            Some(alias.role.clone())
        };

        if let Some(host) = self.hosts.get_mut(&mac) {
            host.name = Some(alias.name.clone());
            host.role = role_opt.clone();
            host.pinned = alias.pinned;
            host.registered = true;
        } else {
            let now = Utc::now();
            self.hosts.insert(
                mac.clone(),
                HostEntry {
                    key: mac.clone(),
                    ip: None,
                    mac: Some(mac.clone()),
                    name: Some(alias.name.clone()),
                    role: role_opt.clone(),
                    pinned: alias.pinned,
                    registered: true,
                    online: false,
                    vendor: vendor_fn(&mac),
                    hostname: None,
                    device_type: None,
                    ports: Vec::new(),
                    rtt_ms: None,
                    status: HostStatus::Offline,
                    first_seen: now,
                    last_seen: now,
                    metadata: Vec::new(),
                    is_gateway: false,
                    is_local: false,
                    rx_bytes: 0,
                    tx_bytes: 0,
                    rx_bps: 0,
                    tx_bps: 0,
                    sparkline: Vec::new(),
                    top_domains: Vec::new(),
                },
            );
        }

        for flow in self.ipfix_flows.values_mut() {
            if flow.device_mac.as_deref() == Some(mac.as_str()) {
                flow.device_name = Some(alias.name.clone());
                flow.device_role = role_opt.clone();
            }
        }

        self.push_event(
            EventSeverity::Good,
            "REGISTRY",
            format!("Registered {} as '{}'", mac, alias.name),
        );
    }

    pub fn insert_dns_cache(
        &mut self,
        ip: IpAddr,
        domain: String,
        ttl_secs: u32,
        dns_rtt_ms: Option<f64>,
    ) {
        let now = Instant::now();
        if self.dns_cache.len() >= MAX_DNS_CACHE {
            self.dns_cache.retain(|_, v| v.expires_at > now);
            if self.dns_cache.len() >= MAX_DNS_CACHE {
                if let Some(k) = self.dns_cache.keys().next().copied() {
                    self.dns_cache.remove(&k);
                }
            }
        }
        let clamped_ttl = ttl_secs.clamp(30, 86_400) as u64;
        self.dns_cache.insert(
            ip,
            DnsCacheEntry {
                domain,
                expires_at: now + Duration::from_secs(clamped_ttl),
            },
        );
        if let Some(ms) = dns_rtt_ms {
            if self.recent_dns_rtt.len() >= MAX_DNS_CACHE {
                self.recent_dns_rtt
                    .retain(|_, (_, t)| now.duration_since(*t) < Duration::from_secs(300));
            }
            self.recent_dns_rtt.insert(ip, (ms, now));
        }
    }

    pub fn insert_client_dns(
        &mut self,
        client_ip: IpAddr,
        resolved_ip: IpAddr,
        domain: String,
        ttl_secs: u32,
    ) {
        let now = Instant::now();
        if self.client_dns_cache.len() >= MAX_CLIENT_DNS_CACHE {
            self.client_dns_cache.retain(|_, v| v.expires_at > now);
            if self.client_dns_cache.len() >= MAX_CLIENT_DNS_CACHE {
                self.client_dns_cache.clear();
            }
        }
        let clamped_ttl = ttl_secs.clamp(60, 86_400) as u64;
        self.client_dns_cache.insert(
            (client_ip, resolved_ip),
            DnsCacheEntry {
                domain: domain.clone(),
                expires_at: now + Duration::from_secs(clamped_ttl),
            },
        );
        self.insert_dns_cache(resolved_ip, domain.clone(), ttl_secs, None);

        // Backfill matching active IPFIX flows
        for flow in self.ipfix_flows.values_mut() {
            if flow.remote_ip == resolved_ip && flow.domain.is_none() {
                flow.domain = Some(domain.clone());
            }
        }
    }

    pub fn insert_ptr_cache(&mut self, ip: IpAddr, ptr: String) {
        let now = Instant::now();
        if self.ptr_cache.len() >= MAX_PTR_CACHE {
            self.ptr_cache.retain(|_, v| v.expires_at > now);
            if self.ptr_cache.len() >= MAX_PTR_CACHE {
                if let Some(k) = self.ptr_cache.keys().next().copied() {
                    self.ptr_cache.remove(&k);
                }
            }
        }
        self.ptr_cache.insert(
            ip,
            DnsCacheEntry {
                domain: ptr.clone(),
                expires_at: now + Duration::from_secs(3600),
            },
        );
        for flow in self.ipfix_flows.values_mut() {
            if flow.remote_ip == ip {
                flow.ptr = Some(ptr.clone());
                if flow.domain.is_none() {
                    flow.domain = Some(ptr.clone());
                }
            }
        }
    }

    pub fn lookup_dns_or_sni(&self, remote_ip: IpAddr, remote_port: u16) -> Option<String> {
        let now = Instant::now();
        if let Some(sni) = self.sni_by_flow.get(&(remote_ip, remote_port)) {
            if now.duration_since(sni.last_seen) < Duration::from_secs(900) {
                return Some(sni.hostname.clone());
            }
        }
        if let Some(sni) = self.sni_by_ip.get(&remote_ip) {
            if now.duration_since(sni.last_seen) < Duration::from_secs(900) {
                return Some(sni.hostname.clone());
            }
        }
        if let Some(dns) = self.dns_cache.get(&remote_ip) {
            if dns.expires_at > now {
                return Some(dns.domain.clone());
            }
        }
        if let Some(ptr) = self.ptr_cache.get(&remote_ip) {
            if ptr.expires_at > now {
                return Some(ptr.domain.clone());
            }
        }
        None
    }

    pub fn lookup_domain_for_client(
        &self,
        client_ip: Option<IpAddr>,
        remote_ip: IpAddr,
        remote_port: u16,
    ) -> (Option<String>, Option<String>) {
        let now = Instant::now();
        let ptr = self
            .ptr_cache
            .get(&remote_ip)
            .filter(|e| e.expires_at > now)
            .map(|e| e.domain.clone());

        if let Some(sni) = self.sni_by_flow.get(&(remote_ip, remote_port)) {
            if now.duration_since(sni.last_seen) < Duration::from_secs(900) {
                return (Some(sni.hostname.clone()), ptr);
            }
        }
        if let Some(cip) = client_ip {
            if let Some(cdns) = self.client_dns_cache.get(&(cip, remote_ip)) {
                if cdns.expires_at > now {
                    return (Some(cdns.domain.clone()), ptr);
                }
            }
        }
        if let Some(sni) = self.sni_by_ip.get(&remote_ip) {
            if now.duration_since(sni.last_seen) < Duration::from_secs(900) {
                return (Some(sni.hostname.clone()), ptr);
            }
        }
        if let Some(dns) = self.dns_cache.get(&remote_ip) {
            if dns.expires_at > now {
                return (Some(dns.domain.clone()), ptr);
            }
        }
        (ptr.clone(), ptr)
    }

    pub fn insert_sni(&mut self, remote_ip: IpAddr, remote_port: u16, hostname: String) {
        let now = Instant::now();
        if self.sni_by_flow.len() >= MAX_SNI_CACHE {
            self.sni_by_flow
                .retain(|_, v| now.duration_since(v.last_seen) < Duration::from_secs(900));
            if self.sni_by_flow.len() >= MAX_SNI_CACHE {
                self.sni_by_flow.clear();
            }
        }
        if self.sni_by_ip.len() >= MAX_SNI_CACHE {
            self.sni_by_ip
                .retain(|_, v| now.duration_since(v.last_seen) < Duration::from_secs(900));
            if self.sni_by_ip.len() >= MAX_SNI_CACHE {
                self.sni_by_ip.clear();
            }
        }
        self.sni_by_flow.insert(
            (remote_ip, remote_port),
            SniCacheEntry {
                hostname: hostname.clone(),
                last_seen: now,
            },
        );
        self.sni_by_ip.insert(
            remote_ip,
            SniCacheEntry {
                hostname: hostname.clone(),
                last_seen: now,
            },
        );
        for flow in self.ipfix_flows.values_mut() {
            if flow.remote_ip == remote_ip {
                flow.domain = Some(hostname.clone());
            }
        }
    }

    pub fn update_waterfall(
        &mut self,
        key: (u16, IpAddr, u16),
        tcp_ms: Option<f64>,
        tls_ms: Option<f64>,
        alpn: Option<String>,
        protocol: Option<&str>,
    ) {
        let now = Instant::now();
        if self.flow_waterfalls.len() >= MAX_FLOW_STATS {
            self.flow_waterfalls
                .retain(|_, (_, t)| now.duration_since(*t) < Duration::from_secs(300));
            if self.flow_waterfalls.len() >= MAX_FLOW_STATS {
                self.flow_waterfalls.clear();
            }
        }
        let dns_rtt = self
            .recent_dns_rtt
            .get(&key.1)
            .filter(|(_, t)| now.duration_since(*t) < Duration::from_secs(300))
            .map(|(ms, _)| *ms);

        let (wf, ts) = self
            .flow_waterfalls
            .entry(key)
            .or_insert_with(|| (FlowWaterfall::default(), now));
        *ts = now;
        if wf.dns_ms.is_none() && dns_rtt.is_some() {
            wf.dns_ms = dns_rtt;
        }
        if tcp_ms.is_some() {
            wf.tcp_ms = tcp_ms;
        }
        if tls_ms.is_some() {
            wf.tls_ms = tls_ms;
        }
        if alpn.is_some() {
            wf.alpn = alpn;
        }
        if let Some(p) = protocol {
            wf.protocol = p.to_string();
        }
    }

    pub fn record_flow_packet(
        &mut self,
        local_port: u16,
        remote_ip: IpAddr,
        remote_port: u16,
        len: u64,
    ) {
        let now = Instant::now();
        if self.flow_counters.len() >= MAX_FLOW_STATS {
            self.flow_counters.retain(|_, v| {
                v.last_seen
                    .map(|t| now.duration_since(t) < Duration::from_secs(120))
                    .unwrap_or(false)
            });
            if self.flow_counters.len() >= MAX_FLOW_STATS {
                self.flow_counters.clear();
            }
        }
        let entry = self
            .flow_counters
            .entry((local_port, remote_ip, remote_port))
            .or_default();
        entry.bytes = entry.bytes.saturating_add(len);
        entry.packets = entry.packets.saturating_add(1);
        entry.last_seen = Some(now);
    }

    pub fn is_lan_ipv4(&self, ip: Ipv4Addr) -> bool {
        if let Some(local_ip) = self.network.local_ip {
            let prefix = self.network.prefix_len;
            if prefix > 0 && prefix <= 32 {
                let mask = u32::MAX << (32u32.saturating_sub(prefix as u32));
                if (u32::from(ip) & mask) == (u32::from(local_ip) & mask) {
                    return true;
                }
            }
        }
        ip.is_private() || ip.is_link_local()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_ipfix_flow(
        &mut self,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        src_port: u16,
        dst_port: u16,
        proto: u8,
        in_bytes: u64,
        in_pkts: u64,
        out_bytes: u64,
        out_pkts: u64,
    ) -> Option<IpAddr> {
        let now = Utc::now();
        let src_is_lan = match src_ip {
            IpAddr::V4(v4) => self.is_lan_ipv4(v4),
            IpAddr::V6(v6) => v6.is_unicast_link_local() || v6.is_loopback(),
        };
        let dst_is_lan = match dst_ip {
            IpAddr::V4(v4) => self.is_lan_ipv4(v4),
            IpAddr::V6(v6) => v6.is_unicast_link_local() || v6.is_loopback(),
        };

        let (lan_ip, remote_ip, remote_port, dev_tx, dev_rx) = if src_is_lan && !dst_is_lan {
            let lip = match src_ip {
                IpAddr::V4(v4) => Some(v4),
                _ => None,
            };
            (lip, dst_ip, dst_port, in_bytes, out_bytes)
        } else if dst_is_lan && !src_is_lan {
            let lip = match dst_ip {
                IpAddr::V4(v4) => Some(v4),
                _ => None,
            };
            (lip, src_ip, src_port, out_bytes, in_bytes)
        } else {
            let lip = match src_ip {
                IpAddr::V4(v4) if src_is_lan => Some(v4),
                _ => match dst_ip {
                    IpAddr::V4(v4) if dst_is_lan => Some(v4),
                    _ => None,
                },
            };
            (lip, dst_ip, dst_port, in_bytes, out_bytes)
        };

        // Ensure LAN IP has a HostEntry & resolve its MAC/Alias
        let mut device_key: Option<String> = None;
        let mut device_mac: Option<String> = None;
        let mut device_name: Option<String> = None;
        let mut device_role: Option<String> = None;

        if let Some(lip) = lan_ip {
            if !self.ip_to_host_key.contains_key(&lip) {
                self.upsert_host(lip, None, None, None, None, None, None);
            }
            if let Some(dk) = self.ip_to_host_key.get(&lip).cloned() {
                if let Some(host) = self.hosts.get_mut(&dk) {
                    host.online = true;
                    host.status = HostStatus::Active;
                    host.last_seen = now;
                    host.rx_bytes = host.rx_bytes.saturating_add(dev_rx);
                    host.tx_bytes = host.tx_bytes.saturating_add(dev_tx);
                    device_mac = host.mac.clone();
                    device_name = Some(host.display_name());
                    device_role = host.role.clone();
                }
                let iv = self.device_interval_bytes.entry(dk.clone()).or_insert((0, 0));
                iv.0 = iv.0.saturating_add(dev_rx);
                iv.1 = iv.1.saturating_add(dev_tx);
                device_key = Some(dk);
            }
        }

        let client_ip_opt = lan_ip.map(IpAddr::V4);
        let (domain, ptr) = self.lookup_domain_for_client(client_ip_opt, remote_ip, remote_port);
        let geo = geo_asn::lookup_ip(remote_ip);

        // Track per-device top domains / ASNs
        if let Some(ref dk) = device_key {
            let label = domain
                .clone()
                .or_else(|| {
                    geo.as_ref()
                        .map(|g| format!("{} ({})", g.org, g.asn))
                })
                .unwrap_or_else(|| remote_ip.to_string());
            let asn_str = geo.as_ref().map(|g| format!("{} {}", g.asn, g.org));
            let dom_map = self.device_domain_totals.entry(dk.clone()).or_default();
            if dom_map.len() < MAX_DEVICE_DOMAINS || dom_map.contains_key(&label) {
                let entry = dom_map.entry(label).or_insert((0, asn_str));
                entry.0 = entry.0.saturating_add(dev_rx.saturating_add(dev_tx));
            }
            if let Some(host) = self.hosts.get_mut(dk) {
                let mut sorted: Vec<DomainTraffic> = dom_map
                    .iter()
                    .map(|(d, (b, a))| DomainTraffic {
                        domain: d.clone(),
                        bytes: *b,
                        asn: a.clone(),
                    })
                    .collect();
                sorted.sort_by_key(|a| std::cmp::Reverse(a.bytes));
                sorted.truncate(12);
                host.top_domains = sorted;
            }
        }

        // Feed L7 protocol breakdown directly from Sophos NetFlow v9 / IPFIX records
        let total_bytes = in_bytes.saturating_add(out_bytes);
        let total_pkts = in_pkts.saturating_add(out_pkts).max(1);
        if total_bytes > 0 {
            self.protocols
                .record_classified(proto, src_port, dst_port, total_bytes, total_pkts, None);
        }

        let proto_name = match proto {
            1 => "ICMP",
            6 => "TCP",
            17 => "UDP",
            58 => "ICMPv6",
            47 => "GRE",
            50 => "ESP",
            _ => "OTHER",
        }
        .to_string();

        let flow_key = format!(
            "{}:{}->{}:{}/{}",
            src_ip, src_port, dst_ip, dst_port, proto
        );

        if self.ipfix_flows.len() >= MAX_IPFIX_FLOWS && !self.ipfix_flows.contains_key(&flow_key) {
            if let Some(oldest_k) = self
                .ipfix_flows
                .iter()
                .min_by_key(|(_, v)| v.last_seen)
                .map(|(k, _)| k.clone())
            {
                self.ipfix_flows.remove(&oldest_k);
            }
        }

        let entry = self
            .ipfix_flows
            .entry(flow_key.clone())
            .or_insert_with(|| IpfixFlowEntry {
                key: flow_key,
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                proto,
                proto_name,
                in_bytes: 0,
                in_pkts: 0,
                out_bytes: 0,
                out_pkts: 0,
                device_key: device_key.clone(),
                device_mac: device_mac.clone(),
                device_name: device_name.clone(),
                device_role: device_role.clone(),
                lan_ip,
                remote_ip,
                remote_port,
                domain: domain.clone(),
                ptr: ptr.clone(),
                geo: geo.clone(),
                last_seen: now,
            });
        entry.in_bytes = entry.in_bytes.saturating_add(in_bytes);
        entry.in_pkts = entry.in_pkts.saturating_add(in_pkts);
        entry.out_bytes = entry.out_bytes.saturating_add(out_bytes);
        entry.out_pkts = entry.out_pkts.saturating_add(out_pkts);
        entry.last_seen = now;
        if device_name.is_some() {
            entry.device_name = device_name;
            entry.device_mac = device_mac;
            entry.device_role = device_role;
            entry.device_key = device_key;
        }
        if entry.domain.is_none() && domain.is_some() {
            entry.domain = domain.clone();
        }
        if entry.ptr.is_none() && ptr.is_some() {
            entry.ptr = ptr;
        }
        if entry.geo.is_none() && geo.is_some() {
            entry.geo = geo;
        }

        // Request background PTR enrichment if remote IP is public and lacks a resolved domain/PTR
        let needs_ptr = domain.is_none()
            && !self.ptr_cache.contains_key(&remote_ip)
            && match remote_ip {
                IpAddr::V4(v4) => {
                    !v4.is_private()
                        && !v4.is_loopback()
                        && !v4.is_link_local()
                        && !v4.is_multicast()
                        && !v4.is_unspecified()
                }
                IpAddr::V6(v6) => !v6.is_loopback() && !v6.is_multicast() && !v6.is_unspecified(),
            };
        if needs_ptr {
            Some(remote_ip)
        } else {
            None
        }
    }

    /// Called once per second to push per-device Rx/Tx rate samples into each device's bounded sparkline.
    pub fn tick_device_sparklines(&mut self) {
        let now = Utc::now();
        let intervals = std::mem::take(&mut self.device_interval_bytes);
        for (key, host) in self.hosts.iter_mut() {
            let (rx_b, tx_b) = intervals.get(key).copied().unwrap_or((0, 0));
            host.rx_bps = rx_b.saturating_mul(8);
            host.tx_bps = tx_b.saturating_mul(8);
            if host.online || rx_b > 0 || tx_b > 0 || !host.sparkline.is_empty() {
                if host.sparkline.len() >= MAX_DEVICE_SPARKLINE {
                    host.sparkline.remove(0);
                }
                host.sparkline.push(DeviceSparkPoint {
                    timestamp: now,
                    rx_bps: host.rx_bps,
                    tx_bps: host.tx_bps,
                });
            }
        }
    }

    pub fn active_ipv4_hosts(&self) -> Vec<Ipv4Addr> {
        self.hosts
            .values()
            .filter_map(|h| if h.online { h.ip } else { None })
            .collect()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn upsert_host(
        &mut self,
        ip: Ipv4Addr,
        mac: Option<String>,
        vendor: Option<String>,
        hostname: Option<String>,
        device_type: Option<String>,
        rtt_ms: Option<f64>,
        metadata_item: Option<String>,
    ) {
        let now = Utc::now();
        let is_gateway = self.network.gateway_ip == Some(ip);
        let is_local = self.network.local_ip == Some(ip);
        let norm_mac = mac
            .as_deref()
            .map(|m| m.trim().to_ascii_uppercase())
            .filter(|m| m.len() == 17 && m != "00:00:00:00:00:00");

        let ip_fallback_key = format!("ip:{}", ip);

        // Determine target key: prefer MAC if known, else existing mapping for this IP, else ip:<ipv4>
        let target_key = if let Some(ref m) = norm_mac {
            // If an earlier IP-only entry existed, merge it into the MAC entry so we don't duplicate
            if let Some(old_key) = self.ip_to_host_key.get(&ip).cloned() {
                if old_key != *m && old_key.starts_with("ip:") {
                    if let Some(old_entry) = self.hosts.remove(&old_key) {
                        if let Some(mac_entry) = self.hosts.get_mut(m) {
                            mac_entry.ip = Some(ip);
                            mac_entry.rx_bytes = mac_entry.rx_bytes.saturating_add(old_entry.rx_bytes);
                            mac_entry.tx_bytes = mac_entry.tx_bytes.saturating_add(old_entry.tx_bytes);
                            if mac_entry.ports.is_empty() {
                                mac_entry.ports = old_entry.ports;
                            }
                            if mac_entry.hostname.is_none() {
                                mac_entry.hostname = old_entry.hostname;
                            }
                            if mac_entry.device_type.is_none() {
                                mac_entry.device_type = old_entry.device_type;
                            }
                            for meta in old_entry.metadata {
                                if !mac_entry.metadata.contains(&meta) && mac_entry.metadata.len() < 24 {
                                    mac_entry.metadata.push(meta);
                                }
                            }
                        } else {
                            let mut migrated = old_entry;
                            migrated.key = m.clone();
                            migrated.mac = Some(m.clone());
                            if let Some(alias) = self.device_registry.get(m) {
                                migrated.name = Some(alias.name.clone());
                                migrated.role = if alias.role.is_empty() {
                                    None
                                } else {
                                    Some(alias.role.clone())
                                };
                                migrated.pinned = alias.pinned;
                                migrated.registered = true;
                            }
                            self.hosts.insert(m.clone(), migrated);
                        }
                    }
                }
            }
            m.clone()
        } else if let Some(existing_key) = self.ip_to_host_key.get(&ip) {
            existing_key.clone()
        } else {
            ip_fallback_key
        };

        self.ip_to_host_key.insert(ip, target_key.clone());

        let reg_alias = norm_mac
            .as_deref()
            .and_then(|m| self.device_registry.get(m))
            .cloned();

        if let Some(existing) = self.hosts.get_mut(&target_key) {
            let was_offline = !existing.online;
            existing.ip = Some(ip);
            existing.last_seen = now;
            existing.status = HostStatus::Active;
            existing.online = true;
            existing.is_gateway = is_gateway;
            existing.is_local = is_local;

            if let Some(new_mac) = norm_mac {
                if existing.mac.as_deref() != Some(new_mac.as_str()) {
                    existing.mac = Some(new_mac);
                    if vendor.is_some() {
                        existing.vendor = vendor.clone();
                    }
                }
            }
            if let Some(alias) = reg_alias {
                existing.name = Some(alias.name);
                existing.role = if alias.role.is_empty() {
                    None
                } else {
                    Some(alias.role)
                };
                existing.pinned = alias.pinned;
                existing.registered = true;
            }
            if existing.vendor.is_none() && vendor.is_some() {
                existing.vendor = vendor;
            }
            if let Some(hn) = hostname {
                if !hn.is_empty() {
                    existing.hostname = Some(hn);
                }
            }
            if let Some(dt) = device_type {
                if !dt.is_empty() {
                    existing.device_type = Some(dt);
                }
            }
            if rtt_ms.is_some() {
                existing.rtt_ms = rtt_ms;
            }
            if let Some(meta) = metadata_item {
                if !meta.is_empty()
                    && !existing.metadata.iter().any(|m| m == &meta)
                    && existing.metadata.len() < 24
                {
                    existing.metadata.push(meta);
                }
            }
            if was_offline {
                let lbl = existing.display_name();
                self.push_event(
                    EventSeverity::Good,
                    "ONLINE",
                    format!("{} came online at {}", lbl, ip),
                );
            }
        } else {
            if self.hosts.len() >= MAX_HOSTS {
                if let Some(oldest_key) = self
                    .hosts
                    .values()
                    .filter(|h| !h.registered && !h.pinned)
                    .min_by_key(|h| h.last_seen)
                    .map(|h| h.key.clone())
                {
                    if let Some(removed) = self.hosts.remove(&oldest_key) {
                        if let Some(rip) = removed.ip {
                            self.ip_to_host_key.remove(&rip);
                        }
                    }
                }
            }
            let mut metadata = Vec::new();
            if let Some(meta) = metadata_item {
                if !meta.is_empty() {
                    metadata.push(meta);
                }
            }
            let (name, role, pinned, registered) = match reg_alias {
                Some(a) => (
                    Some(a.name),
                    if a.role.is_empty() { None } else { Some(a.role) },
                    a.pinned,
                    true,
                ),
                None => (None, None, false, false),
            };
            let label = name
                .clone()
                .or_else(|| hostname.clone())
                .or_else(|| device_type.clone())
                .or_else(|| vendor.clone())
                .unwrap_or_else(|| {
                    if norm_mac.is_some() {
                        "[UNREGISTERED]".to_string()
                    } else {
                        "Host".to_string()
                    }
                });
            let entry = HostEntry {
                key: target_key.clone(),
                ip: Some(ip),
                mac: norm_mac,
                name,
                role,
                pinned,
                registered,
                online: true,
                vendor,
                hostname,
                device_type,
                ports: Vec::new(),
                rtt_ms,
                status: HostStatus::Active,
                first_seen: now,
                last_seen: now,
                metadata,
                is_gateway,
                is_local,
                rx_bytes: 0,
                tx_bytes: 0,
                rx_bps: 0,
                tx_bps: 0,
                sparkline: Vec::new(),
                top_domains: Vec::new(),
            };
            self.hosts.insert(target_key, entry);
            self.push_event(
                EventSeverity::Good,
                "HOST",
                format!("Discovered {} ({})", ip, label),
            );
        }
    }

    pub fn update_host_ports(&mut self, ip: Ipv4Addr, new_ports: Vec<PortInfo>) {
        let mut newly_opened = Vec::new();
        if let Some(key) = self.ip_to_host_key.get(&ip).cloned() {
            if let Some(host) = self.hosts.get_mut(&key) {
                for p in &new_ports {
                    if !host.ports.iter().any(|ep| ep.port == p.port) {
                        newly_opened.push(p.port);
                    }
                }
                host.ports = new_ports;
                host.last_seen = Utc::now();
                host.status = HostStatus::Active;
                host.online = true;
            }
        }
        if !newly_opened.is_empty() {
            let ports_str = newly_opened
                .iter()
                .map(|p| p.to_string())
                .collect::<Vec<_>>()
                .join(", ");
            self.push_event(
                EventSeverity::Info,
                "SERVICE",
                format!("{} listening on {}", ip, ports_str),
            );
        }
    }

    pub fn mark_stale_hosts(&mut self, stale_after_secs: i64) {
        let now = Utc::now();
        for host in self.hosts.values_mut() {
            if host.status == HostStatus::Active
                && (now - host.last_seen).num_seconds() > stale_after_secs
            {
                if host.registered {
                    host.status = HostStatus::Offline;
                } else {
                    host.status = HostStatus::Stale;
                }
                host.online = false;
            }
        }
    }

    pub fn snapshot(&self) -> StateSnapshot {
        let mut ipfix_list: Vec<IpfixFlowEntry> = self.ipfix_flows.values().cloned().collect();
        ipfix_list.sort_by(|a, b| {
            let tot_b = b.in_bytes.saturating_add(b.out_bytes);
            let tot_a = a.in_bytes.saturating_add(a.out_bytes);
            tot_b.cmp(&tot_a)
        });
        ipfix_list.truncate(250);

        StateSnapshot {
            network: self.network.clone(),
            wifi: self.wifi.clone(),
            gateway_snmp: self.gateway_snmp.clone(),
            ipfix_stats: self.ipfix_stats.clone(),
            ipfix_flows: ipfix_list,
            protocols: self.protocols.clone(),
            has_raw_cap: self.has_raw_cap,
            passive_only: self.passive_only,
            web_port: self.web_port,
            current_point: self.current_point.clone(),
            history: MultiResSnapshot {
                tier_10m: self.history.tier_10m.iter().cloned().collect(),
                tier_2h: self.history.tier_2h.iter().cloned().collect(),
                tier_24h: self.history.tier_24h.iter().cloned().collect(),
            },
            interfaces: self.interfaces.clone(),
            wan: self.wan.clone(),
            hosts: self.hosts.values().cloned().collect(),
            sockets: self.sockets.clone(),
            events: self.events.iter().cloned().collect(),
            pcap_stats: self.pcap_stats.clone(),
            scan_in_progress: self.scan_in_progress,
            tcp_retrans_total: self.tcp_retrans_total,
        }
    }
}
