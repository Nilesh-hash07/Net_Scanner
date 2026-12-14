use crate::net::geo_asn::GeoAsnInfo;
use chrono::{DateTime, Utc};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

pub const TIER_10M_CAP: usize = 600; // 1s resolution x 10 min
pub const TIER_2H_CAP: usize = 720; // 10s resolution x 2 hours
pub const TIER_24H_CAP: usize = 1440; // 60s resolution x 24 hours
pub const EVENT_CAP: usize = 200;
pub const MAX_HOSTS: usize = 1024;
pub const MAX_DNS_CACHE: usize = 2048;
pub const MAX_SNI_CACHE: usize = 2048;
pub const MAX_FLOW_STATS: usize = 4096;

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
pub struct ProtocolCounters {
    pub quic_bytes: u64,
    pub tls_bytes: u64,
    pub dns_bytes: u64,
    pub ssh_bytes: u64,
    pub mdns_bytes: u64,
    pub other_bytes: u64,
    pub quic_pkts: u64,
    pub tls_pkts: u64,
    pub dns_pkts: u64,
    pub ssh_pkts: u64,
    pub mdns_pkts: u64,
    pub other_pkts: u64,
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
}

#[derive(Debug, Clone, Serialize)]
pub struct HostEntry {
    pub ip: Ipv4Addr,
    pub mac: Option<String>,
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
    pub protocols: ProtocolCounters,
    pub has_raw_cap: bool,
    pub passive_only: bool,
    pub web_port: u16,
    pub current_point: TelemetryPoint,
    pub history: MultiResHistory,
    pub interfaces: Vec<InterfaceSummary>,
    pub wan: WanTelemetry,
    pub hosts: BTreeMap<Ipv4Addr, HostEntry>,
    pub sockets: Vec<SocketEntry>,
    pub events: VecDeque<TelemetryEvent>,
    pub dns_cache: HashMap<IpAddr, DnsCacheEntry>,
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
    pub fn new(has_raw_cap: bool, passive_only: bool, web_port: u16, pcap_cap: usize) -> Self {
        Self {
            network: NetworkInfo::default(),
            wifi: None,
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
            sockets: Vec::new(),
            events: VecDeque::with_capacity(EVENT_CAP),
            dns_cache: HashMap::new(),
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
        None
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
                hostname,
                last_seen: now,
            },
        );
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

        if let Some(existing) = self.hosts.get_mut(&ip) {
            existing.last_seen = now;
            existing.status = HostStatus::Active;
            existing.is_gateway = is_gateway;
            existing.is_local = is_local;

            if let Some(new_mac) = mac {
                if existing.mac.as_deref() != Some(new_mac.as_str()) {
                    existing.mac = Some(new_mac);
                    if vendor.is_some() {
                        existing.vendor = vendor.clone();
                    }
                }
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
        } else {
            if self.hosts.len() >= MAX_HOSTS {
                if let Some(oldest_ip) = self
                    .hosts
                    .values()
                    .min_by_key(|h| h.last_seen)
                    .map(|h| h.ip)
                {
                    self.hosts.remove(&oldest_ip);
                }
            }
            let mut metadata = Vec::new();
            if let Some(meta) = metadata_item {
                if !meta.is_empty() {
                    metadata.push(meta);
                }
            }
            let label = hostname
                .clone()
                .or_else(|| device_type.clone())
                .or_else(|| vendor.clone())
                .unwrap_or_else(|| "Host".to_string());
            let entry = HostEntry {
                ip,
                mac,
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
            };
            self.hosts.insert(ip, entry);
            self.push_event(
                EventSeverity::Good,
                "HOST",
                format!("Discovered {} ({})", ip, label),
            );
        }
    }

    pub fn update_host_ports(&mut self, ip: Ipv4Addr, new_ports: Vec<PortInfo>) {
        let mut newly_opened = Vec::new();
        if let Some(host) = self.hosts.get_mut(&ip) {
            for p in &new_ports {
                if !host.ports.iter().any(|ep| ep.port == p.port) {
                    newly_opened.push(p.port);
                }
            }
            host.ports = new_ports;
            host.last_seen = Utc::now();
            host.status = HostStatus::Active;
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
            if (now - host.last_seen).num_seconds() > stale_after_secs {
                host.status = HostStatus::Stale;
            }
        }
    }

    pub fn snapshot(&self) -> StateSnapshot {
        StateSnapshot {
            network: self.network.clone(),
            wifi: self.wifi.clone(),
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
