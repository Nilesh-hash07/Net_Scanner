mod net;
mod state;
mod ui;
mod web;

use anyhow::Result;
use clap::Parser;
use net::pcap_ring::{PcapRing, PCAP_RING_CAPACITY_BYTES};
use net::registry::DeviceRegistry;
use state::{AppState, EventSeverity};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, RwLock as StdRwLock};
use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::{mpsc, watch, Notify, RwLock};

#[derive(Parser, Debug)]
#[command(
    name = "netscan-hud",
    version,
    about = "Zero-Switch-Access LAN Network Observability Server & Real-Time Telemetry HUD"
)]
struct Cli {
    /// Port for the embedded web dashboard (used when --bind is not specified)
    #[arg(short, long, default_value_t = 8080)]
    port: u16,

    /// Explicit bind address for the embedded web dashboard (e.g., 0.0.0.0:8080)
    #[arg(long)]
    bind: Option<SocketAddr>,

    /// Override auto-detected network interface (e.g., eth0, wlan0)
    #[arg(short, long)]
    iface: Option<String>,

    /// Run embedded web server & collectors as a background daemon without launching the TUI
    #[arg(long, default_value_t = false)]
    headless: bool,

    /// Passive-only mode (disables active ARP sweeps, multicast probes, and port scans)
    #[arg(long, default_value_t = false)]
    no_active_scan: bool,

    /// UDP port for Sophos NetFlow v9 / IPFIX flow telemetry ingestion
    #[arg(long, default_value_t = 2055)]
    netflow_port: u16,

    /// Optional Sophos / gateway IPv4 address for read-only SNMP v2c polling (UDP 161)
    #[arg(long)]
    gateway_ip: Option<Ipv4Addr>,

    /// SNMP v2c read-only community string (defaults to "public" when --gateway-ip is passed)
    #[arg(long)]
    snmp_community: Option<String>,

    /// Path to persistent MAC-to-Name devices.json registry
    #[arg(long, default_value = "./devices.json")]
    devices: PathBuf,

    /// Optional UDP/TCP bind address for local DNS forwarder with DoH canary blocking (e.g., 0.0.0.0:53)
    #[arg(long)]
    dns_bind: Option<SocketAddr>,

    /// Upstream DNS resolver used when --dns-bind is enabled
    #[arg(long, default_value = "1.1.1.1:53")]
    dns_upstream: SocketAddr,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    if !cli.headless {
        ui::tui::install_panic_hook();
    }

    // Decompress & warm offline ASN/GeoIP radix trie in RAM
    net::geo_asn::init_geo_asn();

    let web_bind = cli
        .bind
        .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], cli.port)));
    let web_port = web_bind.port();

    let has_raw = net::discovery::has_cap_net_raw();
    let pcap_ring = Arc::new(StdRwLock::new(PcapRing::new(PCAP_RING_CAPACITY_BYTES)));
    let state = Arc::new(RwLock::new(AppState::new(
        has_raw,
        cli.no_active_scan,
        web_port,
        PCAP_RING_CAPACITY_BYTES,
        cli.netflow_port,
    )));

    // Load persistent devices.json MAC registry & pre-populate offline known devices
    let (loaded_registry, reg_notice) = DeviceRegistry::load(cli.devices.clone());
    let reg_count = loaded_registry.len();
    let reg_map = loaded_registry.to_hashmap();
    let registry = Arc::new(RwLock::new(loaded_registry));
    {
        let mut guard = state.write().await;
        guard.preload_registry(reg_map, net::discovery::lookup_vendor);
        if let Some(msg) = reg_notice {
            guard.push_event(EventSeverity::Info, "REGISTRY", msg);
        } else {
            guard.push_event(
                EventSeverity::Good,
                "REGISTRY",
                format!(
                    "Loaded {} known devices from {}",
                    reg_count,
                    cli.devices.display()
                ),
            );
        }
    }

    // Initial zero-config network detection
    let initial_iface = if let Some(net_info) = net::discovery::detect_network(cli.iface.as_deref())
    {
        let iface_name = net_info.interface.clone();
        let mut guard = state.write().await;
        guard.push_event(
            EventSeverity::Info,
            "INIT",
            format!(
                "Auto-detected {} ({}) GW: {}",
                net_info.interface,
                net_info.cidr,
                net_info
                    .gateway_ip
                    .map(|g| g.to_string())
                    .unwrap_or_else(|| "none".to_string())
            ),
        );
        guard.network = net_info;
        Some(iface_name)
    } else {
        let mut guard = state.write().await;
        guard.push_event(
            EventSeverity::Warn,
            "INIT",
            "No active IPv4 interface detected yet; monitoring for link up",
        );
        cli.iface.clone()
    };

    if has_raw {
        let mut guard = state.write().await;
        guard.push_event(
            EventSeverity::Good,
            "RAW",
            "CAP_NET_RAW active: 16MB PCAP ring, PQ TLS reassembly, QUIC Initial SNI & ICMP trace enabled",
        );
    } else {
        let mut guard = state.write().await;
        guard.push_event(
            EventSeverity::Warn,
            "PRIV",
            "Unprivileged mode (no CAP_NET_RAW): IPFIX/SNMP, /proc socket attribution & TCP probes active",
        );
    }

    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let rescan_notify = Arc::new(Notify::new());
    let (ptr_tx, ptr_rx) = mpsc::channel::<IpAddr>(2048);

    // Signal handler for SIGINT and SIGTERM
    {
        let tx = shutdown_tx.clone();
        tokio::spawn(async move {
            let mut sigterm = signal(SignalKind::terminate()).ok();
            let ctrl_c = tokio::signal::ctrl_c();
            tokio::select! {
                _ = ctrl_c => {}
                _ = async {
                    if let Some(ref mut s) = sigterm {
                        let _ = s.recv().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {}
            }
            let _ = tx.send(true);
        });
    }

    // Spawn background telemetry, IPFIX, SNMP, PTR, DNS & discovery collectors
    tokio::spawn(net::telemetry::run_interface_and_socket_loop(state.clone()));
    tokio::spawn(net::telemetry::run_wan_health_loop(state.clone()));
    tokio::spawn(net::dissector::run_ptr_enricher(
        state.clone(),
        ptr_rx,
        shutdown_tx.subscribe(),
    ));
    tokio::spawn(net::ipfix::run_ipfix_collector(
        state.clone(),
        cli.netflow_port,
        ptr_tx,
        shutdown_tx.subscribe(),
    ));

    if let Some(gw_ip) = cli.gateway_ip {
        let community = cli
            .snmp_community
            .clone()
            .unwrap_or_else(|| "public".to_string());
        tokio::spawn(net::snmp::run_snmp_gateway_poller(
            state.clone(),
            gw_ip,
            community,
            shutdown_tx.subscribe(),
        ));
    }

    if let Some(dns_bind) = cli.dns_bind {
        tokio::spawn(net::dns_proxy::run_dns_proxy(
            state.clone(),
            dns_bind,
            cli.dns_upstream,
            shutdown_tx.subscribe(),
        ));
    }

    net::discovery::spawn_multicast_listeners(state.clone());

    if has_raw {
        if let Some(iface_name) = initial_iface {
            net::sniffer::spawn_raw_sniffer(state.clone(), pcap_ring.clone(), iface_name);
        }
    }

    tokio::spawn(net::discovery::run_discovery_loop(
        state.clone(),
        cli.iface.clone(),
        rescan_notify.clone(),
    ));

    // Spawn embedded Axum Web HUD
    let web_handle = tokio::spawn(web::server::run_web_server(
        state.clone(),
        registry.clone(),
        pcap_ring.clone(),
        rescan_notify.clone(),
        web_bind,
        shutdown_tx.subscribe(),
    ));

    if cli.headless {
        let net_desc = {
            let guard = state.read().await;
            format!("{} ({})", guard.network.interface, guard.network.cidr)
        };
        println!(
            "netscan-hud headless server | iface: {} | web HUD: http://{} | netflow/ipfix: udp/{}",
            net_desc, web_bind, cli.netflow_port
        );
        let _ = shutdown_rx.changed().await;
    } else {
        ui::tui::run_tui(
            state.clone(),
            registry.clone(),
            pcap_ring.clone(),
            rescan_notify.clone(),
            shutdown_tx.clone(),
            shutdown_rx,
        )
        .await?;
    }

    let _ = shutdown_tx.send(true);
    let _ = web_handle.await;
    Ok(())
}
