mod net;
mod state;
mod ui;
mod web;

use anyhow::Result;
use clap::Parser;
use net::pcap_ring::{PcapRing, PCAP_RING_CAPACITY_BYTES};
use state::{AppState, EventSeverity};
use std::sync::{Arc, RwLock as StdRwLock};
use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::{watch, Notify, RwLock};

#[derive(Parser, Debug)]
#[command(
    name = "netscan-hud",
    version,
    about = "Universal zero-config single-binary Network Observability & Real-Time Telemetry HUD"
)]
struct Cli {
    /// Port for the embedded web dashboard (binds 0.0.0.0:<PORT>)
    #[arg(short, long, default_value_t = 8080)]
    port: u16,

    /// Override auto-detected network interface (e.g., eth0, wlan0)
    #[arg(short, long)]
    iface: Option<String>,

    /// Run embedded web server only without launching the terminal TUI
    #[arg(long, default_value_t = false)]
    headless: bool,

    /// Passive-only mode (disables active ARP sweeps, multicast probes, and port scans)
    #[arg(long, default_value_t = false)]
    no_active_scan: bool,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    if !cli.headless {
        ui::tui::install_panic_hook();
    }

    // Decompress & warm offline ASN/GeoIP radix trie in RAM
    net::geo_asn::init_geo_asn();

    let has_raw = net::discovery::has_cap_net_raw();
    let pcap_ring = Arc::new(StdRwLock::new(PcapRing::new(PCAP_RING_CAPACITY_BYTES)));
    let state = Arc::new(RwLock::new(AppState::new(
        has_raw,
        cli.no_active_scan,
        cli.port,
        PCAP_RING_CAPACITY_BYTES,
    )));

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
            "CAP_NET_RAW active: 16MB PCAP ring, TLS SNI, passive DNS, DHCP/mDNS & ICMP trace enabled",
        );
    } else {
        let mut guard = state.write().await;
        guard.push_event(
            EventSeverity::Warn,
            "PRIV",
            "Unprivileged mode (no CAP_NET_RAW): /proc socket attribution & TCP probes active",
        );
    }

    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let rescan_notify = Arc::new(Notify::new());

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

    // Spawn background telemetry & discovery collectors
    tokio::spawn(net::telemetry::run_interface_and_socket_loop(state.clone()));
    tokio::spawn(net::telemetry::run_wan_health_loop(state.clone()));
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
        pcap_ring.clone(),
        rescan_notify.clone(),
        cli.port,
        shutdown_tx.subscribe(),
    ));

    if cli.headless {
        let net_desc = {
            let guard = state.read().await;
            format!("{} ({})", guard.network.interface, guard.network.cidr)
        };
        println!(
            "netscan-hud running in headless mode | iface: {} | web HUD: http://0.0.0.0:{}",
            net_desc, cli.port
        );
        let _ = shutdown_rx.changed().await;
    } else {
        ui::tui::run_tui(
            state.clone(),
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
