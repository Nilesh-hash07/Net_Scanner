use crate::net::pcap_ring::PcapRing;
use crate::state::{
    AppState, EventSeverity, HostEntry, HostStatus, ProtocolCounters, SocketEntry, StateSnapshot,
    TelemetryPoint, WanStatus, WifiTelemetry,
};
use anyhow::Result;
use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::symbols;
use ratatui::text::{Line, Span};
use ratatui::widgets::canvas::{Canvas, Line as CanvasLine};
use ratatui::widgets::{
    Block, Borders, Cell, Clear, List, ListItem, Paragraph, Row, Table, TableState, Tabs, Wrap,
};
use ratatui::{Frame, Terminal};
use std::io::{self, Stdout};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, RwLock as StdRwLock};
use std::time::{Duration, Instant};
use tokio::sync::{watch, Notify, RwLock};

// Obsidian Black & Crimson Red NOC palette
const CRIMSON: Color = Color::Rgb(220, 38, 38);
const SCARLET: Color = Color::Rgb(248, 113, 113);
const BLOOD_DARK: Color = Color::Rgb(127, 29, 29);
const ASH: Color = Color::Rgb(140, 130, 132);
const EMBERS: Color = Color::Rgb(251, 146, 60);
const GOLD: Color = Color::Rgb(250, 204, 21);
const ROSE: Color = Color::Rgb(244, 63, 94);
const ROW_HI_BG: Color = Color::Rgb(69, 10, 10);

#[derive(Clone, Copy, PartialEq, Eq)]
enum ActiveTab {
    Overview = 0,
    LiveFlows = 1,
    Topology = 2,
}

impl ActiveTab {
    fn next(self) -> Self {
        match self {
            ActiveTab::Overview => ActiveTab::LiveFlows,
            ActiveTab::LiveFlows => ActiveTab::Topology,
            ActiveTab::Topology => ActiveTab::Overview,
        }
    }
    fn prev(self) -> Self {
        match self {
            ActiveTab::Overview => ActiveTab::Topology,
            ActiveTab::LiveFlows => ActiveTab::Overview,
            ActiveTab::Topology => ActiveTab::LiveFlows,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Resolution {
    Live10m,
    Med2h,
    Long24h,
}

impl Resolution {
    fn next(self) -> Self {
        match self {
            Resolution::Live10m => Resolution::Med2h,
            Resolution::Med2h => Resolution::Long24h,
            Resolution::Long24h => Resolution::Live10m,
        }
    }
    fn label(self) -> &'static str {
        match self {
            Resolution::Live10m => "10m/1s",
            Resolution::Med2h => "2h/10s",
            Resolution::Long24h => "24h/60s",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum HostSort {
    Ip,
    Activity,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FlowSort {
    State,
    Bytes,
    Process,
}

struct TuiUiState {
    tab: ActiveTab,
    res: Resolution,
    host_table: TableState,
    flow_table: TableState,
    host_sort: HostSort,
    flow_sort: FlowSort,
    filter_text: String,
    filtering: bool,
    palette_open: bool,
    palette_input: String,
    modal_host_ip: Option<Ipv4Addr>,
    modal_flow_inode: Option<u64>,
    status_toast: Option<(String, Instant)>,
}

impl TuiUiState {
    fn new() -> Self {
        let mut host_table = TableState::default();
        host_table.select(Some(0));
        let mut flow_table = TableState::default();
        flow_table.select(Some(0));
        Self {
            tab: ActiveTab::Overview,
            res: Resolution::Live10m,
            host_table,
            flow_table,
            host_sort: HostSort::Ip,
            flow_sort: FlowSort::State,
            filter_text: String::new(),
            filtering: false,
            palette_open: false,
            palette_input: String::new(),
            modal_host_ip: None,
            modal_flow_inode: None,
            status_toast: None,
        }
    }

    fn set_toast(&mut self, msg: String) {
        self.status_toast = Some((msg, Instant::now()));
    }

    fn active_toast(&mut self) -> Option<&str> {
        if let Some((_, ts)) = &self.status_toast {
            if ts.elapsed() > Duration::from_secs(7) {
                self.status_toast = None;
            }
        }
        self.status_toast.as_ref().map(|(s, _)| s.as_str())
    }
}

struct TerminalGuard;

impl TerminalGuard {
    fn enter() -> Result<Self> {
        enable_raw_mode()?;
        execute!(io::stdout(), EnterAlternateScreen)?;
        Ok(Self)
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen);
    }
}

pub fn install_panic_hook() {
    let orig = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen);
        orig(info);
    }));
}

pub async fn run_tui(
    state: Arc<RwLock<AppState>>,
    pcap_ring: Arc<StdRwLock<PcapRing>>,
    rescan_notify: Arc<Notify>,
    shutdown_tx: watch::Sender<bool>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<()> {
    let _guard = TerminalGuard::enter()?;
    let backend = CrosstermBackend::new(io::stdout());
    let mut terminal: Terminal<CrosstermBackend<Stdout>> = Terminal::new(backend)?;
    terminal.clear()?;

    let mut ui = TuiUiState::new();

    loop {
        if *shutdown_rx.borrow() {
            break;
        }

        let snap = state.read().await.snapshot();
        let filtered_hosts = filter_and_sort_hosts(&snap.hosts, &ui.filter_text, ui.host_sort);
        let filtered_flows = filter_and_sort_flows(&snap.sockets, &ui.filter_text, ui.flow_sort);

        clamp_selection(&mut ui.host_table, filtered_hosts.len());
        clamp_selection(&mut ui.flow_table, filtered_flows.len());

        terminal.draw(|f| draw_hud(f, &snap, &filtered_hosts, &filtered_flows, &mut ui))?;

        if event::poll(Duration::from_millis(120))? {
            if let Event::Key(key) = event::read()? {
                if key.kind != KeyEventKind::Press {
                    continue;
                }
                if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
                    let _ = shutdown_tx.send(true);
                    break;
                }

                // Command Palette (`:` or `Ctrl+P`)
                if ui.palette_open {
                    match key.code {
                        KeyCode::Esc => {
                            ui.palette_open = false;
                            ui.palette_input.clear();
                        }
                        KeyCode::Backspace => {
                            ui.palette_input.pop();
                        }
                        KeyCode::Enter => {
                            let cmd = ui.palette_input.trim().to_string();
                            ui.palette_open = false;
                            ui.palette_input.clear();
                            execute_palette_cmd(
                                &cmd,
                                &mut ui,
                                &state,
                                &pcap_ring,
                                &rescan_notify,
                                &filtered_hosts,
                            )
                            .await;
                        }
                        KeyCode::Char(c) => {
                            ui.palette_input.push(c);
                        }
                        _ => {}
                    }
                    continue;
                }

                if ui.modal_host_ip.is_some() || ui.modal_flow_inode.is_some() {
                    match key.code {
                        KeyCode::Esc | KeyCode::Enter | KeyCode::Char('q') => {
                            ui.modal_host_ip = None;
                            ui.modal_flow_inode = None;
                        }
                        _ => {}
                    }
                    continue;
                }

                if ui.filtering {
                    match key.code {
                        KeyCode::Esc => {
                            ui.filtering = false;
                            ui.filter_text.clear();
                        }
                        KeyCode::Enter => {
                            ui.filtering = false;
                        }
                        KeyCode::Backspace => {
                            ui.filter_text.pop();
                        }
                        KeyCode::Char(c) => {
                            ui.filter_text.push(c);
                        }
                        _ => {}
                    }
                    continue;
                }

                if (key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('p'))
                    || key.code == KeyCode::Char(':')
                {
                    ui.palette_open = true;
                    ui.palette_input.clear();
                    continue;
                }

                match key.code {
                    KeyCode::Char('q') | KeyCode::Esc => {
                        let _ = shutdown_tx.send(true);
                        break;
                    }
                    KeyCode::Tab => ui.tab = ui.tab.next(),
                    KeyCode::BackTab => ui.tab = ui.tab.prev(),
                    KeyCode::Char('1') => ui.tab = ActiveTab::Overview,
                    KeyCode::Char('2') => ui.tab = ActiveTab::LiveFlows,
                    KeyCode::Char('3') => ui.tab = ActiveTab::Topology,
                    KeyCode::Char('t') => ui.res = ui.res.next(),
                    KeyCode::Char('r') => {
                        rescan_notify.notify_one();
                        ui.set_toast("Triggered active subnet sweep".to_string());
                    }
                    KeyCode::Char('/') => {
                        ui.filtering = true;
                    }
                    KeyCode::Char('c') => {
                        trigger_pcap_dump(&mut ui, &state, &pcap_ring, &filtered_hosts).await;
                    }
                    KeyCode::Char('s') => match ui.tab {
                        ActiveTab::Overview => {
                            ui.host_sort = match ui.host_sort {
                                HostSort::Ip => HostSort::Activity,
                                HostSort::Activity => HostSort::Ip,
                            };
                        }
                        ActiveTab::LiveFlows => {
                            ui.flow_sort = match ui.flow_sort {
                                FlowSort::State => FlowSort::Bytes,
                                FlowSort::Bytes => FlowSort::Process,
                                FlowSort::Process => FlowSort::State,
                            };
                        }
                        ActiveTab::Topology => {}
                    },
                    KeyCode::Down | KeyCode::Char('j') => match ui.tab {
                        ActiveTab::Overview => move_sel(&mut ui.host_table, filtered_hosts.len(), 1),
                        ActiveTab::LiveFlows => move_sel(&mut ui.flow_table, filtered_flows.len(), 1),
                        ActiveTab::Topology => {}
                    },
                    KeyCode::Up | KeyCode::Char('k') => match ui.tab {
                        ActiveTab::Overview => move_sel(&mut ui.host_table, filtered_hosts.len(), -1),
                        ActiveTab::LiveFlows => {
                            move_sel(&mut ui.flow_table, filtered_flows.len(), -1)
                        }
                        ActiveTab::Topology => {}
                    },
                    KeyCode::Enter => match ui.tab {
                        ActiveTab::Overview => {
                            if let Some(idx) = ui.host_table.selected() {
                                if let Some(host) = filtered_hosts.get(idx) {
                                    ui.modal_host_ip = Some(host.ip);
                                }
                            }
                        }
                        ActiveTab::LiveFlows => {
                            if let Some(idx) = ui.flow_table.selected() {
                                if let Some(flow) = filtered_flows.get(idx) {
                                    ui.modal_flow_inode = Some(flow.inode);
                                }
                            }
                        }
                        ActiveTab::Topology => {}
                    },
                    _ => {}
                }
            }
        }

        if shutdown_rx.has_changed().unwrap_or(false) && *shutdown_rx.borrow_and_update() {
            break;
        }
    }

    Ok(())
}

async fn execute_palette_cmd(
    cmd: &str,
    ui: &mut TuiUiState,
    state: &Arc<RwLock<AppState>>,
    pcap_ring: &Arc<StdRwLock<PcapRing>>,
    rescan_notify: &Arc<Notify>,
    filtered_hosts: &[&HostEntry],
) {
    let lower = cmd.to_ascii_lowercase();
    let parts: Vec<&str> = lower.split_whitespace().collect();
    match parts.as_slice() {
        ["scan"] => {
            rescan_notify.notify_one();
            ui.set_toast("Command: triggered subnet sweep".to_string());
        }
        ["pcap"] => {
            trigger_pcap_dump(ui, state, pcap_ring, filtered_hosts).await;
        }
        ["clear-filter"] => {
            ui.filter_text.clear();
            ui.set_toast("Cleared active filter".to_string());
        }
        ["tab", "overview"] => ui.tab = ActiveTab::Overview,
        ["tab", "flows"] => ui.tab = ActiveTab::LiveFlows,
        ["tab", "topology"] => ui.tab = ActiveTab::Topology,
        ["res", "10m"] => ui.res = Resolution::Live10m,
        ["res", "2h"] => ui.res = Resolution::Med2h,
        ["res", "24h"] => ui.res = Resolution::Long24h,
        [] => {}
        _ => ui.set_toast(format!("Unknown command: '{}'", cmd)),
    }
}

async fn trigger_pcap_dump(
    ui: &mut TuiUiState,
    state: &Arc<RwLock<AppState>>,
    pcap_ring: &Arc<StdRwLock<PcapRing>>,
    filtered_hosts: &[&HostEntry],
) {
    let selected_ip = if ui.tab == ActiveTab::Overview {
        ui.host_table
            .selected()
            .and_then(|i| filtered_hosts.get(i))
            .map(|h| IpAddr::V4(h.ip))
    } else {
        None
    };
    let dump_res = match pcap_ring.read() {
        Ok(ring) => ring.dump_to_disk(selected_ip, None),
        Err(_) => Err(anyhow::anyhow!("PCAP buffer lock unavailable")),
    };
    match dump_res {
        Ok((path, pkts, bytes)) => {
            let msg = format!(
                "PCAP saved: {} ({} pkts, {:.1} KB)",
                path,
                pkts,
                bytes as f64 / 1024.0
            );
            ui.set_toast(msg.clone());
            let mut guard = state.write().await;
            guard.push_event(EventSeverity::Good, "PCAP", msg);
        }
        Err(e) => ui.set_toast(format!("PCAP dump failed: {}", e)),
    }
}

fn clamp_selection(ts: &mut TableState, len: usize) {
    if len == 0 {
        ts.select(None);
    } else {
        let cur = ts.selected().unwrap_or(0);
        if cur >= len {
            ts.select(Some(len - 1));
        }
    }
}

fn move_sel(ts: &mut TableState, len: usize, delta: isize) {
    if len == 0 {
        ts.select(None);
        return;
    }
    let cur = ts.selected().unwrap_or(0) as isize;
    let next = (cur + delta).clamp(0, (len - 1) as isize) as usize;
    ts.select(Some(next));
}

fn filter_and_sort_hosts<'a>(
    hosts: &'a [HostEntry],
    filter: &str,
    sort_mode: HostSort,
) -> Vec<&'a HostEntry> {
    let q = filter.trim().to_ascii_lowercase();
    let mut list: Vec<&HostEntry> = hosts
        .iter()
        .filter(|h| {
            if q.is_empty() {
                return true;
            }
            h.ip.to_string().contains(&q)
                || h.mac
                    .as_deref()
                    .map(|m| m.to_ascii_lowercase().contains(&q))
                    .unwrap_or(false)
                || h.vendor
                    .as_deref()
                    .map(|v| v.to_ascii_lowercase().contains(&q))
                    .unwrap_or(false)
                || h.hostname
                    .as_deref()
                    .map(|n| n.to_ascii_lowercase().contains(&q))
                    .unwrap_or(false)
                || h.device_type
                    .as_deref()
                    .map(|d| d.to_ascii_lowercase().contains(&q))
                    .unwrap_or(false)
                || h.ports
                    .iter()
                    .any(|p| p.port.to_string().contains(&q) || p.service.contains(&q))
        })
        .collect();

    match sort_mode {
        HostSort::Ip => list.sort_by_key(|h| u32::from(h.ip)),
        HostSort::Activity => list.sort_by(|a, b| b.last_seen.cmp(&a.last_seen)),
    }
    list
}

fn filter_and_sort_flows<'a>(
    sockets: &'a [SocketEntry],
    filter: &str,
    sort_mode: FlowSort,
) -> Vec<&'a SocketEntry> {
    let q = filter.trim().to_ascii_lowercase();
    let mut list: Vec<&SocketEntry> = sockets
        .iter()
        .filter(|s| {
            if q.is_empty() {
                return true;
            }
            s.process_name.to_ascii_lowercase().contains(&q)
                || s.pid.map(|p| p.to_string().contains(&q)).unwrap_or(false)
                || s.remote_ip.to_ascii_lowercase().contains(&q)
                || s.l7_protocol.to_ascii_lowercase().contains(&q)
                || s.local_port.to_string().contains(&q)
                || s.remote_port.to_string().contains(&q)
                || s.state.to_ascii_lowercase().contains(&q)
                || s.sni_or_domain
                    .as_deref()
                    .map(|d| d.to_ascii_lowercase().contains(&q))
                    .unwrap_or(false)
                || s.geo
                    .as_ref()
                    .map(|g| {
                        g.asn.to_ascii_lowercase().contains(&q)
                            || g.org.to_ascii_lowercase().contains(&q)
                            || g.city.to_ascii_lowercase().contains(&q)
                    })
                    .unwrap_or(false)
        })
        .collect();

    match sort_mode {
        FlowSort::State => {}
        FlowSort::Bytes => list.sort_by(|a, b| b.bytes.cmp(&a.bytes)),
        FlowSort::Process => list.sort_by(|a, b| a.process_name.cmp(&b.process_name)),
    }
    list
}

fn draw_hud(
    f: &mut Frame,
    snap: &StateSnapshot,
    hosts: &[&HostEntry],
    flows: &[&SocketEntry],
    ui: &mut TuiUiState,
) {
    let root = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3), // Header
            Constraint::Length(2), // Tab bar
            Constraint::Min(10),   // Main tab content
            Constraint::Length(1), // Footer
        ])
        .split(f.area());

    draw_header(f, root[0], snap);
    draw_tabs(f, root[1], ui);

    match ui.tab {
        ActiveTab::Overview => draw_overview_tab(f, root[2], snap, hosts, ui),
        ActiveTab::LiveFlows => draw_flows_tab(f, root[2], flows, ui),
        ActiveTab::Topology => draw_topology_tab(f, root[2], snap),
    }

    draw_footer(f, root[3], ui);

    if let Some(ip) = ui.modal_host_ip {
        if let Some(host) = snap.hosts.iter().find(|h| h.ip == ip) {
            draw_host_modal(f, host);
        }
    }
    if let Some(inode) = ui.modal_flow_inode {
        if let Some(flow) = snap.sockets.iter().find(|s| s.inode == inode) {
            draw_flow_modal(f, flow);
        }
    }
    if ui.palette_open {
        draw_command_palette(f, &ui.palette_input);
    }
}

fn draw_header(f: &mut Frame, area: Rect, snap: &StateSnapshot) {
    let wan_bg = match snap.wan.status {
        WanStatus::Online => Color::Rgb(22, 101, 52),
        WanStatus::Degraded => Color::Rgb(161, 98, 7),
        WanStatus::Offline => CRIMSON,
    };
    let gw_str = match (snap.network.gateway_ip, snap.wan.gateway_rtt_ms) {
        (Some(ip), Some(rtt)) => format!("{} ({:.1}ms)", ip, rtt),
        (Some(ip), None) => format!("{} (--)", ip),
        _ => "--".to_string(),
    };
    let ip_str = snap
        .network
        .local_ip
        .map(|ip| format!("{}/{}", ip, snap.network.prefix_len))
        .unwrap_or_else(|| snap.network.cidr.clone());

    let pcap_mb = snap.pcap_stats.bytes_buffered as f64 / (1024.0 * 1024.0);

    let line = Line::from(vec![
        Span::styled(
            " NETSCAN // CRIMSON ",
            Style::default()
                .fg(Color::White)
                .bg(CRIMSON)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled("  IF:", Style::default().fg(ASH)),
        Span::styled(
            &snap.network.interface,
            Style::default().fg(Color::White).add_modifier(Modifier::BOLD),
        ),
        Span::styled("  IP:", Style::default().fg(ASH)),
        Span::styled(ip_str, Style::default().fg(SCARLET)),
        Span::styled("  GW:", Style::default().fg(ASH)),
        Span::styled(gw_str, Style::default().fg(EMBERS)),
        Span::raw("  "),
        Span::styled(
            format!(" WAN:{} ", snap.wan.status.as_str()),
            Style::default()
                .fg(Color::White)
                .bg(wan_bg)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled("  RX:", Style::default().fg(ASH)),
        Span::styled(
            format!("{:.2}M", snap.current_point.rx_mbps),
            Style::default().fg(SCARLET).add_modifier(Modifier::BOLD),
        ),
        Span::styled(" TX:", Style::default().fg(ASH)),
        Span::styled(
            format!("{:.2}M", snap.current_point.tx_mbps),
            Style::default().fg(EMBERS).add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!(
                "  PCAP:{:.1}MB  [{} | :{}]",
                pcap_mb,
                if snap.has_raw_cap { "RAW" } else { "UNPRIV" },
                snap.web_port
            ),
            Style::default().fg(ASH),
        ),
    ]);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(BLOOD_DARK));
    f.render_widget(Paragraph::new(line).block(block), area);
}

fn draw_tabs(f: &mut Frame, area: Rect, ui: &TuiUiState) {
    let titles = vec![
        Line::from(" [1] OVERVIEW "),
        Line::from(" [2] LIVE FLOWS "),
        Line::from(" [3] TOPOLOGY "),
    ];
    let tabs = Tabs::new(titles)
        .select(ui.tab as usize)
        .style(Style::default().fg(ASH))
        .highlight_style(
            Style::default()
                .fg(Color::White)
                .bg(CRIMSON)
                .add_modifier(Modifier::BOLD),
        )
        .divider(Span::styled(" │ ", Style::default().fg(BLOOD_DARK)));

    let block = Block::default()
        .borders(Borders::BOTTOM)
        .border_style(Style::default().fg(BLOOD_DARK));
    f.render_widget(tabs.block(block), area);
}

fn draw_overview_tab(
    f: &mut Frame,
    area: Rect,
    snap: &StateSnapshot,
    hosts: &[&HostEntry],
    ui: &mut TuiUiState,
) {
    let has_wifi = snap.wifi.is_some();
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),      // Protocol Breakdown Stacked Gauge
            Constraint::Percentage(38), // Braille Graphs + WAN/Wi-Fi RF
            Constraint::Min(8),         // Hosts + Telemetry Log
        ])
        .split(area);

    draw_protocol_gauge(f, rows[0], &snap.protocols);

    if has_wifi {
        let top_cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([
                Constraint::Percentage(42),
                Constraint::Percentage(29),
                Constraint::Percentage(29),
            ])
            .split(rows[1]);
        draw_braille_throughput(f, top_cols[0], snap, ui.res);
        draw_wifi_rf_panel(f, top_cols[1], snap, ui.res);
        draw_wan_panel(f, top_cols[2], snap);
    } else {
        let top_cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([
                Constraint::Percentage(45),
                Constraint::Percentage(27),
                Constraint::Percentage(28),
            ])
            .split(rows[1]);
        draw_braille_throughput(f, top_cols[0], snap, ui.res);
        draw_braille_latency(f, top_cols[1], snap, ui.res);
        draw_wan_panel(f, top_cols[2], snap);
    }

    let bot_cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(70), Constraint::Percentage(30)])
        .split(rows[2]);

    draw_hosts_table(f, bot_cols[0], hosts, ui, snap.scan_in_progress);
    draw_events(f, bot_cols[1], snap);
}

fn draw_protocol_gauge(f: &mut Frame, area: Rect, p: &ProtocolCounters) {
    let total = (p.quic_bytes + p.tls_bytes + p.dns_bytes + p.ssh_bytes + p.mdns_bytes + p.other_bytes).max(1);
    let inner_w = area.width.saturating_sub(2) as usize;

    let buckets = [
        ("QUIC", p.quic_bytes, CRIMSON),
        ("TLS", p.tls_bytes, SCARLET),
        ("DNS", p.dns_bytes, EMBERS),
        ("SSH", p.ssh_bytes, GOLD),
        ("OTHER", p.other_bytes + p.mdns_bytes, ASH),
    ];

    let mut bar_spans = Vec::new();
    let mut legend_spans = Vec::new();
    let mut used = 0usize;

    for (idx, (name, bytes, col)) in buckets.iter().enumerate() {
        let pct = (*bytes as f64 / total as f64) * 100.0;
        let seg_w = if idx == buckets.len() - 1 {
            inner_w.saturating_sub(used)
        } else {
            ((pct / 100.0) * inner_w as f64).round() as usize
        };
        let actual_w = seg_w.min(inner_w.saturating_sub(used));
        used += actual_w;
        if actual_w > 0 {
            bar_spans.push(Span::styled("█".repeat(actual_w), Style::default().fg(*col)));
        }
        legend_spans.push(Span::styled(format!("■ {}: ", name), Style::default().fg(*col)));
        legend_spans.push(Span::styled(
            format!("{:.0}%  ", pct),
            Style::default().fg(Color::White),
        ));
    }

    let title = Line::from(
        std::iter::once(Span::styled(
            " L7 Protocol Mix │ ",
            Style::default().fg(SCARLET).add_modifier(Modifier::BOLD),
        ))
        .chain(legend_spans)
        .collect::<Vec<_>>(),
    );

    let block = Block::default()
        .title(title)
        .borders(Borders::ALL)
        .border_style(Style::default().fg(BLOOD_DARK));

    f.render_widget(Paragraph::new(Line::from(bar_spans)).block(block), area);
}

fn select_series(snap: &StateSnapshot, res: Resolution) -> &[TelemetryPoint] {
    match res {
        Resolution::Live10m => &snap.history.tier_10m,
        Resolution::Med2h => &snap.history.tier_2h,
        Resolution::Long24h => &snap.history.tier_24h,
    }
}

/// High-resolution Braille Canvas for RX/TX Throughput
fn draw_braille_throughput(f: &mut Frame, area: Rect, snap: &StateSnapshot, res: Resolution) {
    let series = select_series(snap, res);
    let take_n = series.len().min(120);
    let slice = &series[series.len().saturating_sub(take_n)..];

    let mut max_y = 1.0f64;
    for s in slice {
        if s.rx_mbps > max_y {
            max_y = s.rx_mbps;
        }
        if s.tx_mbps > max_y {
            max_y = s.tx_mbps;
        }
    }
    max_y = (max_y * 1.15).max(1.0);
    let max_x = (slice.len().saturating_sub(1)).max(10) as f64;

    let rx_vals: Vec<f64> = slice.iter().map(|s| s.rx_mbps).collect();
    let tx_vals: Vec<f64> = slice.iter().map(|s| s.tx_mbps).collect();

    let title = format!(
        " Braille Throughput [{}] max:{:.1}M | {:.0}p/s ",
        res.label(),
        max_y,
        snap.current_point.rx_pps + snap.current_point.tx_pps
    );

    let canvas = Canvas::default()
        .block(
            Block::default()
                .title(Span::styled(
                    title,
                    Style::default().fg(SCARLET).add_modifier(Modifier::BOLD),
                ))
                .borders(Borders::ALL)
                .border_style(Style::default().fg(BLOOD_DARK)),
        )
        .marker(symbols::Marker::Braille)
        .x_bounds([0.0, max_x])
        .y_bounds([0.0, max_y])
        .paint(move |ctx| {
            // Subtle baseline
            ctx.draw(&CanvasLine {
                x1: 0.0,
                y1: max_y * 0.5,
                x2: max_x,
                y2: max_y * 0.5,
                color: BLOOD_DARK,
            });
            for i in 1..rx_vals.len() {
                ctx.draw(&CanvasLine {
                    x1: (i - 1) as f64,
                    y1: rx_vals[i - 1],
                    x2: i as f64,
                    y2: rx_vals[i],
                    color: CRIMSON,
                });
            }
            for i in 1..tx_vals.len() {
                ctx.draw(&CanvasLine {
                    x1: (i - 1) as f64,
                    y1: tx_vals[i - 1],
                    x2: i as f64,
                    y2: tx_vals[i],
                    color: EMBERS,
                });
            }
        });
    f.render_widget(canvas, area);
}

/// High-resolution Braille Canvas for Gateway & DNS RTT Latency
fn draw_braille_latency(f: &mut Frame, area: Rect, snap: &StateSnapshot, res: Resolution) {
    let series = select_series(snap, res);
    let take_n = series.len().min(120);
    let slice = &series[series.len().saturating_sub(take_n)..];

    let mut max_y = 20.0f64;
    for s in slice {
        if let Some(v) = s.gateway_rtt_ms {
            if v > max_y {
                max_y = v;
            }
        }
        if let Some(v) = s.dns_rtt_ms {
            if v > max_y {
                max_y = v;
            }
        }
    }
    max_y *= 1.15;
    let max_x = (slice.len().saturating_sub(1)).max(10) as f64;

    let gw_vals: Vec<f64> = slice.iter().map(|s| s.gateway_rtt_ms.unwrap_or(0.0)).collect();
    let dns_vals: Vec<f64> = slice.iter().map(|s| s.dns_rtt_ms.unwrap_or(0.0)).collect();

    let title = format!(" Braille RTT [{}] max:{:.0}ms ", res.label(), max_y);

    let canvas = Canvas::default()
        .block(
            Block::default()
                .title(Span::styled(
                    title,
                    Style::default().fg(SCARLET).add_modifier(Modifier::BOLD),
                ))
                .borders(Borders::ALL)
                .border_style(Style::default().fg(BLOOD_DARK)),
        )
        .marker(symbols::Marker::Braille)
        .x_bounds([0.0, max_x])
        .y_bounds([0.0, max_y])
        .paint(move |ctx| {
            for i in 1..gw_vals.len() {
                ctx.draw(&CanvasLine {
                    x1: (i - 1) as f64,
                    y1: gw_vals[i - 1],
                    x2: i as f64,
                    y2: gw_vals[i],
                    color: SCARLET,
                });
            }
            for i in 1..dns_vals.len() {
                ctx.draw(&CanvasLine {
                    x1: (i - 1) as f64,
                    y1: dns_vals[i - 1],
                    x2: i as f64,
                    y2: dns_vals[i],
                    color: EMBERS,
                });
            }
        });
    f.render_widget(canvas, area);
}

/// Wireless RF Telemetry + High-Resolution Braille SNR Graph (auto-hidden on wired Ethernet)
fn draw_wifi_rf_panel(f: &mut Frame, area: Rect, snap: &StateSnapshot, res: Resolution) {
    let Some(w) = &snap.wifi else {
        return;
    };
    let split = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Min(5)])
        .split(area);

    let info_lines = format_wifi_lines(w);
    let info_box = Paragraph::new(info_lines)
        .block(
            Block::default()
                .title(Span::styled(
                    format!(" Wi-Fi RF ({}) ", w.interface),
                    Style::default().fg(SCARLET).add_modifier(Modifier::BOLD),
                ))
                .borders(Borders::ALL)
                .border_style(Style::default().fg(BLOOD_DARK)),
        )
        .wrap(Wrap { trim: true });
    f.render_widget(info_box, split[0]);

    // Collect valid SNR samples; fall back to 10m live tier if selected longer tier is not yet populated
    let mut series = select_series(snap, res);
    if series.iter().filter(|s| s.wifi_snr_db.is_some()).count() < 2 {
        series = &snap.history.tier_10m;
    }
    let take_n = series.len().min(90);
    let slice = &series[series.len().saturating_sub(take_n)..];

    let live_snr = w.snr_db.unwrap_or(0.0);
    let mut snr_vals: Vec<f64> = Vec::with_capacity(slice.len().max(2));
    let mut last_valid = live_snr;
    for s in slice {
        if let Some(v) = s.wifi_snr_db {
            last_valid = v;
            snr_vals.push(v);
        } else if !snr_vals.is_empty() {
            snr_vals.push(last_valid);
        }
    }
    // Ensure at least 2 points so the waveform renders immediately from t=0
    if snr_vals.is_empty() {
        snr_vals.push(live_snr);
        snr_vals.push(live_snr);
    } else if snr_vals.len() == 1 {
        snr_vals.push(snr_vals[0]);
    }

    let min_snr = snr_vals.iter().copied().fold(f64::INFINITY, f64::min);
    let max_snr = snr_vals.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    let y_min = ((min_snr - 8.0).max(0.0) / 5.0).floor() * 5.0;
    let y_max = (((max_snr + 8.0).max(y_min + 20.0)).min(70.0) / 5.0).ceil() * 5.0;
    let max_x = (snr_vals.len().saturating_sub(1)).max(1) as f64;

    let (qual_lbl, qual_col, wave_col) = if live_snr >= 40.0 {
        ("EXCELLENT", Color::Rgb(74, 222, 128), Color::Rgb(248, 113, 113))
    } else if live_snr >= 25.0 {
        ("GOOD", EMBERS, ROSE)
    } else if live_snr >= 15.0 {
        ("FAIR", GOLD, EMBERS)
    } else {
        ("POOR", CRIMSON, CRIMSON)
    };

    let title = Line::from(vec![
        Span::styled(" SNR ", Style::default().fg(ASH)),
        Span::styled(
            format!("{:.0}dB ", live_snr),
            Style::default().fg(Color::White).add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!("[{}] ", qual_lbl),
            Style::default().fg(qual_col).add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!("{:.0}-{:.0}dB ", min_snr, max_snr),
            Style::default().fg(ASH),
        ),
    ]);

    let snr_canvas = Canvas::default()
        .block(
            Block::default()
                .title(title)
                .borders(Borders::ALL)
                .border_style(Style::default().fg(BLOOD_DARK)),
        )
        .marker(symbols::Marker::Braille)
        .x_bounds([0.0, max_x])
        .y_bounds([y_min, y_max])
        .paint(move |ctx| {
            // Subtle horizontal reference gridlines (Excellent=40dB, Good=25dB, Mid)
            for &(ref_db, ref_col) in &[(40.0, BLOOD_DARK), (25.0, BLOOD_DARK), (15.0, BLOOD_DARK)] {
                if ref_db > y_min + 1.0 && ref_db < y_max - 1.0 {
                    ctx.draw(&CanvasLine {
                        x1: 0.0,
                        y1: ref_db,
                        x2: max_x,
                        y2: ref_db,
                        color: ref_col,
                    });
                }
            }

            // Shaded Braille area fill underneath the SNR curve
            let step = (snr_vals.len() / 48).max(1);
            for i in (0..snr_vals.len()).step_by(step) {
                let y = snr_vals[i].clamp(y_min, y_max);
                if y > y_min {
                    ctx.draw(&CanvasLine {
                        x1: i as f64,
                        y1: y_min,
                        x2: i as f64,
                        y2: y,
                        color: Color::Rgb(95, 16, 22),
                    });
                }
            }

            // Crisp high-resolution Braille waveform stroke
            for i in 1..snr_vals.len() {
                ctx.draw(&CanvasLine {
                    x1: (i - 1) as f64,
                    y1: snr_vals[i - 1].clamp(y_min, y_max),
                    x2: i as f64,
                    y2: snr_vals[i].clamp(y_min, y_max),
                    color: wave_col,
                });
            }

            // Y-axis min/max dB labels on the left margin
            ctx.print(
                0.0,
                y_max - (y_max - y_min) * 0.14,
                Span::styled(format!("{:.0}dB", y_max), Style::default().fg(ASH)),
            );
            ctx.print(
                0.0,
                y_min + (y_max - y_min) * 0.06,
                Span::styled(format!("{:.0}dB", y_min), Style::default().fg(ASH)),
            );
        });
    f.render_widget(snr_canvas, split[1]);
}

fn format_wifi_lines(w: &WifiTelemetry) -> Vec<Line<'static>> {
    let ssid = w.ssid.as_deref().unwrap_or("--").to_string();
    let freq = w
        .freq_mhz
        .map(|f| format!("{}MHz", f))
        .unwrap_or_else(|| "--".to_string());
    let width = w.channel_width.as_deref().unwrap_or("").to_string();
    let sig = w
        .signal_dbm
        .map(|s| format!("{:.0}dBm", s))
        .unwrap_or_else(|| "--".to_string());
    let phy = match (w.rx_bitrate_mbps, w.tx_bitrate_mbps) {
        (Some(r), Some(t)) => format!("{:.0}/{:.0}M", r, t),
        (Some(r), None) => format!("{:.0}M", r),
        (None, Some(t)) => format!("{:.0}M", t),
        _ => "--".to_string(),
    };
    vec![Line::from(vec![
        Span::styled(ssid, Style::default().fg(Color::White).add_modifier(Modifier::BOLD)),
        Span::styled(" │ ", Style::default().fg(BLOOD_DARK)),
        Span::styled(format!("{} {}", freq, width).trim().to_string(), Style::default().fg(EMBERS)),
        Span::styled(" │ ", Style::default().fg(BLOOD_DARK)),
        Span::styled(sig, Style::default().fg(SCARLET)),
        Span::styled(" │ ", Style::default().fg(BLOOD_DARK)),
        Span::styled(phy, Style::default().fg(ASH)),
    ])]
}

fn draw_wan_panel(f: &mut Frame, area: Rect, snap: &StateSnapshot) {
    let mut lines = Vec::new();
    let gw_rtt = snap
        .wan
        .gateway_rtt_ms
        .map(|v| format!("{:.1}ms", v))
        .unwrap_or_else(|| "--".to_string());
    let gw_jit = snap
        .wan
        .gateway_jitter_ms
        .map(|v| format!("{:.1}ms", v))
        .unwrap_or_else(|| "--".to_string());

    lines.push(Line::from(vec![
        Span::styled("GW: ", Style::default().fg(ASH)),
        Span::styled(gw_rtt, Style::default().fg(Color::White).add_modifier(Modifier::BOLD)),
        Span::styled(" Jit:", Style::default().fg(ASH)),
        Span::styled(gw_jit, Style::default().fg(EMBERS)),
        Span::styled(" Loss:", Style::default().fg(ASH)),
        Span::styled(
            format!("{:.1}%", snap.wan.gateway_loss_pct),
            Style::default().fg(if snap.wan.gateway_loss_pct > 5.0 {
                CRIMSON
            } else {
                Color::White
            }),
        ),
    ]));

    let mut dns_spans = vec![Span::styled("DNS: ", Style::default().fg(ASH))];
    for d in &snap.wan.dns_probes {
        let host = d.target.split(':').next().unwrap_or(&d.target);
        let txt = match d.rtt_ms {
            Some(ms) => format!("{}:{:.0}ms ", host, ms),
            None => format!("{}:ERR ", host),
        };
        let col = if d.ok { Color::White } else { CRIMSON };
        dns_spans.push(Span::styled(txt, Style::default().fg(col)));
    }
    lines.push(Line::from(dns_spans));
    lines.push(Line::from(vec![
        Span::styled("TCP Retrans: ", Style::default().fg(ASH)),
        Span::styled(
            format!("{} (+{}/s)", snap.tcp_retrans_total, snap.current_point.tcp_retrans),
            Style::default().fg(SCARLET),
        ),
    ]));

    for h in snap.wan.hops.iter().take(4) {
        let ip_s = h.ip.as_deref().unwrap_or("*");
        let rtt_s = h
            .rtt_ms
            .map(|m| format!("{:.1}ms", m))
            .unwrap_or_else(|| "--".to_string());
        lines.push(Line::from(vec![
            Span::styled(format!("#{} ", h.ttl), Style::default().fg(CRIMSON)),
            Span::styled(ip_s, Style::default().fg(Color::White)),
            Span::raw(" "),
            Span::styled(rtt_s, Style::default().fg(EMBERS)),
        ]));
    }

    let p = Paragraph::new(lines)
        .block(
            Block::default()
                .title(Span::styled(
                    " Gateway, DNS & Hops ",
                    Style::default().fg(SCARLET).add_modifier(Modifier::BOLD),
                ))
                .borders(Borders::ALL)
                .border_style(Style::default().fg(BLOOD_DARK)),
        )
        .wrap(Wrap { trim: true });
    f.render_widget(p, area);
}

fn draw_hosts_table(
    f: &mut Frame,
    area: Rect,
    hosts: &[&HostEntry],
    ui: &mut TuiUiState,
    scanning: bool,
) {
    let header_cells = ["IP", "MAC", "Vendor", "Host / OS Class", "Open Ports", "RTT", "St"]
        .iter()
        .map(|h| Cell::from(*h).style(Style::default().fg(SCARLET).add_modifier(Modifier::BOLD)));
    let header = Row::new(header_cells).height(1);

    let rows = hosts.iter().map(|h| {
        let mut ip_lbl = h.ip.to_string();
        if h.is_gateway {
            ip_lbl.push_str(" [GW]");
        } else if h.is_local {
            ip_lbl.push_str(" [ME]");
        }
        let mac = h.mac.as_deref().unwrap_or("--");
        let vendor = h.vendor.as_deref().unwrap_or("Unknown");
        let host_col = match (&h.hostname, &h.device_type) {
            (Some(hn), Some(dt)) => format!("{} [{}]", hn, dt),
            (Some(hn), None) => hn.clone(),
            (None, Some(dt)) => format!("[{}]", dt),
            (None, None) => "--".to_string(),
        };
        let ports = if h.ports.is_empty() {
            "--".to_string()
        } else {
            h.ports
                .iter()
                .take(5)
                .map(|p| format!("{}/{}", p.port, p.service))
                .collect::<Vec<_>>()
                .join(",")
        };
        let rtt = h
            .rtt_ms
            .map(|r| format!("{:.1}ms", r))
            .unwrap_or_else(|| "--".to_string());
        let (st_txt, st_col) = match h.status {
            HostStatus::Active => ("UP", Color::White),
            HostStatus::Stale => ("STALE", ASH),
        };

        Row::new(vec![
            Cell::from(ip_lbl),
            Cell::from(mac).style(Style::default().fg(ASH)),
            Cell::from(vendor),
            Cell::from(host_col).style(Style::default().fg(EMBERS)),
            Cell::from(ports).style(Style::default().fg(SCARLET)),
            Cell::from(rtt),
            Cell::from(st_txt).style(Style::default().fg(st_col)),
        ])
    });

    let sort_lbl = match ui.host_sort {
        HostSort::Ip => "IP",
        HostSort::Activity => "Activity",
    };
    let scan_lbl = if scanning { " [SWEEPING]" } else { "" };
    let title = format!(
        " Discovered LAN Devices ({}) | Sort:{}{} ",
        hosts.len(),
        sort_lbl,
        scan_lbl
    );

    let table = Table::new(
        rows,
        [
            Constraint::Length(18),
            Constraint::Length(18),
            Constraint::Length(16),
            Constraint::Percentage(24),
            Constraint::Percentage(22),
            Constraint::Length(8),
            Constraint::Length(6),
        ],
    )
    .header(header)
    .block(
        Block::default()
            .title(Span::styled(
                title,
                Style::default().fg(SCARLET).add_modifier(Modifier::BOLD),
            ))
            .borders(Borders::ALL)
            .border_style(Style::default().fg(BLOOD_DARK)),
    )
    .row_highlight_style(
        Style::default()
            .bg(ROW_HI_BG)
            .fg(Color::White)
            .add_modifier(Modifier::BOLD),
    )
    .highlight_symbol("▸ ");

    f.render_stateful_widget(table, area, &mut ui.host_table);
}

fn draw_events(f: &mut Frame, area: Rect, snap: &StateSnapshot) {
    let items: Vec<ListItem> = snap
        .events
        .iter()
        .rev()
        .take(40)
        .map(|ev| {
            let col = match ev.severity {
                EventSeverity::Info => SCARLET,
                EventSeverity::Good => Color::White,
                EventSeverity::Warn => EMBERS,
            };
            let ts = ev.timestamp.format("%H:%M:%S").to_string();
            ListItem::new(Line::from(vec![
                Span::styled(format!("{} ", ts), Style::default().fg(ASH)),
                Span::styled(format!("[{}] ", ev.kind), Style::default().fg(col)),
                Span::raw(&ev.message),
            ]))
        })
        .collect();

    let list = List::new(items).block(
        Block::default()
            .title(Span::styled(
                format!(" Telemetry Log ({}) ", snap.events.len()),
                Style::default().fg(SCARLET).add_modifier(Modifier::BOLD),
            ))
            .borders(Borders::ALL)
            .border_style(Style::default().fg(BLOOD_DARK)),
    );
    f.render_widget(list, area);
}

fn draw_flows_tab(f: &mut Frame, area: Rect, flows: &[&SocketEntry], ui: &mut TuiUiState) {
    let header_cells = [
        "Process (PID)",
        "L7 / Proto",
        "Local",
        "Remote IP:Port",
        "SNI / Domain",
        "ASN / Org",
        "Bytes",
        "State",
    ]
    .iter()
    .map(|h| Cell::from(*h).style(Style::default().fg(SCARLET).add_modifier(Modifier::BOLD)));
    let header = Row::new(header_cells).height(1);

    let rows = flows.iter().map(|s| {
        let proc_lbl = match s.pid {
            Some(pid) => format!("{} ({})", s.process_name, pid),
            None => s.process_name.clone(),
        };
        let remote = format!("{}:{}", s.remote_ip, s.remote_port);
        let domain = s.sni_or_domain.as_deref().unwrap_or("--");
        let asn_lbl = s
            .geo
            .as_ref()
            .map(|g| format!("{} {}", g.asn, g.country))
            .unwrap_or_else(|| "--".to_string());
        let traffic = if s.bytes > 0 {
            fmt_bytes(s.bytes)
        } else {
            "--".to_string()
        };
        let st_col = match s.state.as_str() {
            "ESTABLISHED" => Color::White,
            "SYN_SENT" => EMBERS,
            "LISTEN" => SCARLET,
            _ => ASH,
        };
        Row::new(vec![
            Cell::from(proc_lbl).style(Style::default().fg(Color::White)),
            Cell::from(s.l7_protocol.as_str()).style(Style::default().fg(CRIMSON)),
            Cell::from(s.local_port.to_string()),
            Cell::from(remote).style(Style::default().fg(ASH)),
            Cell::from(domain).style(Style::default().fg(EMBERS)),
            Cell::from(asn_lbl).style(Style::default().fg(SCARLET)),
            Cell::from(traffic),
            Cell::from(s.state.as_str()).style(Style::default().fg(st_col)),
        ])
    });

    let sort_lbl = match ui.flow_sort {
        FlowSort::State => "State",
        FlowSort::Bytes => "Bytes",
        FlowSort::Process => "Process",
    };

    let table = Table::new(
        rows,
        [
            Constraint::Length(20),
            Constraint::Length(10),
            Constraint::Length(7),
            Constraint::Length(21),
            Constraint::Percentage(22),
            Constraint::Length(14),
            Constraint::Length(9),
            Constraint::Length(11),
        ],
    )
    .header(header)
    .block(
        Block::default()
            .title(Span::styled(
                format!(
                    " Live Flows ({}) | Enter:Waterfall & GeoIP | Sort:{} | /:Filter ",
                    flows.len(),
                    sort_lbl
                ),
                Style::default().fg(SCARLET).add_modifier(Modifier::BOLD),
            ))
            .borders(Borders::ALL)
            .border_style(Style::default().fg(BLOOD_DARK)),
    )
    .row_highlight_style(
        Style::default()
            .bg(ROW_HI_BG)
            .fg(Color::White)
            .add_modifier(Modifier::BOLD),
    )
    .highlight_symbol("▸ ");

    f.render_stateful_widget(table, area, &mut ui.flow_table);
}

fn draw_topology_tab(f: &mut Frame, area: Rect, snap: &StateSnapshot) {
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(65), Constraint::Percentage(35)])
        .split(area);

    let local_ip = snap
        .network
        .local_ip
        .map(|i| i.to_string())
        .unwrap_or_else(|| "N/A".to_string());
    let gw_ip = snap
        .network
        .gateway_ip
        .map(|i| i.to_string())
        .unwrap_or_else(|| "N/A".to_string());
    let gw_rtt = snap
        .wan
        .gateway_rtt_ms
        .map(|r| format!("{:.1} ms", r))
        .unwrap_or_else(|| "--".to_string());

    let mut lines = vec![
        Line::from(""),
        Line::from(Span::styled(
            "  ┌─────────────────────────────────────────────────────────┐",
            Style::default().fg(CRIMSON),
        )),
        Line::from(vec![
            Span::styled("  │ ", Style::default().fg(CRIMSON)),
            Span::styled(
                "LOCAL HOST",
                Style::default().fg(Color::White).add_modifier(Modifier::BOLD),
            ),
            Span::raw(format!(
                "  {} ({})  RX {:.2} / TX {:.2} Mbps",
                local_ip,
                snap.network.interface,
                snap.current_point.rx_mbps,
                snap.current_point.tx_mbps
            )),
        ]),
        Line::from(Span::styled(
            "  └──────────────────────────┬──────────────────────────────┘",
            Style::default().fg(CRIMSON),
        )),
        Line::from(Span::styled(
            "                             │  L2 Segment",
            Style::default().fg(ASH),
        )),
        Line::from(Span::styled("                             ▼", Style::default().fg(SCARLET))),
        Line::from(Span::styled(
            "  ┌─────────────────────────────────────────────────────────┐",
            Style::default().fg(EMBERS),
        )),
        Line::from(vec![
            Span::styled("  │ ", Style::default().fg(EMBERS)),
            Span::styled(
                "DEFAULT GATEWAY",
                Style::default().fg(EMBERS).add_modifier(Modifier::BOLD),
            ),
            Span::raw(format!(
                "  {}  |  RTT: {}  |  Loss: {:.1}%",
                gw_ip, gw_rtt, snap.wan.gateway_loss_pct
            )),
        ]),
        Line::from(Span::styled(
            "  └──────────────────────────┬──────────────────────────────┘",
            Style::default().fg(EMBERS),
        )),
    ];

    for hop in &snap.wan.hops {
        let ip_s = hop.ip.as_deref().unwrap_or("* (no response)");
        let rtt_s = hop
            .rtt_ms
            .map(|r| format!("{:.1} ms", r))
            .unwrap_or_else(|| "--".to_string());
        let bar_len = hop
            .rtt_ms
            .map(|r| ((r / 5.0).round() as usize).clamp(1, 20))
            .unwrap_or(0);
        let bar = "█".repeat(bar_len);
        lines.push(Line::from(Span::styled(
            "                             │",
            Style::default().fg(BLOOD_DARK),
        )));
        lines.push(Line::from(vec![
            Span::styled(format!("                 [HOP #{:02}]  ●── ", hop.ttl), Style::default().fg(CRIMSON)),
            Span::styled(format!("{:<22}", ip_s), Style::default().fg(Color::White)),
            Span::styled(format!(" {:>8} ", rtt_s), Style::default().fg(EMBERS)),
            Span::styled(bar, Style::default().fg(SCARLET)),
            Span::styled(format!("  loss:{:.0}%", hop.loss_pct), Style::default().fg(ASH)),
        ]));
    }

    lines.push(Line::from(Span::styled(
        "                             ▼",
        Style::default().fg(SCARLET),
    )));
    lines.push(Line::from(Span::styled(
        "  ANYCAST EDGE RESOLVERS:",
        Style::default().fg(SCARLET).add_modifier(Modifier::BOLD),
    )));
    for d in &snap.wan.dns_probes {
        let rtt = d
            .rtt_ms
            .map(|m| format!("{:.1} ms", m))
            .unwrap_or_else(|| "UNREACHABLE".to_string());
        let col = if d.ok { Color::White } else { CRIMSON };
        lines.push(Line::from(vec![
            Span::styled("    ◆ ", Style::default().fg(CRIMSON)),
            Span::styled(format!("{:<14}", d.target), Style::default().fg(col)),
            Span::styled(format!("RTT: {:<10}", rtt), Style::default().fg(EMBERS)),
            Span::styled(format!("Loss: {:.1}%", d.loss_pct), Style::default().fg(ASH)),
        ]));
    }

    let path_widget = Paragraph::new(lines)
        .block(
            Block::default()
                .title(Span::styled(
                    " Upstream Path Topology (Host -> Gateway -> Hops -> Anycast) ",
                    Style::default().fg(SCARLET).add_modifier(Modifier::BOLD),
                ))
                .borders(Borders::ALL)
                .border_style(Style::default().fg(BLOOD_DARK)),
        )
        .wrap(Wrap { trim: false });
    f.render_widget(path_widget, cols[0]);

    let peer_items: Vec<ListItem> = snap
        .hosts
        .iter()
        .take(35)
        .map(|h| {
            let tag = h
                .hostname
                .as_deref()
                .or(h.device_type.as_deref())
                .or(h.vendor.as_deref())
                .unwrap_or("Unknown");
            let rtt = h
                .rtt_ms
                .map(|r| format!("{:.1}ms", r))
                .unwrap_or_else(|| "--".to_string());
            ListItem::new(Line::from(vec![
                Span::styled(
                    " ● ",
                    Style::default().fg(if h.status == HostStatus::Active {
                        CRIMSON
                    } else {
                        ASH
                    }),
                ),
                Span::styled(format!("{:<15} ", h.ip), Style::default().fg(Color::White)),
                Span::styled(format!("{:<16} ", tag), Style::default().fg(EMBERS)),
                Span::styled(rtt, Style::default().fg(ASH)),
            ]))
        })
        .collect();

    let peers_list = List::new(peer_items).block(
        Block::default()
            .title(Span::styled(
                format!(" Local Segment Peers ({}) ", snap.hosts.len()),
                Style::default().fg(SCARLET).add_modifier(Modifier::BOLD),
            ))
            .borders(Borders::ALL)
            .border_style(Style::default().fg(BLOOD_DARK)),
    );
    f.render_widget(peers_list, cols[1]);
}

fn draw_footer(f: &mut Frame, area: Rect, ui: &mut TuiUiState) {
    let text = if ui.filtering {
        Line::from(vec![
            Span::styled(
                " FILTER: ",
                Style::default()
                    .fg(Color::White)
                    .bg(CRIMSON)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(format!(" {}_  (Enter:apply  Esc:clear)", ui.filter_text)),
        ])
    } else if let Some(toast) = ui.active_toast() {
        Line::from(vec![
            Span::styled(
                " STATUS: ",
                Style::default()
                    .fg(Color::White)
                    .bg(CRIMSON)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(format!(" {}", toast), Style::default().fg(Color::White)),
        ])
    } else {
        Line::from(Span::styled(
            " Tab/1-3:Tabs  Enter:Inspect  :/Ctrl+P:Palette  /:Filter  s:Sort  t:10m/2h/24h  c:PCAP  r:Scan  q:Quit",
            Style::default().fg(ASH),
        ))
    };
    f.render_widget(Paragraph::new(text), area);
}

fn draw_command_palette(f: &mut Frame, input: &str) {
    let area = centered_rect(58, 28, f.area());
    f.render_widget(Clear, area);

    let lines = vec![
        Line::from(vec![
            Span::styled(" > ", Style::default().fg(CRIMSON).add_modifier(Modifier::BOLD)),
            Span::styled(format!("{}_", input), Style::default().fg(Color::White)),
        ]),
        Line::from(""),
        Line::from(Span::styled(
            " Commands:",
            Style::default().fg(SCARLET).add_modifier(Modifier::BOLD),
        )),
        Line::from(Span::styled(
            "   scan              Trigger active subnet ARP + port sweep",
            Style::default().fg(ASH),
        )),
        Line::from(Span::styled(
            "   pcap              Dump 16MB flight-recorder PCAP to disk",
            Style::default().fg(ASH),
        )),
        Line::from(Span::styled(
            "   clear-filter      Reset active search filter",
            Style::default().fg(ASH),
        )),
        Line::from(Span::styled(
            "   tab overview|flows|topology   Switch active view",
            Style::default().fg(ASH),
        )),
        Line::from(Span::styled(
            "   res 10m|2h|24h    Switch telemetry history resolution",
            Style::default().fg(ASH),
        )),
    ];

    let modal = Paragraph::new(lines).block(
        Block::default()
            .title(Span::styled(
                " Command Palette (Enter:run  Esc:close) ",
                Style::default().fg(SCARLET).add_modifier(Modifier::BOLD),
            ))
            .borders(Borders::ALL)
            .border_style(Style::default().fg(CRIMSON)),
    );
    f.render_widget(modal, area);
}

/// Flow Inspector Modal (`Enter` on Live Flows tab): DNS -> TCP -> TLS waterfall, ASN/GeoIP, Process Path
fn draw_flow_modal(f: &mut Frame, flow: &SocketEntry) {
    let area = centered_rect(74, 68, f.area());
    f.render_widget(Clear, area);

    let proc_lbl = match flow.pid {
        Some(pid) => format!("{} (PID {})", flow.process_name, pid),
        None => flow.process_name.clone(),
    };
    let exe_path = flow.process_path.as_deref().unwrap_or("(unavailable / kernel)");

    let (dns_ms, tcp_ms, tls_ms, alpn) = match &flow.waterfall {
        Some(wf) => (wf.dns_ms, wf.tcp_ms, wf.tls_ms, wf.alpn.as_deref().unwrap_or("--")),
        None => (None, None, None, "--"),
    };

    let d_val = dns_ms.unwrap_or(0.0);
    let t_val = tcp_ms.unwrap_or(0.0);
    let l_val = tls_ms.unwrap_or(0.0);
    let total_ms = d_val + t_val + l_val;
    let bar_w = 42usize;
    let (d_w, t_w, l_w) = if total_ms > 0.01 {
        let dw = ((d_val / total_ms) * bar_w as f64).round() as usize;
        let tw = ((t_val / total_ms) * bar_w as f64).round() as usize;
        let lw = bar_w.saturating_sub(dw + tw);
        (dw, tw, lw)
    } else {
        (0, 0, 0)
    };

    let mut lines = vec![
        Line::from(vec![
            Span::styled("Local Process:  ", Style::default().fg(ASH)),
            Span::styled(proc_lbl, Style::default().fg(Color::White).add_modifier(Modifier::BOLD)),
        ]),
        Line::from(vec![
            Span::styled("Binary Path:    ", Style::default().fg(ASH)),
            Span::styled(exe_path, Style::default().fg(EMBERS)),
        ]),
        Line::from(vec![
            Span::styled("Endpoints:      ", Style::default().fg(ASH)),
            Span::raw(format!(
                "{}:{} -> {}:{}  [{} / {}]",
                flow.local_ip,
                flow.local_port,
                flow.remote_ip,
                flow.remote_port,
                flow.proto,
                flow.l7_protocol
            )),
        ]),
        Line::from(vec![
            Span::styled("SNI / Domain:   ", Style::default().fg(ASH)),
            Span::styled(
                flow.sni_or_domain.as_deref().unwrap_or("--"),
                Style::default().fg(SCARLET).add_modifier(Modifier::BOLD),
            ),
            Span::styled("   ALPN: ", Style::default().fg(ASH)),
            Span::styled(alpn, Style::default().fg(Color::White)),
        ]),
        Line::from(vec![
            Span::styled("Traffic/State:  ", Style::default().fg(ASH)),
            Span::raw(format!(
                "{} / {} pkts  ({})",
                fmt_bytes(flow.bytes),
                flow.packets,
                flow.state
            )),
        ]),
        Line::from(""),
        Line::from(Span::styled(
            "Connection Latency Waterfall (DNS | TCP/QUIC | TLS):",
            Style::default().fg(SCARLET).add_modifier(Modifier::BOLD),
        )),
    ];

    if total_ms > 0.01 {
        lines.push(Line::from(vec![
            Span::raw("  ["),
            Span::styled("█".repeat(d_w), Style::default().fg(GOLD)),
            Span::styled("█".repeat(t_w), Style::default().fg(EMBERS)),
            Span::styled("█".repeat(l_w), Style::default().fg(CRIMSON)),
            Span::raw("]"),
        ]));
    } else {
        lines.push(Line::from(Span::styled(
            "  (Awaiting new handshake packets for this flow — requires CAP_NET_RAW)",
            Style::default().fg(ASH),
        )));
    }

    lines.push(Line::from(vec![
        Span::styled("  ■ DNS: ", Style::default().fg(GOLD)),
        Span::raw(format_opt_ms(dns_ms)),
        Span::styled("   ■ TCP/QUIC: ", Style::default().fg(EMBERS)),
        Span::raw(format_opt_ms(tcp_ms)),
        Span::styled("   ■ TLS: ", Style::default().fg(CRIMSON)),
        Span::raw(format_opt_ms(tls_ms)),
        Span::styled("   Total: ", Style::default().fg(ASH)),
        Span::styled(
            if total_ms > 0.01 {
                format!("{:.1} ms", total_ms)
            } else {
                "--".to_string()
            },
            Style::default().fg(Color::White).add_modifier(Modifier::BOLD),
        ),
    ]));

    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "Remote ASN & GeoIP Attribution (Offline Radix Trie):",
        Style::default().fg(SCARLET).add_modifier(Modifier::BOLD),
    )));
    if let Some(ref g) = flow.geo {
        lines.push(Line::from(vec![
            Span::styled("  ASN / Org:    ", Style::default().fg(ASH)),
            Span::styled(
                format!("{} — {}", g.asn, g.org),
                Style::default().fg(Color::White).add_modifier(Modifier::BOLD),
            ),
        ]));
        lines.push(Line::from(vec![
            Span::styled("  Location:     ", Style::default().fg(ASH)),
            Span::styled(format!("{}, {}", g.city, g.country), Style::default().fg(EMBERS)),
            Span::styled(
                format!("  ({:.4}, {:.4})", g.lat, g.lon),
                Style::default().fg(ASH),
            ),
        ]));
    } else {
        lines.push(Line::from(Span::styled(
            "  Local / Private or unmapped prefix",
            Style::default().fg(ASH),
        )));
    }

    let modal = Paragraph::new(lines)
        .block(
            Block::default()
                .title(Span::styled(
                    format!(" Flow Inspector: {}:{} (Esc/Enter to close) ", flow.remote_ip, flow.remote_port),
                    Style::default().fg(SCARLET).add_modifier(Modifier::BOLD),
                ))
                .borders(Borders::ALL)
                .border_style(Style::default().fg(CRIMSON)),
        )
        .wrap(Wrap { trim: false });

    f.render_widget(modal, area);
}

fn format_opt_ms(v: Option<f64>) -> String {
    v.map(|m| format!("{:.1}ms", m))
        .unwrap_or_else(|| "--".to_string())
}

fn draw_host_modal(f: &mut Frame, host: &HostEntry) {
    let area = centered_rect(72, 72, f.area());
    f.render_widget(Clear, area);

    let mut lines = vec![
        Line::from(vec![
            Span::styled("IP Address:  ", Style::default().fg(ASH)),
            Span::styled(
                host.ip.to_string(),
                Style::default().fg(SCARLET).add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(vec![
            Span::styled("MAC Address: ", Style::default().fg(ASH)),
            Span::raw(host.mac.as_deref().unwrap_or("--")),
        ]),
        Line::from(vec![
            Span::styled("Vendor:      ", Style::default().fg(ASH)),
            Span::raw(host.vendor.as_deref().unwrap_or("Unknown")),
        ]),
        Line::from(vec![
            Span::styled("Hostname:    ", Style::default().fg(ASH)),
            Span::raw(host.hostname.as_deref().unwrap_or("--")),
        ]),
        Line::from(vec![
            Span::styled("OS / Class:  ", Style::default().fg(ASH)),
            Span::styled(
                host.device_type.as_deref().unwrap_or("--"),
                Style::default().fg(EMBERS),
            ),
        ]),
        Line::from(vec![
            Span::styled("RTT:         ", Style::default().fg(ASH)),
            Span::raw(
                host.rtt_ms
                    .map(|r| format!("{:.2} ms", r))
                    .unwrap_or_else(|| "--".to_string()),
            ),
        ]),
        Line::from(""),
        Line::from(Span::styled(
            "Open Ports & Banners:",
            Style::default().fg(SCARLET).add_modifier(Modifier::BOLD),
        )),
    ];

    if host.ports.is_empty() {
        lines.push(Line::from(Span::styled(
            "  No open ports discovered yet.",
            Style::default().fg(ASH),
        )));
    } else {
        for p in &host.ports {
            let banner = p.banner.as_deref().unwrap_or("(no banner)");
            lines.push(Line::from(vec![
                Span::styled(
                    format!("  {}/tcp ({}) ", p.port, p.service),
                    Style::default().fg(EMBERS),
                ),
                Span::styled(banner, Style::default().fg(Color::White)),
            ]));
        }
    }

    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "DHCP / mDNS / SSDP Metadata:",
        Style::default().fg(SCARLET).add_modifier(Modifier::BOLD),
    )));
    if host.metadata.is_empty() {
        lines.push(Line::from(Span::styled(
            "  No passive metadata captured yet.",
            Style::default().fg(ASH),
        )));
    } else {
        for m in &host.metadata {
            lines.push(Line::from(format!("  • {}", m)));
        }
    }

    let modal = Paragraph::new(lines)
        .block(
            Block::default()
                .title(Span::styled(
                    format!(" Host Inspector: {} (Esc/Enter to close) ", host.ip),
                    Style::default().fg(SCARLET).add_modifier(Modifier::BOLD),
                ))
                .borders(Borders::ALL)
                .border_style(Style::default().fg(CRIMSON)),
        )
        .wrap(Wrap { trim: false });

    f.render_widget(modal, area);
}

fn centered_rect(percent_x: u16, percent_y: u16, r: Rect) -> Rect {
    let popup_v = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(r);

    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(popup_v[1])[1]
}

fn fmt_bytes(b: u64) -> String {
    if b >= 1_048_576 {
        format!("{:.1}MB", b as f64 / 1_048_576.0)
    } else if b >= 1024 {
        format!("{:.1}KB", b as f64 / 1024.0)
    } else {
        format!("{}B", b)
    }
}
