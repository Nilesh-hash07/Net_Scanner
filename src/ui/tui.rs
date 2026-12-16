use crate::net::discovery::lookup_vendor;
use crate::net::pcap_ring::PcapRing;
use crate::net::registry::{DeviceAlias, DeviceRegistry};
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
    Block, BorderType, Borders, Cell, Clear, List, ListItem, Paragraph, Row, Table, TableState,
    Tabs, Wrap,
};
use ratatui::{Frame, Terminal};
use std::io::{self, Stdout};
use std::net::IpAddr;
use std::sync::{Arc, RwLock as StdRwLock};
use std::time::{Duration, Instant};
use tokio::sync::{watch, Notify, RwLock};

// Tactical Obsidian Black & Crimson Red palette (zero yellow, zero green)
const VOID_BG: Color = Color::Rgb(8, 8, 10);
const PANEL_BG: Color = Color::Rgb(13, 12, 15);
const CRIMSON: Color = Color::Rgb(215, 38, 56);
const RED_SOFT: Color = Color::Rgb(235, 92, 104);
const RED_MUTED: Color = Color::Rgb(150, 44, 56);
const RED_DARK: Color = Color::Rgb(92, 22, 30);
const STEEL_BLUE: Color = Color::Rgb(110, 155, 195);
const VIOLET_MUTED: Color = Color::Rgb(155, 115, 185);
const SLATE: Color = Color::Rgb(105, 105, 116);
const SILVER: Color = Color::Rgb(178, 178, 188);
const ICE_WHITE: Color = Color::Rgb(234, 234, 238);
const ROW_HI_BG: Color = Color::Rgb(48, 14, 18);

fn panel_block<'a>(title: impl Into<Line<'a>>) -> Block<'a> {
    Block::default()
        .title(title)
        .borders(Borders::ALL)
        .border_type(BorderType::Plain)
        .border_style(Style::default().fg(RED_DARK))
        .style(Style::default().bg(PANEL_BG).fg(ICE_WHITE))
}

fn modal_block<'a>(title: impl Into<Line<'a>>, accent: Color) -> Block<'a> {
    Block::default()
        .title(title)
        .borders(Borders::ALL)
        .border_type(BorderType::Double)
        .border_style(Style::default().fg(accent))
        .style(Style::default().bg(PANEL_BG).fg(ICE_WHITE))
}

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
    modal_host_key: Option<String>,
    modal_flow_inode: Option<u64>,
    rename_mac: Option<String>,
    rename_name: String,
    rename_role: String,
    rename_field: u8,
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
            modal_host_key: None,
            modal_flow_inode: None,
            rename_mac: None,
            rename_name: String::new(),
            rename_role: String::new(),
            rename_field: 0,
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
    registry: Arc<RwLock<DeviceRegistry>>,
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

                // Inline Device Rename Modal (`n` key)
                if let Some(mac) = ui.rename_mac.clone() {
                    match key.code {
                        KeyCode::Esc => {
                            ui.rename_mac = None;
                        }
                        KeyCode::Tab | KeyCode::BackTab => {
                            ui.rename_field = if ui.rename_field == 0 { 1 } else { 0 };
                        }
                        KeyCode::Backspace => {
                            if ui.rename_field == 0 {
                                ui.rename_name.pop();
                            } else {
                                ui.rename_role.pop();
                            }
                        }
                        KeyCode::Enter => {
                            let new_name = ui.rename_name.trim().to_string();
                            let new_role = ui.rename_role.trim().to_string();
                            ui.rename_mac = None;
                            if new_name.is_empty() {
                                ui.set_toast("Rename cancelled: name cannot be empty".to_string());
                            } else {
                                let alias = DeviceAlias {
                                    name: new_name,
                                    role: new_role,
                                    pinned: true,
                                };
                                let save_res = {
                                    let mut reg = registry.write().await;
                                    reg.upsert_and_save(&mac, alias)
                                };
                                match save_res {
                                    Ok((norm_mac, saved)) => {
                                        let mut guard = state.write().await;
                                        guard.apply_device_alias(
                                            norm_mac.clone(),
                                            saved.clone(),
                                            lookup_vendor,
                                        );
                                        ui.set_toast(format!(
                                            "Saved {} -> '{}' to devices.json",
                                            norm_mac, saved.name
                                        ));
                                    }
                                    Err(err) => {
                                        ui.set_toast(format!("Failed saving alias: {}", err));
                                    }
                                }
                            }
                        }
                        KeyCode::Char(c) => {
                            if ui.rename_field == 0 && ui.rename_name.len() < 48 {
                                ui.rename_name.push(c);
                            } else if ui.rename_field == 1 && ui.rename_role.len() < 32 {
                                ui.rename_role.push(c);
                            }
                        }
                        _ => {}
                    }
                    continue;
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

                if ui.modal_host_key.is_some() || ui.modal_flow_inode.is_some() {
                    match key.code {
                        KeyCode::Esc | KeyCode::Enter | KeyCode::Char('q') => {
                            ui.modal_host_key = None;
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
                    KeyCode::Char('n') => {
                        if ui.tab == ActiveTab::Overview {
                            if let Some(idx) = ui.host_table.selected() {
                                if let Some(host) = filtered_hosts.get(idx) {
                                    if let Some(ref mac) = host.mac {
                                        ui.rename_mac = Some(mac.clone());
                                        ui.rename_name = host
                                            .name
                                            .clone()
                                            .or_else(|| host.hostname.clone())
                                            .unwrap_or_default();
                                        ui.rename_role = host.role.clone().unwrap_or_default();
                                        ui.rename_field = 0;
                                    } else {
                                        ui.set_toast(
                                            "Cannot rename device until MAC is resolved via ARP"
                                                .to_string(),
                                        );
                                    }
                                }
                            }
                        }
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
                                    ui.modal_host_key = Some(host.key.clone());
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
            .and_then(|h| h.ip)
            .map(IpAddr::V4)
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
            h.ip.map(|i| i.to_string().contains(&q)).unwrap_or(false)
                || h.mac
                    .as_deref()
                    .map(|m| m.to_ascii_lowercase().contains(&q))
                    .unwrap_or(false)
                || h.name
                    .as_deref()
                    .map(|n| n.to_ascii_lowercase().contains(&q))
                    .unwrap_or(false)
                || h.role
                    .as_deref()
                    .map(|r| r.to_ascii_lowercase().contains(&q))
                    .unwrap_or(false)
                || (!h.registered && "unregistered".contains(&q))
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
                || h.top_domains.iter().any(|d| {
                    d.domain.to_ascii_lowercase().contains(&q)
                        || d.asn
                            .as_deref()
                            .map(|a| a.to_ascii_lowercase().contains(&q))
                            .unwrap_or(false)
                })
                || h.ports
                    .iter()
                    .any(|p| p.port.to_string().contains(&q) || p.service.contains(&q))
        })
        .collect();

    match sort_mode {
        HostSort::Ip => list.sort_by_key(|h| {
            let online_rank = if h.online { 0u8 } else { 1u8 };
            let ip_num = h.ip.map(u32::from).unwrap_or(u32::MAX);
            (online_rank, ip_num, h.key.as_str())
        }),
        HostSort::Activity => list.sort_by(|a, b| {
            b.online
                .cmp(&a.online)
                .then_with(|| (b.rx_bytes + b.tx_bytes).cmp(&(a.rx_bytes + a.tx_bytes)))
                .then_with(|| b.last_seen.cmp(&a.last_seen))
        }),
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
        FlowSort::Bytes => list.sort_by_key(|a| std::cmp::Reverse(a.bytes)),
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
    // Paint uniform deep-void canvas across full terminal
    f.render_widget(
        Block::default().style(Style::default().bg(VOID_BG).fg(ICE_WHITE)),
        f.area(),
    );

    let root = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(4), // 2-row Telemetry Header
            Constraint::Length(2), // Navigation Strip
            Constraint::Min(10),   // Main Tab Content
            Constraint::Length(1), // Keycap Footer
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

    if let Some(ref key) = ui.modal_host_key {
        if let Some(host) = snap.hosts.iter().find(|h| &h.key == key) {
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
    if let Some(ref mac) = ui.rename_mac {
        draw_rename_modal(f, mac, &ui.rename_name, &ui.rename_role, ui.rename_field);
    }
}

fn draw_header(f: &mut Frame, area: Rect, snap: &StateSnapshot) {
    let (wan_fg, wan_bg) = match snap.wan.status {
        WanStatus::Online => (ICE_WHITE, Color::Rgb(38, 38, 46)),
        WanStatus::Degraded => (ICE_WHITE, RED_MUTED),
        WanStatus::Offline => (ICE_WHITE, CRIMSON),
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
    let priv_badge = if snap.has_raw_cap {
        Span::styled(
            " RAW ",
            Style::default()
                .fg(ICE_WHITE)
                .bg(RED_MUTED)
                .add_modifier(Modifier::BOLD),
        )
    } else {
        Span::styled(
            " UNPRIV ",
            Style::default()
                .fg(SILVER)
                .bg(Color::Rgb(30, 28, 34))
                .add_modifier(Modifier::BOLD),
        )
    };

    // Row 1: Identity, Interface, IP, Gateway, WAN & Mode
    let row1 = Line::from(vec![
        Span::styled(
            " ◢ NETSCAN // TACTICAL HUD ◣ ",
            Style::default()
                .fg(ICE_WHITE)
                .bg(CRIMSON)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled("  IF ", Style::default().fg(SLATE)),
        Span::styled(
            &snap.network.interface,
            Style::default().fg(ICE_WHITE).add_modifier(Modifier::BOLD),
        ),
        Span::styled("  IP ", Style::default().fg(SLATE)),
        Span::styled(ip_str, Style::default().fg(RED_SOFT).add_modifier(Modifier::BOLD)),
        Span::styled("  GW ", Style::default().fg(SLATE)),
        Span::styled(gw_str, Style::default().fg(SILVER)),
        Span::raw("  "),
        Span::styled(
            format!(" WAN:{} ", snap.wan.status.as_str()),
            Style::default()
                .fg(wan_fg)
                .bg(wan_bg)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(" "),
        priv_badge,
        Span::styled(
            format!("  WEB :{}", snap.web_port),
            Style::default().fg(SLATE),
        ),
    ]);

    // Row 2: Live Throughput, Sophos SNMP Gateway, IPFIX Collector & PCAP Ring
    let mut row2_spans = vec![
        Span::styled("  RX ", Style::default().fg(SLATE)),
        Span::styled(
            format!("{:.2} Mbps", snap.current_point.rx_mbps),
            Style::default().fg(CRIMSON).add_modifier(Modifier::BOLD),
        ),
        Span::styled("  TX ", Style::default().fg(SLATE)),
        Span::styled(
            format!("{:.2} Mbps", snap.current_point.tx_mbps),
            Style::default().fg(SILVER).add_modifier(Modifier::BOLD),
        ),
        Span::styled("  │  IPFIX ", Style::default().fg(RED_DARK)),
        Span::styled(
            format!(
                "{}f/{}t (udp:{})",
                snap.ipfix_stats.flows_decoded,
                snap.ipfix_stats.templates_cached,
                snap.ipfix_stats.listen_port
            ),
            Style::default().fg(if snap.ipfix_stats.flows_decoded > 0 {
                ICE_WHITE
            } else {
                SLATE
            }),
        ),
        Span::styled("  │  PCAP ", Style::default().fg(RED_DARK)),
        Span::styled(
            format!("{:.1}MB ({}p)", pcap_mb, snap.pcap_stats.packets_buffered),
            Style::default().fg(SILVER),
        ),
    ];

    if let Some(ref snmp) = snap.gateway_snmp {
        let name = snmp.sys_name.as_deref().unwrap_or("GATEWAY");
        let up_s = snmp
            .uptime_secs
            .map(fmt_uptime)
            .unwrap_or_else(|| "--".to_string());
        let link_col = if snmp.reachable && snmp.link_up {
            ICE_WHITE
        } else {
            CRIMSON
        };
        row2_spans.push(Span::styled("  │  SNMP ", Style::default().fg(RED_DARK)));
        row2_spans.push(Span::styled(
            format!(
                "{} ↓{:.1}M ↑{:.1}M up:{}",
                name, snmp.rx_mbps, snmp.tx_mbps, up_s
            ),
            Style::default().fg(link_col).add_modifier(Modifier::BOLD),
        ));
    }

    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Thick)
        .border_style(Style::default().fg(CRIMSON))
        .style(Style::default().bg(PANEL_BG).fg(ICE_WHITE));
    f.render_widget(Paragraph::new(vec![row1, Line::from(row2_spans)]).block(block), area);
}

fn draw_tabs(f: &mut Frame, area: Rect, ui: &TuiUiState) {
    let titles = vec![
        Line::from(" 01 // OVERVIEW "),
        Line::from(" 02 // LIVE FLOWS "),
        Line::from(" 03 // TOPOLOGY "),
    ];
    let tabs = Tabs::new(titles)
        .select(ui.tab as usize)
        .style(Style::default().fg(SLATE).bg(VOID_BG))
        .highlight_style(
            Style::default()
                .fg(ICE_WHITE)
                .bg(CRIMSON)
                .add_modifier(Modifier::BOLD),
        )
        .divider(Span::styled(" ╱ ", Style::default().fg(RED_DARK)));

    let block = Block::default()
        .borders(Borders::BOTTOM)
        .border_style(Style::default().fg(RED_DARK))
        .style(Style::default().bg(VOID_BG));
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
            Constraint::Length(4),      // 2-row L7 Protocol Mixture Strip
            Constraint::Percentage(38), // Braille Graphs + WAN/Wi-Fi RF
            Constraint::Min(8),         // Hosts + Telemetry Log
        ])
        .split(area);

    draw_protocol_gauge(f, rows[0], snap);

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

fn draw_protocol_gauge(f: &mut Frame, area: Rect, snap: &StateSnapshot) {
    let p: &ProtocolCounters = &snap.protocols;
    let total = p.total_bytes();
    let inner_w = area.width.saturating_sub(2) as usize;

    let src_tag = if snap.has_raw_cap && snap.ipfix_stats.flows_decoded > 0 {
        "RAW+IPFIX"
    } else if snap.ipfix_stats.flows_decoded > 0 {
        "IPFIX"
    } else if snap.has_raw_cap {
        "RAW"
    } else {
        "PROC"
    };

    let buckets = [
        ("QUIC", p.quic_bytes, CRIMSON),
        ("TLS", p.tls_bytes, RED_SOFT),
        ("HTTP", p.http_bytes, ICE_WHITE),
        ("DNS", p.dns_bytes.saturating_add(p.mdns_bytes), STEEL_BLUE),
        ("SSH", p.ssh_bytes, VIOLET_MUTED),
        ("OTHER", p.other_bytes, SLATE),
    ];

    let mut bar_spans = Vec::new();
    let mut legend_spans = Vec::new();

    if total == 0 {
        let track = "░".repeat(inner_w);
        bar_spans.push(Span::styled(track, Style::default().fg(RED_DARK)));
        legend_spans.push(Span::styled(
            " Awaiting classified traffic on interface / IPFIX...",
            Style::default().fg(SLATE),
        ));
    } else {
        // Allocate widths proportionally with min 1 cell for every non-zero protocol
        let mut widths = [0usize; 6];
        let mut assigned = 0usize;
        for (idx, (_, bytes, _)) in buckets.iter().enumerate() {
            if *bytes > 0 {
                let raw = ((*bytes as f64 / total as f64) * inner_w as f64).round() as usize;
                let w = raw.max(1).min(inner_w.saturating_sub(assigned));
                widths[idx] = w;
                assigned += w;
            }
        }
        // Fill any leftover rounding slack into the largest non-zero bucket
        if assigned < inner_w {
            if let Some((max_i, _)) = buckets
                .iter()
                .enumerate()
                .max_by_key(|(_, (_, bytes, _))| *bytes)
            {
                widths[max_i] += inner_w - assigned;
            }
        }

        for (idx, (name, bytes, col)) in buckets.iter().enumerate() {
            let pct = (*bytes as f64 / total as f64) * 100.0;
            if widths[idx] > 0 {
                bar_spans.push(Span::styled(
                    "█".repeat(widths[idx]),
                    Style::default().fg(*col),
                ));
            }
            legend_spans.push(Span::styled(format!(" ■ {} ", name), Style::default().fg(*col)));
            legend_spans.push(Span::styled(
                format!("{:.0}%({}) ", pct, fmt_bytes(*bytes)),
                Style::default().fg(if *bytes > 0 { ICE_WHITE } else { SLATE }),
            ));
        }
    }

    let title = Line::from(vec![
        Span::styled(
            " // L7 PROTOCOL MIXTURE ",
            Style::default().fg(RED_SOFT).add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!("[{}] · {} ", src_tag, fmt_bytes(total)),
            Style::default().fg(SILVER),
        ),
    ]);

    let block = panel_block(title);
    f.render_widget(
        Paragraph::new(vec![Line::from(bar_spans), Line::from(legend_spans)]).block(block),
        area,
    );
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

    let title = Line::from(vec![
        Span::styled(
            format!(" // THROUGHPUT [{}] ", res.label()),
            Style::default().fg(RED_SOFT).add_modifier(Modifier::BOLD),
        ),
        Span::styled("■RX ", Style::default().fg(CRIMSON)),
        Span::styled("■TX ", Style::default().fg(SILVER)),
        Span::styled(
            format!("max:{:.1}M · {:.0}p/s ", max_y, snap.current_point.rx_pps + snap.current_point.tx_pps),
            Style::default().fg(SLATE),
        ),
    ]);

    let canvas = Canvas::default()
        .block(panel_block(title))
        .background_color(PANEL_BG)
        .marker(symbols::Marker::Braille)
        .x_bounds([0.0, max_x])
        .y_bounds([0.0, max_y])
        .paint(move |ctx| {
            // Subtle baseline gridline
            ctx.draw(&CanvasLine {
                x1: 0.0,
                y1: max_y * 0.5,
                x2: max_x,
                y2: max_y * 0.5,
                color: RED_DARK,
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
                    color: SILVER,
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

    let title = Line::from(vec![
        Span::styled(
            format!(" // LATENCY [{}] ", res.label()),
            Style::default().fg(RED_SOFT).add_modifier(Modifier::BOLD),
        ),
        Span::styled("■GW ", Style::default().fg(CRIMSON)),
        Span::styled("■DNS ", Style::default().fg(STEEL_BLUE)),
        Span::styled(format!("max:{:.0}ms ", max_y), Style::default().fg(SLATE)),
    ]);

    let canvas = Canvas::default()
        .block(panel_block(title))
        .background_color(PANEL_BG)
        .marker(symbols::Marker::Braille)
        .x_bounds([0.0, max_x])
        .y_bounds([0.0, max_y])
        .paint(move |ctx| {
            ctx.draw(&CanvasLine {
                x1: 0.0,
                y1: max_y * 0.5,
                x2: max_x,
                y2: max_y * 0.5,
                color: RED_DARK,
            });
            for i in 1..gw_vals.len() {
                ctx.draw(&CanvasLine {
                    x1: (i - 1) as f64,
                    y1: gw_vals[i - 1],
                    x2: i as f64,
                    y2: gw_vals[i],
                    color: CRIMSON,
                });
            }
            for i in 1..dns_vals.len() {
                ctx.draw(&CanvasLine {
                    x1: (i - 1) as f64,
                    y1: dns_vals[i - 1],
                    x2: i as f64,
                    y2: dns_vals[i],
                    color: STEEL_BLUE,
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
        .block(panel_block(Span::styled(
            format!(" // WI-FI RF ({}) ", w.interface),
            Style::default().fg(RED_SOFT).add_modifier(Modifier::BOLD),
        )))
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
        ("EXCELLENT", ICE_WHITE, RED_SOFT)
    } else if live_snr >= 25.0 {
        ("GOOD", SILVER, RED_SOFT)
    } else if live_snr >= 15.0 {
        ("FAIR", RED_SOFT, CRIMSON)
    } else {
        ("POOR", CRIMSON, CRIMSON)
    };

    let title = Line::from(vec![
        Span::styled(" // SNR ", Style::default().fg(RED_SOFT).add_modifier(Modifier::BOLD)),
        Span::styled(
            format!("{:.0}dB ", live_snr),
            Style::default().fg(ICE_WHITE).add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!("[{}] ", qual_lbl),
            Style::default().fg(qual_col).add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!("{:.0}-{:.0}dB ", min_snr, max_snr),
            Style::default().fg(SLATE),
        ),
    ]);

    let snr_canvas = Canvas::default()
        .block(panel_block(title))
        .background_color(PANEL_BG)
        .marker(symbols::Marker::Braille)
        .x_bounds([0.0, max_x])
        .y_bounds([y_min, y_max])
        .paint(move |ctx| {
            for &ref_db in &[40.0, 25.0, 15.0] {
                if ref_db > y_min + 1.0 && ref_db < y_max - 1.0 {
                    ctx.draw(&CanvasLine {
                        x1: 0.0,
                        y1: ref_db,
                        x2: max_x,
                        y2: ref_db,
                        color: RED_DARK,
                    });
                }
            }

            let step = (snr_vals.len() / 48).max(1);
            for i in (0..snr_vals.len()).step_by(step) {
                let y = snr_vals[i].clamp(y_min, y_max);
                if y > y_min {
                    ctx.draw(&CanvasLine {
                        x1: i as f64,
                        y1: y_min,
                        x2: i as f64,
                        y2: y,
                        color: Color::Rgb(54, 14, 20),
                    });
                }
            }

            for i in 1..snr_vals.len() {
                ctx.draw(&CanvasLine {
                    x1: (i - 1) as f64,
                    y1: snr_vals[i - 1].clamp(y_min, y_max),
                    x2: i as f64,
                    y2: snr_vals[i].clamp(y_min, y_max),
                    color: wave_col,
                });
            }

            ctx.print(
                0.0,
                y_max - (y_max - y_min) * 0.14,
                Span::styled(format!("{:.0}dB", y_max), Style::default().fg(SLATE)),
            );
            ctx.print(
                0.0,
                y_min + (y_max - y_min) * 0.06,
                Span::styled(format!("{:.0}dB", y_min), Style::default().fg(SLATE)),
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
        Span::styled(ssid, Style::default().fg(ICE_WHITE).add_modifier(Modifier::BOLD)),
        Span::styled(" │ ", Style::default().fg(RED_DARK)),
        Span::styled(format!("{} {}", freq, width).trim().to_string(), Style::default().fg(SILVER)),
        Span::styled(" │ ", Style::default().fg(RED_DARK)),
        Span::styled(sig, Style::default().fg(RED_SOFT)),
        Span::styled(" │ ", Style::default().fg(RED_DARK)),
        Span::styled(phy, Style::default().fg(SLATE)),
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
        Span::styled("GW: ", Style::default().fg(SLATE)),
        Span::styled(gw_rtt, Style::default().fg(ICE_WHITE).add_modifier(Modifier::BOLD)),
        Span::styled(" Jit:", Style::default().fg(SLATE)),
        Span::styled(gw_jit, Style::default().fg(SILVER)),
        Span::styled(" Loss:", Style::default().fg(SLATE)),
        Span::styled(
            format!("{:.1}%", snap.wan.gateway_loss_pct),
            Style::default().fg(if snap.wan.gateway_loss_pct > 5.0 {
                CRIMSON
            } else {
                ICE_WHITE
            }),
        ),
    ]));

    let mut dns_spans = vec![Span::styled("DNS: ", Style::default().fg(SLATE))];
    for d in &snap.wan.dns_probes {
        let host = d.target.split(':').next().unwrap_or(&d.target);
        let txt = match d.rtt_ms {
            Some(ms) => format!("{}:{:.0}ms ", host, ms),
            None => format!("{}:ERR ", host),
        };
        let col = if d.ok { SILVER } else { CRIMSON };
        dns_spans.push(Span::styled(txt, Style::default().fg(col)));
    }
    lines.push(Line::from(dns_spans));
    lines.push(Line::from(vec![
        Span::styled("TCP Retrans: ", Style::default().fg(SLATE)),
        Span::styled(
            format!("{} (+{}/s)", snap.tcp_retrans_total, snap.current_point.tcp_retrans),
            Style::default().fg(RED_SOFT),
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
            Span::styled(ip_s, Style::default().fg(ICE_WHITE)),
            Span::raw(" "),
            Span::styled(rtt_s, Style::default().fg(SILVER)),
        ]));
    }

    let p = Paragraph::new(lines)
        .block(panel_block(Span::styled(
            " // GATEWAY, DNS & HOPS ",
            Style::default().fg(RED_SOFT).add_modifier(Modifier::BOLD),
        )))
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
    let header_cells = ["DEVICE / ROLE", "IP", "MAC", "VENDOR", "TRAFFIC / PORTS", "RTT", "ST"]
        .iter()
        .map(|h| Cell::from(*h).style(Style::default().fg(RED_SOFT).add_modifier(Modifier::BOLD)));
    let header = Row::new(header_cells)
        .height(1)
        .style(Style::default().bg(Color::Rgb(24, 13, 16)));

    let rows = hosts.iter().map(|h| {
        let mut ip_lbl = h
            .ip
            .map(|i| i.to_string())
            .unwrap_or_else(|| "--".to_string());
        if h.is_gateway {
            ip_lbl.push_str(" [GW]");
        } else if h.is_local {
            ip_lbl.push_str(" [ME]");
        }
        let mac = h.mac.as_deref().unwrap_or("--");
        let vendor = h.vendor.as_deref().unwrap_or("Unknown");
        let name_col = if h.registered {
            match (&h.name, &h.role) {
                (Some(nm), Some(role)) => format!("{} [{}]", nm, role),
                (Some(nm), None) => nm.clone(),
                _ => h.display_name(),
            }
        } else {
            match (&h.hostname, &h.device_type) {
                (Some(hn), Some(dt)) => format!("{} [{}] [UNREG]", hn, dt),
                (Some(hn), None) => format!("{} [UNREG]", hn),
                (None, Some(dt)) => format!("[UNREGISTERED] [{}]", dt),
                (None, None) => "[UNREGISTERED]".to_string(),
            }
        };
        let name_col_style = if h.registered {
            Style::default().fg(ICE_WHITE).add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(RED_SOFT)
        };
        let traffic_or_ports = if h.rx_bytes > 0 || h.tx_bytes > 0 {
            format!("↓{} ↑{}", fmt_bytes(h.rx_bytes), fmt_bytes(h.tx_bytes))
        } else if h.ports.is_empty() {
            "--".to_string()
        } else {
            h.ports
                .iter()
                .take(4)
                .map(|p| format!("{}/{}", p.port, p.service))
                .collect::<Vec<_>>()
                .join(",")
        };
        let rtt = h
            .rtt_ms
            .map(|r| format!("{:.1}ms", r))
            .unwrap_or_else(|| "--".to_string());
        let (st_txt, st_col) = match h.status {
            HostStatus::Active => ("UP", ICE_WHITE),
            HostStatus::Stale => ("STALE", RED_MUTED),
            HostStatus::Offline => ("OFF", SLATE),
        };

        Row::new(vec![
            Cell::from(name_col).style(name_col_style),
            Cell::from(ip_lbl).style(Style::default().fg(SILVER)),
            Cell::from(mac).style(Style::default().fg(SLATE)),
            Cell::from(vendor).style(Style::default().fg(SILVER)),
            Cell::from(traffic_or_ports).style(Style::default().fg(CRIMSON)),
            Cell::from(rtt).style(Style::default().fg(SLATE)),
            Cell::from(st_txt).style(Style::default().fg(st_col).add_modifier(Modifier::BOLD)),
        ])
    });

    let sort_lbl = match ui.host_sort {
        HostSort::Ip => "IP",
        HostSort::Activity => "Activity",
    };
    let scan_lbl = if scanning { " [SWEEPING]" } else { "" };
    let online_cnt = hosts.iter().filter(|h| h.online).count();
    let title = Line::from(vec![
        Span::styled(
            format!(" // LAN DEVICES ({}/{} ONLINE) ", online_cnt, hosts.len()),
            Style::default().fg(RED_SOFT).add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!("Sort:{} · n:Rename{} ", sort_lbl, scan_lbl),
            Style::default().fg(SLATE),
        ),
    ]);

    let table = Table::new(
        rows,
        [
            Constraint::Percentage(24),
            Constraint::Length(18),
            Constraint::Length(18),
            Constraint::Length(15),
            Constraint::Percentage(20),
            Constraint::Length(8),
            Constraint::Length(6),
        ],
    )
    .header(header)
    .block(panel_block(title))
    .row_highlight_style(
        Style::default()
            .bg(ROW_HI_BG)
            .fg(ICE_WHITE)
            .add_modifier(Modifier::BOLD),
    )
    .highlight_symbol("▶ ");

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
                EventSeverity::Info => RED_SOFT,
                EventSeverity::Good => ICE_WHITE,
                EventSeverity::Warn => CRIMSON,
            };
            let ts = ev.timestamp.format("%H:%M:%S").to_string();
            ListItem::new(Line::from(vec![
                Span::styled(format!("{} ", ts), Style::default().fg(SLATE)),
                Span::styled(format!("[{}] ", ev.kind), Style::default().fg(col).add_modifier(Modifier::BOLD)),
                Span::styled(&ev.message, Style::default().fg(SILVER)),
            ]))
        })
        .collect();

    let list = List::new(items).block(panel_block(Span::styled(
        format!(" // EVENT FEED ({}) ", snap.events.len()),
        Style::default().fg(RED_SOFT).add_modifier(Modifier::BOLD),
    )));
    f.render_widget(list, area);
}

fn draw_flows_tab(f: &mut Frame, area: Rect, flows: &[&SocketEntry], ui: &mut TuiUiState) {
    let header_cells = [
        "PROCESS (PID)",
        "L7 / PROTO",
        "LOCAL",
        "REMOTE IP:PORT",
        "SNI / DOMAIN",
        "ASN / ORG",
        "BYTES",
        "STATE",
    ]
    .iter()
    .map(|h| Cell::from(*h).style(Style::default().fg(RED_SOFT).add_modifier(Modifier::BOLD)));
    let header = Row::new(header_cells)
        .height(1)
        .style(Style::default().bg(Color::Rgb(24, 13, 16)));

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
            "ESTABLISHED" => ICE_WHITE,
            "SYN_SENT" => RED_SOFT,
            "LISTEN" => STEEL_BLUE,
            _ => SLATE,
        };
        Row::new(vec![
            Cell::from(proc_lbl).style(Style::default().fg(ICE_WHITE)),
            Cell::from(s.l7_protocol.as_str()).style(Style::default().fg(CRIMSON).add_modifier(Modifier::BOLD)),
            Cell::from(s.local_port.to_string()).style(Style::default().fg(SLATE)),
            Cell::from(remote).style(Style::default().fg(SILVER)),
            Cell::from(domain).style(Style::default().fg(RED_SOFT)),
            Cell::from(asn_lbl).style(Style::default().fg(VIOLET_MUTED)),
            Cell::from(traffic).style(Style::default().fg(ICE_WHITE)),
            Cell::from(s.state.as_str()).style(Style::default().fg(st_col)),
        ])
    });

    let sort_lbl = match ui.flow_sort {
        FlowSort::State => "State",
        FlowSort::Bytes => "Bytes",
        FlowSort::Process => "Process",
    };

    let title = Line::from(vec![
        Span::styled(
            format!(" // LIVE FLOWS ({}) ", flows.len()),
            Style::default().fg(RED_SOFT).add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!("Enter:Waterfall & GeoIP · Sort:{} · /:Filter ", sort_lbl),
            Style::default().fg(SLATE),
        ),
    ]);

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
    .block(panel_block(title))
    .row_highlight_style(
        Style::default()
            .bg(ROW_HI_BG)
            .fg(ICE_WHITE)
            .add_modifier(Modifier::BOLD),
    )
    .highlight_symbol("▶ ");

    f.render_stateful_widget(table, area, &mut ui.flow_table);
}

fn draw_topology_tab(f: &mut Frame, area: Rect, snap: &StateSnapshot) {
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(36),
            Constraint::Percentage(36),
            Constraint::Percentage(28),
        ])
        .split(area);

    // 1. Left Column: Structured LAN Subnet Tree
    let online_cnt = snap.hosts.iter().filter(|h| h.online).count();
    let mut sorted_hosts: Vec<&HostEntry> = snap.hosts.iter().collect();
    sorted_hosts.sort_by(|a, b| {
        b.is_local
            .cmp(&a.is_local)
            .then_with(|| b.online.cmp(&a.online))
            .then_with(|| {
                b.rx_bytes
                    .saturating_add(b.tx_bytes)
                    .cmp(&a.rx_bytes.saturating_add(a.tx_bytes))
            })
            .then_with(|| a.key.cmp(&b.key))
    });

    let mut lan_items = Vec::with_capacity(sorted_hosts.len() + 2);
    lan_items.push(ListItem::new(Line::from(vec![
        Span::styled(" ◆ ", Style::default().fg(STEEL_BLUE)),
        Span::styled(
            format!("{} ({})", snap.network.cidr, snap.network.interface),
            Style::default().fg(ICE_WHITE).add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!("  [{}/{} UP]", online_cnt, snap.hosts.len()),
            Style::default().fg(RED_SOFT),
        ),
    ])));

    let display_count = sorted_hosts.len().min(36);
    for (idx, h) in sorted_hosts.iter().take(display_count).enumerate() {
        let branch = if idx + 1 == display_count {
            " └─"
        } else {
            " ├─"
        };
        let (dot, dot_col) = if h.is_local {
            ("◆", CRIMSON)
        } else if h.online {
            ("●", RED_SOFT)
        } else {
            ("○", SLATE)
        };
        let ip_s = h
            .ip
            .map(|i| i.to_string())
            .unwrap_or_else(|| "OFFLINE".to_string());
        let name = h.display_name();
        let short_name: String = name.chars().take(15).collect();
        let vol = if h.rx_bytes > 0 || h.tx_bytes > 0 {
            format!(" {}", fmt_bytes(h.rx_bytes.saturating_add(h.tx_bytes)))
        } else {
            String::new()
        };

        lan_items.push(ListItem::new(Line::from(vec![
            Span::styled(branch, Style::default().fg(RED_DARK)),
            Span::styled(format!("{} ", dot), Style::default().fg(dot_col)),
            Span::styled(
                format!("{:<15} ", short_name),
                Style::default().fg(if h.online { ICE_WHITE } else { SLATE }),
            ),
            Span::styled(format!("{:<15}", ip_s), Style::default().fg(SILVER)),
            Span::styled(vol, Style::default().fg(CRIMSON)),
        ])));
    }

    let lan_list = List::new(lan_items).block(panel_block(Span::styled(
        format!(" // LAN MAP ({} DEVICES) ", snap.hosts.len()),
        Style::default().fg(RED_SOFT).add_modifier(Modifier::BOLD),
    )));
    f.render_widget(lan_list, cols[0]);

    // 2. Center Column: Subnet Bus -> Sophos/Default Gateway -> Upstream Hops -> Anycast
    let gw_ip = snap
        .network
        .gateway_ip
        .map(|i| i.to_string())
        .unwrap_or_else(|| "N/A".to_string());
    let gw_rtt = snap
        .wan
        .gateway_rtt_ms
        .map(|r| format!("{:.1}ms", r))
        .unwrap_or_else(|| "--".to_string());
    let gw_title = snap
        .gateway_snmp
        .as_ref()
        .and_then(|s| s.sys_name.as_deref())
        .unwrap_or("DEFAULT GATEWAY");

    let mut lines = vec![
        Line::from(Span::styled(
            "  ╔══════════════════════════════════════════╗",
            Style::default().fg(CRIMSON),
        )),
        Line::from(vec![
            Span::styled("  ║ ", Style::default().fg(CRIMSON)),
            Span::styled(
                gw_title,
                Style::default().fg(ICE_WHITE).add_modifier(Modifier::BOLD),
            ),
            Span::styled(format!("  {}", gw_ip), Style::default().fg(RED_SOFT)),
        ]),
        Line::from(vec![
            Span::styled("  ║ ", Style::default().fg(CRIMSON)),
            Span::styled(
                format!("RTT:{}  Loss:{:.1}%", gw_rtt, snap.wan.gateway_loss_pct),
                Style::default().fg(SILVER),
            ),
        ]),
    ];

    if let Some(ref snmp) = snap.gateway_snmp {
        let up_s = snmp
            .uptime_secs
            .map(fmt_uptime)
            .unwrap_or_else(|| "--".to_string());
        lines.push(Line::from(vec![
            Span::styled("  ║ ", Style::default().fg(CRIMSON)),
            Span::styled(
                format!(
                    "SNMP ↓{:.1}M ↑{:.1}M  up:{}",
                    snmp.rx_mbps, snmp.tx_mbps, up_s
                ),
                Style::default().fg(if snmp.reachable { ICE_WHITE } else { CRIMSON }),
            ),
        ]));
    }

    lines.push(Line::from(Span::styled(
        "  ╚════════════════════╦═════════════════════╝",
        Style::default().fg(CRIMSON),
    )));

    for hop in &snap.wan.hops {
        let ip_s = hop.ip.as_deref().unwrap_or("* (timeout)");
        let rtt_s = hop
            .rtt_ms
            .map(|r| format!("{:.1}ms", r))
            .unwrap_or_else(|| "--".to_string());
        let bar_len = hop
            .rtt_ms
            .map(|r| ((r / 6.0).round() as usize).clamp(1, 12))
            .unwrap_or(0);
        let bar = "█".repeat(bar_len);
        lines.push(Line::from(Span::styled(
            "                       ║",
            Style::default().fg(RED_DARK),
        )));
        lines.push(Line::from(vec![
            Span::styled(format!("    [H{:02}] ●─ ", hop.ttl), Style::default().fg(CRIMSON)),
            Span::styled(format!("{:<16}", ip_s), Style::default().fg(ICE_WHITE)),
            Span::styled(format!(" {:>7} ", rtt_s), Style::default().fg(SILVER)),
            Span::styled(bar, Style::default().fg(RED_SOFT)),
        ]));
    }

    lines.push(Line::from(Span::styled(
        "                       ▼",
        Style::default().fg(RED_SOFT),
    )));
    lines.push(Line::from(Span::styled(
        "  ANYCAST EDGE RESOLVERS:",
        Style::default().fg(RED_SOFT).add_modifier(Modifier::BOLD),
    )));
    for d in &snap.wan.dns_probes {
        let rtt = d
            .rtt_ms
            .map(|m| format!("{:.1}ms", m))
            .unwrap_or_else(|| "ERR".to_string());
        let col = if d.ok { ICE_WHITE } else { CRIMSON };
        lines.push(Line::from(vec![
            Span::styled("   ◆ ", Style::default().fg(CRIMSON)),
            Span::styled(format!("{:<12}", d.target), Style::default().fg(col)),
            Span::styled(format!(" {:<8}", rtt), Style::default().fg(SILVER)),
            Span::styled(format!("loss:{:.0}%", d.loss_pct), Style::default().fg(SLATE)),
        ]));
    }

    let path_widget = Paragraph::new(lines)
        .block(panel_block(Span::styled(
            " // GATEWAY & WAN HOPS ",
            Style::default().fg(RED_SOFT).add_modifier(Modifier::BOLD),
        )))
        .wrap(Wrap { trim: false });
    f.render_widget(path_widget, cols[1]);

    // 3. Right Column: External ASNs & Global Hubs (aggregated from IPFIX + sockets)
    let mut asn_agg: std::collections::HashMap<String, (String, String, u64, usize)> =
        std::collections::HashMap::new();
    for sk in &snap.sockets {
        if let Some(ref g) = sk.geo {
            let e = asn_agg
                .entry(g.asn.clone())
                .or_insert_with(|| (g.org.clone(), format!("{}, {}", g.city, g.country), 0, 0));
            e.2 = e.2.saturating_add(sk.bytes.max(1));
            e.3 = e.3.saturating_add(1);
        }
    }
    for fl in &snap.ipfix_flows {
        if let Some(ref g) = fl.geo {
            let e = asn_agg
                .entry(g.asn.clone())
                .or_insert_with(|| (g.org.clone(), format!("{}, {}", g.city, g.country), 0, 0));
            e.2 = e.2.saturating_add(fl.in_bytes.saturating_add(fl.out_bytes).max(1));
            e.3 = e.3.saturating_add(1);
        }
    }
    let mut asn_list: Vec<(String, String, String, u64, usize)> = asn_agg
        .into_iter()
        .map(|(asn, (org, loc, bytes, cnt))| (asn, org, loc, bytes, cnt))
        .collect();
    asn_list.sort_by_key(|a| std::cmp::Reverse(a.3));

    let asn_items: Vec<ListItem> = if asn_list.is_empty() {
        vec![ListItem::new(Line::from(Span::styled(
            " Awaiting outbound GeoIP/ASN flows...",
            Style::default().fg(SLATE),
        )))]
    } else {
        asn_list
            .iter()
            .take(20)
            .map(|(asn, org, loc, bytes, cnt)| {
                let short_org: String = org.chars().take(16).collect();
                ListItem::new(vec![
                    Line::from(vec![
                        Span::styled(" ◆ ", Style::default().fg(VIOLET_MUTED)),
                        Span::styled(
                            format!("{:<9} ", asn),
                            Style::default().fg(RED_SOFT).add_modifier(Modifier::BOLD),
                        ),
                        Span::styled(short_org, Style::default().fg(ICE_WHITE)),
                    ]),
                    Line::from(vec![
                        Span::styled("   ", Style::default()),
                        Span::styled(format!("{:<16} ", loc), Style::default().fg(SLATE)),
                        Span::styled(
                            format!("{} ({}f)", fmt_bytes(*bytes), cnt),
                            Style::default().fg(SILVER),
                        ),
                    ]),
                ])
            })
            .collect()
    };

    let asn_widget = List::new(asn_items).block(panel_block(Span::styled(
        format!(" // REMOTE ASNs ({}) ", asn_list.len()),
        Style::default().fg(RED_SOFT).add_modifier(Modifier::BOLD),
    )));
    f.render_widget(asn_widget, cols[2]);
}

fn draw_footer(f: &mut Frame, area: Rect, ui: &mut TuiUiState) {
    let text = if ui.filtering {
        Line::from(vec![
            Span::styled(
                " FILTER ",
                Style::default()
                    .fg(ICE_WHITE)
                    .bg(CRIMSON)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!(" {}_  (Enter:apply  Esc:clear)", ui.filter_text),
                Style::default().fg(ICE_WHITE),
            ),
        ])
    } else if let Some(toast) = ui.active_toast() {
        Line::from(vec![
            Span::styled(
                " NOTICE ",
                Style::default()
                    .fg(ICE_WHITE)
                    .bg(CRIMSON)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(format!(" {}", toast), Style::default().fg(ICE_WHITE)),
        ])
    } else {
        let mut spans = Vec::new();
        for &(k, lbl) in &[
            ("1-3/Tab", "Views"),
            ("⏎", "X-Ray"),
            ("n", "Rename"),
            ("/", "Filter"),
            ("s", "Sort"),
            ("t", "Scale"),
            ("c", "PCAP"),
            ("r", "Scan"),
            (":", "Cmd"),
            ("q", "Quit"),
        ] {
            spans.push(Span::styled(
                format!(" [{}]", k),
                Style::default().fg(RED_SOFT).add_modifier(Modifier::BOLD),
            ));
            spans.push(Span::styled(format!("{} ", lbl), Style::default().fg(SLATE)));
        }
        Line::from(spans)
    };
    f.render_widget(
        Paragraph::new(text).style(Style::default().bg(Color::Rgb(12, 10, 13))),
        area,
    );
}

fn draw_command_palette(f: &mut Frame, input: &str) {
    let area = centered_rect(58, 28, f.area());
    f.render_widget(Clear, area);

    let lines = vec![
        Line::from(vec![
            Span::styled(" > ", Style::default().fg(CRIMSON).add_modifier(Modifier::BOLD)),
            Span::styled(format!("{}_", input), Style::default().fg(ICE_WHITE)),
        ]),
        Line::from(""),
        Line::from(Span::styled(
            " Commands:",
            Style::default().fg(RED_SOFT).add_modifier(Modifier::BOLD),
        )),
        Line::from(Span::styled(
            "   scan              Trigger active subnet ARP + port sweep",
            Style::default().fg(SLATE),
        )),
        Line::from(Span::styled(
            "   pcap              Dump 16MB flight-recorder PCAP to disk",
            Style::default().fg(SLATE),
        )),
        Line::from(Span::styled(
            "   clear-filter      Reset active search filter",
            Style::default().fg(SLATE),
        )),
        Line::from(Span::styled(
            "   tab overview|flows|topology   Switch active view",
            Style::default().fg(SLATE),
        )),
        Line::from(Span::styled(
            "   res 10m|2h|24h    Switch telemetry history resolution",
            Style::default().fg(SLATE),
        )),
    ];

    let modal = Paragraph::new(lines).block(modal_block(
        Span::styled(
            " // COMMAND PALETTE (Enter:run · Esc:close) ",
            Style::default().fg(RED_SOFT).add_modifier(Modifier::BOLD),
        ),
        CRIMSON,
    ));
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
            Span::styled("Local Process:  ", Style::default().fg(SLATE)),
            Span::styled(proc_lbl, Style::default().fg(ICE_WHITE).add_modifier(Modifier::BOLD)),
        ]),
        Line::from(vec![
            Span::styled("Binary Path:    ", Style::default().fg(SLATE)),
            Span::styled(exe_path, Style::default().fg(SILVER)),
        ]),
        Line::from(vec![
            Span::styled("Endpoints:      ", Style::default().fg(SLATE)),
            Span::styled(
                format!(
                    "{}:{} -> {}:{}  [{} / {}]",
                    flow.local_ip,
                    flow.local_port,
                    flow.remote_ip,
                    flow.remote_port,
                    flow.proto,
                    flow.l7_protocol
                ),
                Style::default().fg(ICE_WHITE),
            ),
        ]),
        Line::from(vec![
            Span::styled("SNI / Domain:   ", Style::default().fg(SLATE)),
            Span::styled(
                flow.sni_or_domain.as_deref().unwrap_or("--"),
                Style::default().fg(RED_SOFT).add_modifier(Modifier::BOLD),
            ),
            Span::styled("   ALPN: ", Style::default().fg(SLATE)),
            Span::styled(alpn, Style::default().fg(ICE_WHITE)),
        ]),
        Line::from(vec![
            Span::styled("Traffic/State:  ", Style::default().fg(SLATE)),
            Span::styled(
                format!(
                    "{} / {} pkts  ({})",
                    fmt_bytes(flow.bytes),
                    flow.packets,
                    flow.state
                ),
                Style::default().fg(SILVER),
            ),
        ]),
        Line::from(""),
        Line::from(Span::styled(
            "Connection Latency Waterfall (DNS | TCP/QUIC | TLS):",
            Style::default().fg(RED_SOFT).add_modifier(Modifier::BOLD),
        )),
    ];

    if total_ms > 0.01 {
        lines.push(Line::from(vec![
            Span::raw("  ["),
            Span::styled("█".repeat(d_w), Style::default().fg(STEEL_BLUE)),
            Span::styled("█".repeat(t_w), Style::default().fg(RED_SOFT)),
            Span::styled("█".repeat(l_w), Style::default().fg(CRIMSON)),
            Span::raw("]"),
        ]));
    } else {
        lines.push(Line::from(Span::styled(
            "  (Awaiting new handshake packets for this flow — requires CAP_NET_RAW)",
            Style::default().fg(SLATE),
        )));
    }

    lines.push(Line::from(vec![
        Span::styled("  ■ DNS: ", Style::default().fg(STEEL_BLUE)),
        Span::raw(format_opt_ms(dns_ms)),
        Span::styled("   ■ TCP/QUIC: ", Style::default().fg(RED_SOFT)),
        Span::raw(format_opt_ms(tcp_ms)),
        Span::styled("   ■ TLS: ", Style::default().fg(CRIMSON)),
        Span::raw(format_opt_ms(tls_ms)),
        Span::styled("   Total: ", Style::default().fg(SLATE)),
        Span::styled(
            if total_ms > 0.01 {
                format!("{:.1} ms", total_ms)
            } else {
                "--".to_string()
            },
            Style::default().fg(ICE_WHITE).add_modifier(Modifier::BOLD),
        ),
    ]));

    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "Remote ASN & GeoIP Attribution (Offline Radix Trie):",
        Style::default().fg(RED_SOFT).add_modifier(Modifier::BOLD),
    )));
    if let Some(ref g) = flow.geo {
        lines.push(Line::from(vec![
            Span::styled("  ASN / Org:    ", Style::default().fg(SLATE)),
            Span::styled(
                format!("{} — {}", g.asn, g.org),
                Style::default().fg(VIOLET_MUTED).add_modifier(Modifier::BOLD),
            ),
        ]));
        lines.push(Line::from(vec![
            Span::styled("  Location:     ", Style::default().fg(SLATE)),
            Span::styled(format!("{}, {}", g.city, g.country), Style::default().fg(SILVER)),
            Span::styled(
                format!("  ({:.4}, {:.4})", g.lat, g.lon),
                Style::default().fg(SLATE),
            ),
        ]));
    } else {
        lines.push(Line::from(Span::styled(
            "  Local / Private or unmapped prefix",
            Style::default().fg(SLATE),
        )));
    }

    let modal = Paragraph::new(lines)
        .block(modal_block(
            Span::styled(
                format!(" // FLOW X-RAY: {}:{} (Esc/Enter to close) ", flow.remote_ip, flow.remote_port),
                Style::default().fg(RED_SOFT).add_modifier(Modifier::BOLD),
            ),
            CRIMSON,
        ))
        .wrap(Wrap { trim: false });

    f.render_widget(modal, area);
}

fn format_opt_ms(v: Option<f64>) -> String {
    v.map(|m| format!("{:.1}ms", m))
        .unwrap_or_else(|| "--".to_string())
}

fn draw_host_modal(f: &mut Frame, host: &HostEntry) {
    let area = centered_rect(72, 76, f.area());
    f.render_widget(Clear, area);

    let ip_str = host
        .ip
        .map(|i| i.to_string())
        .unwrap_or_else(|| "Offline / Unassigned".to_string());

    let mut lines = vec![
        Line::from(vec![
            Span::styled("Device Name: ", Style::default().fg(SLATE)),
            Span::styled(
                host.display_name(),
                Style::default().fg(ICE_WHITE).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                if host.registered {
                    "  [REGISTERED]"
                } else {
                    "  [UNREGISTERED — press 'n' to rename]"
                },
                Style::default().fg(if host.registered {
                    SILVER
                } else {
                    RED_SOFT
                }),
            ),
        ]),
        Line::from(vec![
            Span::styled("Role:        ", Style::default().fg(SLATE)),
            Span::styled(
                host.role.as_deref().unwrap_or("--"),
                Style::default().fg(STEEL_BLUE),
            ),
        ]),
        Line::from(vec![
            Span::styled("IP Address:  ", Style::default().fg(SLATE)),
            Span::styled(
                ip_str.clone(),
                Style::default().fg(RED_SOFT).add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(vec![
            Span::styled("MAC Address: ", Style::default().fg(SLATE)),
            Span::raw(host.mac.as_deref().unwrap_or("--")),
        ]),
        Line::from(vec![
            Span::styled("Vendor:      ", Style::default().fg(SLATE)),
            Span::raw(host.vendor.as_deref().unwrap_or("Unknown")),
        ]),
        Line::from(vec![
            Span::styled("Hostname:    ", Style::default().fg(SLATE)),
            Span::raw(host.hostname.as_deref().unwrap_or("--")),
        ]),
        Line::from(vec![
            Span::styled("OS / Class:  ", Style::default().fg(SLATE)),
            Span::styled(
                host.device_type.as_deref().unwrap_or("--"),
                Style::default().fg(VIOLET_MUTED),
            ),
        ]),
        Line::from(vec![
            Span::styled("IPFIX Flow:  ", Style::default().fg(SLATE)),
            Span::styled(
                format!(
                    "RX {} · TX {}  (Last seen: {})",
                    fmt_bytes(host.rx_bytes),
                    fmt_bytes(host.tx_bytes),
                    host.last_seen.format("%Y-%m-%d %H:%M:%S UTC")
                ),
                Style::default().fg(CRIMSON),
            ),
        ]),
        Line::from(vec![
            Span::styled("RTT:         ", Style::default().fg(SLATE)),
            Span::raw(
                host.rtt_ms
                    .map(|r| format!("{:.2} ms", r))
                    .unwrap_or_else(|| "--".to_string()),
            ),
        ]),
        Line::from(""),
        Line::from(Span::styled(
            "Top Domains / ASNs:",
            Style::default().fg(RED_SOFT).add_modifier(Modifier::BOLD),
        )),
    ];

    if host.top_domains.is_empty() {
        lines.push(Line::from(Span::styled(
            "  No remote flow destinations recorded yet.",
            Style::default().fg(SLATE),
        )));
    } else {
        for d in host.top_domains.iter().take(6) {
            let asn = d.asn.as_deref().unwrap_or("");
            lines.push(Line::from(vec![
                Span::styled(format!("  {:<32} ", d.domain), Style::default().fg(SILVER)),
                Span::styled(format!("{:<10} ", fmt_bytes(d.bytes)), Style::default().fg(ICE_WHITE)),
                Span::styled(asn, Style::default().fg(VIOLET_MUTED)),
            ]));
        }
    }

    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "Open Ports & Banners:",
        Style::default().fg(RED_SOFT).add_modifier(Modifier::BOLD),
    )));

    if host.ports.is_empty() {
        lines.push(Line::from(Span::styled(
            "  No open ports discovered yet.",
            Style::default().fg(SLATE),
        )));
    } else {
        for p in &host.ports {
            let banner = p.banner.as_deref().unwrap_or("(no banner)");
            lines.push(Line::from(vec![
                Span::styled(
                    format!("  {}/tcp ({}) ", p.port, p.service),
                    Style::default().fg(RED_SOFT),
                ),
                Span::styled(banner, Style::default().fg(ICE_WHITE)),
            ]));
        }
    }

    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "DHCP / mDNS / SSDP Metadata:",
        Style::default().fg(RED_SOFT).add_modifier(Modifier::BOLD),
    )));
    if host.metadata.is_empty() {
        lines.push(Line::from(Span::styled(
            "  No passive metadata captured yet.",
            Style::default().fg(SLATE),
        )));
    } else {
        for m in &host.metadata {
            lines.push(Line::from(format!("  • {}", m)));
        }
    }

    let modal = Paragraph::new(lines)
        .block(modal_block(
            Span::styled(
                format!(
                    " // DEVICE X-RAY: {} ({}) (Esc/Enter to close) ",
                    host.display_name(),
                    ip_str
                ),
                Style::default().fg(RED_SOFT).add_modifier(Modifier::BOLD),
            ),
            CRIMSON,
        ))
        .wrap(Wrap { trim: false });

    f.render_widget(modal, area);
}

fn draw_rename_modal(f: &mut Frame, mac: &str, name: &str, role: &str, active_field: u8) {
    let area = centered_rect(56, 28, f.area());
    f.render_widget(Clear, area);

    let name_cursor = if active_field == 0 { "_" } else { "" };
    let role_cursor = if active_field == 1 { "_" } else { "" };
    let name_style = if active_field == 0 {
        Style::default()
            .fg(ICE_WHITE)
            .bg(CRIMSON)
            .add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(SLATE)
    };
    let role_style = if active_field == 1 {
        Style::default()
            .fg(ICE_WHITE)
            .bg(CRIMSON)
            .add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(SLATE)
    };

    let lines = vec![
        Line::from(vec![
            Span::styled(" MAC:  ", Style::default().fg(SLATE)),
            Span::styled(mac, Style::default().fg(RED_SOFT).add_modifier(Modifier::BOLD)),
        ]),
        Line::from(""),
        Line::from(vec![
            Span::styled(" Name: ", Style::default().fg(RED_SOFT)),
            Span::styled(format!(" {}{} ", name, name_cursor), name_style),
        ]),
        Line::from(vec![
            Span::styled(" Role: ", Style::default().fg(RED_SOFT)),
            Span::styled(format!(" {}{} ", role, role_cursor), role_style),
        ]),
        Line::from(""),
        Line::from(Span::styled(
            " Tab: Switch Field   Enter: Save to devices.json   Esc: Cancel",
            Style::default().fg(SLATE),
        )),
    ];

    let modal = Paragraph::new(lines).block(modal_block(
        Span::styled(
            " // REGISTER / RENAME DEVICE (devices.json) ",
            Style::default().fg(RED_SOFT).add_modifier(Modifier::BOLD),
        ),
        CRIMSON,
    ));
    f.render_widget(modal, area);
}

fn fmt_uptime(secs: u64) -> String {
    let days = secs / 86_400;
    let hrs = (secs % 86_400) / 3_600;
    let mins = (secs % 3_600) / 60;
    if days > 0 {
        format!("{}d{}h", days, hrs)
    } else if hrs > 0 {
        format!("{}h{}m", hrs, mins)
    } else {
        format!("{}m", mins)
    }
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
