use crate::net::discovery::lookup_vendor;
use crate::net::pcap_ring::PcapRing;
use crate::net::registry::{DeviceAlias, DeviceRegistry};
use crate::state::{AppState, EventSeverity, StateSnapshot};
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Query, State};
use axum::http::{header, StatusCode};
use axum::response::{Html, IntoResponse};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use futures::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, RwLock as StdRwLock};
use std::time::Duration;
use tokio::sync::{watch, Notify, RwLock};
use tokio::time::interval;

const INDEX_HTML: &str = include_str!("../../assets/index.html");

#[derive(Clone)]
struct WebContext {
    state: Arc<RwLock<AppState>>,
    registry: Arc<RwLock<DeviceRegistry>>,
    pcap_ring: Arc<StdRwLock<PcapRing>>,
    rescan_notify: Arc<Notify>,
}

#[derive(Deserialize)]
struct PcapQuery {
    ip: Option<String>,
    port: Option<u16>,
}

#[derive(Deserialize)]
struct AliasRequest {
    mac: String,
    name: String,
    #[serde(default)]
    role: String,
    #[serde(default)]
    pinned: bool,
}

#[derive(Serialize)]
struct AliasResponse {
    ok: bool,
    mac: Option<String>,
    name: Option<String>,
    role: Option<String>,
    pinned: bool,
    error: Option<String>,
}

pub async fn run_web_server(
    state: Arc<RwLock<AppState>>,
    registry: Arc<RwLock<DeviceRegistry>>,
    pcap_ring: Arc<StdRwLock<PcapRing>>,
    rescan_notify: Arc<Notify>,
    bind_addr: SocketAddr,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let ctx = WebContext {
        state: state.clone(),
        registry,
        pcap_ring,
        rescan_notify,
    };

    let app = Router::new()
        .route("/", get(index_handler))
        .route("/api/state", get(api_state_handler))
        .route("/api/export.pcap", get(export_pcap_handler))
        .route("/api/devices/alias", post(post_device_alias_handler))
        .route("/ws", get(ws_handler))
        .with_state(ctx);

    match tokio::net::TcpListener::bind(bind_addr).await {
        Ok(listener) => {
            {
                let mut guard = state.write().await;
                guard.push_event(
                    EventSeverity::Info,
                    "WEB",
                    format!("Web HUD listening on http://{}", bind_addr),
                );
            }
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    let _ = shutdown_rx.changed().await;
                })
                .await;
        }
        Err(err) => {
            let mut guard = state.write().await;
            guard.push_event(
                EventSeverity::Warn,
                "WEB",
                format!("Failed to bind web HUD on {}: {}", bind_addr, err),
            );
        }
    }
}

async fn index_handler() -> Html<&'static str> {
    Html(INDEX_HTML)
}

async fn api_state_handler(State(ctx): State<WebContext>) -> Json<StateSnapshot> {
    let snap = ctx.state.read().await.snapshot();
    Json(snap)
}

async fn post_device_alias_handler(
    State(ctx): State<WebContext>,
    Json(payload): Json<AliasRequest>,
) -> impl IntoResponse {
    let alias = DeviceAlias {
        name: payload.name,
        role: payload.role,
        pinned: payload.pinned,
    };

    let save_res = {
        let mut reg = ctx.registry.write().await;
        reg.upsert_and_save(&payload.mac, alias)
    };

    match save_res {
        Ok((norm_mac, saved_alias)) => {
            {
                let mut guard = ctx.state.write().await;
                guard.apply_device_alias(norm_mac.clone(), saved_alias.clone(), lookup_vendor);
            }
            (
                StatusCode::OK,
                Json(AliasResponse {
                    ok: true,
                    mac: Some(norm_mac),
                    name: Some(saved_alias.name),
                    role: Some(saved_alias.role),
                    pinned: saved_alias.pinned,
                    error: None,
                }),
            )
        }
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(AliasResponse {
                ok: false,
                mac: None,
                name: None,
                role: None,
                pinned: false,
                error: Some(err.to_string()),
            }),
        ),
    }
}

async fn export_pcap_handler(
    State(ctx): State<WebContext>,
    Query(q): Query<PcapQuery>,
) -> impl IntoResponse {
    let filter_ip = q.ip.as_deref().and_then(|s| s.trim().parse::<IpAddr>().ok());
    let filter_port = q.port;

    let bytes = match ctx.pcap_ring.read() {
        Ok(ring) => {
            let (data, _) = ring.export_bytes(filter_ip, filter_port);
            data
        }
        Err(_) => return (StatusCode::INTERNAL_SERVER_ERROR, Vec::new()).into_response(),
    };

    let ts = Utc::now().format("%Y%m%d_%H%M%S");
    let filename = match filter_ip {
        Some(ip) => format!("capture_{}_{}.pcap", ip.to_string().replace(':', "_"), ts),
        None => format!("capture_{}.pcap", ts),
    };
    let disp = format!("attachment; filename=\"{}\"", filename);

    (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                "application/vnd.tcpdump.pcap".to_string(),
            ),
            (header::CONTENT_DISPOSITION, disp),
        ],
        bytes,
    )
        .into_response()
}

async fn ws_handler(ws: WebSocketUpgrade, State(ctx): State<WebContext>) -> impl IntoResponse {
    ws.on_upgrade(move |socket| handle_socket(socket, ctx))
}

async fn handle_socket(socket: WebSocket, ctx: WebContext) {
    let (mut sender, mut receiver) = socket.split();
    let mut ticker = interval(Duration::from_millis(1500));

    loop {
        tokio::select! {
            _ = ticker.tick() => {
                let snap = ctx.state.read().await.snapshot();
                if let Ok(json) = serde_json::to_string(&snap) {
                    if sender.send(Message::Text(json)).await.is_err() {
                        break;
                    }
                }
            }
            incoming = receiver.next() => {
                match incoming {
                    Some(Ok(Message::Text(txt))) => {
                        if txt.contains("rescan") {
                            ctx.rescan_notify.notify_one();
                        }
                    }
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Err(_)) => break,
                    _ => {}
                }
            }
        }
    }
}
