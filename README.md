# Net_Scanner (`netscan-hud`)

Zero-config, single-binary Rust network recon and real-time telemetry HUD. Combines a high-res Braille TUI (`ratatui`) and embedded WebSocket dashboard (`axum`) for live L2–L7 packet dissection, QUIC/TLS SNI extraction, `/proc` PID socket attribution, `nl80211` Wi-Fi RF metrics, offline GeoIP/ASN maps, and flight-recorder PCAP export.

## Features

- **Zero-Config Interface Detection**: Automatically detects the active IPv4 network interface, subnet CIDR, and default gateway (or override with `--iface`).
- **Dual Interfaces**:
  - **Terminal TUI (`ratatui`)**: Overview, Live Flows, and Topology views with multi-resolution telemetry (`10m/1s`, `2h/10s`, `24h/60s`), filtering, sorting, and command palette.
  - **Embedded Web HUD (`axum`)**: Serves a single-file dashboard over HTTP + live WebSocket updates (`/ws`), JSON state snapshot (`/api/state`), and filtered PCAP exports (`/api/export.pcap`).
- **Deep Packet & Socket Telemetry**:
  - **With `CAP_NET_RAW`** (root or granted capability): 16 MB in-memory PCAP ring buffer, TLS SNI extraction, passive DNS, DHCP/mDNS sniffing, and ICMP trace.
  - **Unprivileged Mode**: Falls back cleanly to `/proc` socket-to-process attribution and TCP probes.
- **Discovery & Enrichment**:
  - Active subnet ARP sweeps, multicast listeners, and port scanning (disable with `--no-active-scan`).
  - Embedded offline OUI vendor lookup (`assets/oui.tsv`) and compressed GeoIP/ASN radix trie (`assets/geo_asn.tsv.zst`).
  - Wi-Fi telemetry and WAN health monitoring.

## Prerequisites

- **Linux** (uses Linux `/proc` socket telemetry, UNIX signals, and optional `CAP_NET_RAW` raw sockets)
- **Rust toolchain** (edition 2021, `cargo`)

## Build

```bash
cargo build --release
```

The release binary will be produced at `target/release/netscan-hud` with LTO and symbol stripping enabled.

## Usage

```bash
# Run with TUI + Web HUD (default port 8080)
./target/release/netscan-hud

# Grant CAP_NET_RAW to run full packet inspection without full root
sudo setcap cap_net_raw+ep ./target/release/netscan-hud
./target/release/netscan-hud

# Or run with sudo
sudo ./target/release/netscan-hud
```

### CLI Options

| Flag | Description | Default |
| --- | --- | --- |
| `-p, --port <PORT>` | Port for the embedded web dashboard (`0.0.0.0:<PORT>`) | `8080` |
| `-i, --iface <IFACE>` | Override auto-detected network interface (e.g., `eth0`, `wlan0`) | Auto-detect |
| `--headless` | Run only the embedded web server without launching the TUI | `false` |
| `--no-active-scan` | Passive-only mode (disables active ARP sweeps, multicast probes, and port scans) | `false` |

### TUI Keybindings

| Key | Action |
| --- | --- |
| `1` / `2` / `3` or `Tab` / `Shift+Tab` | Switch between Overview, Live Flows, and Topology tabs |
| `t` | Cycle telemetry chart resolution (`10m/1s`, `2h/10s`, `24h/60s`) |
| `r` | Trigger an active subnet rescan |
| `/` | Filter hosts or flows |
| `s` | Cycle sort order |
| `c` | Dump PCAP ring buffer to file |
| `:` or `Ctrl+p` | Open command palette |
| `q` / `Esc` / `Ctrl+c` | Quit |

### Web Endpoints

- `GET /` — Embedded Web HUD
- `GET /ws` — Live WebSocket telemetry stream
- `GET /api/state` — Current telemetry & discovery state snapshot (JSON)
- `GET /api/export.pcap?ip=<IP>&port=<PORT>` — Export captured packets from the in-memory ring buffer

## Project Structure

```text
.
├── Cargo.toml
├── assets/
│   ├── geo_asn.tsv.zst   # Embedded offline GeoIP/ASN database
│   ├── index.html        # Embedded Web HUD
│   └── oui.tsv           # Embedded MAC OUI vendor database
└── src/
    ├── main.rs           # CLI entrypoint & runtime orchestration
    ├── state.rs          # Shared telemetry & host state
    ├── net/
    │   ├── discovery.rs  # Interface detection, ARP/multicast discovery
    │   ├── geo_asn.rs    # Offline GeoIP/ASN radix trie
    │   ├── pcap_ring.rs  # 16 MB in-memory PCAP ring buffer
    │   ├── proc_sockets.rs # /proc socket-to-process attribution
    │   ├── scanner.rs    # Active scanning utilities
    │   ├── sniffer.rs    # Raw packet capture, TLS SNI, passive DNS
    │   ├── telemetry.rs  # Interface throughput & WAN health loops
    │   └── wifi.rs       # Wi-Fi link telemetry
    ├── ui/
    │   └── tui.rs        # Ratatui terminal HUD
    └── web/
        └── server.rs     # Embedded Axum HTTP/WebSocket server
```
