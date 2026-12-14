<div align="center">

# `NET_SCANNER` · `netscan-hud`

### Zero-Config, Single-Binary Network Reconnaissance & Real-Time Telemetry HUD

[![Rust](https://img.shields.io/badge/Rust-2021_Edition-000000?style=for-the-badge&logo=rust&logoColor=white)](https://www.rust-lang.org/)
[![Platform](https://img.shields.io/badge/Platform-Linux-dc2626?style=for-the-badge&logo=linux&logoColor=white)](#prerequisites)
[![TUI](https://img.shields.io/badge/TUI-Ratatui_Braille-18181b?style=for-the-badge)](#terminal-tui-guide)
[![Web HUD](https://img.shields.io/badge/Web_HUD-Axum_%2B_WebSockets-991b1b?style=for-the-badge)](#embedded-web-hud--api-reference)
[![Single Binary](https://img.shields.io/badge/Deploy-Single_Self--Contained_Binary-16a34a?style=for-the-badge)](#build--installation)
[![License](https://img.shields.io/badge/License-MIT%20%2F%20Apache--2.0-3b82f6?style=for-the-badge)](#license)

*Combines a high-resolution Obsidian & Crimson Braille TUI (`ratatui`) and an embedded 60fps Canvas WebSocket dashboard (`axum`) into one self-contained Rust binary — featuring live L2–L7 packet dissection, QUIC/TLS SNI & ALPN waterfalls, `/proc` PID socket attribution, `nl80211` Wi-Fi RF telemetry, offline GeoIP/ASN maps, and a 16 MB flight-recorder PCAP ring buffer.*

<br />

[Features](#key-capabilities) · [Architecture](#system-architecture) · [Privileges](#privilege-tiers--graceful-degradation) · [Quick Start](#quick-start) · [TUI Guide](#terminal-tui-guide) · [Web HUD & API](#embedded-web-hud--api-reference) · [Internals](#technical-internals--resource-bounds) · [License](#license)

</div>

---

## Overview

**Net_Scanner (`netscan-hud`)** is built for engineers, incident responders, and network operators who want immediate, zero-dependency visibility into a Linux host and its local subnet without standing up databases, packet brokers, or external SaaS agents.

Every asset — the embedded single-page Web HUD (`assets/index.html`), the Zstd-compressed offline GeoIP/ASN prefix database (`assets/geo_asn.tsv.zst`), and the MAC OUI vendor table (`assets/oui.tsv`) — is compiled directly into the release binary. Drop the binary on a host, run it, and inspect live traffic in your terminal and browser simultaneously — even in **100% air-gapped environments**.

| Pillar | What You Get Out of the Box |
| :--- | :--- |
| **Dual NOC Interfaces** | Interactive `ratatui` Braille TUI + embedded `axum` Web HUD (`http://0.0.0.0:8080`) synchronized over WebSockets |
| **Zero-Config Detection** | Auto-discovers active IPv4/IPv6 interface, subnet CIDR, and default gateway via `/proc/net/route` with live subnet-change detection |
| **L2–L7 Deep Visibility** | Raw `AF_PACKET` dissection (`pnet` + `etherparse`) paired with `/proc` socket-to-PID/executable attribution |
| **Time-Travel Telemetry** | 3-tier rolling history (`10m @ 1s`, `2h @ 10s`, `24h @ 60s`) with interactive replay of historical top active flows |
| **Flight-Recorder PCAP** | Continuous 16 MB in-memory `libpcap` ring buffer with on-demand IP/port-filtered `.pcap` export for Wireshark |
| **Strictly Bounded RAM** | Hard capacity caps on every ring buffer, cache, host table, and flow map for safe long-running daemon operation |

---

## Key Capabilities

### Deep Packet Dissection & Handshake Waterfalls
When `CAP_NET_RAW` is active, a dedicated L2 capture engine dissects Ethernet frames in real time:
- **TLS `ClientHello` / `ServerHello`**: Extracts unencrypted **SNI** (`0x0000`) and **ALPN** (`0x0010`) values and measures TLS handshake RTT (`ClientHello` → `ServerHello`).
- **QUIC / HTTP/3**: Detects QUIC Long Header Initial packets (`0xC0` on UDP/443), tags flows as `QUIC/h3`, and tracks Initial → Server handshake latency.
- **TCP Handshake RTT**: Correlates outbound `SYN` to inbound `SYN-ACK` per `(local_port, remote_ip, remote_port)` tuple.
- **Passive DNS Correlation**: Tracks UDP/53 query transaction IDs to measure DNS resolution RTT and populates an internal passive DNS `A`/`AAAA` cache.
- **End-to-End Flow Waterfalls**: Surfaces per-flow `DNS → TCP/QUIC → TLS` timing waterfalls directly in both the TUI Flow Modal and Web HUD Flows Inspector.
- **L7 Protocol Accounting**: Live packet and byte counters across `QUIC`, `TLS`, `DNS`, `SSH`, `mDNS`, and `Other`.

### Kernel `/proc` Socket & Process Attribution
- Parses `/proc/net/tcp`, `/proc/net/tcp6`, `/proc/net/udp`, and `/proc/net/udp6` (including IPv4-mapped IPv6 addresses) every second.
- Maps socket inodes to owning **`PID`**, **`comm`**, and resolved **`/proc/<pid>/exe`** binary paths using a lightweight 2-second TTL `InodeProcCache`.
- Enriches every active flow with passive SNI/DNS hostnames, per-flow byte/packet counters, L7 protocol inference, handshake waterfalls, and offline GeoIP/ASN metadata.
- Tracks kernel interface throughput (`RX`/`TX` Mbps & PPS, drops, errors) via `/proc/net/dev` and TCP retransmission deltas (`RetransSegs`) via `/proc/net/snmp`.

### Active & Passive Host Discovery + Service Banner Grabbing
- **Passive Profiling**: Learns LAN peers from observed ARP frames, kernel `/proc/net/arp`, **DHCP** Discover/Request fingerprinting (UDP 67/68 Options 12, 55, 60), and **mDNS** (UDP 5353) announcements.
- **Active Subnet Sweeps** *(disabled cleanly with `--no-active-scan`)*: Performs raw L2 ARP sweeps (or unprivileged nudge sweeps without `CAP_NET_RAW`) + multicast discovery probes every 30s (or on demand).
- **25-Port Async Banner Scanner**: Semaphore-bounded (`64` concurrent permits) Tokio TCP scanner across 25 high-signal services with `400 ms` connect timeout and `350 ms` active banner grabbing (`HTTP HEAD`, Redis `PING`, and SSH/FTP/Telnet/SMTP/POP3/IMAP/RTSP/MySQL/VNC greeting capture).
- **Hardware Vendor Identification**: Embedded OUI prefix lookup (`assets/oui.tsv`) plus automatic detection of locally administered / randomized MAC addresses (`first_byte & 0x02`).

### WAN Health, Anycast Probing & Upstream Hop Trace
- Probes the **default gateway** every 5 seconds (ICMP Echo with `CAP_NET_RAW`, TCP fallback on ports `53`/`80`/`443` when unprivileged) over a 20-sample rolling window for RTT, jitter, and packet loss.
- Runs parallel **anycast DNS reachability probes** against `1.1.1.1:53`, `8.8.8.8:53`, and `9.9.9.9:53` and classifies link state into `ONLINE`, `DEGRADED`, or `OFFLINE` with live state-transition events.
- Executes a lightweight **5-hop upstream ICMP traceroute** toward `1.1.1.1` every 30 seconds (with graceful gateway→DNS fallback in unprivileged mode).

### Linux Wireless RF Telemetry (`nl80211`)
- Automatically detects wireless interfaces (`/sys/class/net/<iface>/wireless`, `wlan*`, `wlp*`) and remains cleanly hidden on wired Ethernet hosts.
- Combines `/proc/net/wireless` with `iw dev <iface> link`, `survey dump`, and `info` to report **SSID**, **BSSID**, **Frequency (MHz)**, **Channel Width**, **Signal (dBm)**, **Hardware Noise Floor (dBm)**, **SNR (dB)**, and **TX/RX Bitrates (Mbps)**.

### 100% Offline GeoIP / ASN Engine
- Embeds `assets/geo_asn.tsv.zst` directly into the binary and decompresses it at startup into a compact arena-allocated binary prefix **`RadixTrie`** in RAM.
- Provides `O(prefix_len)` (at most 32 bit-steps) IPv4 CIDR longest-prefix-match returning `ASN`, `Org`, `City`, `Country`, and `(lat, lon)` coordinates for world-arc visualization — with zero external network calls or API keys.

---

## System Architecture

```mermaid
flowchart TB
    subgraph Collectors["Background Telemetry & Capture Loops"]
        SNIFF["Raw L2 Sniffer (pnet + etherparse) — ARP, TCP/QUIC/TLS, DNS, DHCP, mDNS"]
        PROC["Kernel /proc Loop (1s) — net/dev, snmp, tcp/udp6, PID Inode Cache"]
        WIFI["Linux Wireless Poller — /proc/net/wireless + iw (nl80211)"]
        WAN["WAN Health & Hop Loop (5s / 30s) — Gateway RTT, Anycast DNS, ICMP Trace"]
        DISC["Discovery & Banner Engine (30s) — ARP Sweep, Multicast, 25-Port Scanner"]
    end

    subgraph Core["Shared In-Memory Core (Bounded RAM)"]
        STATE["Shared AppState — MultiResHistory (10m/2h/24h), Hosts, Flows, Events"]
        PCAP["16 MB PcapRing — Flight-Recorder libpcap Ring Buffer"]
        DB["Embedded Offline Assets — Zstd GeoIP/ASN RadixTrie & MAC OUI Map"]
    end

    subgraph Presentation["Dual Presentation & Export Sinks"]
        TUI["Terminal TUI (ratatui + crossterm) — Braille Charts, Modals, Palette"]
        WEB["Embedded Web HUD (axum + Canvas) — Kinetic Graph, World Map, Replay"]
        API["HTTP & WebSocket API — /ws (1.5s), /api/state, /api/export.pcap"]
    end

    SNIFF --> PCAP
    SNIFF --> STATE
    PROC --> STATE
    WIFI --> STATE
    WAN --> STATE
    DISC --> STATE
    DB -.-> SNIFF
    DB -.-> PROC
    DB -.-> DISC

    STATE --> TUI
    PCAP --> TUI
    STATE --> API
    PCAP --> API
    API --> WEB
```

---

## Privilege Tiers & Graceful Degradation

`netscan-hud` inspects its own effective Linux capability bitmask (`/proc/self/status` → `CapEff`, bit 13 = `CAP_NET_RAW`) at startup and automatically adapts without crashing:

| Capability / Feature | `CAP_NET_RAW` Enabled *(Recommended)* | Unprivileged Mode *(No `CAP_NET_RAW`)* |
| :--- | :---: | :---: |
| **16 MB PCAP Flight-Recorder Ring & Export** | Full L2 Ethernet capture | Empty buffer (gracefully disabled) |
| **TLS SNI / ALPN & QUIC/h3 Dissection** | Active (`etherparse` wire capture) | Port-based L7 protocol inference |
| **DNS → TCP/QUIC → TLS Latency Waterfalls** | Real wire-level RTT measurement | Unavailable |
| **Passive DNS, DHCP & mDNS Fingerprinting** | Active wire dissection | Multicast listeners + `/proc/net/arp` |
| **Active Subnet Discovery** | Raw L2 ARP sweep + port scan | Unprivileged nudge sweep + `/proc/net/arp` + port scan |
| **WAN Gateway RTT & Upstream Traceroute** | Raw ICMP Echo & 5-hop TTL trace | TCP connect (`53`/`80`/`443`) + 2-hop fallback |
| **`/proc` Socket-to-PID Attribution** | Active *(all visible UIDs if root/CAP_DAC_READ_SEARCH)* | Active for current user's processes |
| **Interface Throughput, Retrans & Wi-Fi RF** | Full telemetry | Full telemetry |
| **TUI & Embedded Web HUD** | Full functionality | Full functionality |

> **Best Practice:** Prefer granting `CAP_NET_RAW` via `setcap` rather than running the entire binary as `root`. Note that resolving `/proc/<pid>/fd` for processes owned by *other* users additionally requires `root` or `CAP_SYS_PTRACE` / `CAP_DAC_READ_SEARCH`.

---

## Quick Start

### Prerequisites
- **OS:** Linux (relies on Linux `/proc`, `/sys/class/net`, POSIX signals, and `AF_PACKET`)
- **Toolchain:** Rust `edition = "2021"` (`cargo`, `rustc`)
- **Optional:** `iw` (`iw` / `/usr/sbin/iw`) for extended `nl80211` Wi-Fi SSID, BSSID, channel width, bitrate, and hardware noise-floor metrics

### Build & Installation

```bash
git clone https://github.com/Nilesh-hash07/Net_Scanner.git
cd Net_Scanner
cargo build --release
```

The release profile enables `opt-level = 3`, full `lto = true`, `codegen-units = 1`, and `strip = true`, yielding a compact, self-contained binary at:

```text
target/release/netscan-hud
```

### Grant Least-Privilege Raw Capture Capability (Recommended)

```bash
sudo setcap cap_net_raw+ep ./target/release/netscan-hud
./target/release/netscan-hud
```

### Common Run Modes

```bash
# 1. Full TUI + Embedded Web HUD on default port 8080
./target/release/netscan-hud

# 2. Full visibility (raw capture + cross-user /proc PID attribution)
sudo ./target/release/netscan-hud

# 3. Passive-only mode (no active ARP sweeps, multicast probes, or port scans)
./target/release/netscan-hud --no-active-scan

# 4. Headless server / remote sensor mode on a custom port and interface
./target/release/netscan-hud --headless --iface eth0 --port 9090
```

Once running, open the embedded Web HUD in any browser:

```text
http://localhost:8080
```

<details>
<summary><strong>Optional: Run as a Headless <code>systemd</code> Service</strong></summary>

Install the binary to `/usr/local/bin/netscan-hud` and create `/etc/systemd/system/netscan-hud.service`:

```ini
[Unit]
Description=Net_Scanner (netscan-hud) Real-Time Network Telemetry HUD
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/netscan-hud --headless --port 8080
Restart=on-failure
RestartSec=3
AmbientCapabilities=CAP_NET_RAW
CapabilityBoundingSet=CAP_NET_RAW
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
```

Then enable and start the daemon:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now netscan-hud
```

</details>

---

## CLI Reference

```text
Usage: netscan-hud [OPTIONS]
```

| Flag | Short | Type | Default | Description |
| :--- | :---: | :--- | :--- | :--- |
| `--port <PORT>` | `-p` | `u16` | `8080` | Bind port for the embedded HTTP/WebSocket Web HUD (`0.0.0.0:<PORT>`) |
| `--iface <IFACE>` | `-i` | `String` | Auto-detect | Override the auto-detected primary network interface (e.g., `eth0`, `wlan0`, `wlp3s0`) |
| `--headless` | — | `bool` | `false` | Run only the background collectors and embedded web server without launching the TUI |
| `--no-active-scan` | — | `bool` | `false` | Passive-only mode: disables active ARP sweeps, multicast probes, and TCP port/banner scans |
| `--help` | `-h` | — | — | Print help summary |
| `--version` | `-V` | — | — | Print version |

---

## Terminal TUI Guide

The `ratatui` interface renders an **Obsidian Black & Crimson Red NOC HUD** with an automatic panic hook that restores terminal state cleanly on exit or unexpected errors.

### Views & Modals

1. **Tab `1` · Overview** — Live L7 protocol breakdown gauge, high-resolution Unicode **Braille throughput & latency charts** (`10m/1s`, `2h/10s`, `24h/60s`), conditional **Wi-Fi RF panel**, **WAN health & upstream hop table**, **Discovered LAN Hosts** table, and scrolling **Event Log**. Pressing `Enter` opens the **Host Inspector Modal** (MAC/OUI, OS class, DHCP/mDNS metadata, open ports, and grabbed banners).
2. **Tab `2` · Live Flows** — Process-attributed active socket table (`TCP`/`TCP6`/`UDP`/`UDP6`) with PID, binary name, L7 protocol, SNI/DNS domain, GeoIP/ASN, state, and byte/packet volume. Pressing `Enter` opens the **Flow Inspector Modal** displaying executable path, **DNS → TCP/QUIC → TLS handshake waterfall**, ALPN, and GeoIP/ASN details.
3. **Tab `3` · Topology** — Canvas-rendered visual network topology linking the local host, discovered LAN peers, default gateway, and upstream hops.

### Keybindings

| Key | Action |
| :--- | :--- |
| `1` / `2` / `3` | Jump directly to **Overview**, **Live Flows**, or **Topology** |
| `Tab` / `Shift+Tab` | Cycle forward / backward through tabs |
| `j` / `k` or `↓` / `↑` | Move table selection down / up |
| `Enter` | Open detail modal for the selected Host or Live Flow (`Esc` / `Enter` / `q` closes modal) |
| `/` | Enter live filter mode (`Enter` applies, `Esc` clears filter) |
| `s` | Cycle sort order (`Overview`: IP ↔ Activity · `Live Flows`: State → Bytes → Process) |
| `t` | Cycle telemetry chart resolution (`10m/1s` → `2h/10s` → `24h/60s`) |
| `r` | Trigger an immediate active subnet rescan |
| `c` | Dump PCAP ring buffer to `./capture_[ip_]YYYYMMDD_HHMMSS.pcap` *(auto-filters to selected host IP in Overview)* |
| `:` or `Ctrl+p` | Open the interactive **Command Palette** |
| `q` / `Esc` / `Ctrl+c` | Gracefully shut down collectors, web server, and TUI |

### Command Palette Commands

Press `:` or `Ctrl+p` and execute any of the following commands:

| Command | Effect |
| :--- | :--- |
| `scan` | Trigger an immediate active subnet sweep |
| `pcap` | Write the in-memory PCAP ring buffer to disk (host-filtered if a host is selected) |
| `clear-filter` | Clear the active text filter |
| `tab overview` | Switch to the Overview tab |
| `tab flows` | Switch to the Live Flows tab |
| `tab topology` | Switch to the Topology tab |
| `res 10m` | Switch charts to 10-minute / 1-second resolution |
| `res 2h` | Switch charts to 2-hour / 10-second resolution |
| `res 24h` | Switch charts to 24-hour / 60-second resolution |

---

## Embedded Web HUD & API Reference

The embedded `axum` server binds `0.0.0.0:<PORT>` and serves `assets/index.html` with **zero external fonts, scripts, or CDN requests**.

### Dashboard Highlights
- **60fps Kinetic Topology Graph**: Interactive physics-driven canvas (`Processes → Local Host → Default Gateway → Upstream Hops → Remote ASNs`) with draggable nodes and hover tooltips.
- **Live Outbound World Arc Map**: Real-time canvas map plotting active outbound connections using the embedded offline GeoIP/ASN coordinates.
- **Time-Travel Telemetry Timelines**: Click or drag anywhere along the `10m`, `2h`, or `24h` throughput and latency charts to pin **Replay Mode**, inspecting the historical top active flows at that exact moment, then click `● LIVE` to snap back.
- **Interactive Flows & Hosts Tables**: Click any flow row to inspect its `DNS → TCP → TLS` handshake waterfall and GeoIP/ASN info; trigger on-demand rescans or filtered Wireshark `.pcap` downloads directly from the header.

### HTTP & WebSocket Endpoints

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/` | Serves the embedded single-file Crimson Observability Web HUD (`text/html`) |
| `GET` | `/ws` | WebSocket stream pushing full `StateSnapshot` JSON every `1500 ms`; accepts text frames containing `"rescan"` to trigger an active sweep |
| `GET` | `/api/state` | Returns a point-in-time `StateSnapshot` JSON payload (`application/json`) |
| `GET` | `/api/export.pcap` | Downloads a Wireshark-compatible `libpcap` capture (`application/vnd.tcpdump.pcap`) from the 16 MB ring buffer; supports optional `?ip=<IP>&port=<PORT>` query filters |

### API Examples

```bash
# Fetch live telemetry & discovery state as JSON
curl -s http://localhost:8080/api/state | jq '{network, wan_status: .wan.status, hosts: (.hosts | length), flows: (.sockets | length)}'

# Download the full in-memory PCAP ring buffer
curl -OJ http://localhost:8080/api/export.pcap

# Download packets filtered to a specific host IP and port
curl -o https_flow.pcap "http://localhost:8080/api/export.pcap?ip=1.1.1.1&port=443"
```

<details>
<summary><strong><code>StateSnapshot</code> JSON Schema Overview</strong></summary>

```json
{
  "network": { "interface": "wlan0", "local_ip": "192.168.1.42", "cidr": "192.168.1.0/24", "gateway_ip": "192.168.1.1" },
  "wifi": { "interface": "wlan0", "ssid": "...", "bssid": "...", "freq_mhz": 5180, "channel_width": "80MHz", "signal_dbm": -54.0, "noise_dbm": -95.0, "snr_db": 41.0, "tx_bitrate_mbps": 866.7, "rx_bitrate_mbps": 780.0 },
  "protocols": { "quic_bytes": 0, "tls_bytes": 0, "dns_bytes": 0, "ssh_bytes": 0, "mdns_bytes": 0, "other_bytes": 0 },
  "has_raw_cap": true,
  "passive_only": false,
  "web_port": 8080,
  "current_point": { "timestamp": "...", "rx_mbps": 12.4, "tx_mbps": 2.1, "active_flows": 34, "top_flows": [] },
  "history": { "tier_10m": [], "tier_2h": [], "tier_24h": [] },
  "interfaces": [],
  "wan": { "status": "Online", "gateway_rtt_ms": 1.8, "gateway_jitter_ms": 0.3, "gateway_loss_pct": 0.0, "dns_probes": [], "hops": [] },
  "hosts": [],
  "sockets": [],
  "events": [],
  "pcap_stats": { "packets_buffered": 0, "bytes_buffered": 0, "capacity_bytes": 16777216 },
  "scan_in_progress": false,
  "tcp_retrans_total": 0
}
```

</details>

---

## Technical Internals & Resource Bounds

### Bounded Memory Architecture
Every long-lived collection in `netscan-hud` enforces strict upper bounds so memory usage stays predictable during 24/7 operation:

| Component | Constant / Limit | Policy |
| :--- | :--- | :--- |
| **10-Minute History Tier** | `TIER_10M_CAP = 600` (1s samples) | FIFO `VecDeque` ring |
| **2-Hour History Tier** | `TIER_2H_CAP = 720` (10s rollups) | 10× 1s averaged `RollupAccum` |
| **24-Hour History Tier** | `TIER_24H_CAP = 1440` (60s rollups) | 6× 10s averaged `RollupAccum` |
| **Flight-Recorder PCAP Ring** | `PCAP_RING_CAPACITY_BYTES = 16 MiB` | Byte-bounded FIFO eviction, `65535` snaplen, `LINKTYPE_ETHERNET` |
| **Host Inventory** | `MAX_HOSTS = 1024` | Stale hosts marked after `180 s` |
| **Passive DNS / SNI Caches** | `MAX_DNS_CACHE = 2048` / `MAX_SNI_CACHE = 2048` | Bounded insertion maps |
| **Per-Flow Stats & Attributed Sockets** | `MAX_FLOW_STATS = 4096` / Top `200` sockets | Sorted by state priority, byte volume, and process |
| **Event Ring** | `EVENT_CAP = 200` | FIFO telemetry & state-transition log |
| **Handshake Trackers** | `15 s` expiry | Periodic pruning of unmatched SYN/TLS/QUIC/DNS timestamps |
| **`/proc` Inode Cache** | `2 s` TTL | Avoids redundant `/proc/<pid>/fd` directory walks |

### Active Scanner Guardrails
- **Subnet Scope Cap:** Automatically caps active sweeps at `/22` (1,022 hosts); on wider networks (e.g., `/16`), sweeps only the local `/24` to avoid flooding enterprise VLANs.
- **Concurrency & Timeouts:** Bounded by a `64`-permit `tokio::sync::Semaphore`, `400 ms` TCP connect timeout, and `350 ms` banner read timeout.
- **Probed Ports (25):** `21` (FTP), `22` (SSH), `23` (Telnet), `25` (SMTP), `53` (DNS), `80` (HTTP), `110` (POP3), `135` (MSRPC), `139` (NetBIOS), `143` (IMAP), `443` (HTTPS), `445` (SMB), `554` (RTSP), `1883` (MQTT), `3000` (HTTP-Alt), `3306` (MySQL), `3389` (RDP), `5000` (UPnP/HTTP), `5432` (PostgreSQL), `5900` (VNC), `6379` (Redis), `8000` (HTTP-Alt), `8080` (HTTP-Proxy), `8443` (HTTPS-Alt), `9100` (JetDirect).

---

## Project Structure

```text
Net_Scanner/
├── Cargo.toml                  # Crate metadata, dependencies & LTO/stripped release profile
├── Cargo.lock                  # Reproducible dependency lockfile
├── LICENSE-APACHE              # Apache License 2.0
├── LICENSE-MIT                 # MIT License
├── assets/
│   ├── index.html              # Embedded single-file Obsidian/Crimson Canvas Web HUD
│   ├── geo_asn.tsv.zst         # Embedded Zstd-compressed offline IPv4 GeoIP/ASN dataset
│   └── oui.tsv                 # Embedded MAC OUI vendor registry
└── src/
    ├── main.rs                 # CLI parser (clap), signal handling & Tokio runtime wiring
    ├── state.rs                # AppState, MultiResHistory rollups, caches & StateSnapshot
    ├── net/
    │   ├── mod.rs              # Network subsystem exports
    │   ├── discovery.rs        # Default route detection, CAP_NET_RAW check, ARP/multicast discovery & OUI lookup
    │   ├── geo_asn.rs          # Zstd decompression & arena-allocated binary RadixTrie for CIDR LPM
    │   ├── pcap_ring.rs        # 16 MB libpcap ring buffer with etherparse IP/port filtering
    │   ├── proc_sockets.rs     # /proc/net/{tcp,tcp6,udp,udp6} parser & 2s TTL PID/exe attribution
    │   ├── scanner.rs          # 64-way semaphore-bounded async TCP 25-port & service banner scanner
    │   ├── sniffer.rs          # Raw L2 capture, L7 counters, TLS SNI/ALPN, QUIC, passive DNS, DHCP & mDNS
    │   ├── telemetry.rs        # /proc/net/dev & snmp loops, WAN health probes & ICMP hop traceroute
    │   └── wifi.rs             # /proc/net/wireless + iw (nl80211) RF signal/noise/SNR/bitrate poller
    ├── ui/
    │   ├── mod.rs              # TUI module exports
    │   └── tui.rs              # Ratatui Braille charts, tabs, modals, filter/sort & command palette
    └── web/
        ├── mod.rs              # Web module exports
        └── server.rs           # Axum router (/, /ws, /api/state, /api/export.pcap) & graceful shutdown
```

---

## Responsible Use

> **Important:** `netscan-hud` includes active ARP sweeping, multicast probing, TCP port/banner scanning, and raw packet capture capabilities. Only run active scanning or packet capture on networks and hosts you own or have explicit authorization to monitor. Use `--no-active-scan` when strictly passive observation is required.

---

## License

Dual-licensed under either of:

- **Apache License, Version 2.0** ([LICENSE-APACHE](LICENSE-APACHE) or http://www.apache.org/licenses/LICENSE-2.0)
- **MIT License** ([LICENSE-MIT](LICENSE-MIT) or http://opensource.org/licenses/MIT)

at your option. Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this work by you, as defined in the Apache-2.0 license, shall be dual-licensed as above, without any additional terms or conditions.
