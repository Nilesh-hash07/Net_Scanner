<div align="center">

# `NET_SCANNER` · `netscan-hud`

### Zero-Switch-Access LAN Network Observability Server & Real-Time Telemetry HUD

[![Rust](https://img.shields.io/badge/Rust-2021_Edition-000000?style=for-the-badge&logo=rust&logoColor=white)](https://www.rust-lang.org/)
[![Platform](https://img.shields.io/badge/Platform-Linux-dc2626?style=for-the-badge&logo=linux&logoColor=white)](#prerequisites)
[![TUI](https://img.shields.io/badge/TUI-Ratatui_Braille-18181b?style=for-the-badge)](#terminal-tui-guide)
[![Web HUD](https://img.shields.io/badge/Web_HUD-Axum_%2B_WebSockets-991b1b?style=for-the-badge)](#embedded-web-hud--api-reference)
[![Single Binary](https://img.shields.io/badge/Deploy-Single_Self--Contained_Binary-16a34a?style=for-the-badge)](#build--installation)
[![License](https://img.shields.io/badge/License-MIT%20%2F%20Apache--2.0-3b82f6?style=for-the-badge)](#license)

*Single-binary Rust LAN observability server (`--headless` + Tactical Black & Crimson TUI) that ingests Sophos Firewall telemetry (NetFlow v9 / IPFIX + pure-Rust SNMPv2c), resolves every LAN device by human name via a persistent `devices.json` MAC registry, dissects post-quantum TLS & RFC 9001/9369 QUIC Initial SNI, enriches remote IPs with DNS/PTR/GeoIP/ASN intelligence, and serves a real-time WebSocket HUD across the LAN.*

<br />

[Features](#key-capabilities) · [Architecture](#system-architecture) · [Privileges](#privilege-tiers--graceful-degradation) · [Quick Start](#quick-start) · [TUI Guide](#terminal-tui-guide) · [Web HUD & API](#embedded-web-hud--api-reference) · [Internals](#technical-internals--resource-bounds) · [License](#license)

</div>

---

## Overview

**Net_Scanner (`netscan-hud`)** delivers enterprise-grade LAN and host observability in a single self-contained binary — with **no managed switch port mirroring**, **no external databases**, **no C `libsnmp` dependencies**, and **zero external CDN assets**.

Every static asset — the embedded vanilla HTML5 Canvas Web HUD (`assets/index.html`), the Zstd-compressed offline GeoIP/ASN prefix database (`assets/geo_asn.tsv.zst`), and the MAC OUI vendor table (`assets/oui.tsv`) — is compiled directly into the release binary.

| Pillar | What You Get Out of the Box |
| :--- | :--- |
| **Sophos Firewall Ingestion** | Non-blocking NetFlow v9 & IPFIX collector (`UDP 2055`) + pure-Rust ASN.1 BER SNMPv2c gateway poller (`UDP 161`, every `2 s`) |
| **Persistent MAC Registry** | `devices.json` MAC-to-Name registry pre-populating offline known devices, `[UNREGISTERED]` tagging, and atomic live renaming from TUI (`n`) or Web HUD |
| **Dual Tactical Interfaces** | Matte Black & Crimson `ratatui` Braille TUI + LAN-accessible `axum` WebSocket HUD (`--bind 0.0.0.0:8080`) |
| **Full Network & World Maps** | Interactive 5-zone LAN-to-WAN Network Topology Map + 30+ polygon Spherical Great-Circle Geodesic World Arc Map |
| **L2–L7 Deep Visibility** | 8 KB multi-segment PQ TLS reassembly, pure-Rust RFC 9001/9369 QUIC Initial SNI decryption, optional DNS forwarder with DoH canary blocking, and `/proc` PID attribution |
| **Flight-Recorder PCAP** | Continuous 16 MiB in-memory `libpcap` ring buffer with on-demand IP/port-filtered `.pcap` export for Wireshark |

---

## Key Capabilities

### Sophos NetFlow v9 / IPFIX Collector & Pure-Rust SNMPv2c Poller
- **Stateful NetFlow v9 & IPFIX (`src/net/ipfix.rs`):** Binds non-blocking `UDP 0.0.0.0:2055` (`--netflow-port`), caches templates per `(exporter_ip, source_id, template_id)` for NetFlow v9 (`Set ID 0`) and IPFIX (`Set ID 2`, including enterprise IEs and RFC 7011 variable-length elements), and decodes IPv4/IPv6 addresses, L4 ports, protocol, and ingress/egress bytes & packets while silently ignoring data records whose templates have not yet arrived.
- **Read-Only SNMPv2c Poller (`src/net/snmp.rs`):** Pure-Rust ASN.1 BER encoder/decoder polling `sysUpTime`, `sysName`, `ifName`/`ifDescr`, `ifOperStatus`, `ifHCInOctets`, and `ifHCOutOctets` every 2 seconds over UDP `161` (`--gateway-ip`, `--snmp-community`). Surfaces live gateway throughput, uptime, and link health in both the TUI and Web HUD headers.

### Persistent `devices.json` MAC-to-Name Registry
- Loads `./devices.json` (`--devices <PATH>`) into a canonical uppercase MAC map (`XX:XX:XX:XX:XX:XX -> { name, role, pinned }`) and pre-populates `AppState.hosts` with offline known devices (`online: false`).
- Continuously syncs `/proc/net/arp` every 5 seconds alongside active subnet sweeps so every LAN IP in incoming Sophos IPFIX flows maps deterministically to its physical MAC and human name.
- Tags unknown MACs as `[UNREGISTERED]` and supports live inline renaming from both the TUI (`n` key) and Web HUD (`POST /api/devices/alias`) with crash-safe atomic `.tmp` + `sync_all` + `rename` persistence.

### PQ TLS Reassembly, QUIC Initial Decryption, DNS Proxy & Reverse PTR
- **Multi-Segment PQ TLS Reassembly (`src/net/dissector.rs`):** Buffers up to 8 KB per TCP flow to reassemble post-quantum (e.g. ML-KEM) TLS `ClientHello` handshakes spanning multiple TCP segments for SNI (`0x0000`) and ALPN (`0x0010`) extraction.
- **Pure-Rust RFC 9001 & RFC 9369 QUIC Initial Decryption:** Implements SHA-256, HKDF-Expand-Label, AES-128-ECB header protection removal, AES-128-GCM decryption, and `CRYPTO` frame reassembly for HTTP/3 SNI extraction on `UDP 443`.
- **Optional DNS Forwarder (`--dns-bind`, `src/net/dns_proxy.rs`):** Forwards UDP & TCP DNS queries to `--dns-upstream` (`1.1.1.1:53`) while returning `NXDOMAIN` for DoH canary domains (`use-application-dns.net`, `mask.icloud.com`, `mask-h2.icloud.com`) and caching `(client_ip, domain, resolved_ips)` in shared state.
- **Background Reverse PTR & Offline ASN Enricher:** Deduplicated non-blocking `hickory-resolver` PTR lookups paired with the embedded Zstd `RadixTrie` GeoIP/ASN database (`O(prefix_len) <= 32` steps) so every external IP displays a human-readable service/organization label.

### Unified L7 Protocol Mixture & Kernel Telemetry
- **L7 Protocol Mixture (`QUIC`, `TLS`, `HTTP`, `DNS`, `SSH`, `OTHER`):** Fed reliably across **all modes** — lock-free 150 ms batched raw capture (`CAP_NET_RAW`), Sophos IPFIX flow records, and unprivileged `/proc` socket attribution fallback.
- **Kernel `/proc` & Wi-Fi RF:** Parses `/proc/net/{tcp,tcp6,udp,udp6}` with a 2-second TTL `/proc/<pid>/fd` inode cache, `/proc/net/dev` throughput, `/proc/net/snmp` `RetransSegs`, WAN health & 5-hop ICMP traceroute, and `/proc/net/wireless` + `iw` (`nl80211`) Wi-Fi RF telemetry.
- **Active Discovery & 25-Port Async Banner Scanner:** Semaphore-bounded (`64` concurrent permits) TCP scanner across 25 common ports with `HTTP HEAD`, Redis `PING`, and SSH/FTP/SMTP/MySQL/VNC banner grabbing (cleanly disabled with `--no-active-scan`).

---

## System Architecture

```mermaid
flowchart TB
    subgraph Collectors["Background Telemetry & Ingestion Loops"]
        IPFIX["IPFIX / NetFlow v9 Collector (UDP 2055) — src/net/ipfix.rs"]
        SNMP["SNMPv2c Gateway Poller (UDP 161, 2s) — src/net/snmp.rs"]
        SNIFF["Raw L2 Sniffer & PQ TLS / QUIC Dissector — sniffer.rs + dissector.rs"]
        DNS["Optional DNS Forwarder & DoH Blocker — src/net/dns_proxy.rs"]
        PROC["Kernel /proc Loop (1s) + Wi-Fi RF — telemetry.rs + proc_sockets.rs + wifi.rs"]
        WAN["WAN Health & 5-Hop ICMP Trace (5s/30s) — src/net/telemetry.rs"]
        DISC["ARP Sync (5s) + Active Sweep & 25-Port Scanner — discovery.rs + scanner.rs"]
        PTR["Async Reverse PTR Enricher (hickory-resolver) — src/net/dissector.rs"]
    end

    subgraph Core["Shared In-Memory Core (Bounded RAM)"]
        STATE["Shared AppState — MultiResHistory (10m/2h/24h), Hosts, IPFIX Flows, L7 Protocols"]
        REG["DeviceRegistry — Atomic devices.json MAC-to-Name Persistence"]
        PCAP["16 MiB PcapRing — Flight-Recorder libpcap Ring Buffer"]
        DB["Embedded Offline Assets — Zstd GeoIP/ASN RadixTrie & MAC OUI Map"]
    end

    subgraph Presentation["Dual Presentation & Export Sinks"]
        TUI["Tactical Black & Crimson TUI (ratatui) — Braille Charts, Modals, Palette"]
        WEB["Embedded Web HUD (axum + Canvas) — Full Topology Map, Geodesic World Map, X-Ray"]
        API["HTTP & WebSocket API — /ws, /api/state, /api/export.pcap, /api/devices/alias"]
    end

    IPFIX --> STATE
    IPFIX --> PTR
    PTR --> STATE
    SNMP --> STATE
    SNIFF --> PCAP
    SNIFF --> STATE
    DNS --> STATE
    PROC --> STATE
    WAN --> STATE
    DISC --> STATE
    REG --> STATE
    DB -.-> SNIFF
    DB -.-> PROC
    DB -.-> IPFIX
    DB -.-> DISC

    STATE --> TUI
    REG --> TUI
    PCAP --> TUI
    STATE --> API
    REG --> API
    PCAP --> API
    API --> WEB
```

---

## Privilege Tiers & Graceful Degradation

`netscan-hud` inspects `/proc/self/status` (`CapEff`, bit 13 = `CAP_NET_RAW`) at startup and adapts cleanly:

| Capability / Feature | `CAP_NET_RAW` / `sudo` *(Recommended)* | Unprivileged Mode |
| :--- | :---: | :---: |
| **Sophos IPFIX Collector & SNMPv2c Poller** | Full support (`UDP 2055` & `UDP 161`) | Full support |
| **Persistent `devices.json` Registry & ARP Sync** | Full support | Full support |
| **16 MiB PCAP Flight-Recorder Ring & Export** | Full L2 Ethernet capture | Empty buffer (gracefully disabled) |
| **PQ TLS Reassembly & QUIC Initial SNI** | Active wire dissection | Port-based L7 inference |
| **DNS → TCP/QUIC → TLS Latency Waterfalls** | Wire-level RTT measurement | Unavailable |
| **L7 Protocol Mixture** | Raw + IPFIX | IPFIX + `/proc` socket fallback |
| **WAN Gateway RTT & Upstream Traceroute** | Raw ICMP Echo & 5-hop TTL trace | TCP (`53`/`80`/`443`) + 2-hop fallback |
| **`/proc` Socket-to-PID Attribution** | All processes *(with `sudo`)* | Current user's processes |

---

## Quick Start

### Prerequisites
- **OS:** Linux (`/proc`, `/sys/class/net`, POSIX signals, `AF_PACKET`)
- **Toolchain:** Rust `edition = "2021"` (`cargo`, `rustc`)
- **Optional:** `iw` (`iw` / `/usr/sbin/iw`) for extended `nl80211` Wi-Fi telemetry

### Build & Installation

```bash
git clone https://github.com/Nilesh-hash07/Net_Scanner.git
cd Net_Scanner
cargo build --release
```

The release profile enables `opt-level = 3`, `lto = true`, `codegen-units = 1`, and `strip = true`, producing a single binary at `target/release/netscan-hud`.

### Common Run Modes

```bash
# 1. Local TUI + Web HUD (unprivileged)
./target/release/netscan-hud

# 2. Least-privilege raw capture (PQ TLS, QUIC Initial SNI, 16 MB PCAP, ICMP trace)
sudo setcap cap_net_raw+ep ./target/release/netscan-hud
./target/release/netscan-hud

# 3. Maximum-privilege local + LAN scan (full raw capture + cross-user /proc PID attribution)
sudo ./target/release/netscan-hud --bind 0.0.0.0:8080 --devices ./devices.json

# 4. Headless Zero-Switch-Access LAN Observability Server (Sophos Firewall IPFIX + SNMP)
./target/release/netscan-hud \
  --headless \
  --bind 0.0.0.0:8080 \
  --netflow-port 2055 \
  --gateway-ip 192.168.1.1 \
  --snmp-community public \
  --devices ./devices.json

# 5. Full LAN Stack with DNS Forwarder & DoH Canary Blocking
sudo ./target/release/netscan-hud \
  --headless \
  --bind 0.0.0.0:8080 \
  --netflow-port 2055 \
  --gateway-ip 192.168.1.1 \
  --snmp-community public \
  --devices ./devices.json \
  --dns-bind 192.168.1.10:53 \
  --dns-upstream 1.1.1.1:53

# 6. Passive-only mode (zero active ARP/port probes)
./target/release/netscan-hud --no-active-scan
```

Open `http://<HOST_IP>:8080` in any browser on the LAN.

<details>
<summary><strong>Optional: Run as a Headless <code>systemd</code> Service</strong></summary>

```ini
[Unit]
Description=Net_Scanner (netscan-hud) LAN Network Observability Server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/netscan-hud --headless --bind 0.0.0.0:8080 --netflow-port 2055 --gateway-ip 192.168.1.1 --snmp-community public --devices /var/lib/netscan/devices.json
Restart=on-failure
RestartSec=3
AmbientCapabilities=CAP_NET_RAW CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_RAW CAP_NET_BIND_SERVICE
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
```

</details>

---

## CLI Reference

| Flag | Short | Type | Default | Description |
| :--- | :---: | :--- | :--- | :--- |
| `--port <PORT>` | `-p` | `u16` | `8080` | Web HUD port (`0.0.0.0:<PORT>`) when `--bind` is not set |
| `--bind <ADDR>` | — | `SocketAddr` | `0.0.0.0:<port>` | Explicit bind address for the embedded Web HUD & API |
| `--iface <IFACE>` | `-i` | `String` | Auto-detect | Override the auto-detected primary network interface |
| `--headless` | — | `bool` | `false` | Run as a background daemon without launching the TUI |
| `--no-active-scan` | — | `bool` | `false` | Passive-only mode (disables active ARP sweeps, multicast probes, and port scans) |
| `--netflow-port <PORT>` | — | `u16` | `2055` | UDP port for Sophos NetFlow v9 / IPFIX flow ingestion |
| `--gateway-ip <IP>` | — | `Ipv4Addr` | None | Optional Sophos / gateway IPv4 for read-only SNMPv2c polling (UDP `161`) |
| `--snmp-community <STR>` | — | `String` | `"public"` | SNMPv2c community string (used when `--gateway-ip` is passed) |
| `--devices <PATH>` | — | `PathBuf` | `./devices.json` | Path to persistent MAC-to-Name JSON registry |
| `--dns-bind <ADDR>` | — | `SocketAddr` | None | Optional UDP/TCP bind address for local DNS forwarder + DoH canary blocker |
| `--dns-upstream <ADDR>` | — | `SocketAddr` | `1.1.1.1:53` | Upstream DNS resolver used when `--dns-bind` is enabled |

---

## Terminal TUI Guide

The `ratatui` interface renders a matte **Tactical Black & Crimson Red** HUD with a 2-row command header (showing Sophos SNMP gateway stats, IPFIX counts, and PCAP ring usage), 2-row L7 protocol mixture gauge, Braille throughput/latency/SNR canvases, and three full views:

1. **`01 // OVERVIEW`** — L7 Protocol Mixture, Braille Throughput & Latency / Wi-Fi RF SNR, Gateway/DNS/Hops panel, LAN Devices table (with human aliases, roles, `[UNREGISTERED]` tags, and IPFIX Rx/Tx), and Event Feed.
2. **`02 // LIVE FLOWS`** — Process-attributed active sockets (`TCP`/`TCP6`/`UDP`/`UDP6`) with SNI/DNS domain, GeoIP/ASN, and `Enter` Flow Waterfall X-Ray modal.
3. **`03 // TOPOLOGY`** — 3-column full-network view: **LAN Subnet Tree** | **Gateway/SNMP & ISP Hops** | **Remote ASNs & Global Hubs**.

### Keybindings

| Key | Action |
| :--- | :--- |
| `1` / `2` / `3` or `Tab` / `Shift+Tab` | Switch between Overview, Live Flows, and Topology |
| `j` / `k` or `↓` / `↑` | Move table selection |
| `Enter` | Open Device X-Ray or Flow Waterfall modal (`Esc`/`Enter`/`q` closes) |
| `n` | Inline **Register / Rename Device** modal (persists atomically to `devices.json`) |
| `/` | Live filter (`Enter` applies, `Esc` clears) |
| `s` | Cycle sort order |
| `t` | Cycle telemetry resolution (`10m/1s` → `2h/10s` → `24h/60s`) |
| `r` | Trigger active subnet rescan |
| `c` | Dump PCAP ring buffer to `./capture_[ip_]YYYYMMDD_HHMMSS.pcap` |
| `:` or `Ctrl+p` | Open Command Palette (`scan`, `pcap`, `clear-filter`, `tab ...`, `res ...`) |
| `q` / `Esc` / `Ctrl+c` | Graceful shutdown |

---

## Embedded Web HUD & API Reference

Served from `assets/index.html` with zero external CDNs:

- **Full Interactive LAN-to-WAN Network Topology Map (`430px` canvas):** 5 structured lanes (`LAN Endpoints & Processes` → `L2 Subnet Bus` → `Gateway / Sophos` → `ISP Hops` → `External ASNs`) with scroll-to-zoom, drag-to-pan, node pinning, `OFFLINE` / `PROCS` toggles, and click-to-open Device X-Ray.
- **High-Detail Geodesic World Outbound Arc Map (`390px` canvas):** 30+ multi-polygon landmasses & islands, spherical great-circle (`slerp`) arcs with antimeridian splitting, timezone-aware origin (`Shift+Click` to reposition), zoom/pan, pulsing radar rings, and live hover tooltips.
- **Time-Travel Telemetry Timelines:** Click or drag across `10m`, `2h`, or `24h` charts to enter Replay Mode.
- **Filterable LAN Device Inventory & Device X-Ray Drawer:** Filter tabs (`All Devices | Online | Offline | Unregistered`), unified search (Name, Role, MAC, IP, Domain/SNI, ASN), and slide-over Device X-Ray Drawer with live Rx/Tx sparkline, active Sophos IPFIX flows, top domains/ASNs, last-seen timestamp, and inline `devices.json` alias editor.

### HTTP & WebSocket Endpoints

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/` | Embedded single-file HTML5 Canvas Web HUD |
| `GET` | `/ws` | WebSocket pushing `StateSnapshot` JSON every `1500 ms` (accepts `"rescan"` trigger) |
| `GET` | `/api/state` | Point-in-time `StateSnapshot` JSON |
| `GET` | `/api/export.pcap` | Filtered Wireshark-ready `libpcap` download (`?ip=<IP>&port=<PORT>`) |
| `POST` | `/api/devices/alias` | Register/rename a device (`{"mac":"...","name":"...","role":"...","pinned":true}`) atomically to `devices.json` |

---

## Technical Internals & Resource Bounds

| Component | Constant / Limit | Policy |
| :--- | :--- | :--- |
| **Multi-Res History** | `600` (1s) · `720` (10s) · `1440` (60s) | FIFO `VecDeque` rings with `RollupAccum` |
| **PCAP Flight Recorder** | `16 MiB` (`PCAP_RING_CAPACITY_BYTES`) | Byte-bounded FIFO eviction, `LINKTYPE_ETHERNET` |
| **LAN Host Inventory** | `MAX_HOSTS = 1024` | Stale after `180 s`; 60-sample sparkline per device |
| **Sophos IPFIX Flows** | `MAX_IPFIX_FLOWS = 1024` | Oldest `last_seen` evicted; top 250 in snapshots |
| **DNS / PTR / Client DNS / SNI** | `2048` / `2048` / `4096` / `2048` | TTL-pruned bounded maps |
| **PQ TLS / QUIC Reassembly** | `8 KiB` / flow (`512` flows, `15 s` TTL) | Zero-panic bounds-checked buffers |
| **Active Scanner Guardrails** | `/22` max sweep · `64` permits · `400 ms` TCP | 25 common service ports + banner grab |

---

## Project Structure

```text
Net_Scanner/
├── Cargo.toml                  # Crate metadata, dependencies & LTO/stripped release profile
├── Cargo.lock                  # Reproducible dependency lockfile
├── LICENSE-APACHE              # Apache License 2.0
├── LICENSE-MIT                 # MIT License
├── assets/
│   ├── index.html              # Embedded vanilla HTML5 Canvas Web HUD
│   ├── geo_asn.tsv.zst         # Embedded Zstd-compressed offline IPv4 GeoIP/ASN dataset
│   └── oui.tsv                 # Embedded MAC OUI vendor registry
└── src/
    ├── main.rs                 # CLI parser (clap), signal handling & Tokio runtime wiring
    ├── state.rs                # AppState, MultiResHistory, IPFIX flows, L7 counters & snapshots
    ├── net/
    │   ├── mod.rs              # Network subsystem exports
    │   ├── discovery.rs        # Default route, CAP_NET_RAW check, 5s ARP sync, active sweeps & OUI
    │   ├── dissector.rs        # 8 KB PQ TLS reassembly, RFC 9001/9369 QUIC Initial decrypt & PTR worker
    │   ├── dns_proxy.rs        # Optional UDP/TCP DNS forwarder with DoH canary NXDOMAIN blocking
    │   ├── geo_asn.rs          # Zstd decompression & arena-allocated binary RadixTrie for CIDR LPM
    │   ├── ipfix.rs            # Non-blocking NetFlow v9 & IPFIX collector with stateful template cache
    │   ├── pcap_ring.rs        # 16 MiB libpcap ring buffer with etherparse IP/port filtering
    │   ├── proc_sockets.rs     # /proc/net/{tcp,tcp6,udp,udp6} parser & 2s TTL PID/exe attribution
    │   ├── registry.rs         # Persistent devices.json MAC-to-Name registry with atomic .tmp + rename
    │   ├── scanner.rs          # 64-way semaphore-bounded async TCP 25-port & service banner scanner
    │   ├── sniffer.rs          # Raw L2 capture, lock-free L7 batching, waterfalls, passive DNS/DHCP/mDNS
    │   ├── snmp.rs             # Pure-Rust ASN.1 BER SNMPv2c gateway poller (MIB-II 64-bit counters)
    │   ├── telemetry.rs        # /proc/net/dev & snmp loops, WAN health probes & ICMP hop traceroute
    │   └── wifi.rs             # /proc/net/wireless + iw (nl80211) RF signal/noise/SNR/bitrate poller
    ├── ui/
    │   ├── mod.rs              # TUI module exports
    │   └── tui.rs              # Tactical Black & Crimson Ratatui HUD, modals & inline device rename
    └── web/
        ├── mod.rs              # Web module exports
        └── server.rs           # Axum router (/, /ws, /api/state, /api/export.pcap, /api/devices/alias)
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
