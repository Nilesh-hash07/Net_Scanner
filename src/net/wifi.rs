use crate::state::WifiTelemetry;
use std::path::Path;
use tokio::process::Command;

/// Returns true if the given Linux interface is a wireless NIC (`wlan*`, `wlp*`, or has `/sys/class/net/<iface>/wireless`).
pub fn is_wireless_interface(iface: &str) -> bool {
    if iface.is_empty() {
        return false;
    }
    let sys_path = format!("/sys/class/net/{}/wireless", iface);
    Path::new(&sys_path).exists() || iface.starts_with("wlan") || iface.starts_with("wlp")
}

async fn run_iw(args: &[&str]) -> Option<String> {
    for bin in ["iw", "/usr/sbin/iw", "/sbin/iw"] {
        if let Ok(out) = Command::new(bin).args(args).output().await {
            if out.status.success() {
                return Some(String::from_utf8_lossy(&out.stdout).into_owned());
            }
        }
    }
    None
}

/// Polls Linux wireless RF telemetry via `/proc/net/wireless` + `iw dev <iface> link/info/survey` fallback.
/// Returns `None` gracefully on wired Ethernet hosts without panicking.
pub async fn poll_wifi_telemetry(iface: &str) -> Option<WifiTelemetry> {
    if !is_wireless_interface(iface) {
        return None;
    }

    let mut info = WifiTelemetry {
        interface: iface.to_string(),
        ..Default::default()
    };

    // 1. Parse /proc/net/wireless for signal & noise dBm
    if let Ok(content) = tokio::fs::read_to_string("/proc/net/wireless").await {
        for line in content.lines().skip(2) {
            let Some((name_part, rest)) = line.split_once(':') else {
                continue;
            };
            if name_part.trim() != iface {
                continue;
            }
            let cols: Vec<&str> = rest.split_whitespace().collect();
            if cols.len() >= 4 {
                if let Ok(raw_sig) = cols[2].trim_end_matches('.').parse::<f64>() {
                    let sig = if raw_sig > 0.0 && raw_sig <= 255.0 {
                        raw_sig - 256.0
                    } else {
                        raw_sig
                    };
                    if (-110.0..=-10.0).contains(&sig) {
                        info.signal_dbm = Some(sig);
                    }
                }
                if let Ok(raw_noise) = cols[3].trim_end_matches('.').parse::<f64>() {
                    let noise = if raw_noise > 0.0 && raw_noise <= 255.0 {
                        raw_noise - 256.0
                    } else {
                        raw_noise
                    };
                    if (-115.0..=-70.0).contains(&noise) {
                        info.noise_dbm = Some(noise);
                    }
                }
            }
        }
    }

    // 2. Query `iw dev <iface> link` (nl80211) for SSID, BSSID, freq, signal, bitrates
    if let Some(text) = run_iw(&["dev", iface, "link"]).await {
        for line in text.lines() {
            let t = line.trim();
            if let Some(rest) = t.strip_prefix("Connected to ") {
                if let Some(bssid) = rest.split_whitespace().next() {
                    info.bssid = Some(bssid.to_ascii_uppercase());
                }
            } else if let Some(rest) = t.strip_prefix("SSID:") {
                info.ssid = Some(rest.trim().to_string());
            } else if let Some(rest) = t.strip_prefix("freq:") {
                if let Ok(f) = rest.trim().parse::<u32>() {
                    info.freq_mhz = Some(f);
                }
            } else if let Some(rest) = t.strip_prefix("signal:") {
                if let Some(num) = rest.split_whitespace().next() {
                    if let Ok(sig) = num.parse::<f64>() {
                        if (-110.0..=-10.0).contains(&sig) {
                            info.signal_dbm = Some(sig);
                        }
                    }
                }
            } else if let Some(rest) = t.strip_prefix("tx bitrate:") {
                if let Some(num) = rest.split_whitespace().next() {
                    if let Ok(mbps) = num.parse::<f64>() {
                        info.tx_bitrate_mbps = Some(mbps);
                    }
                }
                if let Some(w) = extract_width_mhz(rest) {
                    info.channel_width = Some(w);
                }
            } else if let Some(rest) = t.strip_prefix("rx bitrate:") {
                if let Some(num) = rest.split_whitespace().next() {
                    if let Ok(mbps) = num.parse::<f64>() {
                        info.rx_bitrate_mbps = Some(mbps);
                    }
                }
                if info.channel_width.is_none() {
                    if let Some(w) = extract_width_mhz(rest) {
                        info.channel_width = Some(w);
                    }
                }
            }
        }
    }

    // 3. Query `iw dev <iface> survey dump` for hardware noise floor on the active channel
    if info.noise_dbm.is_none() {
        if let Some(text) = run_iw(&["dev", iface, "survey", "dump"]).await {
            let mut in_use_block = false;
            for line in text.lines() {
                let t = line.trim();
                if t.starts_with("Survey data from") {
                    in_use_block = false;
                } else if t.starts_with("frequency:") && t.contains("[in use]") {
                    in_use_block = true;
                } else if in_use_block {
                    if let Some(rest) = t.strip_prefix("noise:") {
                        if let Some(num) = rest.split_whitespace().next() {
                            if let Ok(noise) = num.parse::<f64>() {
                                if (-115.0..=-70.0).contains(&noise) {
                                    info.noise_dbm = Some(noise);
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // 4. Fallback channel width from `iw dev <iface> info`
    if info.channel_width.is_none() {
        if let Some(text) = run_iw(&["dev", iface, "info"]).await {
            for line in text.lines() {
                let t = line.trim();
                if t.starts_with("channel ") {
                    if let Some(idx) = t.find("width:") {
                        let w_part = t[idx + 6..].trim();
                        let width_str = w_part
                            .split(',')
                            .next()
                            .unwrap_or(w_part)
                            .trim()
                            .to_string();
                        if !width_str.is_empty() {
                            info.channel_width = Some(width_str);
                        }
                    }
                }
            }
        }
    }

    // Compute physically valid SNR (default -95 dBm noise floor if driver omits noise)
    if let Some(sig) = info.signal_dbm {
        let noise = info
            .noise_dbm
            .filter(|n| (-115.0..=-70.0).contains(n))
            .unwrap_or(-95.0);
        info.noise_dbm = Some(noise);
        info.snr_db = Some((sig - noise).clamp(0.0, 75.0));
    }

    if info.ssid.is_some() || info.signal_dbm.is_some() || info.freq_mhz.is_some() {
        Some(info)
    } else {
        None
    }
}

fn extract_width_mhz(s: &str) -> Option<String> {
    for tok in s.split_whitespace() {
        if tok.ends_with("MHz") && tok.len() > 3 {
            return Some(tok.to_string());
        }
    }
    None
}
