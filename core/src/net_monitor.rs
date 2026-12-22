//! Network activity monitoring via /proc/net/tcp{,6}.
//!
//! Snapshots the kernel TCP connection table before and after command execution
//! to detect outbound connections opened during the execution window.

use std::collections::HashSet;
use std::path::Path;

use crate::types::{NetworkActivity, NetworkConnection};

/// Snapshot the current TCP connection table.
/// Returns a set of entries parsed from /proc/net/tcp and /proc/net/tcp6.
pub fn snapshot_connections() -> HashSet<String> {
    let mut entries = HashSet::new();
    for path in &["/proc/net/tcp", "/proc/net/tcp6"] {
        if let Ok(content) = std::fs::read_to_string(path) {
            for line in content.lines().skip(1) {
                let fields: Vec<&str> = line.split_whitespace().collect();
                // Use only stable fields: local_addr, remote_addr, state
                if fields.len() >= 4 {
                    let key = format!("{} {} {}", fields[1], fields[2], fields[3]);
                    entries.insert(key);
                }
            }
        }
    }
    entries
}

/// Diff two connection snapshots and return structured NetworkActivity.
pub fn diff_connections(before: &HashSet<String>, after: &HashSet<String>) -> NetworkActivity {
    let new_lines: Vec<&String> = after.difference(before).collect();
    let mut connections = Vec::new();

    for line in &new_lines {
        if let Some(conn) = parse_proc_tcp_line(line) {
            connections.push(conn);
        }
    }

    let outbound_count = connections.len();

    NetworkActivity {
        new_connections: connections,
        outbound_count,
    }
}

/// Parse a 3-field key (`local_addr remote_addr state`) into a NetworkConnection.
///
/// Addresses are hex-encoded: `0100007F:0050` = 127.0.0.1:80
fn parse_proc_tcp_line(line: &str) -> Option<NetworkConnection> {
    let fields: Vec<&str> = line.split_whitespace().collect();
    if fields.len() < 3 {
        return None;
    }

    let local_hex = fields[0];
    let remote_hex = fields[1];
    let state_hex = fields[2];

    let local_addr = decode_hex_addr(local_hex)?;
    let remote_addr = decode_hex_addr(remote_hex)?;
    let state = decode_tcp_state(state_hex);

    Some(NetworkConnection {
        local_addr,
        remote_addr,
        state,
    })
}

/// Decode a hex-encoded address like "0100007F:0050" → "127.0.0.1:80".
fn decode_hex_addr(hex: &str) -> Option<String> {
    let parts: Vec<&str> = hex.split(':').collect();
    if parts.len() != 2 {
        return None;
    }

    let ip_hex = parts[0];
    let port_hex = parts[1];

    let port = u16::from_str_radix(port_hex, 16).ok()?;

    // IPv4: 8 hex chars, IPv6: 32 hex chars
    if ip_hex.len() == 8 {
        let ip = u32::from_str_radix(ip_hex, 16).ok()?;
        // /proc/net/tcp stores in host byte order (little-endian on x86)
        let a = ip & 0xFF;
        let b = (ip >> 8) & 0xFF;
        let c = (ip >> 16) & 0xFF;
        let d = (ip >> 24) & 0xFF;
        Some(format!("{a}.{b}.{c}.{d}:{port}"))
    } else if ip_hex.len() == 32 {
        // IPv6: 32 hex chars, 4 groups of 8 hex chars (each 32-bit word in host order)
        let mut octets = [0u8; 16];
        for i in 0..4 {
            let word_hex = &ip_hex[i * 8..(i + 1) * 8];
            let word = u32::from_str_radix(word_hex, 16).ok()?;
            let bytes = word.to_le_bytes();
            octets[i * 4] = bytes[0];
            octets[i * 4 + 1] = bytes[1];
            octets[i * 4 + 2] = bytes[2];
            octets[i * 4 + 3] = bytes[3];
        }
        let segs: Vec<String> = (0..8)
            .map(|i| {
                let hi = octets[i * 2] as u16;
                let lo = octets[i * 2 + 1] as u16;
                format!("{:x}", (hi << 8) | lo)
            })
            .collect();
        Some(format!("[{}]:{port}", segs.join(":")))
    } else {
        Some(format!("{ip_hex}:{port}"))
    }
}

/// Decode TCP state hex code to human-readable string.
fn decode_tcp_state(hex: &str) -> String {
    match hex {
        "01" => "ESTABLISHED",
        "02" => "SYN_SENT",
        "03" => "SYN_RECV",
        "04" => "FIN_WAIT1",
        "05" => "FIN_WAIT2",
        "06" => "TIME_WAIT",
        "07" => "CLOSE",
        "08" => "CLOSE_WAIT",
        "09" => "LAST_ACK",
        "0A" => "LISTEN",
        "0B" => "CLOSING",
        _ => "UNKNOWN",
    }
    .to_string()
}

/// Check if /proc/net/tcp is available (Linux only).
pub fn is_available() -> bool {
    Path::new("/proc/net/tcp").exists()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_ipv4_addr() {
        // 0100007F:0050 = 127.0.0.1:80
        let result = decode_hex_addr("0100007F:0050");
        assert_eq!(result, Some("127.0.0.1:80".to_string()));
    }

    #[test]
    fn decode_tcp_states() {
        assert_eq!(decode_tcp_state("01"), "ESTABLISHED");
        assert_eq!(decode_tcp_state("0A"), "LISTEN");
        assert_eq!(decode_tcp_state("FF"), "UNKNOWN");
    }

    #[test]
    fn snapshot_returns_set() {
        // Just ensure it doesn't panic; actual content depends on system
        let snap = snapshot_connections();
        // On Linux, this should return something; on other OS, empty is fine
        let _ = snap.len();
    }

    #[test]
    fn diff_empty_snapshots() {
        let before = HashSet::new();
        let after = HashSet::new();
        let activity = diff_connections(&before, &after);
        assert_eq!(activity.outbound_count, 0);
        assert!(activity.new_connections.is_empty());
    }

    #[test]
    fn decode_ipv6_addr() {
        // ::1 loopback in /proc/net/tcp6 format
        // 00000000000000000000000001000000:0050
        let result = decode_hex_addr("00000000000000000000000001000000:0050");
        assert!(result.is_some());
        let addr = result.unwrap();
        assert!(addr.contains(":80")); // port 0x0050 = 80
    }

    #[test]
    fn parse_proc_tcp_line_short() {
        assert!(parse_proc_tcp_line("").is_none());
        assert!(parse_proc_tcp_line("0100007F:0050").is_none());
        assert!(parse_proc_tcp_line("too short").is_none());
    }

    #[test]
    fn diff_with_new_connection() {
        let mut before = HashSet::new();
        before.insert("0100007F:0050 00000000:0000 0A".to_string());

        let mut after = before.clone();
        after.insert("0100007F:C350 6400A8C0:01BB 01".to_string());

        let activity = diff_connections(&before, &after);
        assert_eq!(activity.outbound_count, 1);
        assert_eq!(activity.new_connections.len(), 1);
        assert_eq!(activity.new_connections[0].state, "ESTABLISHED");
    }

    #[test]
    fn decode_all_tcp_states() {
        assert_eq!(decode_tcp_state("01"), "ESTABLISHED");
        assert_eq!(decode_tcp_state("02"), "SYN_SENT");
        assert_eq!(decode_tcp_state("03"), "SYN_RECV");
        assert_eq!(decode_tcp_state("04"), "FIN_WAIT1");
        assert_eq!(decode_tcp_state("05"), "FIN_WAIT2");
        assert_eq!(decode_tcp_state("06"), "TIME_WAIT");
        assert_eq!(decode_tcp_state("07"), "CLOSE");
        assert_eq!(decode_tcp_state("08"), "CLOSE_WAIT");
        assert_eq!(decode_tcp_state("09"), "LAST_ACK");
        assert_eq!(decode_tcp_state("0A"), "LISTEN");
        assert_eq!(decode_tcp_state("0B"), "CLOSING");
        assert_eq!(decode_tcp_state("FF"), "UNKNOWN");
    }

    #[test]
    fn decode_hex_addr_invalid() {
        // No colon separator
        assert!(decode_hex_addr("0100007F0050").is_none());
        // Invalid hex
        assert!(decode_hex_addr("ZZZZZZZZ:0050").is_none());
    }
}
