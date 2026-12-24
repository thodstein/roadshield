//! Local Wi-Fi discovery via mDNS/DNS-SD (`_roadshield-sync._tcp.local.`).

use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

pub const SYNC_SERVICE_TYPE: &str = "_roadshield-sync._tcp.local.";
pub const SYNC_INSTANCE: &str = "RoadShield";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DiscoveredPeer {
    pub fullname: String,
    pub addresses: Vec<String>,
    pub port: u16,
    pub version: Option<String>,
}

/// Picks a private LAN IPv4 address, preferring Wi-Fi/Ethernet and excluding tunnel/VPN adapters.
pub(crate) fn select_private_ipv4(candidates: &[(String, Ipv4Addr)]) -> Option<Ipv4Addr> {
    const EXCLUDED: &[&str] = &[
        "wintun", "tun", "tap", "wg", "tailscale", "zerotier", "zt", "docker", "vethernet",
        "virtualbox", "vmware", "hyper-v", "bluetooth", "loopback", "pseudo", "isatap", "teredo",
        "wan miniport", "ppp", "l2tp", "sstp", "ikev2", "vpn",
    ];
    const PREFERRED: &[&str] = &[
        "wi-fi",
        "wifi",
        "wlan",
        "wireless",
        "беспровод",
        "ethernet",
        "локальная сеть",
    ];
    let mut best: Option<(u8, String, Ipv4Addr)> = None;
    for (name, ip) in candidates {
        if !ip.is_private()
            || ip.is_loopback()
            || ip.is_link_local()
            || ip.is_multicast()
            || ip.is_unspecified()
            || ip.is_broadcast()
        {
            continue;
        }
        let lower = name.to_lowercase();
        if EXCLUDED.iter().any(|excluded| lower.contains(excluded)) {
            continue;
        }
        let rank = PREFERRED
            .iter()
            .position(|preferred| lower.contains(preferred))
            .map(|position| position as u8)
            .unwrap_or(PREFERRED.len() as u8);
        let better = match &best {
            None => true,
            Some((best_rank, best_name, best_ip)) => {
                rank < *best_rank
                    || (rank == *best_rank
                        && (lower.as_str(), *ip) < (best_name.as_str(), *best_ip))
            }
        };
        if better {
            best = Some((rank, lower, *ip));
        }
    }
    best.map(|(_, _, ip)| ip)
}

/// Returns a private LAN IPv4 address, if any (tunnel/VPN adapters are ignored).
pub(crate) fn local_ip() -> Option<IpAddr> {
    let interfaces = if_addrs::get_if_addrs().ok()?;
    let candidates: Vec<(String, Ipv4Addr)> = interfaces
        .into_iter()
        .filter_map(|interface| {
            let name = interface.name;
            match interface.addr {
                if_addrs::IfAddr::V4(v4) => Some((name, v4.ip)),
                if_addrs::IfAddr::V6(_) => None,
            }
        })
        .collect();
    select_private_ipv4(&candidates).map(IpAddr::V4)
}

/// Registers the RoadShield sync service on the local network; keep the daemon alive.
pub fn advertise(instance: &str, port: u16) -> Result<ServiceDaemon, String> {
    let mdns = ServiceDaemon::new().map_err(|e| format!("mDNS daemon: {e}"))?;
    let start: Result<(), String> = (|| {
        let ip = local_ip().ok_or_else(|| "Не удалось определить локальный IP".to_string())?;
        let host = format!("{}.local.", instance.replace(' ', "-"));
        let props = [("version", "1.2.1"), ("path", "/sync")];
        let info = ServiceInfo::new(
            SYNC_SERVICE_TYPE,
            instance,
            &host,
            ip,
            port,
            &props[..],
        )
        .map_err(|e| format!("mDNS ServiceInfo: {e}"))?;
        mdns.register(info)
            .map_err(|e| format!("mDNS register: {e}"))?;
        Ok(())
    })();
    if let Err(err) = start {
        let _ = mdns.shutdown();
        return Err(err);
    }
    Ok(mdns)
}

/// RAII guard for a temporary sync advertisement: the daemon is shut down on drop,
/// regardless of whether the sync server completes, fails or times out.
pub struct Advertisement {
    daemon: Option<ServiceDaemon>,
}

impl Advertisement {
    pub fn start(instance: &str, port: u16) -> Result<Self, String> {
        Ok(Self {
            daemon: Some(advertise(instance, port)?),
        })
    }
}

impl Drop for Advertisement {
    fn drop(&mut self) {
        if let Some(daemon) = self.daemon.take() {
            let _ = daemon.shutdown();
        }
    }
}

/// Browsing for RoadShield peers for up to `timeout_ms`; deduplicates by fullname.
pub fn discover(timeout_ms: u64) -> Result<Vec<DiscoveredPeer>, String> {
    let mdns = ServiceDaemon::new().map_err(|e| format!("mDNS daemon: {e}"))?;
    let receiver = match mdns.browse(SYNC_SERVICE_TYPE) {
        Ok(receiver) => receiver,
        Err(err) => {
            let _ = mdns.shutdown();
            return Err(format!("mDNS browse: {err}"));
        }
    };
    let deadline = Instant::now() + Duration::from_millis(timeout_ms.clamp(1000, 30_000));
    let mut peers: Vec<DiscoveredPeer> = Vec::new();
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match receiver.recv_timeout(remaining) {
            Ok(ServiceEvent::ServiceResolved(info)) => {
                let fullname = info.get_fullname().to_string();
                if peers.iter().any(|peer| peer.fullname == fullname) {
                    continue;
                }
                let addresses: Vec<String> = info
                    .get_addresses()
                    .iter()
                    .map(|addr| addr.to_string())
                    .collect();
                let version = info.get_property_val_str("version").map(String::from);
                peers.push(DiscoveredPeer {
                    fullname,
                    addresses,
                    port: info.get_port(),
                    version,
                });
            }
            Ok(_) => continue,
            Err(_) => break,
        }
    }
    let _ = mdns.stop_browse(SYNC_SERVICE_TYPE);
    let _ = mdns.shutdown();
    Ok(peers)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_type_matches_tz() {
        assert_eq!(SYNC_SERVICE_TYPE, "_roadshield-sync._tcp.local.");
    }

    #[test]
    fn local_ip_is_specific_and_bindable() {
        let ip = local_ip().expect("local IP must be detectable");
        assert!(!ip.is_unspecified());
        assert!(!ip.is_multicast());
        assert!(matches!(ip, IpAddr::V4(v4) if v4.is_private()));
        let listener = std::net::TcpListener::bind((ip, 0)).expect("bind local IP");
        assert_eq!(listener.local_addr().expect("local addr").ip(), ip);
    }

    #[test]
    fn select_private_ipv4_skips_tunnel_and_prefers_wifi() {
        let candidates = vec![
            ("wintun".to_string(), Ipv4Addr::new(10, 255, 255, 1)),
            ("Ethernet".to_string(), Ipv4Addr::new(192, 168, 0, 9)),
            ("Беспроводная сеть".to_string(), Ipv4Addr::new(192, 168, 0, 8)),
            ("Публичный".to_string(), Ipv4Addr::new(8, 8, 8, 8)),
            ("Loopback".to_string(), Ipv4Addr::new(127, 0, 0, 1)),
            ("Link-local".to_string(), Ipv4Addr::new(169, 254, 1, 2)),
        ];
        assert_eq!(
            select_private_ipv4(&candidates),
            Some(Ipv4Addr::new(192, 168, 0, 8))
        );
        assert_eq!(
            select_private_ipv4(&[("vEthernet (WSL)".to_string(), Ipv4Addr::new(172, 20, 0, 1))]),
            None
        );
        assert_eq!(select_private_ipv4(&[]), None);
    }

    #[test]
    fn advertise_registers_service_and_discover_runs() {
        assert!(local_ip().is_some(), "local IP must be detectable");
        let advertisement = Advertisement::start("RoadShield-Test", 45873).expect("advertise");
        // Discovery must complete within its timeout even on networks without multicast peers.
        let peers = discover(1500).expect("discover");
        assert!(peers.iter().all(|peer| !peer.addresses.is_empty() && peer.port > 0));
        drop(advertisement);
    }
}
