//! Local Wi-Fi discovery via mDNS/DNS-SD (`_roadshield-sync._tcp.local.`).

use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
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

/// Returns the IPv4 address of the interface that routes off-host traffic, if any.
pub(crate) fn local_ip() -> Option<IpAddr> {
    let socket = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("192.0.2.1:80").ok()?;
    let ip = socket.local_addr().ok()?.ip();
    if ip.is_unspecified() || ip.is_multicast() {
        return None;
    }
    Some(ip)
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
        let listener = std::net::TcpListener::bind((ip, 0)).expect("bind local IP");
        assert_eq!(listener.local_addr().expect("local addr").ip(), ip);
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
