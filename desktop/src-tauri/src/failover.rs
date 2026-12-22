use serde::{Deserialize, Serialize};
use std::collections::HashSet;

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum ChannelKind {
    Warp,
    Worker,
    SmartDns,
    Manual,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ChannelEndpoint {
    pub kind: ChannelKind,
    pub id: String,
    pub host: String,
    pub port: u16,
}

impl ChannelEndpoint {
    pub fn address(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProbeResult {
    pub success: bool,
    pub latency_ms: u64,
    pub detail: String,
}

pub trait ChannelProbe {
    fn probe(&self, endpoint: &ChannelEndpoint, timeout_ms: u64) -> ProbeResult;
}

pub trait FailoverClock {
    fn now_ms(&self) -> u64;
}

#[derive(Clone, Debug)]
pub struct FailoverConfig {
    pub total_budget_ms: u64,
    pub primary_warp_timeout_ms: u64,
    pub backup_warp_timeout_ms: u64,
    pub max_backup_endpoints: usize,
    pub worker_reserve_ms: u64,
}

impl Default for FailoverConfig {
    fn default() -> Self {
        Self {
            total_budget_ms: 8000,
            primary_warp_timeout_ms: 4000,
            backup_warp_timeout_ms: 2000,
            max_backup_endpoints: 3,
            worker_reserve_ms: 2000,
        }
    }
}

#[derive(Clone, Debug)]
pub struct FailoverInput {
    pub primary_warp: Option<ChannelEndpoint>,
    pub backup_warps: Vec<ChannelEndpoint>,
    pub worker: ChannelEndpoint,
    pub smart_dns: ChannelEndpoint,
    pub manual: Option<ChannelEndpoint>,
    pub prefer_worker_immediately: bool,
    pub quarantined: HashSet<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FailoverStep {
    pub channel: ChannelKind,
    pub endpoint_id: String,
    pub outcome: String,
    pub elapsed_ms: u64,
    pub latency_ms: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FailoverResult {
    pub selected_id: Option<String>,
    pub selected_kind: Option<ChannelKind>,
    pub steps: Vec<FailoverStep>,
    pub total_elapsed_ms: u64,
    pub message: String,
}

fn is_quarantined(endpoint: &ChannelEndpoint, quarantined: &HashSet<String>) -> bool {
    quarantined.contains(&endpoint.id) || quarantined.contains(&endpoint.address())
}

/// Auto-Failover state machine (ТЗ §3.3/§11.2):
/// WARP primary (≤4 s) → up to 3 backup WARP endpoints (2 s each, keeping a 2 s reserve for Worker)
/// → Cloudflare Worker (TCP/443) → Smart DNS (DoH) → optional manual node, total budget 8 s.
pub fn failover<P: ChannelProbe, C: FailoverClock>(
    probe: &P,
    clock: &C,
    config: &FailoverConfig,
    input: &FailoverInput,
) -> FailoverResult {
    let start = clock.now_ms();
    let deadline = start + config.total_budget_ms;
    let mut steps = Vec::new();
    let elapsed = |clock: &C| clock.now_ms().saturating_sub(start);

    let mut try_endpoint = |endpoint: &ChannelEndpoint, timeout_ms: u64, steps: &mut Vec<FailoverStep>| -> Option<ProbeResult> {
        if is_quarantined(endpoint, &input.quarantined) {
            steps.push(FailoverStep {
                channel: endpoint.kind,
                endpoint_id: endpoint.id.clone(),
                outcome: "skipped_quarantined".into(),
                elapsed_ms: elapsed(clock),
                latency_ms: None,
            });
            return None;
        }
        if clock.now_ms() >= deadline {
            steps.push(FailoverStep {
                channel: endpoint.kind,
                endpoint_id: endpoint.id.clone(),
                outcome: "skipped_budget_exhausted".into(),
                elapsed_ms: elapsed(clock),
                latency_ms: None,
            });
            return None;
        }
        let result = probe.probe(endpoint, timeout_ms.max(1));
        steps.push(FailoverStep {
            channel: endpoint.kind,
            endpoint_id: endpoint.id.clone(),
            outcome: if result.success {
                "ok".into()
            } else {
                format!("failed:{}", result.detail)
            },
            elapsed_ms: elapsed(clock),
            latency_ms: if result.success { Some(result.latency_ms) } else { None },
        });
        if result.success {
            Some(result)
        } else {
            None
        }
    };

    let success = |endpoint: &ChannelEndpoint, steps: Vec<FailoverStep>, message: String, clock: &C| -> FailoverResult {
        FailoverResult {
            selected_id: Some(endpoint.id.clone()),
            selected_kind: Some(endpoint.kind),
            steps,
            total_elapsed_ms: elapsed(clock),
            message,
        }
    };

    if !input.prefer_worker_immediately {
        if let Some(primary) = &input.primary_warp {
            let timeout = config.primary_warp_timeout_ms.min(deadline.saturating_sub(clock.now_ms()).max(1));
            if let Some(result) = try_endpoint(primary, timeout, &mut steps) {
                return success(
                    primary,
                    steps,
                    format!("Подключено через WARP + AmneziaWG ({}, {} мс)", primary.host, result.latency_ms),
                    clock,
                );
            }
        }
        let mut backups: Vec<&ChannelEndpoint> = input
            .backup_warps
            .iter()
            .filter(|ep| ep.kind == ChannelKind::Warp)
            .filter(|ep| Some(&ep.id) != input.primary_warp.as_ref().map(|p| &p.id))
            .take(config.max_backup_endpoints)
            .collect();
        backups.sort_by_key(|ep| ep.id.clone());
        for backup in backups {
            let now = clock.now_ms();
            let remaining = deadline.saturating_sub(now);
            if remaining <= config.worker_reserve_ms {
                steps.push(FailoverStep {
                    channel: ChannelKind::Warp,
                    endpoint_id: backup.id.clone(),
                    outcome: "skipped_budget_exhausted".into(),
                    elapsed_ms: elapsed(clock),
                    latency_ms: None,
                });
                continue;
            }
            let timeout = config.backup_warp_timeout_ms.min(remaining - config.worker_reserve_ms);
            if let Some(result) = try_endpoint(backup, timeout, &mut steps) {
                return success(
                    backup,
                    steps,
                    format!("Переключено на WARP {}:{} ({} мс)", backup.host, backup.port, result.latency_ms),
                    clock,
                );
            }
        }
    }

    let worker = &input.worker;
    let timeout = config
        .total_budget_ms
        .saturating_sub(elapsed(clock))
        .max(1)
        .min(4000);
    if let Some(_) = try_endpoint(worker, timeout, &mut steps) {
        return success(
            worker,
            steps,
            format!("Переключено на Cloudflare Worker (TCP/443, {})", worker.host),
            clock,
        );
    }

    if let Some(_) = try_endpoint(&input.smart_dns, deadline.saturating_sub(clock.now_ms()).max(1), &mut steps) {
        return success(
            &input.smart_dns,
            steps,
            format!("Переключено на Smart DNS ({})", input.smart_dns.host),
            clock,
        );
    }

    if let Some(manual) = &input.manual {
        if let Some(_) = try_endpoint(manual, deadline.saturating_sub(clock.now_ms()).max(1), &mut steps) {
            return success(manual, steps, format!("Подключено через ручной узел ({})", manual.host), clock);
        }
    }

    FailoverResult {
        selected_id: None,
        selected_kind: None,
        steps,
        total_elapsed_ms: elapsed(clock),
        message: format!("Не удалось поднять канал в пределах {} мс", config.total_budget_ms),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::HashMap;

    struct FakeClock(RefCell<u64>);
    impl FakeClock {
        fn new() -> Self {
            Self(RefCell::new(0))
        }
        fn advance(&self, ms: u64) {
            *self.0.borrow_mut() += ms;
        }
    }
    impl FailoverClock for FakeClock {
        fn now_ms(&self) -> u64 {
            *self.0.borrow()
        }
    }

    struct ScriptedProbe<'a> {
        clock: &'a FakeClock,
        scripts: HashMap<String, (bool, u64, u64)>, // success, latency, advance
        calls: RefCell<Vec<(String, u64)>>,
    }
    impl<'a> ChannelProbe for ScriptedProbe<'a> {
        fn probe(&self, endpoint: &ChannelEndpoint, timeout_ms: u64) -> ProbeResult {
            self.calls.borrow_mut().push((endpoint.id.clone(), timeout_ms));
            let (success, latency, advance) = self
                .scripts
                .get(&endpoint.id)
                .cloned()
                .unwrap_or((false, 0, 0));
            if advance > 0 {
                self.clock.advance(advance);
            }
            ProbeResult {
                success,
                latency_ms: latency,
                detail: if success { String::new() } else { "timeout".into() },
            }
        }
    }

    fn ep(kind: ChannelKind, id: &str, host: &str, port: u16) -> ChannelEndpoint {
        ChannelEndpoint {
            kind,
            id: id.into(),
            host: host.into(),
            port,
        }
    }

    fn input(primary: Option<ChannelEndpoint>, backups: Vec<ChannelEndpoint>) -> FailoverInput {
        FailoverInput {
            primary_warp: primary,
            backup_warps: backups,
            worker: ep(ChannelKind::Worker, "worker", "worker.example.com", 443),
            smart_dns: ep(ChannelKind::SmartDns, "smart-dns", "dns.example.com", 443),
            manual: None,
            prefer_worker_immediately: false,
            quarantined: HashSet::new(),
        }
    }

    #[test]
    fn primary_warp_success_uses_four_second_timeout() {
        let clock = FakeClock::new();
        let mut scripts = HashMap::new();
        scripts.insert("warp-primary".to_string(), (true, 48, 0));
        let probe = ScriptedProbe { clock: &clock, scripts, calls: RefCell::new(vec![]) };
        let result = failover(
            &probe,
            &clock,
            &FailoverConfig::default(),
            &input(
                Some(ep(ChannelKind::Warp, "warp-primary", "162.159.192.1", 2408)),
                vec![],
            ),
        );
        assert_eq!(result.selected_id.as_deref(), Some("warp-primary"));
        assert_eq!(probe.calls.borrow()[0], ("warp-primary".to_string(), 4000));
        assert!(result.message.contains("48 мс"));
    }

    #[test]
    fn falls_back_to_worker_within_budget_when_udp_blocked() {
        let clock = FakeClock::new();
        let mut scripts = HashMap::new();
        scripts.insert("warp-primary".to_string(), (false, 0, 4000));
        scripts.insert("warp-b1".to_string(), (false, 0, 2000));
        scripts.insert("warp-b2".to_string(), (false, 0, 2000));
        scripts.insert("worker".to_string(), (true, 180, 0));
        let probe = ScriptedProbe { clock: &clock, scripts, calls: RefCell::new(vec![]) };
        let result = failover(
            &probe,
            &clock,
            &FailoverConfig::default(),
            &input(
                Some(ep(ChannelKind::Warp, "warp-primary", "162.159.192.1", 2408)),
                vec![
                    ep(ChannelKind::Warp, "warp-b1", "162.159.192.2", 2408),
                    ep(ChannelKind::Warp, "warp-b2", "162.159.193.1", 2408),
                ],
            ),
        );
        assert_eq!(result.selected_id.as_deref(), Some("worker"));
        assert_eq!(result.selected_kind, Some(ChannelKind::Worker));
        assert!(result.total_elapsed_ms <= 8000);
        assert!(probe.calls.borrow().iter().any(|(id, _)| id == "worker"));
    }

    #[test]
    fn network_hint_starts_with_worker_and_quarantine_is_skipped() {
        let clock = FakeClock::new();
        let mut scripts = HashMap::new();
        scripts.insert("worker".to_string(), (true, 90, 0));
        scripts.insert("smart-dns".to_string(), (true, 70, 0));
        let probe = ScriptedProbe { clock: &clock, scripts, calls: RefCell::new(vec![]) };
        let mut cfg = input(
            Some(ep(ChannelKind::Warp, "warp-primary", "162.159.192.1", 2408)),
            vec![ep(ChannelKind::Warp, "warp-b1", "162.159.192.2", 2408)],
        );
        cfg.prefer_worker_immediately = true;
        cfg.quarantined.insert("worker".into());
        let result = failover(&probe, &clock, &FailoverConfig::default(), &cfg);
        assert_eq!(result.selected_id.as_deref(), Some("smart-dns"));
        assert!(!probe.calls.borrow().iter().any(|(id, _)| id == "warp-primary"));
        assert!(result.steps.iter().any(|s| s.endpoint_id == "worker" && s.outcome == "skipped_quarantined"));
    }

    #[test]
    fn reports_failure_when_budget_is_exhausted() {
        let clock = FakeClock::new();
        let mut scripts = HashMap::new();
        scripts.insert("warp-primary".to_string(), (false, 0, 9000));
        let probe = ScriptedProbe { clock: &clock, scripts, calls: RefCell::new(vec![]) };
        let result = failover(
            &probe,
            &clock,
            &FailoverConfig::default(),
            &input(Some(ep(ChannelKind::Warp, "warp-primary", "162.159.192.1", 2408)), vec![]),
        );
        assert!(result.selected_id.is_none());
        assert!(result.message.contains("8000"));
    }
}
