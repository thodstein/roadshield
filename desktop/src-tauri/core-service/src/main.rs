//! RoadShieldCoreService — Windows Service (SCM) hosting the local Named Pipe IPC.
//! Runs sing-box/privileged operations on behalf of the Tauri UI without repeated UAC prompts.

#[cfg(windows)]
mod windows_service_impl {
    use roadshield_core_service::{PipeService, TunnelHost, DEFAULT_PIPE_NAME};
    use std::ffi::OsString;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::Duration;
    use windows_service::service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType,
    };
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
    use windows_service::{define_windows_service, service_dispatcher};

    pub const SERVICE_NAME: &str = "RoadShieldCoreService";

    define_windows_service!(ffi_service_main, roadshield_service_main);

    fn roadshield_service_main(arguments: Vec<OsString>) {
        let mut allowed_sid: Option<String> = None;
        let mut iter = arguments.iter();
        while let Some(argument) = iter.next() {
            match argument.to_str() {
                Some("--allowed-sid") => {
                    allowed_sid = iter.next().and_then(|value| value.to_str().map(str::to_string));
                }
                Some(value) => {
                    if let Some(sid) = value.strip_prefix("--allowed-sid=") {
                        allowed_sid = Some(sid.to_string());
                    }
                }
                None => {}
            }
        }
        if let Some(sid) = allowed_sid {
            roadshield_core_service::set_allowed_sid(sid);
        }
        if let Err(err) = run_service() {
            eprintln!("RoadShieldCoreService failed: {err}");
        }
    }

    fn run_service() -> Result<(), Box<dyn std::error::Error>> {
        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_for_handler = Arc::clone(&stop_flag);
        let event_handler = move |control_event| -> ServiceControlHandlerResult {
            match control_event {
                ServiceControl::Stop | ServiceControl::Shutdown => {
                    stop_for_handler.store(true, Ordering::SeqCst);
                    ServiceControlHandlerResult::NoError
                }
                ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
                _ => ServiceControlHandlerResult::NotImplemented,
            }
        };
        let status_handle = service_control_handler::register(SERVICE_NAME, event_handler)?;
        status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::Running,
            controls_accepted: ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: Duration::from_secs(0),
            process_id: None,
        })?;

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()?;
        let pipe = PipeService::new(DEFAULT_PIPE_NAME);
        let host = TunnelHost::from_service_exe();
        runtime.block_on(async {
            let serve = async {
                loop {
                    if let Err(err) = pipe.accept_once_with(&host).await {
                        if !err.to_string().is_empty() {
                            tokio::time::sleep(Duration::from_millis(100)).await;
                        }
                    }
                }
            };
            let wait_stop = async {
                while !stop_flag.load(Ordering::SeqCst) {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            };
            tokio::select! {
                _ = serve => {},
                _ = wait_stop => {},
            }
        });
        let _ = host.handle_command("TUNNEL_STOP");

        status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::Stopped,
            controls_accepted: ServiceControlAccept::empty(),
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: Duration::from_secs(0),
            process_id: None,
        })?;
        Ok(())
    }

    pub fn main_entry() -> Result<(), windows_service::Error> {
        service_dispatcher::start(SERVICE_NAME, ffi_service_main)
    }
}

fn main() {
    #[cfg(windows)]
    {
        if let Err(err) = windows_service_impl::main_entry() {
            eprintln!("Run RoadShieldCoreService through the Windows Service Control Manager: {err}");
            std::process::exit(1);
        }
    }
    #[cfg(not(windows))]
    {
        eprintln!("RoadShieldCoreService is a Windows-only SCM service");
        std::process::exit(1);
    }
}
