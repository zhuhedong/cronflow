//! Windows Service Control Manager integration (`coreflow-service --windows-service`).
//!
//! SCM requires a service process to connect through `StartServiceCtrlDispatcherW` and report its
//! state with `SetServiceStatus`; a plain console process is killed with error 1053.

use std::ffi::OsString;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use tokio::sync::Notify;
use windows_service::service::{
    ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{
    self, ServiceControlHandlerResult, ServiceStatusHandle,
};
use windows_service::{define_windows_service, service_dispatcher};

use crate::platform::WINDOWS_SCM_SERVICE_NAME;

define_windows_service!(ffi_service_main, service_main);

/// Connects the process to SCM; blocks until the service stops.
pub fn run_dispatcher() -> anyhow::Result<()> {
    service_dispatcher::start(WINDOWS_SCM_SERVICE_NAME, ffi_service_main)
        .map_err(|e| anyhow::anyhow!("StartServiceCtrlDispatcherW failed: {e}"))
}

fn service_status(
    state: ServiceState,
    controls_accepted: ServiceControlAccept,
    exit_code: u32,
    wait_hint: Duration,
) -> ServiceStatus {
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted,
        exit_code: ServiceExitCode::Win32(exit_code),
        checkpoint: 0,
        wait_hint,
        process_id: None,
    }
}

fn service_main(_arguments: Vec<OsString>) {
    crate::init_tracing(Some(crate::service_log_path()));
    if let Err(err) = run_service() {
        tracing::error!("CoreFlow Windows service stopped with error: {err:#}");
    }
}

fn run_service() -> anyhow::Result<()> {
    let shutdown = Arc::new(Notify::new());
    let handle_cell: Arc<OnceLock<ServiceStatusHandle>> = Arc::new(OnceLock::new());

    let handler_shutdown = Arc::clone(&shutdown);
    let handler_cell = Arc::clone(&handle_cell);
    let status_handle =
        service_control_handler::register(WINDOWS_SCM_SERVICE_NAME, move |event| match event {
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            ServiceControl::Stop | ServiceControl::Shutdown | ServiceControl::Preshutdown => {
                if let Some(handle) = handler_cell.get() {
                    let _ = handle.set_service_status(service_status(
                        ServiceState::StopPending,
                        ServiceControlAccept::empty(),
                        0,
                        Duration::from_secs(20),
                    ));
                }
                handler_shutdown.notify_one();
                ServiceControlHandlerResult::NoError
            }
            _ => ServiceControlHandlerResult::NotImplemented,
        })?;
    let _ = handle_cell.set(status_handle);

    status_handle.set_service_status(service_status(
        ServiceState::StartPending,
        ServiceControlAccept::empty(),
        0,
        Duration::from_secs(15),
    ))?;

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;

    status_handle.set_service_status(service_status(
        ServiceState::Running,
        ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
        0,
        Duration::default(),
    ))?;

    let result = runtime.block_on(crate::run(
        crate::Cli::windows_service_defaults(),
        Some(Arc::clone(&shutdown)),
    ));

    let _ = status_handle.set_service_status(service_status(
        ServiceState::StopPending,
        ServiceControlAccept::empty(),
        0,
        Duration::from_secs(10),
    ));
    runtime.shutdown_timeout(Duration::from_secs(5));

    status_handle.set_service_status(service_status(
        ServiceState::Stopped,
        ServiceControlAccept::empty(),
        u32::from(result.is_err()),
        Duration::default(),
    ))?;
    result
}
