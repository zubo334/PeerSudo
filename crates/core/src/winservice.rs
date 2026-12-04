use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use windows_service::service::{ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult, ServiceStatusHandle};
use windows_service::{define_windows_service, service_dispatcher};

/// Sets everything up and returns; the service's work happens on background threads.
type Start = Box<dyn FnOnce() -> anyhow::Result<()> + Send>;

struct Hosted {
    name: &'static str,
    error_log: PathBuf,
    start: Mutex<Option<Start>>,
}

static HOSTED: OnceLock<Hosted> = OnceLock::new();
static STATUS: OnceLock<ServiceStatusHandle> = OnceLock::new();
/// The thread in service_main, woken by the stop handler.
static MAIN: OnceLock<std::thread::Thread> = OnceLock::new();
static STOPPING: AtomicBool = AtomicBool::new(false);

define_windows_service!(ffi_service_main, service_main);

/// Runs as the Windows service `name`. A service has no console, so a startup
/// failure is written to `error_log`.
pub fn run(name: &'static str, error_log: PathBuf, start: impl FnOnce() -> anyhow::Result<()> + Send + 'static) -> anyhow::Result<()> {
    let hosted = Hosted { name, error_log, start: Mutex::new(Some(Box::new(start))) };
    if HOSTED.set(hosted).is_err() {
        anyhow::bail!("a service is already hosted in this process");
    }
    service_dispatcher::start(name, ffi_service_main)?;
    Ok(())
}

fn report(state: ServiceState, exit_code: u32) {
    let Some(handle) = STATUS.get() else { return };
    let controls_accepted =
        if state == ServiceState::Running { ServiceControlAccept::STOP } else { ServiceControlAccept::empty() };
    let _ = handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted,
        exit_code: ServiceExitCode::Win32(exit_code),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    });
}

fn service_main(_args: Vec<OsString>) {
    let hosted = HOSTED.get().expect("set in run");
    let _ = MAIN.set(std::thread::current());
    // Answer the SCM first, then stop: exiting inside the handler makes the stop request look failed.
    let handler = service_control_handler::register(hosted.name, |control| match control {
        ServiceControl::Stop => {
            report(ServiceState::StopPending, 0);
            STOPPING.store(true, Ordering::SeqCst);
            if let Some(main) = MAIN.get() {
                main.unpark();
            }
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    });
    let Ok(handle) = handler else { return };
    let _ = STATUS.set(handle);
    let start = hosted.start.lock().ok().and_then(|mut s| s.take()).expect("service_main runs once");
    match start() {
        Ok(()) => {
            report(ServiceState::Running, 0);
            while !STOPPING.load(Ordering::SeqCst) {
                std::thread::park();
            }
            // Leaving mid-execution is safe: on restart that request becomes ExecutionUnknown.
            report(ServiceState::Stopped, 0);
        }
        Err(e) => {
            let _ = std::fs::write(&hosted.error_log, format!("{e:#}\n"));
            report(ServiceState::Stopped, 1);
        }
    }
}
