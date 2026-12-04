use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::Duration;

use windows_service::service::{ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult, ServiceStatusHandle};
use windows_service::{define_windows_service, service_dispatcher};

use crate::SERVICE_NAME;

static DATA_DIR: OnceLock<PathBuf> = OnceLock::new();
static STATUS: OnceLock<ServiceStatusHandle> = OnceLock::new();

define_windows_service!(ffi_service_main, service_main);

pub fn run(dir: PathBuf) -> anyhow::Result<()> {
    DATA_DIR.set(dir).expect("run is called once");
    service_dispatcher::start(SERVICE_NAME, ffi_service_main)?;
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
    let handler = service_control_handler::register(SERVICE_NAME, |control| match control {
        // Exiting mid-execution is safe: on restart that request becomes ExecutionUnknown.
        ServiceControl::Stop => {
            report(ServiceState::Stopped, 0);
            std::process::exit(0)
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    });
    let Ok(handle) = handler else { return };
    let _ = STATUS.set(handle);
    let dir = DATA_DIR.get().expect("set in run");
    match crate::start(dir) {
        Ok(svc) => {
            report(ServiceState::Running, 0);
            crate::expire_forever(&svc)
        }
        Err(e) => {
            // A service has no console; leave the reason next to the config.
            let _ = std::fs::write(dir.join("broker-error.log"), format!("{e:#}\n"));
            report(ServiceState::Stopped, 1);
        }
    }
}
