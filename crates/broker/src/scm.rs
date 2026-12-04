use std::time::{Duration, Instant};

use peersudo_core::{Executor, Outcome, Run};
use peersudo_protocol::{Operation, State};
use windows_service::service::{Service, ServiceAccess, ServiceState};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

/// Restarts services through the SCM using only the rights the broker's own
/// account was granted on that service (spec 11.3); nothing runs as SYSTEM.
pub struct Scm;

impl Executor for Scm {
    fn prepare(&self, op: &Operation) -> Result<Run<'_>, String> {
        if op.kind != Operation::SERVICE_RESTART {
            return Err(format!("unsupported operation {}", op.kind));
        }
        let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
            .map_err(|e| format!("open service manager: {}", os(e)))?;
        let service = manager
            .open_service(&op.service_name, ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::START)
            .map_err(|e| format!("open service {}: {}", op.service_name, os(e)))?;
        Ok(Box::new(move |timeout| {
            // Keep the SCM handle open until the restart is over; nothing documents closing it first as safe.
            let _manager = manager;
            restart(&service, Instant::now() + timeout)
        }))
    }
}

/// windows-service only says "IO error in winapi call"; the OS reason is its source.
fn os(e: windows_service::Error) -> String {
    use std::error::Error;
    e.source().map_or_else(|| e.to_string(), ToString::to_string)
}

/// A stop that went through followed by a timeout is not a failure we can
/// vouch for: the service may come up later, so it is reported as unknown.
fn restart(service: &Service, deadline: Instant) -> Outcome {
    let outcome = |state, detail: String| Outcome { state, detail };
    let current = match service.query_status() {
        Ok(status) => status.current_state,
        Err(e) => return outcome(State::Failed, format!("query status: {}", os(e))),
    };
    if current != ServiceState::Stopped {
        if let Err(e) = service.stop() {
            return outcome(State::Failed, format!("stop: {}", os(e)));
        }
        if let Err(e) = wait_for(service, ServiceState::Stopped, deadline) {
            return outcome(State::ExecutionUnknown, format!("stop requested, then {e}"));
        }
    }
    if let Err(e) = service.start::<&str>(&[]) {
        return outcome(State::Failed, format!("service stopped, but start failed: {}", os(e)));
    }
    match wait_for(service, ServiceState::Running, deadline) {
        Ok(()) => outcome(State::Succeeded, "running".into()),
        Err(e) => outcome(State::ExecutionUnknown, format!("start requested, then {e}")),
    }
}

fn wait_for(service: &Service, want: ServiceState, deadline: Instant) -> Result<(), String> {
    loop {
        let state = service.query_status().map_err(|e| format!("query status failed: {}", os(e)))?.current_state;
        if state == want {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(format!("still {state:?} at the execution timeout"));
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}
