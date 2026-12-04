//! The broker's executor: service restarts it does itself, and programs it hands
//! to the SYSTEM Execution Worker together with the requester's token.

use std::collections::HashMap;
use std::fs::File;
use std::io::BufReader;
use std::os::windows::io::{AsRawHandle, OwnedHandle};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Mutex, MutexGuard, PoisonError};

use peersudo_core::ipc::{self, Reply};
use peersudo_core::{Executor, Outcome, Run};
use peersudo_protocol::{Hash, Id, Operation, ProcessRun, State};

use crate::scm;
use crate::worker::{WORKER_PIPE, WorkerReply, WorkerRequest};

#[derive(Default)]
pub struct Exec {
    /// Caller tokens of pending runs, handed to the worker once approved.
    tokens: Mutex<HashMap<Id, OwnedHandle>>,
    /// Where a run's output goes: the session of the CLI that asked for it.
    sinks: Mutex<HashMap<Id, Sender<Reply>>>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

pub struct Inspected {
    pub executable: String,
    pub digest: Hash,
    pub cwd: String,
}

impl Exec {
    pub fn hold_token(&self, id: Id, token: OwnedHandle) {
        lock(&self.tokens).insert(id, token);
    }

    /// Output and the exit code of the run, as they come.
    pub fn attach(&self, id: Id) -> Receiver<Reply> {
        let (tx, rx) = mpsc::channel();
        lock(&self.sinks).insert(id, tx);
        rx
    }

    /// Drops whatever is kept for a finished request.
    pub fn finish(&self, id: &Id) {
        lock(&self.tokens).remove(id);
        lock(&self.sinks).remove(id);
    }

    fn emit(&self, id: &Id, reply: Reply) {
        if let Some(sink) = lock(&self.sinks).get(id) {
            let _ = sink.send(reply);
        }
    }

    /// Asks the worker to resolve and hash an executable: the broker's own
    /// account may not be able to read it.
    pub fn inspect(&self, program: &str, cwd: &str) -> Result<Inspected, String> {
        let request = WorkerRequest::Inspect { program: program.into(), cwd: cwd.into() };
        match Worker::connect()?.call(&request)? {
            WorkerReply::Inspected { executable, digest, cwd } => {
                let digest = hex::decode(&digest).ok().and_then(|d| d.try_into().ok()).ok_or("bad digest from the worker")?;
                Ok(Inspected { executable, digest, cwd })
            }
            WorkerReply::Refused { reason } => Err(reason),
            other => Err(format!("unexpected reply from the worker: {other:?}")),
        }
    }

    fn prepare_run(&self, id: Id, run: &ProcessRun) -> Result<Run<'_>, String> {
        let token = lock(&self.tokens).remove(&id).ok_or("the requester's token is no longer held")?;
        let mut worker = Worker::connect()?;
        let prepare = WorkerRequest::Prepare {
            token: token.as_raw_handle() as usize as u64,
            executable: run.executable.clone(),
            digest: hex::encode(run.executable_digest),
            command_line: run.command_line.clone(),
            cwd: run.working_directory.clone(),
            stdin: run.stdin.clone(),
            script_path: run.script.as_ref().map(|s| s.path.clone()),
            script_text: run.script.as_ref().map(|s| s.text.clone()),
        };
        match worker.call(&prepare)? {
            WorkerReply::Ready => {}
            WorkerReply::Refused { reason } => return Err(reason),
            other => return Err(format!("unexpected reply from the worker: {other:?}")),
        }
        drop(token); // the worker holds its own duplicate now
        Ok(Box::new(move |timeout| {
            let lost = |e: String| Outcome {
                state: State::ExecutionUnknown,
                detail: format!("lost contact with the execution worker: {e}"),
            };
            if let Err(e) = worker.send(&WorkerRequest::Go { timeout_secs: timeout.as_secs() }) {
                return lost(e);
            }
            loop {
                match worker.recv() {
                    Ok(WorkerReply::Output { stream, data }) => self.emit(&id, Reply::Output { stream, data }),
                    Ok(WorkerReply::Done { state, detail, exit_code }) => {
                        self.emit(&id, Reply::Exited { exit_code });
                        return Outcome { state: State::parse(&state).unwrap_or(State::ExecutionUnknown), detail };
                    }
                    Ok(other) => return lost(format!("unexpected reply {other:?}")),
                    Err(e) => return lost(e),
                }
            }
        }))
    }
}

impl Executor for Exec {
    fn prepare(&self, id: &Id, op: &Operation) -> Result<Run<'_>, String> {
        match op {
            Operation::ServiceRestart { service_name } => scm::prepare(service_name),
            Operation::ProcessRun(run) => self.prepare_run(*id, run),
        }
    }
}

struct Worker(BufReader<File>);

impl Worker {
    fn connect() -> Result<Worker, String> {
        ipc::connect(WORKER_PIPE)
            .map(|f| Worker(BufReader::new(f)))
            .map_err(|e| format!("the execution worker is not reachable ({e}); is the PeerSudoWorker service running?"))
    }

    fn call(&mut self, request: &WorkerRequest) -> Result<WorkerReply, String> {
        self.send(request)?;
        self.recv()
    }

    fn send(&mut self, request: &WorkerRequest) -> Result<(), String> {
        ipc::send(self.0.get_mut(), request).map_err(|e| format!("worker: {e}"))
    }

    fn recv(&mut self) -> Result<WorkerReply, String> {
        ipc::recv(&mut self.0).map_err(|e| format!("worker: {e}"))?.ok_or_else(|| "the worker closed the connection".into())
    }
}
