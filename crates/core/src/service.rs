use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use peersudo_protocol::{Caller, Id, Operation, State};

use crate::broker::{Broker, Dispatch, OutboxItem, Result, Submitted};
use crate::Limits;

pub struct Outcome {
    /// `Succeeded`, `Failed` or `ExecutionUnknown`.
    pub state: State,
    pub detail: String,
}

pub type Run<'a> = Box<dyn FnOnce(Duration) -> Outcome + 'a>;

pub trait Executor {
    /// Acquires everything the operation needs without side effects; an error
    /// means nothing ran. The returned closure performs the operation.
    fn prepare(&self, id: &Id, op: &Operation) -> std::result::Result<Run<'_>, String>;
}

/// Thread-safe front of the broker: the state machine behind one lock, and at
/// most one capability execution at a time.
pub struct Service<E> {
    broker: Mutex<Broker>,
    exec: Mutex<()>,
    executor: E,
    limits: Limits,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    // State lives in SQLite transactions, so a panic elsewhere cannot leave it half-written.
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl<E: Executor> Service<E> {
    pub fn new(broker: Broker, executor: E) -> Self {
        let limits = broker.limits().clone();
        Service { broker: Mutex::new(broker), exec: Mutex::new(()), executor, limits }
    }

    pub fn limits(&self) -> &Limits {
        &self.limits
    }

    pub fn executor(&self) -> &E {
        &self.executor
    }

    pub fn submit(&self, caller: Caller, operation: Operation) -> Result<Submitted> {
        lock(&self.broker).submit(caller, operation)
    }

    /// Accepts a decision. The caller runs the returned dispatch, possibly on another thread.
    pub fn deliver_decision(&self, bytes: &[u8]) -> Result<Option<Dispatch>> {
        lock(&self.broker).accept_decision(bytes)
    }

    pub fn dispatch(&self, d: Dispatch) -> Result<()> {
        let _one_at_a_time = lock(&self.exec);
        let prepared = if d.is_late(&self.limits) {
            Err("dispatch deadline passed before execution could start".to_string())
        } else {
            self.executor.prepare(&d.request_id, &d.operation)
        };
        let run = match prepared {
            Ok(run) => run,
            Err(reason) => return lock(&self.broker).finish(&d.request_id, State::NotExecuted, &reason),
        };
        // No side effects unless EXECUTING (and its audit event) is durable.
        lock(&self.broker).begin_execution(&d.request_id)?;
        let outcome = run(self.limits.timeout_for(&d.operation));
        lock(&self.broker).finish(&d.request_id, outcome.state, &outcome.detail)
    }

    pub fn cancel(&self, id: &Id, caller_sid: &str) -> Result<()> {
        lock(&self.broker).cancel(id, caller_sid)
    }

    pub fn status(&self, id: &Id, caller_sid: &str) -> Result<(State, Option<String>)> {
        lock(&self.broker).status(id, caller_sid)
    }

    pub fn expire_due(&self) -> Result<()> {
        lock(&self.broker).expire_due()
    }

    pub fn pending_ids(&self) -> Result<Vec<Id>> {
        lock(&self.broker).pending_ids()
    }

    pub fn outbox(&self, limit: usize) -> Result<Vec<OutboxItem>> {
        lock(&self.broker).store().outbox(limit)
    }

    pub fn ack(&self, ids: &[i64]) -> Result<()> {
        lock(&self.broker).store().ack(ids)
    }
}
