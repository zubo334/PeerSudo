//! Broker logic independent of the OS: policy, the request state machine on
//! SQLite, the signed audit chain, and the local IPC types.

mod broker;
mod config;
pub mod ipc;
mod service;
#[cfg(windows)]
pub mod winservice;

pub use broker::{Approver, Broker, Dispatch, Error, OutboxItem, Result, Store, Submitted, Vouch};
pub use config::{Config, Limits, Policy, Rule};
pub use service::{Executor, Outcome, Run, Service};
