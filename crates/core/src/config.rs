use std::path::Path;
use std::time::Duration;

use peersudo_protocol::{Operation, ProcessRun};
use serde::Deserialize;

/// `peersudo.toml`, readable only by administrators and the broker service.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub deployment_id: String,
    pub host_id: String,
    /// SID of the account running `peersudo-transport`, the only non-admin allowed on the transport pipe.
    pub transport_sid: String,
    /// The Relay URL put in pairing QR codes; the broker itself never talks to the relay.
    #[serde(default)]
    pub relay: Option<String>,
    pub policy: Policy,
}

impl Config {
    pub fn load(path: &Path) -> Result<Config, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        toml::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub revision: u64,
    #[serde(default)]
    pub rules: Vec<Rule>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub operation: String,
    pub callers: Vec<String>,
    /// For `windows.service.restart`.
    #[serde(default)]
    pub services: Vec<String>,
    /// For `windows.process.run`: full paths, or "*" for any executable.
    #[serde(default)]
    pub executables: Vec<String>,
}

impl Policy {
    /// Default deny: allowed only when one rule names this operation, its target and the caller SID.
    pub fn allows(&self, caller_sid: &str, op: &Operation) -> bool {
        self.rules.iter().any(|r| {
            r.operation == op.kind()
                && r.callers.iter().any(|c| c.eq_ignore_ascii_case(caller_sid))
                && match op {
                    Operation::ServiceRestart { service_name } => {
                        r.services.iter().any(|s| s.eq_ignore_ascii_case(service_name))
                    }
                    Operation::ProcessRun(run) => {
                        r.executables.iter().any(|e| e == "*" || e.eq_ignore_ascii_case(&run.executable))
                    }
                }
        })
    }

    /// Whether a rule names this executable outright, rather than allowing it only through `"*"`.
    pub fn names(&self, caller_sid: &str, run: &ProcessRun) -> bool {
        self.rules.iter().any(|r| {
            r.operation == Operation::PROCESS_RUN
                && r.callers.iter().any(|c| c.eq_ignore_ascii_case(caller_sid))
                && r.executables.iter().any(|e| e.eq_ignore_ascii_case(&run.executable))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(executable: &str) -> ProcessRun {
        ProcessRun {
            executable: executable.into(),
            executable_digest: [0; 32],
            command_line: String::new(),
            working_directory: String::new(),
            listed: false,
            stdin: None,
            script: None,
        }
    }

    #[test]
    fn star_allows_anything_but_names_only_what_is_listed() {
        let rule = |executables: &[&str]| Rule {
            operation: Operation::PROCESS_RUN.into(),
            callers: vec!["S-1-5-21-1".into()],
            services: vec![],
            executables: executables.iter().map(|s| s.to_string()).collect(),
        };
        let star = Policy { revision: 1, rules: vec![rule(&["*", r"C:\Windows\System32\whoami.exe"])] };
        let listed = run(r"c:\windows\system32\WHOAMI.exe");
        let other = run(r"C:\Tools\any.exe");
        assert!(star.allows("S-1-5-21-1", &Operation::ProcessRun(listed.clone())));
        assert!(star.allows("S-1-5-21-1", &Operation::ProcessRun(other.clone())));
        assert!(star.names("S-1-5-21-1", &listed));
        assert!(!star.names("S-1-5-21-1", &other));
        assert!(!star.allows("S-1-5-21-2", &Operation::ProcessRun(other.clone())));

        let strict = Policy { revision: 1, rules: vec![rule(&[r"C:\Windows\System32\whoami.exe"])] };
        assert!(!strict.allows("S-1-5-21-1", &Operation::ProcessRun(other)));
    }
}

#[derive(Debug, Clone)]
pub struct Limits {
    pub approval_ttl: Duration,
    pub dispatch_timeout: Duration,
    /// Capabilities such as a service restart.
    pub execution_timeout: Duration,
    /// Arbitrary programs (`windows.process.run`).
    pub run_timeout: Duration,
    pub max_pending: usize,
}

impl Limits {
    pub fn timeout_for(&self, op: &Operation) -> Duration {
        match op {
            Operation::ServiceRestart { .. } => self.execution_timeout,
            Operation::ProcessRun(_) => self.run_timeout,
        }
    }
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            approval_ttl: Duration::from_secs(120),
            dispatch_timeout: Duration::from_secs(5),
            execution_timeout: Duration::from_secs(60),
            run_timeout: Duration::from_secs(300),
            max_pending: 5,
        }
    }
}
