use std::path::Path;
use std::time::Duration;

use peersudo_protocol::Operation;
use serde::Deserialize;

/// `peersudo.toml`, readable only by administrators and the broker service.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub deployment_id: String,
    pub host_id: String,
    /// SID of the account running `peersudo-transport`, the only non-admin allowed on the transport pipe.
    pub transport_sid: String,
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
    pub services: Vec<String>,
    pub callers: Vec<String>,
}

impl Policy {
    /// Default deny: allowed only when one rule names this operation, service and caller SID.
    pub fn allows(&self, caller_sid: &str, op: &Operation) -> bool {
        self.rules.iter().any(|r| {
            r.operation == op.kind
                && r.callers.iter().any(|c| c.eq_ignore_ascii_case(caller_sid))
                && r.services.iter().any(|s| s.eq_ignore_ascii_case(&op.service_name))
        })
    }
}

#[derive(Debug, Clone)]
pub struct Limits {
    pub approval_ttl: Duration,
    pub dispatch_timeout: Duration,
    pub execution_timeout: Duration,
    pub max_pending: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            approval_ttl: Duration::from_secs(120),
            dispatch_timeout: Duration::from_secs(5),
            execution_timeout: Duration::from_secs(60),
            max_pending: 5,
        }
    }
}
