//! What the approver trusts and what it shows. The relay is untrusted: a
//! request is shown or signed only if it verifies against a pinned broker and
//! names that broker's deployment and host (SEC-015).

use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use peersudo_protocol::{self as proto, ApprovalRequest, BrokerReceipt, Envelope, Hash, Operation, PublicKey, State};
use reqwest::blocking::Client;
use serde::{Deserialize, Serialize};
use unicode_general_category::{GeneralCategory, get_general_category};

/// A broker this PC trusts, pinned from the token `peersudo-broker identity` prints.
#[derive(Clone, Serialize, Deserialize)]
pub struct Pin {
    pub deployment_id: String,
    pub host_id: String,
    pub broker_public_key: String,
}

impl Pin {
    pub fn key(&self) -> Result<PublicKey> {
        PublicKey::from_sec1_bytes(&B64.decode(&self.broker_public_key)?).context("invalid broker public key")
    }

    /// The token is base64 of JSON; `--relay` adds the Relay URL to it.
    pub fn from_token(token: &str) -> Result<(Pin, Option<String>)> {
        #[derive(Deserialize)]
        struct Token {
            #[serde(flatten)]
            pin: Pin,
            relay: Option<String>,
        }
        let token: Token = B64
            .decode(token.trim())
            .ok()
            .and_then(|json| serde_json::from_slice(&json).ok())
            .context("peersudo-broker identity が出した文字列ではありません")?;
        token.pin.key()?;
        Ok((token.pin, token.relay))
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct HistoryEntry {
    pub request_id: String,
    pub host_id: String,
    pub deployment_id: String,
    pub operation: String,
    pub approved: bool,
    pub at: u64,
}

/// Kept in the admin-only state folder.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Settings {
    pub relay_url: String,
    pub label: String,
    pub pins: Vec<Pin>,
    pub history: Vec<HistoryEntry>,
}

impl Settings {
    pub fn load(dir: &Path) -> Result<Settings> {
        match std::fs::read(dir.join("settings.json")) {
            Ok(bytes) => serde_json::from_slice(&bytes).context("settings.json"),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Settings::default()),
            Err(e) => Err(e).context("settings.json"),
        }
    }

    pub fn save(&self, dir: &Path) -> Result<()> {
        let tmp = dir.join("settings.json.tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(self)?)?;
        std::fs::rename(&tmp, dir.join("settings.json"))?;
        Ok(())
    }
}

#[derive(Clone)]
pub struct Pending {
    pub pin: Pin,
    pub request_id: String,
    pub request: ApprovalRequest,
    pub digest: Hash,
}

pub fn verify_pending(pins: &[Pin], entries: Vec<(String, Vec<u8>)>) -> Vec<Pending> {
    entries
        .into_iter()
        .filter_map(|(request_id, cose)| {
            let env = Envelope::parse(&cose).ok()?;
            let (pin, key) = pins.iter().find_map(|pin| {
                let key = pin.key().ok()?;
                (proto::key_id(&key) == env.key_id).then(|| (pin.clone(), key))
            })?;
            env.verify(&key).ok()?;
            let request: ApprovalRequest = env.decode().ok()?;
            let matches = request.deployment_id == pin.deployment_id
                && request.host_id == pin.host_id
                && request.broker_key_id == env.key_id
                && hex::encode(request.request_id) == request_id;
            matches.then(|| Pending { pin, request_id, request, digest: env.payload_digest() })
        })
        .collect()
}

/// The latest receipt that verifies against the pin: its state and whether it can still change.
pub fn latest_receipt(pin: &Pin, receipts: Vec<Vec<u8>>) -> Option<(String, bool)> {
    let key = pin.key().ok()?;
    let receipt = receipts
        .iter()
        .filter_map(|cose| proto::open::<BrokerReceipt>(cose, &key).ok().map(|(r, _)| r))
        .max_by_key(|r| r.revision)?;
    let terminal = State::parse(&receipt.state).is_none_or(State::is_terminal);
    let text = match receipt.detail {
        Some(detail) => format!("{}: {detail}", receipt.state),
        None => receipt.state,
    };
    Some((text, terminal))
}

/// One line for lists and the Windows Hello dialog.
pub fn summary(op: &Operation) -> String {
    match op {
        Operation::ServiceRestart { service_name } => format!("{service_name} を再起動"),
        Operation::ProcessRun(run) => {
            let program = run.executable.rsplit('\\').next().unwrap_or(&run.executable);
            if run.script.is_some() {
                format!("スクリプトを管理者として実行（{program}）")
            } else {
                format!("{program} を管理者として実行")
            }
        }
    }
}

/// Shows characters that hide or reorder text (bidi controls, zero-width and
/// other format or control characters, private use) as ⟨U+XXXX⟩, so what the
/// approver reads is what runs. Line breaks and tabs stay; CR LF is one break.
pub fn reveal(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        let hidden = match c {
            '\r' => chars.peek() != Some(&'\n'),
            '\n' | '\t' => false,
            // Tags and variation selectors (E0000..E0FFF) and private use or unassigned from F0000, as the mobile app does.
            _ if matches!(c as u32, 0xE0000..=0xE0FFF | 0xF0000..) => true,
            _ => matches!(
                get_general_category(c),
                GeneralCategory::Control
                    | GeneralCategory::Format
                    | GeneralCategory::LineSeparator
                    | GeneralCategory::ParagraphSeparator
                    | GeneralCategory::PrivateUse
                    | GeneralCategory::Surrogate
            ),
        };
        if hidden {
            out.push_str(&format!("⟨U+{:04X}⟩", c as u32));
        } else if c != '\r' {
            out.push(c);
        }
    }
    out
}

/// The relay's HTTP API. Proxies from the environment are ignored: an unelevated
/// agent of the same user can set them.
pub struct Relay {
    http: Client,
    base: String,
}

#[derive(Deserialize)]
struct Requests {
    requests: Vec<RequestEntry>,
}

#[derive(Deserialize)]
struct RequestEntry {
    request_id: String,
    message: String,
}

#[derive(Deserialize)]
struct Messages {
    messages: Vec<String>,
}

impl Relay {
    pub fn new(base: &str) -> Result<Relay> {
        let http = Client::builder().no_proxy().connect_timeout(Duration::from_secs(10)).timeout(Duration::from_secs(30)).build()?;
        Ok(Relay { http, base: base.trim_end_matches('/').to_string() })
    }

    pub fn base(&self) -> &str {
        &self.base
    }

    pub fn pending(&self) -> Result<Vec<(String, Vec<u8>)>> {
        let list: Requests = self.http.get(format!("{}/v1/requests", self.base)).send()?.error_for_status()?.json()?;
        Ok(list.requests.into_iter().filter_map(|e| Some((e.request_id, B64.decode(e.message).ok()?))).collect())
    }

    pub fn receipts(&self, request_id: &str) -> Result<Vec<Vec<u8>>> {
        let url = format!("{}/v1/requests/{request_id}/receipts", self.base);
        let list: Messages = self.http.get(url).send()?.error_for_status()?.json()?;
        Ok(list.messages.into_iter().filter_map(|m| B64.decode(m).ok()).collect())
    }

    pub fn post_decision(&self, request_id: &str, cose: &[u8]) -> Result<()> {
        self.post(&format!("/v1/requests/{request_id}/decisions"), cose)
    }

    pub fn post_candidate(&self, cose: &[u8]) -> Result<()> {
        self.post("/v1/enrollment/candidates", cose)
    }

    fn post(&self, path: &str, cose: &[u8]) -> Result<()> {
        let body = serde_json::json!({ "message": B64.encode(cose) });
        self.http.post(format!("{}{path}", self.base)).json(&body).send()?.error_for_status()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reveal_shows_hidden_characters() {
        assert_eq!(reveal("a\u{202E}b\u{200B}c"), "a⟨U+202E⟩b⟨U+200B⟩c");
        assert_eq!(reveal("x\r\ny\tz\rw"), "x\ny\tz⟨U+000D⟩w");
        assert_eq!(reveal("\u{E0041}\u{E0100}\u{F0000}"), "⟨U+E0041⟩⟨U+E0100⟩⟨U+F0000⟩");
        assert_eq!(reveal("管理者 /groups"), "管理者 /groups");
    }
}
