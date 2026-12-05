//! peersudo-transport: carries signed messages between the local broker and the
//! relay. Untrusted by design: it holds no keys and both ends verify everything.

use std::collections::HashSet;
use std::fs::File;
use std::io::BufReader;
use std::sync::mpsc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use clap::{Parser, Subcommand};
use peersudo_core::ipc::{self, Reply, TransportRequest};
use peersudo_core::winservice;
use peersudo_protocol::{self as proto, EnrollmentCandidate};
use reqwest::blocking::Client;
use serde::Deserialize;
use tungstenite::stream::MaybeTlsStream;

#[derive(Parser)]
#[command(version, about = "PeerSudo transport agent")]
struct Args {
    /// Relay base URL, e.g. https://peersudo-relay.example.ts.net
    #[arg(long)]
    relay: String,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Forwards messages until stopped.
    Run {
        /// How often to check the broker's outbox (a local pipe); decisions come from the relay's events.
        #[arg(long, default_value_t = 2)]
        interval_secs: u64,
    },
    /// Entry point for the Service Control Manager (PeerSudoTransport).
    #[command(hide = true)]
    Service,
    /// Lists enrollment candidates on the relay with their key fingerprints.
    Candidates,
}

const SERVICE_NAME: &str = "PeerSudoTransport";

#[derive(Deserialize)]
struct Messages {
    messages: Vec<String>,
}

struct Relay {
    http: Client,
    base: String,
}

impl Relay {
    fn get<T: serde::de::DeserializeOwned>(&self, path: &str) -> Result<T> {
        let url = format!("{}{path}", self.base);
        self.http.get(&url).send()?.error_for_status()?.json().with_context(|| format!("GET {url}"))
    }

    fn post(&self, path: &str, message: &str) -> Result<()> {
        let url = format!("{}{path}", self.base);
        self.http.post(&url).json(&serde_json::json!({ "message": message })).send()?.error_for_status()?;
        Ok(())
    }
}

struct Broker(BufReader<File>);

impl Broker {
    fn connect() -> Result<Broker> {
        Ok(Broker(BufReader::new(ipc::connect(ipc::TRANSPORT_PIPE).context("connect to broker")?)))
    }

    fn call(&mut self, request: &TransportRequest) -> Result<Reply> {
        ipc::send(self.0.get_mut(), request)?;
        ipc::recv(&mut self.0)?.context("broker closed the connection")
    }
}

fn main() -> Result<()> {
    let args = Args::parse();
    let relay = Relay {
        http: Client::builder().timeout(Duration::from_secs(10)).build()?,
        base: args.relay.trim_end_matches('/').to_string(),
    };
    match args.command {
        Command::Run { interval_secs } => forward_forever(&relay, Duration::from_secs(interval_secs)),
        // ponytail: as a service, the per-cycle errors go nowhere; run `run` in a console to see them.
        Command::Service => winservice::run(SERVICE_NAME, std::env::temp_dir().join("peersudo-transport-error.log"), || {
            std::thread::spawn(move || forward_forever(&relay, Duration::from_secs(2)));
            Ok(())
        }),
        Command::Candidates => {
            let candidates: Messages = relay.get("/v1/enrollment/candidates")?;
            for message in candidates.messages {
                // The relay is untrusted: only the fingerprint compared on the device screen counts.
                match B64.decode(&message).map_err(anyhow::Error::from).and_then(|b| Ok(EnrollmentCandidate::open(&b)?)) {
                    Ok((c, key)) => println!("{} {}\n  {message}", hex::encode(proto::key_id(&key)), c.label),
                    Err(e) => eprintln!("skipping invalid candidate: {e}"),
                }
            }
            Ok(())
        }
    }
}

/// Uploads the broker's outbox every `interval` (a local pipe, no network), and
/// fetches decisions only when the relay's event stream says one arrived.
fn forward_forever(relay: &Relay, interval: Duration) -> ! {
    let (wake, woken) = mpsc::channel();
    let base = relay.base.clone();
    std::thread::spawn(move || follow_events(&base, &wake));
    let mut delivered = HashSet::new();
    let mut fetch = false;
    loop {
        if let Err(e) = upload(relay) {
            eprintln!("transport: {e:#}");
        }
        if fetch {
            // A failure leaves `fetch` set, so the next round retries.
            match deliver(relay, &mut delivered) {
                Ok(()) => fetch = false,
                Err(e) => eprintln!("transport: {e:#}"),
            }
        }
        if woken.recv_timeout(interval).is_ok() {
            while woken.try_recv().is_ok() {}
            fetch = true;
        }
    }
}

/// The relay sends a heartbeat every 30 seconds, so this long without a frame means the connection is dead.
const IDLE: Duration = Duration::from_secs(75);

/// Whether an event-stream frame says something changed (not the heartbeat).
fn is_change(message: &tungstenite::Message) -> bool {
    matches!(message, tungstenite::Message::Text(t) if serde_json::from_str::<serde_json::Value>(t).is_ok_and(|v| v["kind"] != "ping"))
}

/// Wakes `wake` on every event from the relay's `/v1/events` and on each
/// connection, since events sent while disconnected are lost. Reconnects with backoff.
fn follow_events(base: &str, wake: &mpsc::Sender<()>) -> ! {
    let url = format!("{}/v1/events", base.replacen("http", "ws", 1));
    let mut backoff = Duration::from_secs(1);
    loop {
        let started = std::time::Instant::now();
        if let Err(e) = listen(&url, wake) {
            eprintln!("transport: events: {e:#}");
        }
        if started.elapsed() > IDLE {
            backoff = Duration::from_secs(1);
        }
        std::thread::sleep(backoff);
        backoff = (backoff * 2).min(Duration::from_secs(30));
    }
}

fn listen(url: &str, wake: &mpsc::Sender<()>) -> Result<()> {
    let (mut ws, _) = tungstenite::connect(url)?;
    match ws.get_ref() {
        MaybeTlsStream::Plain(s) => s.set_read_timeout(Some(IDLE))?,
        MaybeTlsStream::NativeTls(s) => s.get_ref().set_read_timeout(Some(IDLE))?,
        _ => {}
    }
    let _ = wake.send(());
    loop {
        if is_change(&ws.read()?) {
            let _ = wake.send(());
        }
    }
}

/// Hands the relay the broker's outbox, in order.
fn upload(relay: &Relay) -> Result<()> {
    let mut broker = Broker::connect()?;
    let Reply::Outbox { items } = broker.call(&TransportRequest::Outbox)? else { bail!("unexpected outbox reply") };
    let mut sent = Vec::new();
    for item in items {
        let path = match (item.kind.as_str(), &item.request_id) {
            ("request", _) => "/v1/requests".to_string(),
            ("receipt", Some(id)) => format!("/v1/requests/{id}/receipts"),
            ("audit", _) => "/v1/audit/events".to_string(),
            (kind, _) => bail!("unknown outbox item kind {kind}"),
        };
        // Stop at the first failure so messages stay in order; the relay ignores duplicates.
        relay.post(&path, &item.message)?;
        sent.push(item.id);
    }
    if !sent.is_empty() && !matches!(broker.call(&TransportRequest::Ack { ids: sent })?, Reply::Ok) {
        bail!("broker refused the outbox ack");
    }
    Ok(())
}

/// Hands the broker every new decision for its pending requests.
fn deliver(relay: &Relay, delivered: &mut HashSet<String>) -> Result<()> {
    let mut broker = Broker::connect()?;
    let Reply::Pending { request_ids } = broker.call(&TransportRequest::Pending)? else { bail!("unexpected pending reply") };
    for id in request_ids {
        let decisions: Messages = relay.get(&format!("/v1/requests/{id}/decisions"))?;
        for message in decisions.messages {
            if delivered.contains(&message) {
                continue;
            }
            match broker.call(&TransportRequest::Decision { message: message.clone() })? {
                Reply::Ok => eprintln!("transport: delivered a decision for {id}"),
                Reply::Denied { reason } => eprintln!("transport: broker refused a decision for {id}: {reason}"),
                other => {
                    eprintln!("transport: decision for {id} not delivered: {other:?}");
                    continue;
                }
            }
            delivered.insert(message);
        }
    }
    Ok(())
}
