//! peersudo-transport: carries signed messages between the local broker and the
//! relay. Untrusted by design: it holds no keys and both ends verify everything.

use std::collections::HashSet;
use std::fs::File;
use std::io::BufReader;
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

fn forward_forever(relay: &Relay, interval: Duration) -> ! {
    let mut delivered = HashSet::new();
    loop {
        if let Err(e) = cycle(relay, &mut delivered) {
            eprintln!("transport: {e:#}");
        }
        std::thread::sleep(interval);
    }
}

/// Uploads the broker's outbox, then hands it every new decision for its
/// pending requests.
fn cycle(relay: &Relay, delivered: &mut HashSet<String>) -> Result<()> {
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
