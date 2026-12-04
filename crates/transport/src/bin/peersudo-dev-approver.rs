//! Software-key approver for trying PeerSudo before the Android app exists.
//! Its key is a plain file with no user verification: enroll it only on test hosts.

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use clap::{Parser, Subcommand};
use peersudo_protocol::{
    self as proto, ApprovalDecision, ApprovalRequest, EnrollmentCandidate, Hash, PrivateKey, PublicKey, Verdict,
};
use reqwest::blocking::Client;
use serde::{Deserialize, Serialize};

#[derive(Parser)]
#[command(about = "Software-key approver for testing (not for real use)")]
struct Args {
    #[arg(long)]
    relay: String,
    #[arg(long, default_value = "dev-approver")]
    state_dir: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Creates a key and submits its enrollment candidate to the relay.
    Init {
        #[arg(long, default_value = "dev-approver")]
        label: String,
    },
    /// Pins the token printed by `peersudo-broker identity`.
    Pin { identity: String },
    /// Lists pending requests that verify against the pinned broker.
    List,
    Approve { request_id: String },
    Reject { request_id: String },
}

#[derive(Serialize, Deserialize)]
struct Pin {
    deployment_id: String,
    host_id: String,
    broker_public_key: String,
}

#[derive(Deserialize)]
struct RequestList {
    requests: Vec<RequestEntry>,
}

#[derive(Deserialize)]
struct RequestEntry {
    request_id: String,
    message: String,
}

#[derive(Deserialize)]
struct One {
    message: String,
}

struct Ctx {
    http: Client,
    relay: String,
    dir: PathBuf,
}

fn main() -> Result<()> {
    let args = Args::parse();
    let ctx = Ctx {
        http: Client::builder().timeout(Duration::from_secs(10)).build()?,
        relay: args.relay.trim_end_matches('/').to_string(),
        dir: args.state_dir,
    };
    match args.command {
        Command::Init { label } => init(&ctx, &label),
        Command::Pin { identity } => {
            let pin: Pin = B64
                .decode(identity.trim())
                .ok()
                .and_then(|json| serde_json::from_slice(&json).ok())
                .context("identity must be the token printed by peersudo-broker identity")?;
            let key = broker_key(&pin)?;
            std::fs::write(ctx.dir.join("broker.json"), serde_json::to_vec(&pin)?)?;
            println!("pinned broker {}", hex::encode(proto::key_id(&key)));
            Ok(())
        }
        Command::List => {
            let list: RequestList = ctx.get("/v1/requests")?;
            let pin = load_pin(&ctx.dir)?;
            for entry in list.requests {
                match verify(&pin, &entry.message) {
                    Ok((req, _)) => println!(
                        "{} {} {} by {} (expires at {})",
                        entry.request_id, req.operation.kind, req.operation.service_name, req.caller.user_sid, req.expires_at
                    ),
                    Err(e) => eprintln!("{}: ignored, {e:#}", entry.request_id),
                }
            }
            Ok(())
        }
        Command::Approve { request_id } => decide(&ctx, &request_id, Verdict::Approve),
        Command::Reject { request_id } => decide(&ctx, &request_id, Verdict::Reject),
    }
}

impl Ctx {
    fn get<T: serde::de::DeserializeOwned>(&self, path: &str) -> Result<T> {
        let url = format!("{}{path}", self.relay);
        self.http.get(&url).send()?.error_for_status()?.json().with_context(|| format!("GET {url}"))
    }

    fn post(&self, path: &str, message: &[u8]) -> Result<()> {
        let url = format!("{}{path}", self.relay);
        let body = serde_json::json!({ "message": B64.encode(message) });
        self.http.post(&url).json(&body).send()?.error_for_status()?;
        Ok(())
    }
}

fn init(ctx: &Ctx, label: &str) -> Result<()> {
    std::fs::create_dir_all(&ctx.dir)?;
    let path = ctx.dir.join("approver.key");
    // Reuse an existing key, so a retry after a failed upload resubmits the same candidate.
    let key = if path.exists() {
        PrivateKey::from_slice(&std::fs::read(&path)?)?
    } else {
        let key = proto::generate_key();
        std::fs::write(&path, key.to_bytes())?;
        key
    };
    let candidate = proto::sign(&key, &EnrollmentCandidate::new(key.verifying_key(), label));
    ctx.post("/v1/enrollment/candidates", &candidate)?;
    println!("fingerprint: {}", hex::encode(proto::key_id(key.verifying_key())));
    println!("candidate:   {}", B64.encode(&candidate));
    Ok(())
}

fn load_pin(dir: &Path) -> Result<Pin> {
    let bytes = std::fs::read(dir.join("broker.json")).context("no broker pinned yet (run `pin`)")?;
    Ok(serde_json::from_slice(&bytes)?)
}

fn broker_key(pin: &Pin) -> Result<PublicKey> {
    let bytes = B64.decode(&pin.broker_public_key)?;
    PublicKey::from_sec1_bytes(&bytes).context("invalid broker public key")
}

/// Never shows or signs a request that does not verify against the pinned broker (SEC-015).
fn verify(pin: &Pin, message: &str) -> Result<(ApprovalRequest, Hash)> {
    let (req, digest) = proto::open::<ApprovalRequest>(&B64.decode(message)?, &broker_key(pin)?)?;
    if req.deployment_id != pin.deployment_id || req.host_id != pin.host_id {
        bail!("request is for another deployment or host");
    }
    Ok((req, digest))
}

fn decide(ctx: &Ctx, request_id: &str, verdict: Verdict) -> Result<()> {
    let key_bytes = std::fs::read(ctx.dir.join("approver.key")).context("no key yet (run `init`)")?;
    let key = PrivateKey::from_slice(&key_bytes)?;
    let one: One = ctx.get(&format!("/v1/requests/{request_id}"))?;
    let (req, digest) = verify(&load_pin(&ctx.dir)?, &one.message)?;
    if hex::encode(req.request_id) != request_id {
        bail!("relay returned a different request");
    }
    let decision = ApprovalDecision::for_request(&req, digest, key.verifying_key(), verdict);
    ctx.post(&format!("/v1/requests/{request_id}/decisions"), &proto::sign(&key, &decision))?;
    println!("sent {verdict:?} for {} {}", req.operation.kind, req.operation.service_name);
    Ok(())
}
