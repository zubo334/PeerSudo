//! peersudo-broker: verifies signed approvals and runs what was approved. The
//! same binary is the SYSTEM Execution Worker (`worker-service`).

#[cfg(not(windows))]
compile_error!("peersudo-broker runs on Windows only");

mod exec;
mod pipe;
mod plan;
mod scm;
mod worker;

use std::os::windows::io::OwnedHandle;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc::Receiver;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use clap::{Parser, Subcommand};
use peersudo_core::ipc::{self, ClientRequest, OutboxEntry, Reply, TransportRequest};
use peersudo_core::{Broker, Config, Error, Limits, Service, Store, Vouch, winservice};
use peersudo_protocol::{self as proto, Operation, PrivateKey, ProcessRun, Script};

use crate::exec::Exec;
use crate::pipe::{CLIENT_ACCESS, Pipe};

pub const SERVICE_NAME: &str = "PeerSudoBroker";
const WORKER_SERVICE_NAME: &str = "PeerSudoWorker";
const POLL: Duration = Duration::from_millis(500);

type Svc = Service<Exec>;

#[derive(Parser)]
#[command(version, about = "PeerSudo privilege broker")]
struct Args {
    /// Holds peersudo.toml, broker.key and broker.db.
    #[arg(long, default_value_os_t = default_data_dir())]
    data_dir: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Creates the data directory with an admin-only ACL, the broker key and a config template.
    Init {
        #[arg(long)]
        deployment_id: String,
        #[arg(long)]
        host_id: String,
    },
    /// Runs the broker in this console.
    Run,
    /// Entry point for the Service Control Manager.
    #[command(hide = true)]
    Service,
    /// Runs the Execution Worker in this console (it must run as LocalSystem to work).
    Worker,
    /// Entry point for the Service Control Manager (PeerSudoWorker, LocalSystem).
    #[command(hide = true)]
    WorkerService,
    /// Prints the token an approver pins: deployment, host and broker public key.
    Identity {
        /// Also put this Relay URL in the token (default: `relay` in peersudo.toml); the app takes it if it has none yet.
        #[arg(long)]
        relay: Option<String>,
        /// Also show the token as a QR code for the app to scan.
        #[arg(long)]
        qr: bool,
    },
    #[command(subcommand)]
    Approver(ApproverCommand),
    /// Verifies signatures and hash links of the whole audit log.
    AuditVerify,
}

#[derive(Subcommand)]
enum ApproverCommand {
    /// Enrolls a device from its base64 enrollment candidate.
    Add {
        candidate: String,
        /// Key fingerprint as shown on the device (at least 32 hex digits).
        #[arg(long)]
        fingerprint: String,
    },
    Revoke {
        key_id: String,
    },
    List,
}

fn default_data_dir() -> PathBuf {
    let program_data = std::env::var_os("ProgramData").unwrap_or_else(|| r"C:\ProgramData".into());
    PathBuf::from(program_data).join("PeerSudo")
}

fn main() -> Result<()> {
    let args = Args::parse();
    let dir = args.data_dir.as_path();
    match args.command {
        Command::Init { deployment_id, host_id } => init(dir, &deployment_id, &host_id),
        Command::Run => {
            let svc = start(dir)?;
            eprintln!("broker running; Ctrl+C to stop");
            expire_forever(&svc)
        }
        Command::Service => {
            let dir = dir.to_path_buf();
            winservice::run(SERVICE_NAME, dir.join("broker-error.log"), move || {
                let svc = start(&dir)?;
                std::thread::spawn(move || expire_forever(&svc));
                Ok(())
            })
        }
        Command::Worker => {
            worker::serve()?;
            eprintln!("execution worker running; Ctrl+C to stop");
            loop {
                std::thread::park();
            }
        }
        Command::WorkerService => {
            winservice::run(WORKER_SERVICE_NAME, dir.join("worker-error.log"), || Ok(worker::serve()?))
        }
        Command::Identity { relay, qr } => identity(dir, relay, qr),
        Command::Approver(cmd) => approver(dir, cmd),
        Command::AuditVerify => {
            let n = open_store(dir)?.verify_audit()?;
            println!("audit log OK: {n} events");
            Ok(())
        }
    }
}

fn load_key(dir: &Path) -> Result<PrivateKey> {
    let bytes = std::fs::read(dir.join("broker.key")).context("read broker.key")?;
    PrivateKey::from_slice(&bytes).context("broker.key is not a P-256 private key")
}

fn load_config(dir: &Path) -> Result<Config> {
    Config::load(&dir.join("peersudo.toml")).map_err(anyhow::Error::msg)
}

fn open_store(dir: &Path) -> Result<Store> {
    let config = load_config(dir)?;
    Ok(Store::open(&dir.join("broker.db"), load_key(dir)?, &config.deployment_id, &config.host_id)?)
}

const CONFIG_TEMPLATE: &str = r#"deployment_id = "{deployment_id}"
host_id = "{host_id}"
# The account that runs peersudo-transport; the transport pipe is closed to other users.
transport_sid = "{sid}"
# The Relay URL that pairing QR codes (peersudo-broker-ui) and `identity` hand to devices.
# relay = "https://peersudo-relay.example.ts.net"

[policy]
# Bump on every rule change, then restart the broker.
revision = 1

[[policy.rules]]
operation = "windows.service.restart"
services = []
callers = ["{sid}"]
"#;

fn init(dir: &Path, deployment_id: &str, host_id: &str) -> Result<()> {
    let valid = |s: &str| !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c));
    if !valid(deployment_id) || !valid(host_id) {
        bail!("ids may only contain letters, digits, '.', '_' and '-'");
    }
    std::fs::create_dir_all(dir)?;
    // Users may create files under ProgramData by default; this directory must be admin + broker only.
    let status = std::process::Command::new("icacls")
        .arg(dir)
        .args(["/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F"])
        .arg(format!(r"NT SERVICE\{SERVICE_NAME}:(OI)(CI)M"))
        .status()
        .context("run icacls")?;
    if !status.success() {
        bail!("icacls failed: run as administrator, after creating the {SERVICE_NAME} service (see README)");
    }
    let sid = pipe::current_user()?.user_sid;
    let config = CONFIG_TEMPLATE
        .replace("{deployment_id}", deployment_id)
        .replace("{host_id}", host_id)
        .replace("{sid}", &sid);
    write_new(&dir.join("broker.key"), &proto::generate_key().to_bytes())?;
    write_new(&dir.join("peersudo.toml"), config.as_bytes())?;
    println!("initialized {}; add services to the policy in peersudo.toml", dir.display());
    Ok(())
}

fn write_new(path: &Path, data: &[u8]) -> Result<()> {
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| format!("{} already exists", path.display()))?;
    Ok(f.write_all(data)?)
}

fn identity(dir: &Path, relay: Option<String>, qr: bool) -> Result<()> {
    let config = load_config(dir)?;
    let key = load_key(dir)?;
    let public = key.verifying_key();
    let mut pin = serde_json::json!({
        "deployment_id": config.deployment_id,
        "host_id": config.host_id,
        "broker_public_key": B64.encode(proto::public_key_bytes(public)),
    });
    if let Some(relay) = relay.or(config.relay) {
        pin["relay"] = relay.into();
    }
    // Base64 so the token survives shell quoting (Windows PowerShell strips the JSON's quotes).
    let token = B64.encode(pin.to_string());
    if qr {
        print_qr(&token)?;
    }
    println!("{token}");
    eprintln!("broker key fingerprint: {}", hex::encode(proto::key_id(public)));
    Ok(())
}

/// Black modules on white whatever the terminal's colours, with the quiet zone
/// scanners need: dark themes would otherwise print the code inverted.
fn print_qr(text: &str) -> Result<()> {
    use qrcode::render::unicode::Dense1x2;
    use windows_sys::Win32::System::Console::{
        ENABLE_VIRTUAL_TERMINAL_PROCESSING, GetConsoleMode, GetStdHandle, STD_OUTPUT_HANDLE, SetConsoleMode,
    };
    // Windows Terminal always acts on colour codes; the classic console only when asked.
    unsafe {
        let (out, mut mode) = (GetStdHandle(STD_OUTPUT_HANDLE), 0);
        if GetConsoleMode(out, &mut mode) != 0 {
            SetConsoleMode(out, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
        }
    }
    let code = qrcode::QrCode::with_error_correction_level(text, qrcode::EcLevel::L)
        .map_err(|e| anyhow::anyhow!("QR code: {e}"))?;
    let image = code.render::<Dense1x2>().dark_color(Dense1x2::Dark).light_color(Dense1x2::Light).quiet_zone(true).build();
    for line in image.lines() {
        println!("\x1b[30;107m{line}\x1b[0m");
    }
    Ok(())
}

fn approver(dir: &Path, cmd: ApproverCommand) -> Result<()> {
    let mut store = open_store(dir)?;
    match cmd {
        ApproverCommand::Add { candidate, fingerprint } => {
            let candidate = B64.decode(candidate.trim()).context("candidate is not base64")?;
            let key_id = store.enroll(&candidate, Vouch::Fingerprint(&fingerprint))?;
            println!("enrolled {}", hex::encode(key_id));
        }
        ApproverCommand::Revoke { key_id } => {
            let key_id: [u8; 32] = hex::decode(&key_id)
                .ok()
                .and_then(|b| b.try_into().ok())
                .context("key id must be 64 hex digits")?;
            store.revoke(&key_id)?;
            println!("revoked; pending requests were invalidated");
        }
        ApproverCommand::List => {
            for a in store.approvers()? {
                let status = if a.revoked { "revoked" } else { "active" };
                println!("{} {status:7} {}", hex::encode(a.key_id), a.label);
            }
        }
    }
    Ok(())
}

/// Claims both pipe names before touching the database, so a second broker
/// exits before its startup recovery could invalidate the live one's requests.
fn start(dir: &Path) -> Result<Arc<Svc>> {
    let config = load_config(dir)?;
    let request_sddl = format!("D:P(A;;GA;;;SY)(A;;GA;;;OW)(A;;{CLIENT_ACCESS};;;AU)");
    let requests =
        pipe::bind(ipc::REQUEST_PIPE, &request_sddl).with_context(|| format!("listen on {}", ipc::REQUEST_PIPE))?;
    let transport_sddl = format!(
        "D:P(A;;GA;;;SY)(A;;GA;;;OW)(A;;{CLIENT_ACCESS};;;BA)(A;;{CLIENT_ACCESS};;;{})",
        config.transport_sid
    );
    let transport = pipe::bind(ipc::TRANSPORT_PIPE, &transport_sddl)
        .with_context(|| format!("listen on {} (is transport_sid a valid SID?)", ipc::TRANSPORT_PIPE))?;

    let broker = Broker::open(&dir.join("broker.db"), load_key(dir)?, &config, Limits::default())?;
    let svc = Arc::new(Service::new(broker, Exec::default()));
    let s = svc.clone();
    requests.serve(move |p| serve_client(&s, p));
    let s = svc.clone();
    transport.serve(move |p| serve_transport(&s, p));
    Ok(svc)
}

fn expire_forever(svc: &Svc) -> ! {
    loop {
        if let Err(e) = svc.expire_due() {
            eprintln!("expiry: {e}");
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

fn serve_client(svc: &Svc, mut pipe: Pipe) {
    if let Err(e) = client_session(svc, &mut pipe) {
        let _ = pipe.send(&Reply::Error { message: e.to_string() });
    }
}

fn client_session(svc: &Svc, pipe: &mut Pipe) -> Result<()> {
    let Some(request) = pipe.recv::<ClientRequest>()? else {
        return Ok(());
    };
    let token = pipe.caller_token().context("cannot identify the caller")?;
    let caller = pipe::token_caller(&token)?;
    let plan = match request {
        ClientRequest::ServiceRestart { service_name } => Ok(Operation::service_restart(&service_name)),
        ClientRequest::Run { program, args, cwd, stdin } => run_plan(svc, &token, &program, &cwd, &args, stdin, None),
        ClientRequest::Invoke { interpreter, script, extension, args, cwd, stdin, summary } => {
            let script = ScriptRequest { text: script, extension, summary };
            run_plan(svc, &token, &interpreter, &cwd, &args, stdin, Some(script))
        }
    };
    let operation = match plan {
        Ok(op) => op,
        Err(reason) => return Ok(pipe.send(&Reply::Denied { reason })?),
    };
    let is_run = matches!(operation, Operation::ProcessRun(_));
    let submitted = match svc.submit(caller.clone(), operation) {
        Ok(s) => s,
        Err(Error::Denied(reason)) => return Ok(pipe.send(&Reply::Denied { reason: reason.into() })?),
        Err(e) => return Err(e.into()),
    };
    let id = submitted.request_id;
    let output = is_run.then(|| {
        svc.executor().hold_token(id, token);
        svc.executor().attach(id)
    });
    let watched = (|| -> Result<()> {
        let expires_in_secs = svc.limits().approval_ttl.as_secs();
        pipe.send(&Reply::Created { request_id: hex::encode(id), expires_in_secs })?;
        let (mut last, mut held) = (None, None);
        loop {
            let (state, detail) = svc.status(&id, &caller.user_sid)?;
            let change = (last != Some(state)).then(|| Reply::State { state: state.as_str().into(), detail });
            last = Some(state);
            // On the wire: states up to `executing`, then the run's output, then the terminal
            // state. A run emits all of its output before its state turns terminal.
            let (before, after) = if state.is_terminal() { (None, change) } else { (change, None) };
            let drained = held.take().into_iter().chain(output.iter().flat_map(Receiver::try_iter));
            for reply in before.into_iter().chain(drained).chain(after) {
                pipe.send(&reply)?;
            }
            if state.is_terminal() {
                return Ok(());
            }
            // Output that arrives here waits for the next status check, so it never precedes its state.
            match &output {
                Some(rx) => held = rx.recv_timeout(POLL).ok(),
                None => std::thread::sleep(POLL),
            }
            if !pipe.is_connected() {
                bail!("client disconnected");
            }
        }
    })();
    if watched.is_err() {
        // Only a still-pending request is cancelled; one that is executing runs to completion.
        let _ = svc.cancel(&id, &caller.user_sid);
    }
    svc.executor().finish(&id); // drops a token that was never used (rejected, expired, cancelled)
    watched
}

struct ScriptRequest {
    text: String,
    extension: String,
    summary: Option<String>,
}

/// Turns what the CLI asked for into the plan the approver signs off on: the
/// worker resolves and hashes the program and the working directory, and a
/// script gets a fresh path for its copy.
fn run_plan(
    svc: &Svc,
    token: &OwnedHandle,
    program: &str,
    cwd: &str,
    args: &[String],
    stdin: Option<String>,
    script: Option<ScriptRequest>,
) -> Result<Operation, String> {
    if !pipe::has_linked_elevation(token).map_err(|e| e.to_string())? {
        return Err("this shell has no separate elevated token to run with: it is already elevated \
                    (e.g. a plain SSH session) or the account is not an administrator"
            .into());
    }
    if stdin.as_ref().is_some_and(|s| s.len() > plan::MAX_STDIN) {
        return Err(format!("standard input may be at most {} KiB", plan::MAX_STDIN >> 10));
    }
    let inspected = svc.executor().inspect(program, cwd)?;
    let (command_line, script) = match script {
        None => (plan::command_line(&inspected.executable, args)?, None),
        Some(ScriptRequest { text, extension, summary }) => {
            if text.len() > plan::MAX_SCRIPT {
                return Err(format!("the script may be at most {} KiB", plan::MAX_SCRIPT >> 10));
            }
            let summary = summary.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
            if summary.is_none() && Script::needs_summary(&text) {
                return Err("the script is longer than 30 lines or 2000 characters: describe it with --summary".into());
            }
            if summary.as_ref().is_some_and(|s| s.chars().count() > Script::MAX_SUMMARY_CHARS) {
                return Err(format!("the summary may be at most {} characters", Script::MAX_SUMMARY_CHARS));
            }
            let path = plan::script_path(&extension)?;
            (plan::script_command_line(&inspected.executable, &path, args)?, Some(Script { path, text, summary }))
        }
    };
    Ok(Operation::ProcessRun(ProcessRun {
        command_line,
        executable: inspected.executable,
        executable_digest: inspected.digest,
        working_directory: inspected.cwd,
        listed: false, // set by Broker::submit from the policy
        stdin,
        script,
    }))
}

fn serve_transport(svc: &Arc<Svc>, mut pipe: Pipe) {
    loop {
        let reply = match pipe.recv::<TransportRequest>() {
            Ok(Some(request)) => transport_reply(svc, request),
            Ok(None) => return,
            Err(e) => {
                let _ = pipe.send(&Reply::Error { message: e.to_string() });
                return;
            }
        };
        if pipe.send(&reply).is_err() {
            return;
        }
    }
}

fn transport_reply(svc: &Arc<Svc>, request: TransportRequest) -> Reply {
    let result = match request {
        TransportRequest::Outbox => svc.outbox(64).map(|items| Reply::Outbox {
            items: items
                .into_iter()
                .map(|i| OutboxEntry {
                    id: i.id,
                    kind: i.kind,
                    request_id: i.request_id.map(hex::encode),
                    message: B64.encode(i.message),
                })
                .collect(),
        }),
        TransportRequest::Ack { ids } => svc.ack(&ids).map(|()| Reply::Ok),
        TransportRequest::Pending => {
            svc.pending_ids().map(|ids| Reply::Pending { request_ids: ids.iter().map(hex::encode).collect() })
        }
        TransportRequest::Decision { message } => {
            let Ok(bytes) = B64.decode(message) else {
                return Reply::Denied { reason: "decision is not base64".into() };
            };
            svc.deliver_decision(&bytes).map(|dispatch| {
                if let Some(d) = dispatch {
                    let svc = svc.clone();
                    std::thread::spawn(move || {
                        if let Err(e) = svc.dispatch(d) {
                            eprintln!("dispatch: {e}");
                        }
                    });
                }
                Reply::Ok
            })
        }
    };
    result.unwrap_or_else(|e| match e {
        Error::Denied(reason) => Reply::Denied { reason: reason.into() },
        e => Reply::Error { message: e.to_string() },
    })
}
