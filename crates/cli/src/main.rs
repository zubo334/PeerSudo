//! peersudo: asks the local broker for a privileged operation and waits until
//! it is approved and run, or refused.

use std::io::BufReader;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use peersudo_core::ipc::{self, ClientRequest, Reply};
use peersudo_protocol::{Operation, State};

#[derive(Parser)]
#[command(version, about = "Run privileged operations after approval on another device")]
struct Args {
    /// Print the final result as JSON on stdout (progress stays on stderr).
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    #[command(subcommand)]
    Capability(Capability),
}

#[derive(Subcommand)]
enum Capability {
    /// Restart a Windows service that the broker's local policy allows.
    #[command(name = "service.restart")]
    ServiceRestart {
        #[arg(long)]
        name: String,
    },
}

const POLICY_DENIED: u8 = 125;
const BROKER_UNAVAILABLE: u8 = 203;

/// Exit codes from the design notes (Phase 9-B §9).
fn exit_code(state: &str) -> u8 {
    match state {
        "succeeded" => 0,
        "failed" => 1,
        "not_executed" => 126,
        "rejected" => 200,
        "expired" => 201,
        "cancelled" => 202,
        "invalidated" => 204,
        _ => 205,
    }
}

fn main() -> ExitCode {
    let args = Args::parse();
    let Command::Capability(Capability::ServiceRestart { name }) = args.command;
    let mut request_id = None;
    let finish = |request_id: &Option<String>, state: &str, detail: Option<&str>, code: u8| {
        if args.json {
            println!("{}", serde_json::json!({ "request_id": request_id, "state": state, "detail": detail }));
        }
        ExitCode::from(code)
    };

    let mut broker = match ipc::connect(ipc::REQUEST_PIPE) {
        Ok(pipe) => BufReader::new(pipe),
        Err(e) => {
            eprintln!("peersudo: broker unavailable: {e}");
            return finish(&None, "broker_unavailable", None, BROKER_UNAVAILABLE);
        }
    };
    let submit = ClientRequest::Submit { operation: Operation::service_restart(&name) };
    if let Err(e) = ipc::send(broker.get_mut(), &submit) {
        eprintln!("peersudo: broker unavailable: {e}");
        return finish(&None, "broker_unavailable", None, BROKER_UNAVAILABLE);
    }
    loop {
        let reply = match ipc::recv::<Reply>(&mut broker) {
            Ok(Some(reply)) => reply,
            Ok(None) => {
                eprintln!("peersudo: broker closed the connection");
                return finish(&request_id, "broker_unavailable", None, BROKER_UNAVAILABLE);
            }
            Err(e) => {
                eprintln!("peersudo: {e}");
                return finish(&request_id, "broker_unavailable", None, BROKER_UNAVAILABLE);
            }
        };
        match reply {
            Reply::Created { request_id: id, expires_in_secs } => {
                eprintln!("peersudo: request {id} is waiting for approval (expires in {expires_in_secs}s)");
                request_id = Some(id);
            }
            Reply::State { state, detail } => {
                match &detail {
                    Some(d) => eprintln!("peersudo: {state}: {d}"),
                    None => eprintln!("peersudo: {state}"),
                }
                if State::parse(&state).is_none_or(State::is_terminal) {
                    return finish(&request_id, &state, detail.as_deref(), exit_code(&state));
                }
            }
            Reply::Denied { reason } => {
                eprintln!("peersudo: denied: {reason}");
                return finish(&request_id, "denied", Some(&reason), POLICY_DENIED);
            }
            Reply::Error { message } => {
                eprintln!("peersudo: broker error: {message}");
                return finish(&request_id, "error", Some(&message), 1);
            }
            other => {
                eprintln!("peersudo: unexpected reply from broker: {other:?}");
                return finish(&request_id, "error", None, 1);
            }
        }
    }
}
