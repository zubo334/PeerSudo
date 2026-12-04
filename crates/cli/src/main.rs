//! peersudo: asks the local broker for a privileged operation and waits until
//! it is approved and run, or refused.

use std::io::{BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use clap::{Parser, Subcommand};
use peersudo_core::ipc::{self, ClientRequest, Reply};
use peersudo_protocol::State;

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
    /// Run a program as yourself with administrator rights, once approved.
    /// Standard input is closed; the output is shown when it finishes.
    Run {
        /// Working directory (default: the current one).
        #[arg(long)]
        cwd: Option<PathBuf>,
        /// The program (.exe or .com, found on PATH) and its arguments.
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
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

const USAGE: u8 = 2;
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

/// The PATH search a shell would do, minus the current directory (where a
/// planted program would otherwise win).
fn resolve(program: &str) -> Result<PathBuf, String> {
    let path = Path::new(program);
    let candidates: Vec<PathBuf> = if path.components().count() > 1 {
        vec![path.to_path_buf()]
    } else {
        let names = if path.extension().is_some() {
            vec![program.to_string()]
        } else {
            vec![format!("{program}.exe"), format!("{program}.com")]
        };
        let path_var = std::env::var_os("PATH").unwrap_or_default();
        std::env::split_paths(&path_var).flat_map(|dir| names.iter().map(move |n| dir.join(n))).collect()
    };
    let found = candidates.into_iter().find(|p| p.is_file()).ok_or_else(|| format!("{program}: not found"))?;
    std::path::absolute(&found).map_err(|e| format!("{program}: {e}"))
}

fn main() -> ExitCode {
    let args = Args::parse();
    let request = match args.command {
        Command::Capability(Capability::ServiceRestart { name }) => ClientRequest::ServiceRestart { service_name: name },
        Command::Run { cwd, command } => {
            let program = match resolve(&command[0]) {
                Ok(p) => p.display().to_string(),
                Err(e) => {
                    eprintln!("peersudo: {e}");
                    return ExitCode::from(USAGE);
                }
            };
            let cwd = match cwd.map_or_else(std::env::current_dir, std::path::absolute) {
                Ok(d) => d.display().to_string(),
                Err(e) => {
                    eprintln!("peersudo: working directory: {e}");
                    return ExitCode::from(USAGE);
                }
            };
            ClientRequest::Run { program, args: command[1..].to_vec(), cwd }
        }
    };

    let mut request_id = None;
    let mut ran: Option<(Option<u32>, bool)> = None;
    let finish = |request_id: &Option<String>, ran: &Option<(Option<u32>, bool)>, state: &str, detail: Option<&str>| {
        if args.json {
            let (exit_code, truncated) = ran.unwrap_or((None, false));
            let result = serde_json::json!({
                "request_id": request_id, "state": state, "detail": detail,
                "exit_code": exit_code, "output_truncated": truncated,
            });
            println!("{result}");
        }
    };

    let mut broker = match ipc::connect(ipc::REQUEST_PIPE) {
        Ok(pipe) => BufReader::new(pipe),
        Err(e) => {
            eprintln!("peersudo: broker unavailable: {e}");
            finish(&None, &None, "broker_unavailable", None);
            return ExitCode::from(BROKER_UNAVAILABLE);
        }
    };
    if let Err(e) = ipc::send(broker.get_mut(), &request) {
        eprintln!("peersudo: broker unavailable: {e}");
        finish(&None, &None, "broker_unavailable", None);
        return ExitCode::from(BROKER_UNAVAILABLE);
    }
    loop {
        let reply = match ipc::recv::<Reply>(&mut broker) {
            Ok(Some(reply)) => reply,
            Ok(None) => {
                eprintln!("peersudo: broker closed the connection");
                finish(&request_id, &ran, "broker_unavailable", None);
                return ExitCode::from(BROKER_UNAVAILABLE);
            }
            Err(e) => {
                eprintln!("peersudo: {e}");
                finish(&request_id, &ran, "broker_unavailable", None);
                return ExitCode::from(BROKER_UNAVAILABLE);
            }
        };
        match reply {
            Reply::Created { request_id: id, expires_in_secs } => {
                eprintln!("peersudo: request {id} is waiting for approval (expires in {expires_in_secs}s)");
                request_id = Some(id);
            }
            Reply::Output { exit_code, stdout, stderr, truncated } => {
                // With --json, stdout carries only the result; the program's output goes to stderr.
                let decoded = |s: &str| B64.decode(s).unwrap_or_default();
                if args.json {
                    let _ = std::io::stderr().write_all(&decoded(&stdout));
                } else {
                    let _ = std::io::stdout().write_all(&decoded(&stdout));
                }
                let _ = std::io::stderr().write_all(&decoded(&stderr));
                if truncated {
                    eprintln!("peersudo: output was longer than the limit and was cut");
                }
                ran = Some((exit_code, truncated));
            }
            Reply::State { state, detail } => {
                match &detail {
                    Some(d) => eprintln!("peersudo: {state}: {d}"),
                    None => eprintln!("peersudo: {state}"),
                }
                if State::parse(&state).is_none_or(State::is_terminal) {
                    finish(&request_id, &ran, &state, detail.as_deref());
                    // A program that ran exits with its own code, like sudo.
                    if let Some((Some(code), _)) = ran {
                        std::process::exit(code as i32);
                    }
                    return ExitCode::from(exit_code(&state));
                }
            }
            Reply::Denied { reason } => {
                eprintln!("peersudo: denied: {reason}");
                finish(&request_id, &ran, "denied", Some(&reason));
                return ExitCode::from(POLICY_DENIED);
            }
            Reply::Error { message } => {
                eprintln!("peersudo: broker error: {message}");
                finish(&request_id, &ran, "error", Some(&message));
                return ExitCode::FAILURE;
            }
            other => {
                eprintln!("peersudo: unexpected reply from broker: {other:?}");
                finish(&request_id, &ran, "error", None);
                return ExitCode::FAILURE;
            }
        }
    }
}
