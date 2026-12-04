//! peersudo: asks the local broker for a privileged operation and waits until
//! it is approved and run, or refused.

use std::io::{BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use clap::{Parser, Subcommand};
use peersudo_core::ipc::{self, ClientRequest, Reply, Stream};
use peersudo_protocol::{Script, State};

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
    /// Its output is shown as it runs.
    Run {
        #[command(flatten)]
        common: RunOptions,
        /// The program (.exe or .com, found on PATH) and its arguments.
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
    /// Run a script as yourself with administrator rights, once approved. The
    /// approver sees the whole script, and a copy of it is what runs.
    Invoke {
        #[command(flatten)]
        common: RunOptions,
        /// The interpreter (default: pwsh, else powershell, for .ps1 and -c; cmd for .cmd and .bat).
        #[arg(long)]
        with: Option<String>,
        /// PowerShell commands to run instead of a script file.
        #[arg(short = 'c', long = "command")]
        command: Option<String>,
        /// What the script does, shown to the approver above it (required over
        /// 30 lines or 2000 characters, at most 500 characters).
        #[arg(long)]
        summary: Option<String>,
        /// The script file (UTF-8) and its arguments; with -c, only arguments.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        script: Vec<String>,
    },
}

#[derive(clap::Args)]
struct RunOptions {
    /// Working directory (default: the current one).
    #[arg(long)]
    cwd: Option<PathBuf>,
    /// Read this command's standard input to the end and give it to the program
    /// (UTF-8 text; the approver sees it). Otherwise its input is empty.
    #[arg(long)]
    stdin: bool,
}

impl RunOptions {
    fn resolve(self) -> Result<(String, Option<String>), String> {
        let cwd = self.cwd.map_or_else(std::env::current_dir, std::path::absolute);
        let cwd = cwd.map_err(|e| format!("working directory: {e}"))?.display().to_string();
        let stdin = self.stdin.then(|| {
            let mut input = Vec::new();
            std::io::stdin().read_to_end(&mut input).map_err(|e| format!("standard input: {e}"))?;
            String::from_utf8(input).map_err(|_| "standard input is not UTF-8 text".to_string())
        });
        Ok((cwd, stdin.transpose()?))
    }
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
fn resolve(program: &str) -> Result<String, String> {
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
    Ok(std::path::absolute(&found).map_err(|e| format!("{program}: {e}"))?.display().to_string())
}

/// The interpreter a script gets unless `--with` names one: chosen here, in
/// the open, and shown to the approver; the broker never guesses.
fn default_interpreter(extension: &str) -> Result<String, String> {
    match extension.to_ascii_lowercase().as_str() {
        "ps1" => resolve("pwsh").or_else(|_| resolve("powershell")),
        "cmd" | "bat" => resolve("cmd"),
        _ => Err(format!("no default interpreter for {extension:?} scripts: name one with --with")),
    }
}

fn request(command: Command) -> Result<ClientRequest, String> {
    Ok(match command {
        Command::Capability(Capability::ServiceRestart { name }) => ClientRequest::ServiceRestart { service_name: name },
        Command::Run { common, command } => {
            let program = resolve(&command[0])?;
            let (cwd, stdin) = common.resolve()?;
            ClientRequest::Run { program, args: command[1..].to_vec(), cwd, stdin }
        }
        Command::Invoke { common, with, command, summary, mut script } => {
            let (text, extension, args) = match command {
                Some(text) => (text, "ps1".to_string(), script),
                None if script.is_empty() => return Err("give a script file or -c COMMANDS".into()),
                None => {
                    let file = script.remove(0);
                    let bytes = std::fs::read(&file).map_err(|e| format!("{file}: {e}"))?;
                    let bytes = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&bytes).to_vec();
                    let text = String::from_utf8(bytes).map_err(|_| format!("{file}: save it as UTF-8"))?;
                    let extension = Path::new(&file).extension().and_then(|e| e.to_str()).unwrap_or_default();
                    (text, extension.to_string(), script)
                }
            };
            if summary.is_none() && Script::needs_summary(&text) {
                return Err("the script is longer than 30 lines or 2000 characters: describe it with --summary, \
                            given before the script (anything after the script is passed to it)"
                    .into());
            }
            let interpreter = match with {
                Some(program) => resolve(&program)?,
                None => default_interpreter(&extension)?,
            };
            let (cwd, stdin) = common.resolve()?;
            ClientRequest::Invoke { interpreter, script: text, extension, args, cwd, stdin, summary }
        }
    })
}

fn main() -> ExitCode {
    let args = Args::parse();
    let request = match request(args.command) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("peersudo: {e}");
            return ExitCode::from(USAGE);
        }
    };

    let mut request_id = None;
    // The program's exit code, once it has run.
    let mut ran: Option<Option<u32>> = None;
    let finish = |request_id: &Option<String>, ran: &Option<Option<u32>>, state: &str, detail: Option<&str>| {
        if args.json {
            let result = serde_json::json!({
                "request_id": request_id, "state": state, "detail": detail, "exit_code": ran.flatten(),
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
            Reply::Output { stream, data } => {
                let data = B64.decode(data).unwrap_or_default();
                // With --json, stdout carries only the result; the program's output goes to stderr.
                let _ = match stream {
                    Stream::Stdout if !args.json => std::io::stdout().write_all(&data).and_then(|()| std::io::stdout().flush()),
                    _ => std::io::stderr().write_all(&data),
                };
            }
            Reply::Exited { exit_code } => ran = Some(exit_code),
            Reply::State { state, detail } => {
                match &detail {
                    Some(d) => eprintln!("peersudo: {state}: {d}"),
                    None => eprintln!("peersudo: {state}"),
                }
                if State::parse(&state).is_none_or(State::is_terminal) {
                    finish(&request_id, &ran, &state, detail.as_deref());
                    // A program that ran exits with its own code, like sudo.
                    if let Some(Some(code)) = ran {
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
