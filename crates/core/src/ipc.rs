//! Local IPC between the broker and its clients: newline-delimited JSON frames.
//! This is a control protocol only; authorization travels in signed COSE messages.

use std::io::{self, BufRead, Read, Write};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

pub const PROTOCOL_VERSION: u32 = 1;
/// Open to local users; the broker identifies each caller from its OS token.
pub const REQUEST_PIPE: &str = r"\\.\pipe\peersudo\request";
/// Open only to administrators and the configured transport account.
pub const TRANSPORT_PIPE: &str = r"\\.\pipe\peersudo\transport";
/// Room for an outbox batch carrying several requests with scripts.
const MAX_FRAME: u64 = 4 << 20;

#[derive(Serialize, Deserialize)]
struct Frame<T> {
    v: u32,
    #[serde(flatten)]
    body: T,
}

/// Replies `Created`, then `State` on every change until a terminal state; a
/// run also streams `Output` and ends with `Exited` before its terminal state.
/// Disconnecting while the request is pending cancels it.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ClientRequest {
    ServiceRestart { service_name: String },
    /// The broker resolves, hashes and fixes all of this before anyone approves it.
    Run { program: String, args: Vec<String>, cwd: String, stdin: Option<String> },
    /// Runs `script` with the `interpreter` program; `extension` (without the
    /// dot, may be empty) is kept on the copy the interpreter reads. A long
    /// script needs a `summary`.
    Invoke {
        interpreter: String,
        script: String,
        extension: String,
        args: Vec<String>,
        cwd: String,
        stdin: Option<String>,
        summary: Option<String>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stream {
    Stdout,
    Stderr,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum TransportRequest {
    Outbox,
    Ack { ids: Vec<i64> },
    Pending,
    /// Base64 COSE_Sign1 `ApprovalDecision`.
    Decision { message: String },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "reply", rename_all = "snake_case")]
pub enum Reply {
    Created { request_id: String, expires_in_secs: u64 },
    State { state: String, detail: Option<String> },
    Outbox { items: Vec<OutboxEntry> },
    Pending { request_ids: Vec<String> },
    /// Base64 output of a running program, as it comes.
    Output { stream: Stream, data: String },
    /// No exit code when the program was stopped at the timeout or never started.
    Exited { exit_code: Option<u32> },
    Ok,
    Denied { reason: String },
    Error { message: String },
}

#[derive(Debug, Serialize, Deserialize)]
pub struct OutboxEntry {
    pub id: i64,
    pub kind: String,
    pub request_id: Option<String>,
    /// Base64 COSE_Sign1.
    pub message: String,
}

pub fn send<T: Serialize>(w: &mut impl Write, body: &T) -> io::Result<()> {
    let mut line = serde_json::to_vec(&Frame { v: PROTOCOL_VERSION, body })?;
    line.push(b'\n');
    w.write_all(&line)?;
    w.flush()
}

/// Reads one frame; `Ok(None)` on a clean end of stream.
pub fn recv<T: DeserializeOwned>(r: &mut impl BufRead) -> io::Result<Option<T>> {
    let mut line = Vec::new();
    if r.by_ref().take(MAX_FRAME).read_until(b'\n', &mut line)? == 0 {
        return Ok(None);
    }
    if line.last() != Some(&b'\n') {
        return Err(invalid("frame too large or truncated"));
    }
    let frame: Frame<T> = serde_json::from_slice(&line).map_err(invalid)?;
    if frame.v != PROTOCOL_VERSION {
        return Err(invalid("unsupported IPC protocol version"));
    }
    Ok(Some(frame.body))
}

fn invalid(e: impl ToString) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e.to_string())
}

/// Asks only for read/write data access: GENERIC_WRITE on a pipe includes the
/// right to create pipe instances, which clients are never granted. Connects at
/// identification level, so a server squatting on the name cannot act as us.
#[cfg(windows)]
pub fn connect(pipe: &str) -> io::Result<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_READ_DATA: u32 = 0x0001;
    const FILE_WRITE_DATA: u32 = 0x0002;
    const SYNCHRONIZE: u32 = 0x0010_0000;
    const SECURITY_IDENTIFICATION: u32 = 1 << 16;
    std::fs::OpenOptions::new()
        .access_mode(FILE_READ_DATA | FILE_WRITE_DATA | SYNCHRONIZE)
        .security_qos_flags(SECURITY_IDENTIFICATION)
        .open(pipe)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_roundtrip_and_reject_garbage() {
        let mut buf = Vec::new();
        send(&mut buf, &TransportRequest::Ack { ids: vec![1, 2] }).unwrap();
        let got: TransportRequest = recv(&mut buf.as_slice()).unwrap().unwrap();
        assert!(matches!(got, TransportRequest::Ack { ids } if ids == [1, 2]));

        for bad in [&b"{\"v\":2,\"op\":\"outbox\"}\n"[..], b"not json\n", b"{\"v\":1,\"op\":\"outbox\"}"] {
            assert!(recv::<TransportRequest>(&mut &bad[..]).is_err());
        }
        assert!(recv::<TransportRequest>(&mut &b""[..]).unwrap().is_none());
    }
}
