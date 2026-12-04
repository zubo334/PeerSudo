//! Execution Worker: a LocalSystem service that starts approved programs with
//! the requester's own elevated token (POC-01: the linked token of their UAC
//! split token). Only the broker and administrators can reach its pipe. It
//! trusts the broker's plan but re-checks the file before anything runs.

use std::ffi::c_void;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::{null, null_mut};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use peersudo_protocol::State;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use windows_sys::Win32::Foundation::{
    DUPLICATE_SAME_ACCESS, DuplicateHandle, HANDLE, HANDLE_FLAG_INHERIT, SetHandleInformation, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::{
    LookupAccountNameW, SID_NAME_USE, TOKEN_LINKED_TOKEN, TokenElevationType, TokenLinkedToken, TokenPrimary, TokenType,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_BACKUP_SEMANTICS, FILE_NAME_NORMALIZED, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, GetFinalPathNameByHandleW, VOLUME_NAME_DOS,
};
use windows_sys::Win32::System::Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JobObjectExtendedLimitInformation, SetInformationJobObject, TerminateJobObject,
};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW, GetCurrentProcess,
    GetExitCodeProcess, OpenProcess, PROCESS_DUP_HANDLE, PROCESS_INFORMATION, PROCESS_NAME_WIN32,
    QueryFullProcessImageNameW, ResumeThread, STARTF_USESTDHANDLES, STARTUPINFOW, TerminateProcess, WaitForSingleObject,
};

use crate::pipe::{self, CLIENT_ACCESS, Pipe};

pub const WORKER_PIPE: &str = r"\\.\pipe\peersudo\worker";
const OUTPUT_CAP: usize = 1 << 20;

/// One run at a time: the child inherits handles, and only this run's may be inheritable.
static RUN: Mutex<()> = Mutex::new(());

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum WorkerRequest {
    /// Resolves and hashes an executable for a new request; the broker cannot read every file.
    Inspect { program: String, cwd: String },
    /// Checks an approved plan without side effects.
    Prepare { token: u64, executable: String, digest: String, command_line: String, cwd: String },
    /// Runs what Prepare checked on this connection.
    Go { timeout_secs: u64 },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "reply", rename_all = "snake_case")]
pub enum WorkerReply {
    Inspected { executable: String, digest: String, cwd: String },
    Ready,
    Refused { reason: String },
    Done { state: String, detail: String, exit_code: Option<u32>, stdout: String, stderr: String, truncated: bool },
}

pub fn serve() -> io::Result<()> {
    let broker = account_sid(&format!(r"NT SERVICE\{}", crate::SERVICE_NAME))
        .map(|sid| format!("(A;;{CLIENT_ACCESS};;;{sid})"))
        .unwrap_or_default();
    let sddl = format!("D:P(A;;GA;;;SY)(A;;GA;;;OW)(A;;{CLIENT_ACCESS};;;BA){broker}");
    pipe::bind(WORKER_PIPE, &sddl)?.serve(session);
    Ok(())
}

fn session(mut pipe: Pipe) {
    let mut prepared = None;
    loop {
        let request = match pipe.recv::<WorkerRequest>() {
            Ok(Some(request)) => request,
            Ok(None) => return,
            Err(e) => {
                let _ = pipe.send(&WorkerReply::Refused { reason: format!("bad request: {e}") });
                return;
            }
        };
        let reply = match request {
            WorkerRequest::Inspect { program, cwd } => inspect(&program, &cwd),
            WorkerRequest::Prepare { token, executable, digest, command_line, cwd } => {
                match prepare(&pipe, token, executable, &digest, command_line, cwd) {
                    Ok(p) => {
                        prepared = Some(p);
                        WorkerReply::Ready
                    }
                    Err(reason) => WorkerReply::Refused { reason },
                }
            }
            WorkerRequest::Go { timeout_secs } => match prepared.take() {
                Some(p) => p.run(Duration::from_secs(timeout_secs)),
                None => WorkerReply::Refused { reason: "nothing was prepared on this connection".into() },
            },
        };
        if pipe.send(&reply).is_err() {
            return;
        }
    }
}

fn inspect(program: &str, cwd: &str) -> WorkerReply {
    let inspected = (|| {
        let extension = std::path::Path::new(program).extension().and_then(|e| e.to_str()).map(str::to_ascii_lowercase);
        if !matches!(extension.as_deref(), Some("exe" | "com")) {
            return Err("only .exe and .com programs can be run".to_string());
        }
        let file = open_executable(program)?;
        Ok(WorkerReply::Inspected {
            executable: final_path(&file).map_err(|e| format!("{program}: {e}"))?,
            digest: hex::encode(hash(&file)?),
            cwd: final_path(&open_directory(cwd)?).map_err(|e| format!("{cwd}: {e}"))?,
        })
    })();
    inspected.unwrap_or_else(|reason| WorkerReply::Refused { reason })
}

struct Prepared {
    token: OwnedHandle,
    environment: Environment,
    /// Held open without write or delete sharing until the program has exited.
    _executable_file: File,
    executable: String,
    command_line: String,
    cwd: String,
}

fn prepare(
    pipe: &Pipe,
    token: u64,
    executable: String,
    digest: &str,
    command_line: String,
    cwd: String,
) -> Result<Prepared, String> {
    let caller = token_from_client(pipe, token)?;
    let token = linked_elevated_token(&caller)?;
    let file = open_executable(&executable)?;
    if !final_path(&file).is_ok_and(|p| p.eq_ignore_ascii_case(&executable)) {
        return Err("the executable's path no longer resolves to the approved file".into());
    }
    if hex::encode(hash(&file)?) != digest {
        return Err("the executable changed since it was approved".into());
    }
    if !open_directory(&cwd).and_then(|d| final_path(&d).map_err(|e| e.to_string())).is_ok_and(|p| p.eq_ignore_ascii_case(&cwd)) {
        return Err("the working directory no longer resolves to the approved one".into());
    }
    let mut block = null_mut();
    if unsafe { CreateEnvironmentBlock(&mut block, token.as_raw_handle(), 0) } == 0 {
        return Err(format!("CreateEnvironmentBlock: {}", io::Error::last_os_error()));
    }
    Ok(Prepared { token, environment: Environment(block), _executable_file: file, executable, command_line, cwd })
}

impl Prepared {
    fn run(self, timeout: Duration) -> WorkerReply {
        let _one_at_a_time = RUN.lock().unwrap_or_else(PoisonError::into_inner);
        let not_executed = |detail: String| WorkerReply::Done {
            state: State::NotExecuted.as_str().into(),
            detail,
            exit_code: None,
            stdout: String::new(),
            stderr: String::new(),
            truncated: false,
        };
        let pipes = inheritable_pipe().and_then(|out| Ok((out, inheritable_pipe()?)));
        let stdin = File::open("NUL").and_then(|f| make_inheritable(f.as_raw_handle()).map(|()| f));
        let (((out_read, out_write), (err_read, err_write)), stdin) = match (pipes, stdin) {
            (Ok(p), Ok(s)) => (p, s),
            (Err(e), _) | (_, Err(e)) => return not_executed(format!("standard handles: {e}")),
        };
        let mut si: STARTUPINFOW = unsafe { std::mem::zeroed() };
        si.cb = size_of::<STARTUPINFOW>() as u32;
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdInput = stdin.as_raw_handle();
        si.hStdOutput = out_write.as_raw_handle();
        si.hStdError = err_write.as_raw_handle();
        let mut desktop = wide(r"winsta0\default");
        si.lpDesktop = desktop.as_mut_ptr();
        let (application, mut command_line, cwd) = (wide(&self.executable), wide(&self.command_line), wide(&self.cwd));
        let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
        let created = unsafe {
            CreateProcessAsUserW(
                self.token.as_raw_handle(),
                application.as_ptr(),
                command_line.as_mut_ptr(),
                null(),
                null(),
                1,
                CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW,
                self.environment.0,
                cwd.as_ptr(),
                &si,
                &mut pi,
            )
        };
        drop((stdin, out_write, err_write));
        if created == 0 {
            return not_executed(format!("CreateProcessAsUser: {}", io::Error::last_os_error()));
        }
        let process = unsafe { OwnedHandle::from_raw_handle(pi.hProcess) };
        let thread = unsafe { OwnedHandle::from_raw_handle(pi.hThread) };

        // Still suspended: nothing has run. Check what was loaded, then contain it.
        let image = image_path(&process);
        if !image.as_ref().is_ok_and(|p| p.eq_ignore_ascii_case(&self.executable)) {
            unsafe { TerminateProcess(process.as_raw_handle(), 1) };
            return not_executed(format!("loaded image {image:?} is not the approved {}", self.executable));
        }
        let job = match kill_on_close_job(&process) {
            Ok(job) => job,
            Err(e) => {
                unsafe { TerminateProcess(process.as_raw_handle(), 1) };
                return not_executed(format!("job object: {e}"));
            }
        };
        let readers = [out_read, err_read].map(|r| std::thread::spawn(move || read_capped(File::from(r))));
        unsafe { ResumeThread(thread.as_raw_handle()) };

        let millis = u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX - 1);
        let timed_out = unsafe { WaitForSingleObject(process.as_raw_handle(), millis) } == WAIT_TIMEOUT;
        let mut code = 0;
        unsafe { GetExitCodeProcess(process.as_raw_handle(), &mut code) };
        // Pipe Mode keeps no background children; ending them also closes the output pipes.
        unsafe { TerminateJobObject(job.as_raw_handle(), 1) };
        let [(stdout, out_cut), (stderr, err_cut)] = readers.map(|r| r.join().unwrap_or_default());
        let (state, detail, exit_code) = if timed_out {
            (State::ExecutionUnknown, format!("still running after {}s; terminated", timeout.as_secs()), None)
        } else if code == 0 {
            (State::Succeeded, "exit code 0".to_string(), Some(0))
        } else {
            (State::Failed, format!("exit code {code}"), Some(code))
        };
        WorkerReply::Done {
            state: state.as_str().into(),
            detail,
            exit_code,
            stdout: B64.encode(stdout),
            stderr: B64.encode(stderr),
            truncated: out_cut || err_cut,
        }
    }
}

struct Environment(*mut c_void);

impl Drop for Environment {
    fn drop(&mut self) {
        unsafe { DestroyEnvironmentBlock(self.0) };
    }
}

/// Duplicates the caller token the broker holds out of the broker's process.
fn token_from_client(pipe: &Pipe, value: u64) -> Result<OwnedHandle, String> {
    let pid = pipe.client_process_id().map_err(|e| format!("broker process id: {e}"))?;
    let process = unsafe { OpenProcess(PROCESS_DUP_HANDLE, 0, pid) };
    if process.is_null() {
        return Err(format!("open broker process: {}", io::Error::last_os_error()));
    }
    let process = unsafe { OwnedHandle::from_raw_handle(process) };
    let mut token = null_mut();
    let source = value as usize as HANDLE;
    let ok = unsafe {
        DuplicateHandle(process.as_raw_handle(), source, GetCurrentProcess(), &mut token, 0, 0, DUPLICATE_SAME_ACCESS)
    };
    if ok == 0 {
        return Err(format!("duplicate the caller token: {}", io::Error::last_os_error()));
    }
    Ok(unsafe { OwnedHandle::from_raw_handle(token) })
}

/// The elevated half of the caller's UAC split token: same user, same logon,
/// primary (only LocalSystem gets that).
fn linked_elevated_token(caller: &OwnedHandle) -> Result<OwnedHandle, String> {
    const TOKEN_ELEVATION_TYPE_FULL: i32 = 2;
    let int = |token: &OwnedHandle, class| {
        pipe::token_info(token, class).map(|b| unsafe { *b.as_ptr().cast::<i32>() }).map_err(|e| e.to_string())
    };
    let info = pipe::token_info(caller, TokenLinkedToken).map_err(|e| format!("no linked token: {e}"))?;
    let linked = unsafe { OwnedHandle::from_raw_handle((*info.as_ptr().cast::<TOKEN_LINKED_TOKEN>()).LinkedToken) };
    if int(&linked, TokenType)? != TokenPrimary {
        return Err("the worker got no primary token: it must run as LocalSystem".into());
    }
    if int(&linked, TokenElevationType)? != TOKEN_ELEVATION_TYPE_FULL {
        return Err("the linked token is not elevated".into());
    }
    let user = |t: &OwnedHandle| pipe::token_caller(t).map(|c| c.user_sid).map_err(|e| e.to_string());
    if user(caller)? != user(&linked)? {
        return Err("the linked token belongs to another user".into());
    }
    Ok(linked)
}

fn open_executable(path: &str) -> Result<File, String> {
    let file = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(path)
        .map_err(|e| format!("{path}: {e} (it must exist and not be open for writing)"))?;
    if !file.metadata().is_ok_and(|m| m.is_file()) {
        return Err(format!("{path} is not a file"));
    }
    Ok(file)
}

fn open_directory(path: &str) -> Result<File, String> {
    let dir = OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
        .map_err(|e| format!("{path}: {e}"))?;
    if !dir.metadata().is_ok_and(|m| m.is_dir()) {
        return Err(format!("{path} is not a directory"));
    }
    Ok(dir)
}

fn hash(file: &File) -> Result<[u8; 32], String> {
    let mut reader = file;
    let mut hasher = Sha256::new();
    reader.seek(SeekFrom::Start(0)).and_then(|_| io::copy(&mut reader, &mut hasher)).map_err(|e| e.to_string())?;
    Ok(hasher.finalize().into())
}

/// The path Windows resolves the open handle to, without the `\\?\` prefix.
fn final_path(file: &File) -> io::Result<String> {
    let mut buf = vec![0u16; 32_768];
    let n = unsafe {
        GetFinalPathNameByHandleW(file.as_raw_handle(), buf.as_mut_ptr(), buf.len() as u32, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS)
    } as usize;
    if n == 0 || n >= buf.len() {
        return Err(io::Error::last_os_error());
    }
    // Paths that are not valid UTF-16 could not be shown honestly to the approver.
    let path = String::from_utf16(&buf[..n]).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "path is not valid UTF-16"))?;
    Ok(match path.strip_prefix(r"\\?\UNC\") {
        Some(rest) => format!(r"\\{rest}"),
        None => path.strip_prefix(r"\\?\").unwrap_or(&path).to_string(),
    })
}

fn image_path(process: &OwnedHandle) -> io::Result<String> {
    let mut buf = vec![0u16; 32_768];
    let mut len = buf.len() as u32;
    if unsafe { QueryFullProcessImageNameW(process.as_raw_handle(), PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(String::from_utf16_lossy(&buf[..len as usize]))
}

fn kill_on_close_job(process: &OwnedHandle) -> io::Result<OwnedHandle> {
    let job = unsafe { CreateJobObjectW(null(), null()) };
    if job.is_null() {
        return Err(io::Error::last_os_error());
    }
    let job = unsafe { OwnedHandle::from_raw_handle(job) };
    let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    let set = unsafe {
        SetInformationJobObject(
            job.as_raw_handle(),
            JobObjectExtendedLimitInformation,
            (&raw const limits).cast(),
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    };
    if set == 0 || unsafe { AssignProcessToJobObject(job.as_raw_handle(), process.as_raw_handle()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(job)
}

/// A pipe whose write end the child inherits; the read end stays ours.
fn inheritable_pipe() -> io::Result<(OwnedHandle, OwnedHandle)> {
    let (mut read, mut write) = (null_mut(), null_mut());
    if unsafe { CreatePipe(&mut read, &mut write, null(), 0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let (read, write) = unsafe { (OwnedHandle::from_raw_handle(read), OwnedHandle::from_raw_handle(write)) };
    make_inheritable(write.as_raw_handle())?;
    Ok((read, write))
}

fn make_inheritable(h: HANDLE) -> io::Result<()> {
    if unsafe { SetHandleInformation(h, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Keeps the first OUTPUT_CAP bytes and drains the rest, so the program never blocks on output.
fn read_capped(mut pipe: File) -> (Vec<u8>, bool) {
    let (mut kept, mut truncated, mut buf) = (Vec::new(), false, [0u8; 8192]);
    while let Ok(n @ 1..) = pipe.read(&mut buf) {
        let room = OUTPUT_CAP - kept.len();
        kept.extend_from_slice(&buf[..n.min(room)]);
        truncated |= n > room;
    }
    (kept, truncated)
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

fn account_sid(name: &str) -> Option<String> {
    let name = wide(name);
    let (mut sid_len, mut domain_len, mut kind): (u32, u32, SID_NAME_USE) = (0, 0, 0);
    unsafe { LookupAccountNameW(null(), name.as_ptr(), null_mut(), &mut sid_len, null_mut(), &mut domain_len, &mut kind) };
    let mut sid = vec![0u64; (sid_len as usize).div_ceil(8).max(1)];
    let mut domain = vec![0u16; domain_len as usize + 1];
    let found = unsafe {
        LookupAccountNameW(
            null(),
            name.as_ptr(),
            sid.as_mut_ptr().cast(),
            &mut sid_len,
            domain.as_mut_ptr(),
            &mut domain_len,
            &mut kind,
        )
    };
    if found == 0 {
        return None;
    }
    unsafe { pipe::sid_string(sid.as_mut_ptr().cast()) }.ok()
}
