//! Execution Worker: a LocalSystem service that starts approved programs with
//! the requester's own elevated token (POC-01: the linked token of their UAC
//! split token). Only the broker and administrators can reach its pipe. It
//! trusts the broker's plan but re-checks the file before anything runs.

use std::ffi::c_void;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use peersudo_core::ipc::Stream;
use peersudo_protocol::State;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use windows_sys::Win32::Foundation::{
    DUPLICATE_SAME_ACCESS, DuplicateHandle, HANDLE, HANDLE_FLAG_INHERIT, SetHandleInformation, WAIT_TIMEOUT,
};
use windows_sys::Win32::Globalization::{CP_OEMCP, WC_NO_BEST_FIT_CHARS, WideCharToMultiByte};
use windows_sys::Win32::Security::{
    LookupAccountNameW, SECURITY_ATTRIBUTES, SID_NAME_USE, TOKEN_LINKED_TOKEN, TokenElevationType, TokenLinkedToken,
    TokenPrimary, TokenType,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateDirectoryW, FILE_FLAG_BACKUP_SEMANTICS, FILE_NAME_NORMALIZED, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, GetFinalPathNameByHandleW, VOLUME_NAME_DOS,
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
use crate::plan::{self, Interpreter};

pub const WORKER_PIPE: &str = r"\\.\pipe\peersudo\worker";
/// SYSTEM may write a script's folder; the requester's elevated token only reads it.
const SCRIPT_DIR_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;GRGX;;;BA)";

/// One run at a time: the child inherits handles, and only this run's may be inheritable.
static RUN: Mutex<()> = Mutex::new(());

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum WorkerRequest {
    /// Resolves and hashes an executable for a new request; the broker cannot read every file.
    Inspect { program: String, cwd: String },
    /// Checks an approved plan and writes its script, if any.
    Prepare {
        token: u64,
        executable: String,
        digest: String,
        command_line: String,
        cwd: String,
        stdin: Option<String>,
        script_path: Option<String>,
        script_text: Option<String>,
    },
    /// Runs what Prepare checked on this connection; replies `Output` as it comes, then `Done`.
    Go { timeout_secs: u64 },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "reply", rename_all = "snake_case")]
pub enum WorkerReply {
    Inspected { executable: String, digest: String, cwd: String },
    Ready,
    Refused { reason: String },
    Output { stream: Stream, data: String },
    Done { state: String, detail: String, exit_code: Option<u32> },
}

pub fn serve() -> io::Result<()> {
    let broker = account_sid(&format!(r"NT SERVICE\{}", crate::SERVICE_NAME))
        .map(|sid| format!("(A;;{CLIENT_ACCESS};;;{sid})"))
        .unwrap_or_default();
    let sddl = format!("D:P(A;;GA;;;SY)(A;;GA;;;OW)(A;;{CLIENT_ACCESS};;;BA){broker}");
    let listener = pipe::bind(WORKER_PIPE, &sddl)?;
    // Copies left behind by a crash; every run makes a new folder.
    let _ = std::fs::remove_dir_all(plan::script_root());
    listener.serve(session);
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
            WorkerRequest::Prepare { token, executable, digest, command_line, cwd, stdin, script_path, script_text } => {
                let plan = Plan { executable, command_line, cwd, stdin };
                let script = match (script_path, script_text) {
                    (Some(path), Some(text)) => Some((path, text)),
                    (None, None) => None,
                    _ => {
                        let _ = pipe.send(&WorkerReply::Refused { reason: "a script needs a path and a text".into() });
                        return;
                    }
                };
                match prepare(&pipe, token, &digest, plan, script) {
                    Ok(p) => {
                        prepared = Some(p);
                        WorkerReply::Ready
                    }
                    Err(reason) => WorkerReply::Refused { reason },
                }
            }
            WorkerRequest::Go { timeout_secs } => match prepared.take() {
                Some(p) => p.run(&mut pipe, Duration::from_secs(timeout_secs)),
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

/// What the approver signed, as the worker runs it.
struct Plan {
    executable: String,
    command_line: String,
    cwd: String,
    stdin: Option<String>,
}

struct Prepared {
    token: OwnedHandle,
    environment: Environment,
    /// Held open without write or delete sharing until the program has exited.
    _executable_file: File,
    _script: Option<ScriptCopy>,
    plan: Plan,
}

fn prepare(pipe: &Pipe, token: u64, digest: &str, plan: Plan, script: Option<(String, String)>) -> Result<Prepared, String> {
    let caller = token_from_client(pipe, token)?;
    let token = linked_elevated_token(&caller)?;
    let file = open_executable(&plan.executable)?;
    if !final_path(&file).is_ok_and(|p| p.eq_ignore_ascii_case(&plan.executable)) {
        return Err("the executable's path no longer resolves to the approved file".into());
    }
    if hex::encode(hash(&file)?) != digest {
        return Err("the executable changed since it was approved".into());
    }
    let cwd = open_directory(&plan.cwd).and_then(|d| final_path(&d).map_err(|e| e.to_string()));
    if !cwd.is_ok_and(|p| p.eq_ignore_ascii_case(&plan.cwd)) {
        return Err("the working directory no longer resolves to the approved one".into());
    }
    let script = match script {
        Some((path, text)) => Some(ScriptCopy::write(&path, &text, Interpreter::of(&plan.executable))?),
        None => None,
    };
    let mut block = null_mut();
    if unsafe { CreateEnvironmentBlock(&mut block, token.as_raw_handle(), 0) } == 0 {
        return Err(format!("CreateEnvironmentBlock: {}", io::Error::last_os_error()));
    }
    Ok(Prepared { token, environment: Environment(block), _executable_file: file, _script: script, plan })
}

/// A script's copy in a folder made for this run, held open without write or
/// delete sharing until the run is over, then removed with its folder.
struct ScriptCopy {
    file: Option<File>,
    dir: PathBuf,
}

impl ScriptCopy {
    fn write(path: &str, text: &str, interpreter: Interpreter) -> Result<ScriptCopy, String> {
        let same = |a: &Path, b: &Path| a.as_os_str().eq_ignore_ascii_case(b.as_os_str());
        let path = Path::new(path);
        let fresh = |d: &Path| d.file_name().is_some_and(|n| n.len() == 32 && n.to_str().is_some_and(|s| s.bytes().all(|b| b.is_ascii_hexdigit())));
        let dir = path
            .parent()
            .filter(|d| fresh(d) && d.parent().is_some_and(|root| same(root, &plan::script_root())))
            .ok_or("the script is not in the worker's folder")?;
        let bytes = script_bytes(text, interpreter)?;
        std::fs::create_dir_all(plan::script_root()).map_err(|e| format!("script folder: {e}"))?;
        create_private_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let mut copy = ScriptCopy { file: None, dir: dir.to_path_buf() };
        let written = OpenOptions::new().write(true).create_new(true).open(path).and_then(|mut f| f.write_all(&bytes));
        written.map_err(|e| format!("{}: {e}", path.display()))?;
        let file = open_executable(&path.display().to_string())?;
        let mut back = Vec::new();
        (&file).read_to_end(&mut back).map_err(|e| e.to_string())?;
        if back != bytes || !final_path(&file).is_ok_and(|p| same(Path::new(&p), path)) {
            return Err("the script's copy is not what was written".into());
        }
        copy.file = Some(file);
        Ok(copy)
    }
}

impl Drop for ScriptCopy {
    fn drop(&mut self) {
        self.file.take();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Fails if the folder exists: then someone else made it, with their own permissions.
fn create_private_dir(dir: &Path) -> io::Result<()> {
    let sd = pipe::SecurityDescriptor::from_sddl(SCRIPT_DIR_SDDL)?;
    let attrs = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0,
        bInheritHandle: 0,
    };
    if unsafe { CreateDirectoryW(wide(&dir.display().to_string()).as_ptr(), &attrs) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// The bytes the interpreter will read as the text the approver saw.
fn script_bytes(text: &str, interpreter: Interpreter) -> Result<Vec<u8>, String> {
    Ok(match interpreter {
        Interpreter::PowerShell => [&b"\xEF\xBB\xBF"[..], text.as_bytes()].concat(),
        Interpreter::Cmd if !text.is_ascii() => oem_bytes(text)?,
        Interpreter::Cmd | Interpreter::Other => text.as_bytes().to_vec(),
    })
}

/// cmd.exe reads batch files in the OEM code page; a character it cannot hold
/// exactly would be read as something else, so that refuses the run.
fn oem_bytes(text: &str) -> Result<Vec<u8>, String> {
    let wide: Vec<u16> = text.encode_utf16().collect();
    let len = i32::try_from(wide.len()).map_err(|_| "script too long")?;
    let convert = |out: *mut u8, size: i32, lossy: &mut i32| unsafe {
        WideCharToMultiByte(CP_OEMCP, WC_NO_BEST_FIT_CHARS, wide.as_ptr(), len, out, size, null(), lossy)
    };
    let mut lossy = 0;
    let size = convert(null_mut(), 0, &mut lossy);
    let mut out = vec![0u8; size.max(0) as usize];
    if size == 0 || convert(out.as_mut_ptr(), size, &mut lossy) != size || lossy != 0 {
        return Err("the script has characters that cmd.exe's code page cannot hold; it would run something else".into());
    }
    Ok(out)
}

impl Prepared {
    fn run(self, pipe: &mut Pipe, timeout: Duration) -> WorkerReply {
        let _one_at_a_time = RUN.lock().unwrap_or_else(PoisonError::into_inner);
        let not_executed = |detail: String| WorkerReply::Done {
            state: State::NotExecuted.as_str().into(),
            detail,
            exit_code: None,
        };
        let handles = (|| -> io::Result<_> {
            let (out_read, out_write) = pipe_pair()?;
            let (err_read, err_write) = pipe_pair()?;
            let (stdin, stdin_write) = match self.plan.stdin {
                Some(_) => pipe_pair().map(|(read, write)| (read, Some(write)))?,
                None => (File::open("NUL")?.into(), None),
            };
            for child_end in [&out_write, &err_write, &stdin] {
                make_inheritable(child_end.as_raw_handle())?;
            }
            Ok(((out_read, out_write), (err_read, err_write), (stdin, stdin_write)))
        })();
        let ((out_read, out_write), (err_read, err_write), (stdin, stdin_write)) = match handles {
            Ok(h) => h,
            Err(e) => return not_executed(format!("standard handles: {e}")),
        };
        let mut si: STARTUPINFOW = unsafe { std::mem::zeroed() };
        si.cb = size_of::<STARTUPINFOW>() as u32;
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdInput = stdin.as_raw_handle();
        si.hStdOutput = out_write.as_raw_handle();
        si.hStdError = err_write.as_raw_handle();
        let mut desktop = wide(r"winsta0\default");
        si.lpDesktop = desktop.as_mut_ptr();
        let plan = &self.plan;
        let (application, mut command_line, cwd) = (wide(&plan.executable), wide(&plan.command_line), wide(&plan.cwd));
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
        if !image.as_ref().is_ok_and(|p| p.eq_ignore_ascii_case(&plan.executable)) {
            unsafe { TerminateProcess(process.as_raw_handle(), 1) };
            return not_executed(format!("loaded image {image:?} is not the approved {}", plan.executable));
        }
        let job = match kill_on_close_job(&process) {
            Ok(job) => job,
            Err(e) => {
                unsafe { TerminateProcess(process.as_raw_handle(), 1) };
                return not_executed(format!("job object: {e}"));
            }
        };
        let (tx, output) = mpsc::channel();
        for (stream, read) in [(Stream::Stdout, out_read), (Stream::Stderr, err_read)] {
            let tx = tx.clone();
            std::thread::spawn(move || forward(File::from(read), stream, &tx));
        }
        drop(tx);
        unsafe { ResumeThread(thread.as_raw_handle()) };
        if let (Some(write), Some(text)) = (stdin_write, plan.stdin.clone()) {
            // Fails once the program exits without reading it all; that is its business.
            std::thread::spawn(move || File::from(write).write_all(text.as_bytes()));
        }

        // A broker that went away stops getting output; the run itself goes on.
        let mut send = |stream, data: Vec<u8>, forwarding: &mut bool| {
            *forwarding = *forwarding && pipe.send(&WorkerReply::Output { stream, data: B64.encode(data) }).is_ok();
        };
        let mut forwarding = true;
        let deadline = Instant::now() + timeout;
        let exited = |wait: Duration| {
            let millis = u32::try_from(wait.as_millis()).unwrap_or(u32::MAX - 1);
            let waited = unsafe { WaitForSingleObject(process.as_raw_handle(), millis) };
            waited != WAIT_TIMEOUT
        };
        loop {
            match output.recv_timeout(Duration::from_millis(200)) {
                Ok((stream, data)) => send(stream, data, &mut forwarding),
                Err(RecvTimeoutError::Disconnected) => break,
                Err(RecvTimeoutError::Timeout) => {}
            }
            if exited(Duration::ZERO) {
                // Pipe Mode keeps no background children; ending them also closes the output pipes.
                unsafe { TerminateJobObject(job.as_raw_handle(), 1) };
            }
            if Instant::now() >= deadline {
                break;
            }
        }
        // The pipes can close before the program ends: it may close them itself.
        let timed_out = !exited(deadline.saturating_duration_since(Instant::now()));
        let mut code = 0;
        unsafe { GetExitCodeProcess(process.as_raw_handle(), &mut code) };
        unsafe { TerminateJobObject(job.as_raw_handle(), 1) };
        for (stream, data) in output {
            send(stream, data, &mut forwarding);
        }
        let (state, detail, exit_code) = if timed_out {
            (State::ExecutionUnknown, format!("still running after {}s; terminated", timeout.as_secs()), None)
        } else if code == 0 {
            (State::Succeeded, "exit code 0".to_string(), Some(0))
        } else {
            (State::Failed, format!("exit code {code}"), Some(code))
        };
        WorkerReply::Done { state: state.as_str().into(), detail, exit_code }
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
    reader.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0; 64 * 1024];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => return Ok(hasher.finalize().into()),
            Ok(n) => hasher.update(&buf[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e.to_string()),
        }
    }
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

/// An anonymous pipe as (read end, write end); neither is inheritable yet.
fn pipe_pair() -> io::Result<(OwnedHandle, OwnedHandle)> {
    let (mut read, mut write) = (null_mut(), null_mut());
    if unsafe { CreatePipe(&mut read, &mut write, null(), 0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { (OwnedHandle::from_raw_handle(read), OwnedHandle::from_raw_handle(write)) })
}

fn make_inheritable(h: HANDLE) -> io::Result<()> {
    if unsafe { SetHandleInformation(h, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Passes output on as it comes, so the program never blocks on a full pipe.
fn forward(mut pipe: File, stream: Stream, to: &mpsc::Sender<(Stream, Vec<u8>)>) {
    let mut buf = [0u8; 8192];
    while let Ok(n @ 1..) = pipe.read(&mut buf) {
        if to.send((stream, buf[..n].to_vec())).is_err() {
            return;
        }
    }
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
