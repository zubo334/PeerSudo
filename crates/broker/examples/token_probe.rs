//! POC-01: can a SYSTEM process get an elevated primary token for the user who
//! connects over a pipe, and does a process started with it run as that user
//! with Administrators enabled?
//!
//!   token_probe server               run as SYSTEM (scheduled task), answers up to 20 clients
//!   token_probe client <label>       from the shell to test (local terminal, SSH, Herdr...)
//!   token_probe client <label> --identification   same, at the broker's identification level
//!
//! Not part of the product: nothing here is authorized; it only reports.

#[cfg(not(windows))]
compile_error!("token_probe runs on Windows only");

use std::ffi::c_void;
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{
    ERROR_PIPE_CONNECTED, GetLastError, HANDLE, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, LocalFree, SetHandleInformation,
};
use windows_sys::Win32::Security::Authentication::Identity::{
    LsaFreeReturnBuffer, LsaGetLogonSessionData, SECURITY_LOGON_SESSION_DATA,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    DuplicateTokenEx, GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, RevertToSelf, SECURITY_ATTRIBUTES,
    SecurityImpersonation, TOKEN_ALL_ACCESS, TOKEN_GROUPS,
    TOKEN_INFORMATION_CLASS, TOKEN_LINKED_TOKEN, TOKEN_MANDATORY_LABEL, TOKEN_QUERY, TOKEN_STATISTICS, TOKEN_USER,
    TokenElevationType, TokenGroups, TokenImpersonationLevel, TokenIntegrityLevel, TokenLinkedToken, TokenPrimary,
    TokenSessionId, TokenStatistics, TokenType, TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, CreatePipe, ImpersonateNamedPipeClient, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, CREATE_SUSPENDED, CreateProcessAsUserW, GetCurrentProcess, GetCurrentThread, GetExitCodeProcess,
    OpenProcessToken, OpenThreadToken, PROCESS_INFORMATION, ResumeThread, STARTF_USESTDHANDLES, STARTUPINFOW,
    WaitForSingleObject,
};

const PIPE: &str = r"\\.\pipe\peersudo\probe";
const SE_GROUP_ENABLED: u32 = 0x4;
const SE_GROUP_USE_FOR_DENY_ONLY: u32 = 0x10;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("server") => server(),
        Some("client") => client(args.get(2).map_or("unnamed", String::as_str), args.iter().any(|a| a == "--identification")),
        _ => eprintln!("usage: token_probe server | token_probe client <label> [--identification]"),
    }
}

fn client(label: &str, identification: bool) {
    const SECURITY_IDENTIFICATION: u32 = 1 << 16;
    const SECURITY_IMPERSONATION: u32 = 2 << 16;
    let level = if identification { SECURITY_IDENTIFICATION } else { SECURITY_IMPERSONATION };
    let pipe = std::fs::OpenOptions::new()
        .access_mode(0x0001 | 0x0002 | 0x0010_0000)
        .security_qos_flags(level)
        .open(PIPE);
    let mut pipe = match pipe {
        Ok(p) => p,
        Err(e) => return eprintln!("cannot reach the probe server ({e}); is the SYSTEM task running?"),
    };
    let _ = writeln!(pipe, "{label}");
    let mut report = String::new();
    let _ = pipe.read_to_string(&mut report);
    print!("{report}");
}

fn server() {
    let me = token_report(&process_token());
    eprintln!("probe server running as {me}");
    let sd = sddl("D:P(A;;GA;;;SY)(A;;0x12008b;;;AU)");
    let attrs = SECURITY_ATTRIBUTES { nLength: size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: sd, bInheritHandle: 0 };
    let name: Vec<u16> = PIPE.encode_utf16().chain([0]).collect();
    for i in 0..20 {
        let first = if i == 0 { FILE_FLAG_FIRST_PIPE_INSTANCE } else { 0 };
        let h = unsafe {
            CreateNamedPipeW(
                name.as_ptr(),
                PIPE_ACCESS_DUPLEX | first,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                65536,
                65536,
                0,
                &attrs,
            )
        };
        if h == INVALID_HANDLE_VALUE {
            return eprintln!("CreateNamedPipeW: {}", std::io::Error::last_os_error());
        }
        let ok = unsafe { ConnectNamedPipe(h, null_mut()) } != 0 || unsafe { GetLastError() } == ERROR_PIPE_CONNECTED;
        let file = File::from(unsafe { OwnedHandle::from_raw_handle(h) });
        if ok {
            serve(file);
        }
    }
}

fn serve(file: File) {
    let mut reader = BufReader::new(file);
    let mut label = String::new();
    let _ = reader.read_line(&mut label);
    let mut out = format!("== {}\n", label.trim());
    match client_token(reader.get_ref()) {
        Err(e) => out += &format!("cannot get the client token: {e}\n"),
        Ok(token) => {
            out += &format!("client: {}\n", token_report(&token));
            out += &attempt("A caller token -> primary", duplicate_primary(&token));
            let linked = query::<TOKEN_LINKED_TOKEN>(&token, TokenLinkedToken)
                .map(|l| unsafe { OwnedHandle::from_raw_handle(l.LinkedToken) });
            match linked {
                Err(e) => out += &format!("B linked token: none ({e})\n"),
                Ok(l) => {
                    let ty = query::<i32>(&l, TokenType).map(|t| if t == TokenPrimary { "primary" } else { "impersonation" });
                    out += &format!("B linked token: {} [{}]\n", token_report(&l), ty.unwrap_or("?"));
                    out += &attempt("B linked token -> run", Ok(l));
                }
            }
        }
    }
    let _ = reader.get_mut().write_all(out.as_bytes());
}

fn attempt(name: &str, token: std::io::Result<OwnedHandle>) -> String {
    match token.and_then(|t| run_whoami(&t)) {
        Ok(lines) => format!("{name}: started\n{lines}"),
        Err(e) => format!("{name}: failed: {e}\n"),
    }
}

fn client_token(pipe: &File) -> std::io::Result<OwnedHandle> {
    let h = pipe.as_raw_handle();
    unsafe {
        if ImpersonateNamedPipeClient(h) == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let mut token = null_mut();
        let ok = OpenThreadToken(GetCurrentThread(), TOKEN_ALL_ACCESS, 1, &mut token);
        let err = std::io::Error::last_os_error();
        if RevertToSelf() == 0 {
            std::process::abort();
        }
        if ok == 0 {
            return Err(err);
        }
        Ok(OwnedHandle::from_raw_handle(token))
    }
}

fn process_token() -> OwnedHandle {
    let mut token = null_mut();
    unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &mut token) };
    unsafe { OwnedHandle::from_raw_handle(token) }
}

fn duplicate_primary(token: &OwnedHandle) -> std::io::Result<OwnedHandle> {
    let mut primary = null_mut();
    let ok = unsafe {
        DuplicateTokenEx(token.as_raw_handle(), TOKEN_ALL_ACCESS, null(), SecurityImpersonation, TokenPrimary, &mut primary)
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(unsafe { OwnedHandle::from_raw_handle(primary) })
}

/// Starts `whoami` suspended with the token, reads the new process's own token
/// (user, integrity, Administrators enabled or deny-only), then lets it run.
fn run_whoami(token: &OwnedHandle) -> std::io::Result<String> {
    let inherit = SECURITY_ATTRIBUTES { nLength: size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: null_mut(), bInheritHandle: 1 };
    let (mut read, mut write): (HANDLE, HANDLE) = (null_mut(), null_mut());
    if unsafe { CreatePipe(&mut read, &mut write, &inherit, 0) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    let read = unsafe { OwnedHandle::from_raw_handle(read) };
    let write = unsafe { OwnedHandle::from_raw_handle(write) };
    unsafe { SetHandleInformation(read.as_raw_handle(), HANDLE_FLAG_INHERIT, 0) };
    let mut si: STARTUPINFOW = unsafe { std::mem::zeroed() };
    si.cb = size_of::<STARTUPINFOW>() as u32;
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = write.as_raw_handle();
    si.hStdError = write.as_raw_handle();
    let mut cmd: Vec<u16> = r"C:\Windows\System32\whoami.exe /user /groups".encode_utf16().chain([0]).collect();
    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    let ok = unsafe {
        CreateProcessAsUserW(
            token.as_raw_handle(),
            null(),
            cmd.as_mut_ptr(),
            null(),
            null(),
            1,
            CREATE_NO_WINDOW | CREATE_SUSPENDED,
            null(),
            null(),
            &si,
            &mut pi,
        )
    };
    drop(write);
    if ok == 0 {
        return Err(std::io::Error::last_os_error());
    }
    let process = unsafe { OwnedHandle::from_raw_handle(pi.hProcess) };
    let thread = unsafe { OwnedHandle::from_raw_handle(pi.hThread) };
    let mut child_token = null_mut();
    let child = if unsafe { OpenProcessToken(process.as_raw_handle(), TOKEN_QUERY, &mut child_token) } != 0 {
        let child_token = unsafe { OwnedHandle::from_raw_handle(child_token) };
        format!("{} admins={}", token_report(&child_token), administrators(&child_token))
    } else {
        format!("cannot open the child's token: {}", std::io::Error::last_os_error())
    };
    unsafe { ResumeThread(thread.as_raw_handle()) };
    let mut output = Vec::new();
    let _ = File::from(read).read_to_end(&mut output);
    unsafe { WaitForSingleObject(process.as_raw_handle(), 10_000) };
    let mut code = 0;
    unsafe { GetExitCodeProcess(process.as_raw_handle(), &mut code) };
    Ok(format!("    child: {child}\n    whoami exit code {code:#x}, {} bytes of output\n", output.len()))
}

/// How the Administrators group (S-1-5-32-544) appears in the token.
fn administrators(token: &OwnedHandle) -> &'static str {
    let Ok(buf) = query_raw(token, TokenGroups) else { return "?" };
    let groups = unsafe { &*buf.as_ptr().cast::<TOKEN_GROUPS>() };
    let groups = unsafe { std::slice::from_raw_parts(groups.Groups.as_ptr(), groups.GroupCount as usize) };
    let Some(admins) = groups.iter().find(|g| unsafe { sid_string(g.Sid) } == "S-1-5-32-544") else { return "absent" };
    if admins.Attributes & SE_GROUP_USE_FOR_DENY_ONLY != 0 {
        "deny-only"
    } else if admins.Attributes & SE_GROUP_ENABLED != 0 {
        "enabled"
    } else {
        "present, disabled"
    }
}

fn token_report(token: &OwnedHandle) -> String {
    let user = query_raw(token, TokenUser).map(|b| unsafe { sid_string((*b.as_ptr().cast::<TOKEN_USER>()).User.Sid) });
    let session = query::<u32>(token, TokenSessionId);
    let elevation = query::<i32>(token, TokenElevationType).map(|e| match e {
        1 => "default (not split)",
        2 => "full (elevated)",
        3 => "limited (split, filtered)",
        _ => "?",
    });
    let integrity = query_raw(token, TokenIntegrityLevel).map(|b| unsafe {
        let sid = (*b.as_ptr().cast::<TOKEN_MANDATORY_LABEL>()).Label.Sid;
        let rid = *GetSidSubAuthority(sid, u32::from(*GetSidSubAuthorityCount(sid)) - 1);
        match rid {
            0x1000 => "Low",
            0x2000 => "Medium",
            0x2100 => "Medium Plus",
            0x3000 => "High",
            0x4000 => "System",
            _ => "?",
        }
    });
    let impersonation = query::<i32>(token, TokenImpersonationLevel)
        .map(|l| ["anonymous", "identification", "impersonation", "delegation"].get(l as usize).copied().unwrap_or("?"))
        .unwrap_or("primary");
    let logon = query::<TOKEN_STATISTICS>(token, TokenStatistics).map(|s| logon_type(&s.AuthenticationId));
    format!(
        "user={} session={} elevation={} integrity={} level={} logon={}",
        user.unwrap_or_else(|e| e.to_string()),
        session.map_or("?".into(), |s| s.to_string()),
        elevation.unwrap_or("?"),
        integrity.unwrap_or("?"),
        impersonation,
        logon.unwrap_or_else(|e| e.to_string()),
    )
}

fn logon_type(luid: &windows_sys::Win32::Foundation::LUID) -> String {
    let mut data: *mut SECURITY_LOGON_SESSION_DATA = null_mut();
    if unsafe { LsaGetLogonSessionData(luid, &mut data) } != 0 || data.is_null() {
        return "?".into();
    }
    let d = unsafe { &*data };
    let kind = match d.LogonType {
        2 => "Interactive",
        3 => "Network",
        4 => "Batch",
        5 => "Service",
        8 => "NetworkCleartext",
        9 => "NewCredentials",
        10 => "RemoteInteractive",
        11 => "CachedInteractive",
        t => return format!("type {t}"),
    };
    let package = unsafe { std::slice::from_raw_parts(d.AuthenticationPackage.Buffer, d.AuthenticationPackage.Length as usize / 2) };
    let out = format!("{kind}/{}", String::from_utf16_lossy(package));
    unsafe { LsaFreeReturnBuffer(data.cast()) };
    out
}

fn query_raw(token: &OwnedHandle, class: TOKEN_INFORMATION_CLASS) -> std::io::Result<Vec<u64>> {
    let mut len = 0;
    unsafe { GetTokenInformation(token.as_raw_handle(), class, null_mut(), 0, &mut len) };
    let mut buf = vec![0u64; (len as usize).div_ceil(8).max(1)];
    if unsafe { GetTokenInformation(token.as_raw_handle(), class, buf.as_mut_ptr().cast(), len, &mut len) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(buf)
}

fn query<T: Copy>(token: &OwnedHandle, class: TOKEN_INFORMATION_CLASS) -> std::io::Result<T> {
    query_raw(token, class).map(|b| unsafe { *b.as_ptr().cast::<T>() })
}

unsafe fn sid_string(sid: *mut c_void) -> String {
    let mut p = null_mut();
    if unsafe { ConvertSidToStringSidW(sid, &mut p) } == 0 {
        return "?".into();
    }
    let s = unsafe { String::from_utf16_lossy(std::slice::from_raw_parts(p, (0..).take_while(|&i| *p.add(i) != 0).count())) };
    unsafe { LocalFree(p.cast()) };
    s
}

fn sddl(s: &str) -> *mut c_void {
    let wide: Vec<u16> = s.encode_utf16().chain([0]).collect();
    let mut sd = null_mut();
    unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(wide.as_ptr(), SDDL_REVISION_1, &mut sd, null_mut()) };
    sd
}
