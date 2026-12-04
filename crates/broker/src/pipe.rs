//! Named pipe server whose callers are identified from their OS token.

use std::ffi::c_void;
use std::fs::File;
use std::io::{self, BufReader};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::null_mut;
use std::sync::Arc;
use std::time::Duration;

use peersudo_core::ipc;
use peersudo_protocol::Caller;
use serde::Serialize;
use serde::de::DeserializeOwned;
use windows_sys::Win32::Foundation::{ERROR_PIPE_CONNECTED, GetLastError, INVALID_HANDLE_VALUE, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, PSID, RevertToSelf, SECURITY_ATTRIBUTES, TOKEN_GROUPS, TOKEN_INFORMATION_CLASS, TOKEN_QUERY,
    TOKEN_USER, TokenElevationType, TokenGroups, TokenSessionId, TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_FIRST_PIPE_INSTANCE, FlushFileBuffers, PIPE_ACCESS_DUPLEX};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeClientProcessId, ImpersonateNamedPipeClient, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT, PeekNamedPipe,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetCurrentThread, OpenProcessToken, OpenThreadToken};

const MAX_INSTANCES: u32 = 32;
const SE_GROUP_LOGON_ID: u32 = 0xC000_0000;

/// Read + write data and synchronize only: never FILE_CREATE_PIPE_INSTANCE,
/// so no client can stand up a fake instance of a broker pipe.
pub const CLIENT_ACCESS: &str = "0x12008b";

pub(crate) struct SecurityDescriptor(pub(crate) *mut c_void);

// The descriptor is immutable after creation and only read by the APIs it is passed to.
unsafe impl Send for SecurityDescriptor {}

impl SecurityDescriptor {
    pub(crate) fn from_sddl(sddl: &str) -> io::Result<Self> {
        let wide: Vec<u16> = sddl.encode_utf16().chain([0]).collect();
        let mut sd = null_mut();
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(wide.as_ptr(), SDDL_REVISION_1, &mut sd, null_mut())
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(SecurityDescriptor(sd))
    }
}

impl Drop for SecurityDescriptor {
    fn drop(&mut self) {
        unsafe { LocalFree(self.0) };
    }
}

fn create(name: &str, sd: &SecurityDescriptor, first: bool) -> io::Result<OwnedHandle> {
    let wide: Vec<u16> = name.encode_utf16().chain([0]).collect();
    let attrs = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0,
        bInheritHandle: 0,
    };
    // The first instance fails if anyone else already owns the name.
    let open_mode = PIPE_ACCESS_DUPLEX | if first { FILE_FLAG_FIRST_PIPE_INSTANCE } else { 0 };
    let pipe_mode = PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;
    let h = unsafe {
        CreateNamedPipeW(wide.as_ptr(), open_mode, pipe_mode, MAX_INSTANCES, 64 * 1024, 64 * 1024, 0, &attrs)
    };
    if h == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedHandle::from_raw_handle(h) })
}

/// A pipe name this process owns: the first instance already exists, so any
/// other process (or a second broker) is locked out of the name.
pub struct Listener {
    name: &'static str,
    sd: SecurityDescriptor,
    first: OwnedHandle,
}

pub fn bind(name: &'static str, sddl: &str) -> io::Result<Listener> {
    let sd = SecurityDescriptor::from_sddl(sddl)?;
    let first = create(name, &sd, true)?;
    Ok(Listener { name, sd, first })
}

impl Listener {
    /// Accepts connections forever, one thread per client.
    pub fn serve(self, handler: impl Fn(Pipe) + Send + Sync + 'static) {
        let Listener { name, sd, first } = self;
        let handler = Arc::new(handler);
        std::thread::spawn(move || {
            let mut next = Some(first);
            loop {
                let handle = match next.take().map_or_else(|| create(name, &sd, false), Ok) {
                    Ok(h) => h,
                    Err(e) => {
                        eprintln!("{name}: cannot create pipe instance: {e}");
                        std::thread::sleep(Duration::from_secs(1));
                        continue;
                    }
                };
                let connected = unsafe { ConnectNamedPipe(handle.as_raw_handle(), null_mut()) } != 0
                    || unsafe { GetLastError() } == ERROR_PIPE_CONNECTED;
                if !connected {
                    continue;
                }
                let handler = handler.clone();
                let pipe = Pipe { reader: BufReader::new(File::from(handle)) };
                std::thread::spawn(move || handler(pipe));
            }
        });
    }
}

pub struct Pipe {
    reader: BufReader<File>,
}

impl Pipe {
    pub fn recv<T: DeserializeOwned>(&mut self) -> io::Result<Option<T>> {
        ipc::recv(&mut self.reader)
    }

    pub fn send<T: Serialize>(&mut self, msg: &T) -> io::Result<()> {
        ipc::send(self.reader.get_mut(), msg)
    }

    pub fn client_process_id(&self) -> io::Result<u32> {
        let mut pid = 0;
        if unsafe { GetNamedPipeClientProcessId(self.reader.get_ref().as_raw_handle(), &mut pid) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(pid)
    }

    pub fn is_connected(&self) -> bool {
        let mut available = 0;
        let h = self.reader.get_ref().as_raw_handle();
        unsafe { PeekNamedPipe(h, null_mut(), 0, null_mut(), &mut available, null_mut()) != 0 }
    }

    /// The caller's token as the OS authenticated it (SEC-009), at identification
    /// level: enough to read it, and for the SYSTEM worker to take its linked
    /// elevated token, not to act as the caller. Windows only allows this after
    /// the first read from the pipe.
    pub fn caller_token(&self) -> io::Result<OwnedHandle> {
        let h = self.reader.get_ref().as_raw_handle();
        unsafe {
            if ImpersonateNamedPipeClient(h) == 0 {
                return Err(io::Error::last_os_error());
            }
            let mut token = null_mut();
            let opened = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token);
            let err = io::Error::last_os_error();
            if RevertToSelf() == 0 {
                // Continuing would run broker code as the client.
                std::process::abort();
            }
            if opened == 0 {
                return Err(err);
            }
            Ok(OwnedHandle::from_raw_handle(token))
        }
    }
}

/// True for a UAC split token's filtered half: the only kind that has an
/// elevated linked token to run with.
pub fn has_linked_elevation(token: &OwnedHandle) -> io::Result<bool> {
    const TOKEN_ELEVATION_TYPE_LIMITED: i32 = 3;
    let info = token_info(token, TokenElevationType)?;
    Ok(unsafe { *info.as_ptr().cast::<i32>() } == TOKEN_ELEVATION_TYPE_LIMITED)
}

impl Drop for Pipe {
    fn drop(&mut self) {
        // Let the client read the last reply before the instance goes away.
        unsafe { FlushFileBuffers(self.reader.get_ref().as_raw_handle()) };
    }
}

pub fn current_user() -> io::Result<Caller> {
    let mut token = null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    token_caller(&unsafe { OwnedHandle::from_raw_handle(token) })
}

pub fn token_caller(token: &OwnedHandle) -> io::Result<Caller> {
    let user = token_info(token, TokenUser)?;
    let groups = token_info(token, TokenGroups)?;
    let session = token_info(token, TokenSessionId)?;
    unsafe {
        let user_sid = sid_string((*user.as_ptr().cast::<TOKEN_USER>()).User.Sid)?;
        let groups = &*groups.as_ptr().cast::<TOKEN_GROUPS>();
        let groups = std::slice::from_raw_parts(groups.Groups.as_ptr(), groups.GroupCount as usize);
        let logon_sid = groups
            .iter()
            .find(|g| g.Attributes & SE_GROUP_LOGON_ID == SE_GROUP_LOGON_ID)
            .map(|g| sid_string(g.Sid))
            .transpose()?;
        let session_id = *session.as_ptr().cast::<u32>();
        Ok(Caller { user_sid, logon_sid, session_id })
    }
}

/// Returns the information in a u64 buffer so the structs inside are aligned.
pub fn token_info(token: &OwnedHandle, class: TOKEN_INFORMATION_CLASS) -> io::Result<Vec<u64>> {
    let h = token.as_raw_handle();
    let mut len = 0;
    unsafe { GetTokenInformation(h, class, null_mut(), 0, &mut len) };
    let mut buf = vec![0u64; (len as usize).div_ceil(8)];
    if unsafe { GetTokenInformation(h, class, buf.as_mut_ptr().cast(), len, &mut len) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(buf)
}

pub unsafe fn sid_string(sid: PSID) -> io::Result<String> {
    let mut p = null_mut();
    if unsafe { ConvertSidToStringSidW(sid, &mut p) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let s = unsafe {
        let len = (0..).take_while(|&i| *p.add(i) != 0).count();
        String::from_utf16_lossy(std::slice::from_raw_parts(p, len))
    };
    unsafe { LocalFree(p.cast()) };
    Ok(s)
}
