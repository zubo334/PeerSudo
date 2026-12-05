//! The Windows pieces: the TPM machine key, the Windows Hello check and the
//! admin-only state folder. The process runs elevated while an agent may run
//! unelevated as the same user, so nothing here takes a path or setting from
//! the user's environment, which that agent can change.

use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};

use anyhow::{Context, Result, bail};
use peersudo_protocol::{self as proto, PublicKey};
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_ALREADY_EXISTS, GetLastError, LocalFree};
use windows_sys::Win32::Globalization::{CP_OEMCP, MultiByteToWideChar};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, GetNamedSecurityInfoW, SDDL_REVISION_1,
    SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::Cryptography::{
    BCRYPT_ECCPUBLIC_BLOB, BCRYPT_ECDSA_P256_ALGORITHM, MS_PLATFORM_CRYPTO_PROVIDER, NCRYPT_KEY_HANDLE,
    NCRYPT_MACHINE_KEY_FLAG, NCRYPT_PROV_HANDLE, NCRYPT_SECURITY_DESCR_PROPERTY, NCryptCreatePersistedKey, NCryptDeleteKey,
    NCryptExportKey, NCryptFinalizeKey, NCryptFreeObject, NCryptOpenKey, NCryptOpenStorageProvider, NCryptSetProperty,
    NCryptSignHash,
};
use windows_sys::Win32::Security::{
    DACL_SECURITY_INFORMATION, GetTokenInformation, OWNER_SECURITY_INFORMATION, PSID, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
    TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::CreateDirectoryW;
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::LibraryLoader::{
    LOAD_LIBRARY_SEARCH_APPLICATION_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32, SetDefaultDllDirectories,
};
use windows_sys::Win32::System::Threading::{CREATE_NO_WINDOW, GetCurrentProcess, OpenProcessToken};
use windows_sys::Win32::UI::Shell::{
    FOLDERID_Fonts, FOLDERID_ProgramData, FOLDERID_ProgramFiles, FOLDERID_System, SHGetKnownFolderPath,
};
use windows_sys::Win32::UI::WindowsAndMessaging::GetForegroundWindow;
use windows_sys::core::{GUID, HRESULT};

const KEY_NAME: &str = "PeerSudoApprover";
/// SYSTEM and Administrators only, so an unelevated agent of the same user can neither use the key nor edit the state.
const KEY_ACL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)";
const DIR_ACL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
const NTE_BAD_KEYSET: HRESULT = 0x8009_0016_u32 as i32;

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

fn check(hr: HRESULT, what: &str) -> Result<()> {
    if hr == 0 {
        return Ok(());
    }
    bail!("{what}: 0x{:08x} {}", hr as u32, std::io::Error::from_raw_os_error(hr))
}

/// Libraries loaded after start come only from System32 and the install folder, never from PATH.
pub fn harden_dll_search() {
    unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32 | LOAD_LIBRARY_SEARCH_APPLICATION_DIR) };
}

fn known_folder(id: &GUID) -> Result<PathBuf> {
    let mut path = null_mut();
    check(unsafe { SHGetKnownFolderPath(id, 0, null_mut(), &mut path) }, "SHGetKnownFolderPath")?;
    let len = (0..).take_while(|&i| unsafe { *path.add(i) } != 0).count();
    let folder = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(path, len) });
    unsafe { CoTaskMemFree(path.cast()) };
    Ok(folder.into())
}

pub fn fonts_dir() -> Result<PathBuf> {
    known_folder(&FOLDERID_Fonts)
}

const TASK_NAME: &str = "PeerSudo Approver";

fn schtasks(args: &[&str]) -> Result<std::process::Output> {
    use std::os::windows::process::CommandExt;
    let exe = known_folder(&FOLDERID_System)?.join("schtasks.exe");
    Ok(std::process::Command::new(exe).args(args).creation_flags(CREATE_NO_WINDOW).output()?)
}

pub fn autostart_registered() -> bool {
    schtasks(&["/Query", "/TN", TASK_NAME]).is_ok_and(|out| out.status.success())
}

/// A logon task for this user that starts the approver elevated and hidden.
/// Only for an exe under Program Files: anywhere the user can write, an agent
/// could swap the exe and have it started elevated at the next logon.
pub fn set_autostart(enable: bool, dir: &Path) -> Result<()> {
    let out = if enable {
        let exe = std::env::current_exe()?;
        let lower = |p: &Path| PathBuf::from(p.to_string_lossy().to_lowercase());
        if !lower(&exe).starts_with(lower(&known_folder(&FOLDERID_ProgramFiles)?)) {
            bail!("自動起動は Program Files に置いた exe でだけ登録できます（今は {}）", exe.display());
        }
        let xml = task_xml(&current_user_sid()?, &exe.to_string_lossy());
        // schtasks reads the definition as UTF-16 with a BOM.
        let bytes: Vec<u8> = std::iter::once(0xFEFF).chain(xml.encode_utf16()).flat_map(u16::to_le_bytes).collect();
        let file = dir.join("autostart.xml");
        std::fs::write(&file, bytes)?;
        let out = schtasks(&["/Create", "/F", "/TN", TASK_NAME, "/XML", &file.to_string_lossy()]);
        let _ = std::fs::remove_file(&file);
        out?
    } else {
        schtasks(&["/Delete", "/F", "/TN", TASK_NAME])?
    };
    if !out.status.success() {
        bail!("schtasks: {}", oem_text(&out.stderr).trim());
    }
    Ok(())
}

fn task_xml(user_sid: &str, exe: &str) -> String {
    let exe = exe.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers><LogonTrigger><UserId>{user_sid}</UserId></LogonTrigger></Triggers>
  <Principals>
    <Principal id="Author"><UserId>{user_sid}</UserId><LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel></Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>5</Priority>
  </Settings>
  <Actions Context="Author"><Exec><Command>{exe}</Command><Arguments>--background</Arguments></Exec></Actions>
</Task>
"#
    )
}

fn current_user_sid() -> Result<String> {
    let mut token = null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        bail!("OpenProcessToken: {}", std::io::Error::last_os_error());
    }
    let (mut buf, mut n) = (vec![0u8; 256], 0);
    let ok = unsafe { GetTokenInformation(token, TokenUser, buf.as_mut_ptr().cast(), buf.len() as u32, &mut n) };
    unsafe { CloseHandle(token) };
    if ok == 0 {
        bail!("GetTokenInformation: {}", std::io::Error::last_os_error());
    }
    let user = unsafe { &*buf.as_ptr().cast::<TOKEN_USER>() };
    sid_string(user.User.Sid)
}

/// Console tools write in the OEM code page.
fn oem_text(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    let len = unsafe { MultiByteToWideChar(CP_OEMCP, 0, bytes.as_ptr(), bytes.len() as i32, null_mut(), 0) };
    let mut text = vec![0u16; len.max(0) as usize];
    unsafe { MultiByteToWideChar(CP_OEMCP, 0, bytes.as_ptr(), bytes.len() as i32, text.as_mut_ptr(), len) };
    String::from_utf16_lossy(&text)
}

struct SecurityDescriptor(*mut core::ffi::c_void, u32);

impl SecurityDescriptor {
    fn from_sddl(sddl: &str) -> Result<Self> {
        let (mut sd, mut len, w) = (null_mut(), 0, wide(sddl));
        if unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(w.as_ptr(), SDDL_REVISION_1, &mut sd, &mut len) } == 0 {
            bail!("SDDL {sddl}: {}", std::io::Error::last_os_error());
        }
        Ok(SecurityDescriptor(sd, len))
    }
}

impl Drop for SecurityDescriptor {
    fn drop(&mut self) {
        unsafe { LocalFree(self.0) };
    }
}

/// `%ProgramData%\PeerSudoApprover`, readable and writable by SYSTEM and Administrators only.
/// Users may create folders under ProgramData, so an existing one must be owned by an administrator.
pub fn state_dir() -> Result<PathBuf> {
    let dir = known_folder(&FOLDERID_ProgramData)?.join("PeerSudoApprover");
    let sd = SecurityDescriptor::from_sddl(DIR_ACL)?;
    let sa = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0,
        bInheritHandle: 0,
    };
    let path = wide(&dir.to_string_lossy());
    if unsafe { CreateDirectoryW(path.as_ptr(), &sa) } == 0 {
        if unsafe { GetLastError() } != ERROR_ALREADY_EXISTS {
            bail!("{}: {}", dir.display(), std::io::Error::last_os_error());
        }
        let owner = owner_sid(&path)?;
        if owner != "S-1-5-32-544" && owner != "S-1-5-18" {
            bail!("{} is owned by {owner}, not by Administrators: delete it and start again", dir.display());
        }
    }
    Ok(dir)
}

fn owner_sid(path: &[u16]) -> Result<String> {
    let (mut owner, mut sd): (PSID, _) = (null_mut(), null_mut());
    let err = unsafe {
        GetNamedSecurityInfoW(path.as_ptr(), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, &mut owner, null_mut(), null_mut(), null_mut(), &mut sd)
    };
    if err != 0 {
        bail!("GetNamedSecurityInfo: {}", std::io::Error::from_raw_os_error(err as i32));
    }
    let sid = sid_string(owner);
    unsafe { LocalFree(sd) };
    sid
}

fn sid_string(sid: PSID) -> Result<String> {
    let mut s = null_mut();
    if unsafe { ConvertSidToStringSidW(sid, &mut s) } == 0 {
        bail!("ConvertSidToStringSid: {}", std::io::Error::last_os_error());
    }
    let len = (0..).take_while(|&i| unsafe { *s.add(i) } != 0).count();
    let text = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(s, len) });
    unsafe { LocalFree(s.cast()) };
    Ok(text)
}

struct Handle(usize);

impl Drop for Handle {
    fn drop(&mut self) {
        unsafe { NCryptFreeObject(self.0) };
    }
}

fn provider() -> Result<Handle> {
    let mut prov: NCRYPT_PROV_HANDLE = 0;
    check(unsafe { NCryptOpenStorageProvider(&mut prov, MS_PLATFORM_CRYPTO_PROVIDER, 0) }, "TPM の鍵プロバイダーを開けません")?;
    Ok(Handle(prov))
}

/// The approver's P-256 key in the TPM. It cannot be exported, and only elevated
/// processes can open it.
pub struct TpmKey {
    handle: Handle,
    public: PublicKey,
}

impl TpmKey {
    pub fn open() -> Result<Option<TpmKey>> {
        let (prov, name) = (provider()?, wide(KEY_NAME));
        let mut key: NCRYPT_KEY_HANDLE = 0;
        match unsafe { NCryptOpenKey(prov.0, &mut key, name.as_ptr(), 0, NCRYPT_MACHINE_KEY_FLAG) } {
            NTE_BAD_KEYSET => Ok(None),
            hr => {
                check(hr, "NCryptOpenKey")?;
                Self::wrap(Handle(key)).map(Some)
            }
        }
    }

    pub fn create() -> Result<TpmKey> {
        let (prov, name) = (provider()?, wide(KEY_NAME));
        let mut key: NCRYPT_KEY_HANDLE = 0;
        let hr = unsafe { NCryptCreatePersistedKey(prov.0, &mut key, BCRYPT_ECDSA_P256_ALGORITHM, name.as_ptr(), 0, NCRYPT_MACHINE_KEY_FLAG) };
        check(hr, "NCryptCreatePersistedKey")?;
        let key = Handle(key);
        let sd = SecurityDescriptor::from_sddl(KEY_ACL)?;
        check(unsafe { NCryptSetProperty(key.0, NCRYPT_SECURITY_DESCR_PROPERTY, sd.0.cast(), sd.1, DACL_SECURITY_INFORMATION) }, "key ACL")?;
        check(unsafe { NCryptFinalizeKey(key.0, 0) }, "NCryptFinalizeKey")?;
        Self::wrap(key)
    }

    fn wrap(handle: Handle) -> Result<TpmKey> {
        let mut n = 0;
        check(unsafe { NCryptExportKey(handle.0, 0, BCRYPT_ECCPUBLIC_BLOB, null(), null_mut(), 0, &mut n, 0) }, "NCryptExportKey")?;
        let mut blob = vec![0; n as usize];
        check(unsafe { NCryptExportKey(handle.0, 0, BCRYPT_ECCPUBLIC_BLOB, null(), blob.as_mut_ptr(), n, &mut n, 0) }, "NCryptExportKey")?;
        // BCRYPT_ECCKEY_BLOB: magic and length (8 bytes), then X and Y.
        let point = [&[4u8][..], blob.get(8..n as usize).context("short public key blob")?].concat();
        let public = PublicKey::from_sec1_bytes(&point).context("TPM returned an invalid public key")?;
        Ok(TpmKey { handle, public })
    }

    pub fn public(&self) -> &PublicKey {
        &self.public
    }

    /// The ESP256 signature r‖s over SHA-256 of `bytes`.
    pub fn sign(&self, bytes: &[u8]) -> Result<[u8; 64]> {
        let digest = proto::sha256(bytes);
        let (mut sig, mut n) = ([0u8; 64], 0);
        check(unsafe { NCryptSignHash(self.handle.0, null(), digest.as_ptr(), 32, sig.as_mut_ptr(), 64, &mut n, 0) }, "NCryptSignHash")?;
        if n != 64 {
            bail!("NCryptSignHash returned {n} bytes");
        }
        Ok(sig)
    }

    pub fn delete(self) -> Result<()> {
        let hr = unsafe { NCryptDeleteKey(self.handle.0, 0) };
        // NCryptDeleteKey frees the handle, success or not.
        std::mem::forget(self.handle);
        check(hr, "NCryptDeleteKey")
    }
}

/// Windows Hello (face, fingerprint or PIN) before every signature; `message` shows in its dialog.
pub fn verify_user(message: &str) -> Result<()> {
    use windows::Security::Credentials::UI::{UserConsentVerificationResult, UserConsentVerifier};
    use windows::Win32::System::WinRT::IUserConsentVerifierInterop;
    let interop = windows::core::factory::<UserConsentVerifier, IUserConsentVerifierInterop>()?;
    let owner = windows::Win32::Foundation::HWND(unsafe { GetForegroundWindow() });
    let op: windows_future::IAsyncOperation<UserConsentVerificationResult> =
        unsafe { interop.RequestVerificationForWindowAsync(owner, &message.into()) }?;
    let result = op.join()?;
    match result {
        UserConsentVerificationResult::Verified => Ok(()),
        UserConsentVerificationResult::Canceled => bail!("Windows Hello の確認が取り消されました"),
        UserConsentVerificationResult::DeviceNotPresent | UserConsentVerificationResult::NotConfiguredForUser => {
            bail!("Windows Hello が設定されていません")
        }
        other => bail!("Windows Hello で確認できませんでした（{}）", other.0),
    }
}
