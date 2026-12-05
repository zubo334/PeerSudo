//! The notification-area icon and Windows notifications. The icon keeps the
//! approver reachable while its window is hidden and shows a dot while requests
//! wait; a notification (toast) announces each new request and stays in the
//! notification center even under Do not disturb. The icon runs its own message
//! loop, so it works whether or not egui is drawing.

use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};

use windows::Data::Xml::Dom::XmlDocument;
use windows::Foundation::TypedEventHandler;
use windows::UI::Notifications::{ToastNotification, ToastNotificationManager};
use windows::core::HSTRING;
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Registry::{
    HKEY_CURRENT_USER, KEY_SET_VALUE, REG_OPTION_NON_VOLATILE, REG_SZ, RegCloseKey, RegCreateKeyExW, RegSetValueExW,
};
use windows_sys::Win32::UI::Shell::{
    NIF_ICON, NIF_MESSAGE, NIF_SHOWTIP, NIF_TIP, NIM_ADD, NIM_DELETE, NIM_MODIFY, NIM_SETVERSION, NIN_SELECT,
    NOTIFYICON_VERSION_4, NOTIFYICONDATAW, Shell_NotifyIconW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    ASFW_ANY, AllowSetForegroundWindow, AppendMenuW, ChangeWindowMessageFilterEx, CreateIcon, CreatePopupMenu, CreateWindowExW,
    DefWindowProcW, DestroyMenu, DispatchMessageW, FindWindowW, GetCursorPos, GetMessageW, GetSystemMetrics, HICON, IsIconic,
    MF_GRAYED, MF_SEPARATOR, MF_STRING, MSGFLT_ALLOW, PostMessageW, RegisterClassW, RegisterWindowMessageW, SM_CXSMICON, SW_HIDE,
    SW_RESTORE, SW_SHOW, SetForegroundWindow, SetMenuDefaultItem, ShowWindowAsync, TPM_RIGHTBUTTON, TrackPopupMenu,
    TranslateMessage, WM_APP, WM_COMMAND, WM_CONTEXTMENU, WNDCLASSW,
};

const CLASS: &str = "PeerSudoApproverTray";
/// The app's identity for Windows notifications.
const AUMID: &str = "PeerSudo.Approver";
const CALLBACK: u32 = WM_APP + 1;
const NIN_KEYSELECT: u32 = NIN_SELECT | 1;
const OPEN: usize = 1;
const EXIT: usize = 2;

/// Window handles as integers, since HWND is a raw pointer.
static MAIN: OnceLock<isize> = OnceLock::new();
static TRAY: OnceLock<isize> = OnceLock::new();
static TASKBAR_CREATED: OnceLock<u32> = OnceLock::new();
/// One line on the approver's state, for the tooltip and the menu.
static STATUS: Mutex<String> = Mutex::new(String::new());
static WAITING: AtomicBool = AtomicBool::new(false);
/// Shown notifications, kept so their click handlers stay alive.
static TOASTS: Mutex<Vec<ToastNotification>> = Mutex::new(Vec::new());

fn status() -> String {
    STATUS.lock().map(|s| s.clone()).unwrap_or_default()
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

/// Copies as much of `s` as fits, leaving the terminating NUL and never half a surrogate pair.
fn fill(dst: &mut [u16], s: &str) {
    let mut units: Vec<u16> = s.encode_utf16().take(dst.len() - 1).collect();
    if units.last().is_some_and(|u| (0xD800..0xDC00).contains(u)) {
        units.pop();
    }
    dst[..units.len()].copy_from_slice(&units);
}

/// If the approver already runs, asks it to open its window (unless `quietly`) and returns true.
pub fn hand_over_to_running(quietly: bool) -> bool {
    let tray = unsafe { FindWindowW(wide(CLASS).as_ptr(), null()) };
    if tray.is_null() {
        return false;
    }
    if !quietly {
        unsafe {
            // This process was started by the user, so it may pass the foreground on.
            AllowSetForegroundWindow(ASFW_ANY);
            PostMessageW(tray, CALLBACK, 0, NIN_SELECT as LPARAM);
        }
    }
    true
}

/// Starts the icon for the approver's main window.
pub fn start(main: isize) {
    let _ = MAIN.set(main);
    register_aumid();
    std::thread::spawn(|| unsafe {
        let class = wide(CLASS);
        let mut wc: WNDCLASSW = std::mem::zeroed();
        wc.lpfnWndProc = Some(window_proc);
        wc.hInstance = GetModuleHandleW(null());
        wc.lpszClassName = class.as_ptr();
        RegisterClassW(&wc);
        let hwnd = CreateWindowExW(0, class.as_ptr(), class.as_ptr(), 0, 0, 0, 0, 0, null_mut(), null_mut(), wc.hInstance, null());
        // Explorer runs unelevated: let its messages through to this elevated window.
        // Anyone else sending them can only open the window or the menu.
        let restarted = RegisterWindowMessageW(wide("TaskbarCreated").as_ptr());
        let _ = TASKBAR_CREATED.set(restarted);
        for message in [CALLBACK, restarted] {
            ChangeWindowMessageFilterEx(hwnd, message, MSGFLT_ALLOW, null_mut());
        }
        let _ = TRAY.set(hwnd as isize);
        add_icon(hwnd);
        let mut msg = std::mem::zeroed();
        while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    });
}

fn icon_data(hwnd: HWND) -> NOTIFYICONDATAW {
    let mut data: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
    data.cbSize = size_of::<NOTIFYICONDATAW>() as u32;
    data.hWnd = hwnd;
    data.uID = 1;
    data
}

fn icon(waiting: bool) -> HICON {
    static ICONS: [OnceLock<isize>; 2] = [OnceLock::new(), OnceLock::new()];
    *ICONS[waiting as usize].get_or_init(|| {
        let size = unsafe { GetSystemMetrics(SM_CXSMICON) }.max(16) as u32;
        // CreateIcon takes BGRA and a 1-bit AND mask; with 32-bit colour the alpha decides, so the mask stays clear.
        let rgba = peersudo_approver::icon::rgba(size, waiting);
        let bgra: Vec<u8> = rgba.chunks(4).flat_map(|p| [p[2], p[1], p[0], p[3]]).collect();
        let mask = vec![0u8; (size.div_ceil(16) * 2 * size) as usize];
        unsafe { CreateIcon(null_mut(), size as i32, size as i32, 1, 32, mask.as_ptr(), bgra.as_ptr()) as isize }
    }) as HICON
}

fn tooltip(data: &mut NOTIFYICONDATAW) {
    data.uFlags |= NIF_TIP | NIF_SHOWTIP;
    fill(&mut data.szTip, &format!("PeerSudo 承認\n{}", status()));
}

unsafe fn add_icon(hwnd: HWND) {
    let mut data = icon_data(hwnd);
    data.uFlags = NIF_ICON | NIF_MESSAGE;
    data.uCallbackMessage = CALLBACK;
    data.hIcon = icon(WAITING.load(Ordering::Relaxed));
    tooltip(&mut data);
    unsafe { Shell_NotifyIconW(NIM_ADD, &data) };
    data.Anonymous.uVersion = NOTIFYICON_VERSION_4;
    unsafe { Shell_NotifyIconW(NIM_SETVERSION, &data) };
}

/// Updates the line under the name in the tooltip and the menu, and the dot on the icon.
pub fn set_status(text: &str, waiting: bool) {
    let changed_text = match STATUS.lock() {
        Ok(mut current) if *current != text => {
            *current = text.to_string();
            true
        }
        _ => false,
    };
    let changed_icon = WAITING.swap(waiting, Ordering::Relaxed) != waiting;
    if let (Some(&tray), true) = (TRAY.get(), changed_text || changed_icon) {
        let mut data = icon_data(tray as HWND);
        data.uFlags = NIF_ICON;
        data.hIcon = icon(waiting);
        tooltip(&mut data);
        unsafe { Shell_NotifyIconW(NIM_MODIFY, &data) };
    }
}

/// Unpackaged apps need their notification identity in the registry. It sits in
/// HKCU, where an unelevated agent can rename it; that changes only the name shown
/// on notifications, never what the approver verifies or signs.
fn register_aumid() {
    let (key_path, name, value) = (wide(&format!(r"Software\Classes\AppUserModelId\{AUMID}")), wide("DisplayName"), wide("PeerSudo 承認"));
    let mut key = null_mut();
    unsafe {
        let created = RegCreateKeyExW(HKEY_CURRENT_USER, key_path.as_ptr(), 0, null(), REG_OPTION_NON_VOLATILE, KEY_SET_VALUE, null(), &mut key, null_mut());
        if created == 0 {
            RegSetValueExW(key, name.as_ptr(), 0, REG_SZ, value.as_ptr().cast(), (value.len() * 2) as u32);
            RegCloseKey(key);
        }
    }
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

/// A Windows notification; clicking it opens the window. Callable from any thread.
pub fn notify(title: &str, text: &str) {
    let show = || -> windows::core::Result<()> {
        let xml = XmlDocument::new()?;
        let body = format!(
            r#"<toast><visual><binding template="ToastGeneric"><text>{}</text><text>{}</text></binding></visual></toast>"#,
            escape(title),
            escape(text)
        );
        xml.LoadXml(&HSTRING::from(body))?;
        let toast = ToastNotification::CreateToastNotification(&xml)?;
        toast.Activated(&TypedEventHandler::new(|_, _| {
            show_main();
            Ok(())
        }))?;
        ToastNotificationManager::CreateToastNotifierWithId(&HSTRING::from(AUMID))?.Show(&toast)?;
        if let Ok(mut toasts) = TOASTS.lock() {
            toasts.push(toast);
            let excess = toasts.len().saturating_sub(20);
            toasts.drain(..excess);
        }
        Ok(())
    };
    let _ = show();
}

pub fn show_main() {
    let Some(&main) = MAIN.get() else { return };
    let hwnd = main as HWND;
    unsafe {
        ShowWindowAsync(hwnd, if IsIconic(hwnd) != 0 { SW_RESTORE } else { SW_SHOW });
        SetForegroundWindow(hwnd);
    }
}

pub fn hide_main() {
    if let Some(&main) = MAIN.get() {
        unsafe { ShowWindowAsync(main as HWND, SW_HIDE) };
    }
}

unsafe extern "system" fn window_proc(hwnd: HWND, message: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    match message {
        // NOTIFYICON_VERSION_4: the event is in the low word of lparam.
        CALLBACK => match (lparam & 0xFFFF) as u32 {
            NIN_SELECT | NIN_KEYSELECT => show_main(),
            WM_CONTEXTMENU => unsafe { menu(hwnd) },
            _ => {}
        },
        WM_COMMAND => match wparam & 0xFFFF {
            OPEN => show_main(),
            EXIT => {
                unsafe { Shell_NotifyIconW(NIM_DELETE, &icon_data(hwnd)) };
                std::process::exit(0);
            }
            _ => {}
        },
        m if Some(&m) == TASKBAR_CREATED.get() => unsafe { add_icon(hwnd) },
        _ => return unsafe { DefWindowProcW(hwnd, message, wparam, lparam) },
    }
    0
}

unsafe fn menu(hwnd: HWND) {
    unsafe {
        let menu = CreatePopupMenu();
        AppendMenuW(menu, MF_STRING | MF_GRAYED, 0, wide("PeerSudo 承認（動作中）").as_ptr());
        AppendMenuW(menu, MF_STRING | MF_GRAYED, 0, wide(&status()).as_ptr());
        AppendMenuW(menu, MF_SEPARATOR, 0, null());
        AppendMenuW(menu, MF_STRING, OPEN, wide("開く").as_ptr());
        AppendMenuW(menu, MF_STRING, EXIT, wide("終了").as_ptr());
        SetMenuDefaultItem(menu, OPEN as u32, 0);
        let mut at = POINT { x: 0, y: 0 };
        GetCursorPos(&mut at);
        // Without this the menu stays open after a click elsewhere.
        SetForegroundWindow(hwnd);
        TrackPopupMenu(menu, TPM_RIGHTBUTTON, at.x, at.y, 0, hwnd, null());
        DestroyMenu(menu);
    }
}
