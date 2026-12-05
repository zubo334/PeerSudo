//! peersudo-broker-ui: enrolls approver devices on this host's broker. It runs
//! elevated, so an agent running unelevated as the same user cannot press its
//! buttons, and its window is kept out of screen capture, so that agent cannot
//! read the pairing QR either.

#![windows_subsystem = "windows"]

#[cfg(not(windows))]
compile_error!("peersudo-broker-ui runs on Windows only");

use std::path::PathBuf;
use std::ptr::null_mut;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use eframe::egui::{self, FontFamily, RichText};
use peersudo_broker_ui::{Arrival, Pairing, pairing, token};
use peersudo_core::{Approver, Config, Store, Vouch};
use peersudo_protocol::{self as proto, Hash, Id, PrivateKey, PublicKey};
use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use reqwest::blocking::Client;
use serde::Deserialize;
use tungstenite::stream::MaybeTlsStream;
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::LibraryLoader::{
    LOAD_LIBRARY_SEARCH_APPLICATION_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32, SetDefaultDllDirectories,
};
use windows_sys::Win32::UI::Shell::{FOLDERID_Fonts, FOLDERID_ProgramData, SHGetKnownFolderPath};
use windows_sys::Win32::UI::WindowsAndMessaging::{SetWindowDisplayAffinity, WDA_EXCLUDEFROMCAPTURE};
use windows_sys::core::GUID;

/// The relay sends a heartbeat every 30 seconds, so this long without a frame means the connection is dead.
const IDLE: Duration = Duration::from_secs(75);

/// What the relay thread has seen.
#[derive(Default)]
struct Relayed {
    arrivals: Vec<Arrival>,
    error: Option<String>,
}

fn lock(relayed: &Mutex<Relayed>) -> MutexGuard<'_, Relayed> {
    relayed.lock().unwrap_or_else(PoisonError::into_inner)
}

struct App {
    config: Config,
    broker: PublicKey,
    store: Store,
    relayed: Arc<Mutex<Relayed>>,
    /// The one-time secret in the QR on screen, replaced once a device is enrolled with it.
    secret: Id,
    qr: Option<egui::TextureHandle>,
    /// Without this the QR is not shown at all.
    hidden_from_capture: bool,
    approvers: Vec<Approver>,
    confirm_revoke: Option<Hash>,
    /// (text, is an error)
    notice: Option<(String, bool)>,
}

fn main() -> eframe::Result {
    // Libraries loaded after start come only from System32 and the install folder, never from PATH.
    unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32 | LOAD_LIBRARY_SEARCH_APPLICATION_DIR) };
    let opened = open();
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default().with_title("PeerSudo broker").with_inner_size([520.0, 760.0]),
        ..Default::default()
    };
    eframe::run_native(
        "PeerSudo broker",
        options,
        Box::new(move |cc| {
            cc.egui_ctx.set_fonts(fonts());
            let hidden = matches!(cc.window_handle().map(|h| h.as_raw()),
                Ok(RawWindowHandle::Win32(w)) if unsafe { SetWindowDisplayAffinity(w.hwnd.get() as _, WDA_EXCLUDEFROMCAPTURE) } != 0);
            Ok(match opened {
                Ok((config, key, store)) => Box::new(App::new(cc.egui_ctx.clone(), config, &key, store, hidden)),
                Err(e) => Box::new(Failed(format!("{e:#}"))) as Box<dyn eframe::App>,
            })
        }),
    )
}

/// The process runs elevated while an agent may run unelevated as the same
/// user, so folders come from the system, never from environment variables.
fn known_folder(id: &GUID) -> Result<PathBuf> {
    let mut path = null_mut();
    let hr = unsafe { SHGetKnownFolderPath(id, 0, null_mut(), &mut path) };
    if hr != 0 {
        bail!("SHGetKnownFolderPath: 0x{:08x}", hr as u32);
    }
    let len = (0..).take_while(|&i| unsafe { *path.add(i) } != 0).count();
    let folder = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(path, len) });
    unsafe { CoTaskMemFree(path.cast()) };
    Ok(folder.into())
}

/// The broker's data directory, as `peersudo-broker init` made it.
fn open() -> Result<(Config, PrivateKey, Store)> {
    let dir = known_folder(&FOLDERID_ProgramData)?.join("PeerSudo");
    let config = Config::load(&dir.join("peersudo.toml")).map_err(anyhow::Error::msg)?;
    let key = std::fs::read(dir.join("broker.key")).context("read broker.key")?;
    let key = PrivateKey::from_slice(&key).context("broker.key is not a P-256 private key")?;
    let store = Store::open(&dir.join("broker.db"), key.clone(), &config.deployment_id, &config.host_id)?;
    Ok((config, key, store))
}

/// Japanese needs a system font; egui's own fonts stay first for Latin text.
fn fonts() -> egui::FontDefinitions {
    let mut fonts = egui::FontDefinitions::default();
    let Ok(dir) = known_folder(&FOLDERID_Fonts) else { return fonts };
    for (name, file, families) in [
        ("ms-gothic", "msgothic.ttc", &[FontFamily::Monospace][..]),
        ("yu-gothic", "YuGothM.ttc", &[FontFamily::Proportional, FontFamily::Monospace][..]),
    ] {
        if let Ok(bytes) = std::fs::read(dir.join(file)) {
            fonts.font_data.insert(name.into(), Arc::new(egui::FontData::from_owned(bytes)));
            for family in families {
                fonts.families.entry(family.clone()).or_default().push(name.into());
            }
        }
    }
    fonts
}

struct Failed(String);

impl eframe::App for Failed {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        egui::CentralPanel::default().show(ctx, |ui| {
            ui.colored_label(ui.visuals().error_fg_color, "起動できませんでした");
            ui.label(&self.0);
        });
    }
}

impl App {
    fn new(ctx: egui::Context, config: Config, key: &PrivateKey, store: Store, hidden_from_capture: bool) -> App {
        let relayed = Arc::new(Mutex::new(Relayed::default()));
        if let Some(relay) = config.relay.clone() {
            let relayed = relayed.clone();
            std::thread::spawn(move || follow_relay(relay.trim_end_matches('/'), &relayed, &ctx));
        }
        let mut app = App {
            config,
            broker: *key.verifying_key(),
            store,
            relayed,
            secret: proto::random_id(),
            qr: None,
            hidden_from_capture,
            approvers: Vec::new(),
            confirm_revoke: None,
            notice: None,
        };
        app.reload_approvers();
        app
    }

    fn reload_approvers(&mut self) {
        match self.store.approvers() {
            Ok(approvers) => self.approvers = approvers,
            Err(e) => self.notice = Some((format!("登録済みの端末を読めませんでした: {e}"), true)),
        }
    }

    fn new_secret(&mut self) {
        self.secret = proto::random_id();
        self.qr = None;
    }

    fn enroll(&mut self, cose: &[u8]) {
        self.notice = Some(match self.store.enroll(cose, Vouch::Pairing(&self.secret)) {
            Ok(key_id) => {
                self.new_secret();
                (format!("登録しました（鍵 {}…）。", &hex::encode(key_id)[..16]), false)
            }
            Err(e) => (format!("登録できませんでした: {e}"), true),
        });
        self.reload_approvers();
    }

    fn revoke(&mut self, key_id: &Hash) {
        self.confirm_revoke = None;
        self.notice = Some(match self.store.revoke(key_id) {
            Ok(()) => ("取り消しました。待っていた要求も無効になりました。".into(), false),
            Err(e) => (format!("取り消せませんでした: {e}"), true),
        });
        self.reload_approvers();
    }

    fn pairing_ui(&mut self, ui: &mut egui::Ui) {
        let error = ui.visuals().error_fg_color;
        let Some(relay) = &self.config.relay else {
            ui.colored_label(error, "peersudo.toml に relay = \"https://…\" の行を書いてから、開き直してください。");
            return;
        };
        if !self.hidden_from_capture {
            ui.colored_label(error, "このウィンドウを画面キャプチャから外せなかったので、QR は出しません。");
            return;
        }
        let texture = self.qr.get_or_insert_with(|| {
            let text = token(&self.config.deployment_id, &self.config.host_id, &self.broker, relay, &self.secret);
            qr_texture(ui.ctx(), &text)
        });
        ui.label("スマホの PeerSudo の設定で「QR コードを読み取る」を押し、この QR を読んでください。");
        ui.image((texture.id(), egui::vec2(300.0, 300.0)));
        let mut enroll = None;
        let relayed = lock(&self.relayed);
        match pairing(&relayed.arrivals, &self.secret) {
            Pairing::Waiting => {
                ui.label("端末から届くのを待っています…");
            }
            Pairing::One(arrival) => {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&arrival.candidate.label).strong());
                    ui.monospace(format!("鍵 {}…", &hex::encode(arrival.key_id)[..16]));
                    if self.approvers.iter().any(|a| a.key_id == arrival.key_id && !a.revoked) {
                        ui.label("登録済み");
                    } else if ui.button("登録").clicked() {
                        enroll = Some(arrival.cose.clone());
                    }
                });
            }
            Pairing::Leaked(n) => {
                ui.colored_label(
                    error,
                    format!("この QR から {n} 台が届きました。QR を読んだ何かが混ざっているかもしれないので登録できません。QR を作り直してください。"),
                );
            }
        }
        if let Some(e) = &relayed.error {
            ui.colored_label(error, format!("Relay: {e}"));
        }
        drop(relayed);
        if ui.button("QR を作り直す").clicked() {
            self.new_secret();
        }
        if let Some(cose) = enroll {
            self.enroll(&cose);
        }
    }

    fn approvers_ui(&mut self, ui: &mut egui::Ui) {
        let mut revoke = None;
        for a in &self.approvers {
            ui.horizontal(|ui| {
                let text = format!("{}  {}…", a.label, &hex::encode(a.key_id)[..16]);
                if a.revoked {
                    ui.weak(format!("{text}（取り消し済み）"));
                } else if self.confirm_revoke == Some(a.key_id) {
                    ui.label(text);
                    if ui.button("本当に取り消す").clicked() {
                        revoke = Some(a.key_id);
                    }
                    if ui.button("やめる").clicked() {
                        self.confirm_revoke = None;
                    }
                } else {
                    ui.label(text);
                    if ui.button("取り消す").clicked() {
                        self.confirm_revoke = Some(a.key_id);
                    }
                }
            });
        }
        if let Some(key_id) = revoke {
            self.revoke(&key_id);
        }
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        egui::CentralPanel::default().show(ctx, |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| {
                ui.heading(format!("{}（{}）", self.config.host_id, self.config.deployment_id));
                if let Some((text, is_error)) = &self.notice {
                    let color = if *is_error { ui.visuals().error_fg_color } else { ui.visuals().text_color() };
                    ui.colored_label(color, text);
                }
                ui.separator();
                ui.label(RichText::new("端末を追加").strong());
                self.pairing_ui(ui);
                ui.separator();
                ui.label(RichText::new("登録済みの承認端末").strong());
                self.approvers_ui(ui);
            });
        });
    }
}

/// Black modules on white with the quiet zone scanners need, drawn pixel-exact.
fn qr_texture(ctx: &egui::Context, text: &str) -> egui::TextureHandle {
    const QUIET: usize = 4;
    let code = qrcode::QrCode::with_error_correction_level(text, qrcode::EcLevel::L).expect("the pairing token fits a QR code");
    let (width, colors) = (code.width(), code.to_colors());
    let size = width + 2 * QUIET;
    let mut rgba = vec![255; size * size * 4];
    for (i, color) in colors.iter().enumerate() {
        if *color == qrcode::Color::Dark {
            let at = ((i / width + QUIET) * size + i % width + QUIET) * 4;
            rgba[at..at + 3].fill(0);
        }
    }
    let image = egui::ColorImage::from_rgba_unmultiplied([size, size], &rgba);
    ctx.load_texture("pairing-qr", image, egui::TextureOptions::NEAREST)
}

#[derive(Deserialize)]
struct Messages {
    messages: Vec<String>,
}

/// Keeps `relayed` up to date with the relay's candidates: fetched on every
/// connection and whenever the event stream says a candidate arrived.
fn follow_relay(base: &str, relayed: &Mutex<Relayed>, ctx: &egui::Context) {
    // No proxy: the environment of an elevated process is the user's to change.
    let http = match Client::builder().no_proxy().connect_timeout(Duration::from_secs(10)).timeout(Duration::from_secs(30)).build() {
        Ok(http) => http,
        Err(e) => {
            lock(relayed).error = Some(e.to_string());
            return;
        }
    };
    let fetch = || -> Result<()> {
        let list: Messages = http.get(format!("{base}/v1/enrollment/candidates")).send()?.error_for_status()?.json()?;
        let arrivals = list.messages.iter().filter_map(|m| Arrival::parse(B64.decode(m).ok()?)).collect();
        *lock(relayed) = Relayed { arrivals, error: None };
        ctx.request_repaint();
        Ok(())
    };
    let url = format!("{}/v1/events", base.replacen("http", "ws", 1));
    let mut backoff = Duration::from_secs(1);
    loop {
        let started = Instant::now();
        if let Err(e) = listen(&url, &fetch) {
            lock(relayed).error = Some(format!("{e:#}"));
            ctx.request_repaint();
        }
        if started.elapsed() > IDLE {
            backoff = Duration::from_secs(1);
        }
        std::thread::sleep(backoff);
        backoff = (backoff * 2).min(Duration::from_secs(30));
    }
}

fn listen(url: &str, fetch: &impl Fn() -> Result<()>) -> Result<()> {
    let (mut ws, _) = tungstenite::connect(url)?;
    match ws.get_ref() {
        MaybeTlsStream::Plain(s) => s.set_read_timeout(Some(IDLE))?,
        MaybeTlsStream::NativeTls(s) => s.get_ref().set_read_timeout(Some(IDLE))?,
        _ => {}
    }
    fetch()?;
    loop {
        if let tungstenite::Message::Text(t) = ws.read()?
            && serde_json::from_str::<serde_json::Value>(&t).is_ok_and(|v| v["kind"] == "candidate" || v["kind"] == "resync")
        {
            fetch()?;
        }
    }
}
