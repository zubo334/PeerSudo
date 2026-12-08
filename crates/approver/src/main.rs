//! peersudo-approver: approves PeerSudo requests from a PC. It runs elevated and
//! signs with a TPM machine key that only Administrators can use, so an agent
//! running unelevated as the same user can neither sign nor change what is shown.

#![windows_subsystem = "windows"]

#[cfg(not(windows))]
compile_error!("peersudo-approver runs on Windows only");

mod tray;
mod win;

use std::collections::{HashMap, HashSet};
use std::io::ErrorKind;
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use eframe::egui::{self, FontFamily, RichText};
use peersudo_protocol::{self as proto, ApprovalDecision, EnrollmentCandidate, Operation, PublicKey, Verdict};
use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use tungstenite::Message;
use tungstenite::stream::MaybeTlsStream;

use peersudo_approver::approval::{self, HistoryEntry, Pending, Pin, Relay, Settings, reveal, summary};
use peersudo_approver::icon;
use win::TpmKey;

const HISTORY_LIMIT: usize = 200;

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// Shared by the window and the background threads.
#[derive(Default)]
struct State {
    settings: Settings,
    pending: Vec<Pending>,
    relay_error: Option<String>,
    /// Request ID to (broker's latest receipt, whether it can still change).
    outcomes: HashMap<String, (String, bool)>,
    busy: bool,
    /// (text, is an error)
    notice: Option<(String, bool)>,
}

fn lock(state: &Mutex<State>) -> MutexGuard<'_, State> {
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

#[derive(Clone, Copy, PartialEq)]
enum Tab {
    Requests,
    History,
    Setup,
}

struct App {
    ctx: egui::Context,
    dir: PathBuf,
    state: Arc<Mutex<State>>,
    /// Tells the relay thread to fetch again (or reconnect, if the URL changed).
    wake: mpsc::Sender<()>,
    tab: Tab,
    selected: Option<String>,
    key: Option<PublicKey>,
    relay_input: String,
    label_input: String,
    token_input: String,
    confirm_delete: bool,
    autostart: bool,
    /// Started at logon: hide once eframe has shown the window after its first frame.
    start_hidden: bool,
    told_about_tray: bool,
}

fn main() -> eframe::Result {
    win::harden_dll_search();
    let background = std::env::args().any(|a| a == "--background");
    if tray::hand_over_to_running(background) {
        return Ok(());
    }
    let started = (|| -> Result<(PathBuf, Settings, Option<PublicKey>)> {
        let dir = win::state_dir()?;
        let settings = Settings::load(&dir)?;
        let key = TpmKey::open()?.map(|k| *k.public());
        Ok((dir, settings, key))
    })();
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("PeerSudo 承認")
            .with_inner_size([560.0, 680.0])
            .with_icon(egui::IconData { rgba: icon::rgba(64, false), width: 64, height: 64 }),
        ..Default::default()
    };
    eframe::run_native(
        "PeerSudo approver",
        options,
        Box::new(move |cc| {
            cc.egui_ctx.set_fonts(fonts());
            if let Ok(RawWindowHandle::Win32(window)) = cc.window_handle().map(|h| h.as_raw()) {
                tray::start(window.hwnd.get());
            }
            Ok(match started {
                Ok((dir, settings, key)) => {
                    let mut app = App::new(cc.egui_ctx.clone(), dir, settings, key);
                    app.start_hidden = background;
                    Box::new(app) as Box<dyn eframe::App>
                }
                Err(e) => Box::new(Failed(format!("{e:#}"))),
            })
        }),
    )
}

/// Japanese needs a system font; egui's own fonts stay first for Latin text.
fn fonts() -> egui::FontDefinitions {
    let mut fonts = egui::FontDefinitions::default();
    let Ok(dir) = win::fonts_dir() else { return fonts };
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
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        egui::CentralPanel::default().show(ui, |ui| {
            ui.colored_label(ui.visuals().error_fg_color, "起動できませんでした");
            ui.label(&self.0);
        });
    }
}

impl App {
    fn new(ctx: egui::Context, dir: PathBuf, settings: Settings, key: Option<PublicKey>) -> App {
        let relay_input = settings.relay_url.clone();
        // Only a default for an editable label: the broker's admin checks the fingerprint, not this.
        let label_input = if settings.label.is_empty() { std::env::var("COMPUTERNAME").unwrap_or_default() } else { settings.label.clone() };
        let state = Arc::new(Mutex::new(State { settings, ..State::default() }));
        let (wake, woken) = mpsc::channel();
        let (relay_state, relay_ctx) = (state.clone(), ctx.clone());
        std::thread::spawn(move || follow_relay(&relay_state, &relay_ctx, &woken));
        App {
            ctx,
            dir,
            state,
            wake,
            tab: Tab::Requests,
            selected: None,
            key,
            relay_input,
            label_input,
            token_input: String::new(),
            confirm_delete: false,
            autostart: win::autostart_registered(),
            start_hidden: false,
            told_about_tray: false,
        }
    }

    fn save(&self, s: &mut State, done: &str) {
        s.notice = Some(match s.settings.save(&self.dir) {
            Ok(()) => (done.into(), false),
            Err(e) => (format!("保存できませんでした: {e:#}"), true),
        });
        let _ = self.wake.send(());
    }

    /// Runs `work` off the UI thread, since Windows Hello waits for the user.
    /// `work` takes the lock only to record its result; its return value is the notice.
    fn spawn(&self, s: &mut State, work: impl FnOnce(&Mutex<State>) -> (String, bool) + Send + 'static) {
        s.busy = true;
        s.notice = None;
        let (state, ctx) = (self.state.clone(), self.ctx.clone());
        std::thread::spawn(move || {
            let notice = work(&state);
            let mut s = lock(&state);
            s.busy = false;
            s.notice = Some(notice);
            drop(s);
            ctx.request_repaint();
        });
    }

    /// Approve and reject are both signed after Windows Hello (spec 12.2).
    fn decide(&mut self, s: &mut State, p: Pending, approve: bool) {
        self.selected = None;
        let (dir, relay_url, wake) = (self.dir.clone(), s.settings.relay_url.clone(), self.wake.clone());
        self.spawn(s, move |state| {
            let verb = if approve { "承認" } else { "拒否" };
            let sent = (|| -> Result<()> {
                let key = TpmKey::open()?.context("承認用の鍵がありません。設定で作ってください。")?;
                win::verify_user(&format!("PeerSudo: 要求を{verb}\n{}: {}", p.pin.host_id, summary(&p.request.operation)))?;
                let verdict = if approve { Verdict::Approve } else { Verdict::Reject };
                let decision = ApprovalDecision::for_request(&p.request, p.digest, key.public(), verdict);
                let cose = proto::sign_with(key.public(), &decision, |bytes| key.sign(bytes))?;
                Relay::new(&relay_url)?.post_decision(&p.request_id, &cose)
            })();
            if let Err(e) = sent {
                return (format!("{verb}を送れませんでした: {e:#}"), true);
            }
            let mut s = lock(state);
            let entry = HistoryEntry {
                request_id: p.request_id.clone(),
                host_id: p.pin.host_id.clone(),
                deployment_id: p.pin.deployment_id.clone(),
                operation: history_text(&p.request.operation),
                approved: approve,
                at: now(),
            };
            s.settings.history.insert(0, entry);
            s.settings.history.truncate(HISTORY_LIMIT);
            let _ = wake.send(());
            match s.settings.save(&dir) {
                Ok(()) => (format!("{verb}を送りました。"), false),
                Err(e) => (format!("{verb}を送りましたが、履歴を保存できませんでした: {e:#}"), true),
            }
        });
    }

    fn enroll(&mut self, s: &mut State) {
        s.settings.label = self.label_input.trim().to_string();
        let (label, relay_url) = (s.settings.label.clone(), s.settings.relay_url.clone());
        if let Err(e) = s.settings.save(&self.dir) {
            s.notice = Some((format!("保存できませんでした: {e:#}"), true));
            return;
        }
        self.spawn(s, move |_| {
            let sent = (|| -> Result<()> {
                let key = TpmKey::open()?.context("承認用の鍵がありません。")?;
                win::verify_user("PeerSudo: このPCを承認者として登録します")?;
                let candidate = EnrollmentCandidate::new(key.public(), &label);
                let cose = proto::sign_with(key.public(), &candidate, |bytes| key.sign(bytes))?;
                Relay::new(&relay_url)?.post_candidate(&cose)
            })();
            match sent {
                Ok(()) => ("送りました。ホストで fingerprint を照らして登録してください。".into(), false),
                Err(e) => (format!("送れませんでした: {e:#}"), true),
            }
        });
    }

    fn add_broker(&mut self, s: &mut State) {
        match Pin::from_token(&self.token_input) {
            Ok((pin, relay)) => {
                let short = pin.key().map(|k| hex::encode(proto::key_id(&k))[..16].to_string()).unwrap_or_default();
                s.settings.pins.retain(|p| p.broker_public_key != pin.broker_public_key);
                s.settings.pins.push(pin);
                self.token_input.clear();
                // Only fills an empty setting: one app talks to one Relay for every broker.
                let hint = relay.filter(|_| s.settings.relay_url.is_empty());
                if let Some(url) = &hint {
                    s.settings.relay_url = url.clone();
                    self.relay_input = url.clone();
                }
                let note = hint.map(|u| format!(" Relay も {u} に設定しました。")).unwrap_or_default();
                self.save(s, &format!("追加しました。broker の fingerprint: {short}…{note}"));
            }
            Err(e) => s.notice = Some((format!("読み取れませんでした: {e:#}"), true)),
        }
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        // Keeps the countdowns moving.
        ctx.request_repaint_after(Duration::from_secs(1));
        // Closing hides the window; the tray icon opens it again or quits.
        if ctx.input(|i| i.viewport().close_requested()) {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            tray::hide_main();
            if !std::mem::replace(&mut self.told_about_tray, true) {
                tray::notify("PeerSudo 承認", "通知領域で動き続けます。終了するときは、アイコンを右クリックしてください。");
            }
        }
        if std::mem::take(&mut self.start_hidden) {
            tray::hide_main();
        }
        let state = self.state.clone();
        let mut s = lock(&state);
        let decided: HashSet<&String> = s.settings.history.iter().map(|h| &h.request_id).collect();
        // The relay lists a request until the broker's receipt lands; do not offer it twice.
        let visible: Vec<Pending> =
            s.pending.iter().filter(|p| !decided.contains(&p.request_id) && seconds_left(p) > 0).cloned().collect();
        egui::Panel::top("tabs").show(ui, |ui| {
            ui.horizontal(|ui| {
                for (tab, name) in [(Tab::Requests, "要求"), (Tab::History, "履歴"), (Tab::Setup, "設定")] {
                    ui.selectable_value(&mut self.tab, tab, RichText::new(name).size(16.0));
                }
            });
        });
        if s.busy || s.notice.is_some() {
            egui::Panel::bottom("notice").show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    if s.busy {
                        ui.spinner();
                        ui.label("Windows Hello で確認しています…");
                    } else if let Some((text, error)) = &s.notice {
                        let color = if *error { ui.visuals().error_fg_color } else { ui.visuals().text_color() };
                        ui.colored_label(color, text);
                    }
                });
            });
        }
        egui::CentralPanel::default().show(ui, |ui| {
            egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| match self.tab {
                Tab::Requests => self.requests(ui, &mut s, &visible),
                Tab::History => history(ui, &s),
                Tab::Setup => self.setup(ui, &mut s),
            });
        });
    }
}

impl App {
    fn requests(&mut self, ui: &mut egui::Ui, s: &mut State, visible: &[Pending]) {
        let error = ui.visuals().error_fg_color;
        if let Some(id) = self.selected.clone() {
            match visible.iter().find(|p| p.request_id == id) {
                Some(p) => return self.detail(ui, s, p.clone()),
                None => self.selected = None,
            }
        }
        if let Some(e) = &s.relay_error {
            ui.colored_label(error, e);
        } else if visible.is_empty() {
            ui.label("承認待ちの要求はありません。");
        }
        for p in visible {
            egui::Frame::group(ui.style()).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(RichText::new(summary(&p.request.operation)).strong().size(16.0));
                if matches!(&p.request.operation, Operation::ProcessRun(run) if !run.listed) {
                    ui.colored_label(error, "ポリシーに登録されていないプログラム");
                }
                ui.label(format!("{}（{}）", p.pin.host_id, p.pin.deployment_id));
                ui.label(format!("残り {} 秒", seconds_left(p)));
                if ui.button("内容を見る").clicked() {
                    self.selected = Some(p.request_id.clone());
                }
            });
        }
    }

    fn detail(&mut self, ui: &mut egui::Ui, s: &mut State, p: Pending) {
        let error = ui.visuals().error_fg_color;
        if ui.button("← 一覧に戻る").clicked() {
            self.selected = None;
        }
        ui.heading(summary(&p.request.operation));
        field(ui, "ホスト", &format!("{}（{}）", p.pin.host_id, p.pin.deployment_id));
        match &p.request.operation {
            Operation::ServiceRestart { service_name } => field(ui, "操作", &format!("windows.service.restart {service_name}")),
            Operation::ProcessRun(run) => {
                if !run.listed {
                    ui.colored_label(
                        error,
                        RichText::new("ホストのポリシーに登録されていないプログラムです。承認すると、任意のプログラムを管理者として動かすことになります。").strong(),
                    );
                }
                ui.colored_label(error, "このプログラムを、要求したユーザーの管理者権限で実行します。何をするかは、実行ファイルとコマンドラインで判断してください。");
                ui.add_space(4.0);
                field(ui, if run.script.is_some() { "インタプリタ" } else { "実行ファイル" }, &reveal(&run.executable));
                field(ui, "ファイルの指紋（SHA-256）", &hex::encode(run.executable_digest)[..16]);
                if let Some(script) = &run.script {
                    if let Some(summary) = &script.summary {
                        ui.label(RichText::new("要求者による要約（PeerSudo は本文と合っているかを確かめていません）").small().weak());
                        egui::Frame::group(ui.style()).show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.add(egui::Label::new(reveal(summary)).wrap());
                        });
                    }
                    field(ui, "スクリプト（全文）", &reveal(&script.text));
                }
                field(ui, "コマンドライン", &reveal(&run.command_line));
                if let Some(stdin) = &run.stdin {
                    field(ui, "標準入力（全部）", &reveal(stdin));
                }
                field(ui, "作業フォルダ", &reveal(&run.working_directory));
            }
        }
        field(ui, "要求したユーザー", &p.request.caller.user_sid);
        field(ui, "要求 ID", &p.request_id);
        field(ui, "内容の指紋", &hex::encode(p.digest)[..16]);
        field(ui, "期限", &format!("残り {} 秒", seconds_left(&p)));
        ui.separator();
        ui.horizontal(|ui| {
            let enabled = !s.busy;
            if ui.add_enabled(enabled, egui::Button::new(RichText::new("承認").strong().size(16.0))).clicked() {
                self.decide(s, p.clone(), true);
            }
            if ui.add_enabled(enabled, egui::Button::new(RichText::new("拒否").size(16.0))).clicked() {
                self.decide(s, p.clone(), false);
            }
        });
    }

    fn setup(&mut self, ui: &mut egui::Ui, s: &mut State) {
        let error = ui.visuals().error_fg_color;
        ui.heading("Relay");
        ui.add(egui::TextEdit::singleline(&mut self.relay_input).hint_text("https://relay.example.ts.net").desired_width(f32::INFINITY));
        if ui.button("保存").clicked() {
            s.settings.relay_url = self.relay_input.trim().to_string();
            self.save(s, "保存しました。");
        }
        ui.separator();

        ui.heading("起動");
        let mut autostart = self.autostart;
        if ui.checkbox(&mut autostart, "ログオン時に起動して、通知領域で待つ").changed() {
            match win::set_autostart(autostart, &self.dir) {
                Ok(()) => {
                    self.autostart = autostart;
                    s.notice = Some((if autostart { "登録しました。" } else { "外しました。" }.into(), false));
                }
                Err(e) => s.notice = Some((format!("変えられませんでした: {e:#}"), true)),
            }
        }
        ui.label(RichText::new("タスク スケジューラに、最上位の特権で動くタスク「PeerSudo Approver」を作ります。").small().weak());
        ui.separator();

        ui.heading("承認用の鍵");
        match self.key {
            None => {
                ui.label("この PC の TPM に、管理者だけが使える鍵を作ります。");
                if ui.add_enabled(!s.busy, egui::Button::new("鍵を作る")).clicked() {
                    match TpmKey::create() {
                        Ok(key) => self.key = Some(*key.public()),
                        Err(e) => s.notice = Some((format!("鍵を作れませんでした: {e:#}"), true)),
                    }
                }
            }
            Some(key) => {
                field(ui, "fingerprint（ホストでの登録時に照らす）", &fingerprint(&key));
                field(ui, "鍵の保管場所", "TPM（この PC の管理者だけが使えるマシン鍵）");
                ui.label("端末名");
                ui.text_edit_singleline(&mut self.label_input);
                if ui.add_enabled(!s.busy, egui::Button::new("登録候補を Relay に送る")).clicked() {
                    self.enroll(s);
                }
                ui.checkbox(&mut self.confirm_delete, "鍵を削除する（登録し直しが必要）");
                if self.confirm_delete && ui.add(egui::Button::new(RichText::new("削除").color(error))).clicked() {
                    match TpmKey::open().and_then(|k| k.context("鍵がありません")?.delete()) {
                        Ok(()) => self.key = None,
                        Err(e) => s.notice = Some((format!("削除できませんでした: {e:#}"), true)),
                    }
                    self.confirm_delete = false;
                }
            }
        }
        ui.separator();

        ui.heading("信頼する broker");
        let mut remove = None;
        for (i, pin) in s.settings.pins.iter().enumerate() {
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.label(format!("{}（{}）", pin.host_id, pin.deployment_id));
                    let short = pin.key().map(|k| hex::encode(proto::key_id(&k))[..16].to_string()).unwrap_or_default();
                    ui.monospace(format!("{short}…"));
                });
                if ui.button("外す").clicked() {
                    remove = Some(i);
                }
            });
        }
        if let Some(i) = remove {
            s.settings.pins.remove(i);
            self.save(s, "外しました。");
        }
        ui.label("peersudo-broker identity が出した文字列");
        ui.add(egui::TextEdit::multiline(&mut self.token_input).desired_rows(3).desired_width(f32::INFINITY));
        if ui.button("broker を追加").clicked() {
            self.add_broker(s);
        }
    }
}

fn history(ui: &mut egui::Ui, s: &State) {
    if s.settings.history.is_empty() {
        ui.label("まだ承認・拒否した要求はありません。");
    }
    for h in &s.settings.history {
        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.add(egui::Label::new(RichText::new(reveal(&h.operation)).strong()).wrap());
            ui.label(format!("{}・{}・{}", h.host_id, if h.approved { "承認" } else { "拒否" }, ago(h.at)));
            let outcome = s.outcomes.get(&h.request_id).map_or("確認中…", |(text, _)| text);
            ui.label(format!("broker の記録: {outcome}"));
        });
    }
}

/// The relay sends a heartbeat every 30 seconds, so this long without a frame means the connection is dead.
const IDLE: Duration = Duration::from_secs(75);
/// How often a quiet connection stops reading to look at `wake` and expiries.
const TICK: Duration = Duration::from_secs(5);

/// Fetches when the relay's `/v1/events` says something changed, on each
/// (re)connection, on `wake` and when a shown request expires; never on a timer.
fn follow_relay(state: &Mutex<State>, ctx: &egui::Context, wake: &Receiver<()>) {
    let mut seen = HashSet::new();
    let mut backoff = Duration::from_secs(1);
    loop {
        let url = lock(state).settings.relay_url.trim_end_matches('/').to_string();
        let started = Instant::now();
        let (error, status) = if url.is_empty() {
            ("設定で Relay の URL を入れてください。".to_string(), "Relay が未設定")
        } else {
            match session(state, ctx, wake, &url, &mut seen) {
                Ok(()) => continue,
                Err(e) => (format!("Relay に接続できません。Tailnet に接続しているか確認してください。\n{e:#}"), "Relay に接続できません"),
            }
        };
        let mut s = lock(state);
        s.pending.clear();
        s.relay_error = Some(error);
        drop(s);
        tray::set_status(status, false);
        ctx.request_repaint();
        if started.elapsed() > IDLE {
            backoff = Duration::from_secs(1);
        }
        // Waits out the backoff (with no URL, for the settings), starting over at once when they change.
        let woken = if url.is_empty() { wake.recv().map_err(|_| RecvTimeoutError::Disconnected) } else { wake.recv_timeout(backoff) };
        match woken {
            Ok(()) => backoff = Duration::from_secs(1),
            Err(RecvTimeoutError::Timeout) => backoff = (backoff * 2).min(Duration::from_secs(30)),
            Err(RecvTimeoutError::Disconnected) => return,
        }
    }
}

/// One connection. Ok when the relay URL changed; Err when it failed or dropped.
fn session(state: &Mutex<State>, ctx: &egui::Context, wake: &Receiver<()>, url: &str, seen: &mut HashSet<String>) -> Result<()> {
    let relay = Relay::new(url)?;
    let (mut ws, _) = tungstenite::connect(format!("{url}/v1/events").replacen("http", "ws", 1))?;
    match ws.get_ref() {
        MaybeTlsStream::Plain(s) => s.set_read_timeout(Some(TICK))?,
        MaybeTlsStream::NativeTls(s) => s.get_ref().set_read_timeout(Some(TICK))?,
        _ => {}
    }
    // Events sent while disconnected are lost, so fetch everything now.
    let mut expiry = refresh(state, ctx, &relay, seen)?;
    let mut heard = Instant::now();
    loop {
        let changed = match ws.read() {
            Ok(message) => {
                heard = Instant::now();
                // Anything but the heartbeat names a request that changed.
                matches!(&message, Message::Text(t) if serde_json::from_str::<serde_json::Value>(t).is_ok_and(|v| v["kind"] != "ping"))
            }
            Err(tungstenite::Error::Io(e)) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                if heard.elapsed() > IDLE {
                    bail!("the relay stopped answering");
                }
                let woken = wake.try_iter().count() > 0;
                if woken && lock(state).settings.relay_url.trim_end_matches('/') != url {
                    return Ok(());
                }
                woken || expiry.is_some_and(|at| now() >= at)
            }
            Err(e) => return Err(e.into()),
        };
        if changed {
            expiry = refresh(state, ctx, &relay, seen)?;
        }
    }
}

/// Fetches the pending requests and the receipts the history still waits for.
/// Returns when the next shown request expires.
fn refresh(state: &Mutex<State>, ctx: &egui::Context, relay: &Relay, seen: &mut HashSet<String>) -> Result<Option<u64>> {
    let settings = lock(state).settings.clone();
    let pending = approval::verify_pending(&settings.pins, relay.pending()?);
    let decided: HashSet<&String> = settings.history.iter().map(|h| &h.request_id).collect();
    let waiting: Vec<&Pending> = pending.iter().filter(|p| !decided.contains(&p.request_id) && seconds_left(p) > 0).collect();
    tray::set_status(&format!("承認待ち {} 件", waiting.len()), !waiting.is_empty());
    let expiry = waiting.iter().map(|p| p.request.expires_at).min();
    notify_new(&waiting, seen);
    let known = lock(state).outcomes.clone();
    let mut outcomes = HashMap::new();
    for h in settings.history.iter().take(20).filter(|h| known.get(&h.request_id).is_none_or(|(_, done)| !done)) {
        let pin = settings.pins.iter().find(|p| p.deployment_id == h.deployment_id && p.host_id == h.host_id);
        let outcome = match pin {
            None => ("broker が登録されていません".to_string(), true),
            Some(pin) => match relay.receipts(&h.request_id) {
                Ok(list) => approval::latest_receipt(pin, list).unwrap_or_else(|| ("結果待ち".into(), false)),
                Err(_) => ("結果を取得できません".into(), false),
            },
        };
        outcomes.insert(h.request_id.clone(), outcome);
    }
    let mut s = lock(state);
    s.pending = pending;
    s.relay_error = None;
    s.outcomes.extend(outcomes);
    drop(s);
    ctx.request_repaint();
    Ok(expiry)
}

/// One Windows notification for the requests not seen before, whether or not the window is open.
fn notify_new(waiting: &[&Pending], seen: &mut HashSet<String>) {
    let fresh: Vec<String> = waiting
        .iter()
        .filter(|p| seen.insert(p.request_id.clone()))
        .map(|p| format!("{}: {}", p.pin.host_id, summary(&p.request.operation)))
        .collect();
    match fresh.as_slice() {
        [] => {}
        [one] => tray::notify("承認待ちの要求", one),
        many => tray::notify(&format!("承認待ちの要求が {} 件", many.len()), &many.join("\n")),
    }
}

fn field(ui: &mut egui::Ui, name: &str, value: &str) {
    ui.label(RichText::new(name).small().weak());
    ui.add(egui::Label::new(RichText::new(value).monospace()).wrap());
    ui.add_space(4.0);
}

fn seconds_left(p: &Pending) -> u64 {
    p.request.expires_at.saturating_sub(now())
}

fn ago(at: u64) -> String {
    match now().saturating_sub(at) / 60 {
        0 => "たった今".into(),
        m if m < 60 => format!("{m} 分前"),
        m if m < 24 * 60 => format!("{} 時間前", m / 60),
        m => format!("{} 日前", m / (24 * 60)),
    }
}

fn fingerprint(key: &PublicKey) -> String {
    let hex = hex::encode(proto::key_id(key));
    hex.as_bytes().chunks(4).map(|c| String::from_utf8_lossy(c).into_owned()).collect::<Vec<_>>().join(" ")
}

fn history_text(op: &Operation) -> String {
    match op {
        Operation::ServiceRestart { service_name } => format!("windows.service.restart {service_name}"),
        Operation::ProcessRun(run) => run.command_line.clone(),
    }
}
