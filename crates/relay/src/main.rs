//! peersudo-relay: stores and forwards signed messages between brokers and
//! approvers. It is untrusted by design: it authorizes nothing and verifies no
//! signatures; it only parses enough to route. Access control is left to the
//! network in front of it (Tailscale Serve).

mod apns;
mod fcm;

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{DefaultBodyLimit, FromRef, Path, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use clap::Parser;
use peersudo_protocol::{
    self as proto, ApprovalDecision, ApprovalRequest, AuditEvent, BrokerReceipt, EnrollmentCandidate, Envelope, Id,
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;

#[derive(Parser)]
#[command(version, about = "PeerSudo approval relay")]
struct Args {
    #[arg(long, default_value = "127.0.0.1:8080")]
    listen: String,
    #[arg(long, default_value = "relay.sqlite")]
    db: String,
    /// Service account key of your Firebase project; without it no push notifications are sent.
    #[arg(long)]
    fcm_service_account: Option<String>,
    /// APNs auth key (.p8) for the iOS app; without it iPhones get no push notifications.
    #[arg(long, requires_all = ["apns_key_id", "apns_team_id", "apns_topic"])]
    apns_key: Option<String>,
    #[arg(long)]
    apns_key_id: Option<String>,
    #[arg(long)]
    apns_team_id: Option<String>,
    /// The iOS app's bundle ID.
    #[arg(long)]
    apns_topic: Option<String>,
}

// ponytail: one connection behind a mutex; move to a DB thread if requests ever queue up.
type Db = Arc<Mutex<Connection>>;

#[derive(Clone)]
struct App {
    db: Db,
    fcm: Option<Arc<fcm::Fcm>>,
    apns: Option<Arc<apns::Apns>>,
    /// `{"kind":…,"request_id":…}` for each new request, decision or receipt, and
    /// `{"kind":"candidate"}` for each new enrollment candidate, to `/v1/events`.
    events: broadcast::Sender<String>,
}

impl FromRef<App> for Db {
    fn from_ref(app: &App) -> Db {
        app.db.clone()
    }
}
type ApiError = (StatusCode, String);
type ApiResult<T> = Result<T, ApiError>;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS messages (
    digest BLOB PRIMARY KEY,
    kind TEXT NOT NULL,
    request_id BLOB,
    expires_at INTEGER,
    terminal INTEGER NOT NULL DEFAULT 0,
    message BLOB NOT NULL,
    received_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS messages_by_request ON messages (request_id, kind);
CREATE TABLE IF NOT EXISTS devices (id TEXT PRIMARY KEY, token TEXT NOT NULL, updated_at INTEGER NOT NULL);
";

/// A candidate is only needed while a device is being enrolled.
const CANDIDATE_TTL: u64 = 60 * 60;

fn drop_old_candidates(db: &Connection, now: u64) -> rusqlite::Result<usize> {
    db.execute("DELETE FROM messages WHERE kind = 'candidate' AND received_at <= ?1", [now.saturating_sub(CANDIDATE_TTL)])
}

#[derive(Deserialize)]
struct Body {
    message: String,
}

#[derive(Deserialize)]
struct DeviceToken {
    token: String,
}

#[derive(Serialize)]
struct Messages {
    messages: Vec<String>,
}

#[derive(Serialize)]
struct RequestEntry {
    request_id: String,
    message: String,
}

#[derive(Serialize)]
struct Requests {
    requests: Vec<RequestEntry>,
}

#[derive(Serialize)]
struct One {
    message: String,
}

fn bad(e: impl ToString) -> ApiError {
    (StatusCode::BAD_REQUEST, e.to_string())
}

fn internal(e: rusqlite::Error) -> ApiError {
    (StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
}

fn lock(db: &Db) -> MutexGuard<'_, Connection> {
    db.lock().unwrap_or_else(PoisonError::into_inner)
}

fn now_unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn parse_id(id: &str) -> ApiResult<Id> {
    hex::decode(id).ok().and_then(|b| b.try_into().ok()).ok_or_else(|| bad("request id must be 32 hex digits"))
}

#[derive(Clone, Copy)]
enum Kind {
    Request,
    Decision,
    Receipt,
    Audit,
    Candidate,
}

impl Kind {
    fn as_str(self) -> &'static str {
        match self {
            Kind::Request => "request",
            Kind::Decision => "decision",
            Kind::Receipt => "receipt",
            Kind::Audit => "audit",
            Kind::Candidate => "candidate",
        }
    }
}

/// Routing fields only. Signatures are checked by brokers and approvers.
struct Routing {
    request_id: Option<Id>,
    expires_at: Option<u64>,
    terminal: bool,
}

fn routing(kind: Kind, bytes: &[u8]) -> Result<Routing, proto::Error> {
    let env = Envelope::parse(bytes)?;
    let mut r = Routing { request_id: None, expires_at: None, terminal: false };
    match kind {
        Kind::Request => {
            let m: ApprovalRequest = env.decode()?;
            (r.request_id, r.expires_at) = (Some(m.request_id), Some(m.expires_at));
        }
        Kind::Decision => r.request_id = Some(env.decode::<ApprovalDecision>()?.request_id),
        Kind::Receipt => {
            let m: BrokerReceipt = env.decode()?;
            r.request_id = Some(m.request_id);
            r.terminal = proto::State::parse(&m.state).is_some_and(proto::State::is_terminal);
        }
        Kind::Audit => r.request_id = env.decode::<AuditEvent>()?.request_id,
        Kind::Candidate => {
            env.decode::<EnrollmentCandidate>()?;
        }
    }
    Ok(r)
}

/// Duplicate messages are ignored. That saves storage; it is not what stops
/// replays, the broker's one-time consumption does.
fn store(app: &App, kind: Kind, path_id: Option<&str>, body: Body) -> ApiResult<(StatusCode, Routing)> {
    let bytes = B64.decode(body.message.trim()).map_err(bad)?;
    let r = routing(kind, &bytes).map_err(bad)?;
    if let Some(id) = path_id
        && r.request_id != Some(parse_id(id)?)
    {
        return Err(bad("request id in the path does not match the message"));
    }
    let inserted = {
        let db = lock(&app.db);
        // Otherwise a resent candidate with the same bytes would be ignored as a duplicate of an expired one.
        if matches!(kind, Kind::Candidate) {
            drop_old_candidates(&db, now_unix()).map_err(internal)?;
        }
        db.execute(
            "INSERT OR IGNORE INTO messages (digest, kind, request_id, expires_at, terminal, message, received_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![proto::sha256(&bytes), kind.as_str(), r.request_id, r.expires_at, r.terminal, bytes, now_unix()],
        )
        .map_err(internal)?
    };
    if inserted == 1 {
        // No subscribers is fine: clients fetch everything when they connect.
        match (kind, r.request_id) {
            (Kind::Request | Kind::Decision | Kind::Receipt, Some(id)) => {
                let event = serde_json::json!({ "kind": kind.as_str(), "request_id": hex::encode(id) });
                let _ = app.events.send(event.to_string());
            }
            (Kind::Candidate, _) => {
                let _ = app.events.send(serde_json::json!({ "kind": kind.as_str() }).to_string());
            }
            _ => {}
        }
    }
    Ok((if inserted == 1 { StatusCode::CREATED } else { StatusCode::OK }, r))
}

fn stored(app: &App, kind: Kind, path_id: Option<&str>, body: Body) -> ApiResult<StatusCode> {
    store(app, kind, path_id, body).map(|(status, _)| status)
}

/// Says which request just got a message, and nothing else: subscribers fetch
/// and verify it over HTTPS as before, so a forged or lost event costs a fetch
/// or a delay, never an approval. Subscribers fetch everything when they connect.
async fn events(State(app): State<App>, ws: WebSocketUpgrade) -> Response {
    let rx = app.events.subscribe();
    ws.on_upgrade(move |socket| forward_events(socket, rx))
}

async fn forward_events(mut socket: WebSocket, mut rx: broadcast::Receiver<String>) {
    // The heartbeat lets clients notice a dead connection. Text, not a WebSocket
    // ping: some client libraries never show pings to the caller.
    let period = Duration::from_secs(30);
    let mut ping = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
    loop {
        let out = tokio::select! {
            event = rx.recv() => match event {
                Ok(text) => Message::Text(text.into()),
                // Fell behind: have the subscriber fetch everything again.
                Err(broadcast::error::RecvError::Lagged(_)) => Message::Text(r#"{"kind":"resync"}"#.into()),
                Err(broadcast::error::RecvError::Closed) => return,
            },
            _ = ping.tick() => Message::Text(r#"{"kind":"ping"}"#.into()),
            incoming = socket.recv() => match incoming {
                Some(Ok(_)) => continue,
                _ => return,
            },
        };
        if socket.send(out).await.is_err() {
            return;
        }
    }
}

/// Stores a new request and wakes the approvers' devices.
async fn post_request(State(app): State<App>, Json(body): Json<Body>) -> ApiResult<StatusCode> {
    let (status, routing) = store(&app, Kind::Request, None, body)?;
    if status != StatusCode::CREATED {
        return Ok(status);
    }
    let ttl = routing.expires_at.unwrap_or(0).saturating_sub(now_unix());
    let tokens = {
        let db = lock(&app.db);
        let mut stmt = db.prepare("SELECT token FROM devices").map_err(internal)?;
        stmt.query_map([], |r| r.get(0)).map_err(internal)?.collect::<rusqlite::Result<Vec<String>>>().map_err(internal)?
    };
    let (iphones, androids): (Vec<String>, Vec<String>) = tokens.into_iter().partition(|t| t.starts_with(apns::TOKEN_PREFIX));
    if let Some(fcm) = app.fcm.clone() {
        tokio::spawn(async move {
            if let Err(e) = fcm.notify(androids, ttl).await {
                eprintln!("fcm: {e:#}");
            }
        });
    }
    if let Some(apns) = app.apns.clone() {
        let iphones = iphones.into_iter().map(|t| t[apns::TOKEN_PREFIX.len()..].to_string()).collect();
        tokio::spawn(async move {
            if let Err(e) = apns.notify(iphones, ttl).await {
                eprintln!("apns: {e:#}");
            }
        });
    }
    Ok(status)
}

async fn put_device(State(db): State<Db>, Path(id): Path<String>, Json(body): Json<DeviceToken>) -> ApiResult<StatusCode> {
    if id.len() > 128 || body.token.len() > 4096 {
        return Err(bad("device id or token too long"));
    }
    lock(&db)
        .execute(
            "INSERT INTO devices (id, token, updated_at) VALUES (?1, ?2, ?3)
             ON CONFLICT (id) DO UPDATE SET token = excluded.token, updated_at = excluded.updated_at",
            params![id, body.token, now_unix()],
        )
        .map_err(internal)?;
    Ok(StatusCode::NO_CONTENT)
}

fn list(db: &Db, kind: Kind, id: Option<Id>) -> ApiResult<Json<Messages>> {
    let db = lock(db);
    let mut stmt = db
        .prepare(
            "SELECT message FROM messages WHERE kind = ?1 AND (?2 IS NULL OR request_id = ?2) ORDER BY received_at, rowid",
        )
        .map_err(internal)?;
    let rows = stmt
        .query_map(params![kind.as_str(), id], |r| r.get::<_, Vec<u8>>(0))
        .map_err(internal)?
        .map(|m| m.map(|m| B64.encode(m)))
        .collect::<rusqlite::Result<_>>()
        .map_err(internal)?;
    Ok(Json(Messages { messages: rows }))
}

async fn pending_requests(State(db): State<Db>) -> ApiResult<Json<Requests>> {
    let db = lock(&db);
    let mut stmt = db
        .prepare(
            "SELECT request_id, message FROM messages
             WHERE kind = 'request' AND expires_at > ?1
               AND request_id NOT IN (SELECT request_id FROM messages WHERE kind = 'receipt' AND terminal = 1)
             ORDER BY received_at",
        )
        .map_err(internal)?;
    let requests = stmt
        .query_map([now_unix()], |r| {
            Ok(RequestEntry { request_id: hex::encode(r.get::<_, Vec<u8>>(0)?), message: B64.encode(r.get::<_, Vec<u8>>(1)?) })
        })
        .map_err(internal)?
        .collect::<rusqlite::Result<_>>()
        .map_err(internal)?;
    Ok(Json(Requests { requests }))
}

async fn one_request(State(db): State<Db>, Path(id): Path<String>) -> ApiResult<Json<One>> {
    let message: Vec<u8> = lock(&db)
        .query_row("SELECT message FROM messages WHERE kind = 'request' AND request_id = ?1", [parse_id(&id)?], |r| {
            r.get(0)
        })
        .optional()
        .map_err(internal)?
        .ok_or((StatusCode::NOT_FOUND, "no such request".into()))?;
    Ok(Json(One { message: B64.encode(message) }))
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    let conn = Connection::open(&args.db)?;
    conn.pragma_update_and_check(None, "journal_mode", "WAL", |_| Ok(()))?;
    conn.pragma_update(None, "synchronous", "FULL")?;
    conn.execute_batch(SCHEMA)?;
    let fcm = args.fcm_service_account.as_deref().map(fcm::Fcm::load).transpose()?.map(Arc::new);
    if fcm.is_none() {
        eprintln!("no --fcm-service-account: Android approvers will not get push notifications");
    }
    let apns = match (&args.apns_key, &args.apns_key_id, &args.apns_team_id, &args.apns_topic) {
        (Some(key), Some(key_id), Some(team_id), Some(topic)) => Some(Arc::new(apns::Apns::load(key, key_id, team_id, topic)?)),
        _ => {
            eprintln!("no --apns-key: iPhone approvers will not get push notifications");
            None
        }
    };
    let state = App { db: Arc::new(Mutex::new(conn)), fcm, apns, events: broadcast::channel(64).0 };

    let app = Router::new()
        .route("/v1/health", get(|| async { "ok" }))
        .route("/v1/events", get(events))
        .route("/v1/requests", post(post_request).get(pending_requests))
        .route("/v1/requests/{id}", get(one_request))
        .route(
            "/v1/requests/{id}/decisions",
            post(|State(app): State<App>, Path(id): Path<String>, Json(b): Json<Body>| async move {
                stored(&app, Kind::Decision, Some(&id), b)
            })
            .get(|State(db): State<Db>, Path(id): Path<String>| async move {
                list(&db, Kind::Decision, Some(parse_id(&id)?))
            }),
        )
        .route(
            "/v1/requests/{id}/receipts",
            post(|State(app): State<App>, Path(id): Path<String>, Json(b): Json<Body>| async move {
                stored(&app, Kind::Receipt, Some(&id), b)
            })
            .get(|State(db): State<Db>, Path(id): Path<String>| async move {
                list(&db, Kind::Receipt, Some(parse_id(&id)?))
            }),
        )
        .route(
            "/v1/audit/events",
            post(|State(app): State<App>, Json(b): Json<Body>| async move { stored(&app, Kind::Audit, None, b) }),
        )
        .route(
            "/v1/enrollment/candidates",
            post(|State(app): State<App>, Json(b): Json<Body>| async move { stored(&app, Kind::Candidate, None, b) })
                .get(|State(db): State<Db>| async move {
                    drop_old_candidates(&lock(&db), now_unix()).map_err(internal)?;
                    list(&db, Kind::Candidate, None)
                }),
        )
        .route("/v1/devices/{id}/notification", axum::routing::put(put_device))
        .layer(DefaultBodyLimit::max(64 * 1024))
        .with_state(state);

    let listener = tokio::net::TcpListener::bind(&args.listen).await?;
    eprintln!("relay listening on {}", args.listen);
    axum::serve(listener, app).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_old_candidates_are_dropped() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(SCHEMA).unwrap();
        let now = 1_000_000;
        for (digest, kind, received_at) in
            [("old", "candidate", now - CANDIDATE_TTL), ("new", "candidate", now - CANDIDATE_TTL + 1), ("req", "request", 0)]
        {
            db.execute(
                "INSERT INTO messages (digest, kind, message, received_at) VALUES (?1, ?2, x'00', ?3)",
                params![digest, kind, received_at],
            )
            .unwrap();
        }
        assert_eq!(drop_old_candidates(&db, now).unwrap(), 1);
        let mut stmt = db.prepare("SELECT digest FROM messages ORDER BY digest").unwrap();
        let left: Vec<String> = stmt.query_map([], |r| r.get(0)).unwrap().map(Result::unwrap).collect();
        assert_eq!(left, ["new", "req"]);
    }
}
