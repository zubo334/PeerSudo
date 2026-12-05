use std::collections::HashMap;
use std::fmt;
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use peersudo_protocol::{
    self as proto, ApprovalDecision, ApprovalRequest, AuditEvent, BrokerReceipt, Caller, EnrollmentCandidate,
    Envelope, Hash, Id, Message, Operation, PrivateKey, PublicKey, State, VERSION, Verdict,
};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};

use crate::{Config, Limits, Policy};

#[derive(Debug)]
pub enum Error {
    /// Refused; the reason is safe to show to the caller.
    Denied(&'static str),
    NotFound,
    AuditBroken { sequence: u64 },
    Protocol(proto::Error),
    Storage(rusqlite::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Denied(reason) => f.write_str(reason),
            Error::NotFound => f.write_str("no such request"),
            Error::AuditBroken { sequence } => write!(f, "audit chain broken at sequence {sequence}"),
            Error::Protocol(e) => write!(f, "{e}"),
            Error::Storage(e) => write!(f, "broker database: {e}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<proto::Error> for Error {
    fn from(e: proto::Error) -> Self {
        Error::Protocol(e)
    }
}

impl From<rusqlite::Error> for Error {
    fn from(e: rusqlite::Error) -> Self {
        Error::Storage(e)
    }
}

pub type Result<T> = std::result::Result<T, Error>;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value INTEGER NOT NULL);
INSERT OR IGNORE INTO meta (key, value) VALUES ('trust_revision', 1);
CREATE TABLE IF NOT EXISTS approvers (
    key_id BLOB PRIMARY KEY,
    public_key BLOB NOT NULL,
    label TEXT NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0,
    enrolled_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS requests (
    request_id BLOB PRIMARY KEY,
    broker_epoch BLOB NOT NULL,
    caller_sid TEXT NOT NULL,
    message BLOB NOT NULL,
    digest BLOB NOT NULL,
    state TEXT NOT NULL,
    revision INTEGER NOT NULL,
    decision BLOB,
    decision_digest BLOB,
    detail TEXT,
    created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS consumptions (
    request_id BLOB PRIMARY KEY REFERENCES requests(request_id),
    decision_digest BLOB NOT NULL,
    consumed_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS audit (sequence INTEGER PRIMARY KEY, message BLOB NOT NULL, hash BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS outbox (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    request_id BLOB,
    message BLOB NOT NULL
);
";

fn now_unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// Signing identity of one process. The epoch is fresh per process, so
/// decisions for a previous broker run never match (SEC-006).
struct Identity {
    key: PrivateKey,
    key_id: Hash,
    epoch: Id,
    deployment_id: String,
    host_id: String,
}

pub struct OutboxItem {
    pub id: i64,
    pub kind: String,
    pub request_id: Option<Id>,
    pub message: Vec<u8>,
}

pub struct Approver {
    pub key_id: Hash,
    pub label: String,
    pub revoked: bool,
}

/// How the administrator knows an enrollment candidate is the device in hand.
/// The relay carries candidates, so without this it could slip in its own key.
pub enum Vouch<'a> {
    /// At least 32 hex digits of the key id, read off the device.
    Fingerprint(&'a str),
    /// The one-time secret of the pairing QR the device scanned off the broker's screen.
    Pairing(&'a [u8]),
}

/// The broker database plus a signing identity. Admin tools open a `Store`
/// directly so they never run startup recovery against a live broker.
pub struct Store {
    db: Connection,
    me: Identity,
}

impl Store {
    pub fn open(path: &Path, key: PrivateKey, deployment_id: &str, host_id: &str) -> Result<Store> {
        let db = Connection::open(path)?;
        db.busy_timeout(Duration::from_secs(5))?;
        // WAL + FULL: a commit that returned is on disk before anything executes (SEC-012).
        db.pragma_update_and_check(None, "journal_mode", "WAL", |_| Ok(()))?;
        db.pragma_update(None, "synchronous", "FULL")?;
        db.pragma_update(None, "foreign_keys", "ON")?;
        db.execute_batch(SCHEMA)?;
        let me = Identity {
            key_id: proto::key_id(key.verifying_key()),
            key,
            epoch: proto::random_id(),
            deployment_id: deployment_id.into(),
            host_id: host_id.into(),
        };
        Ok(Store { db, me })
    }

    /// Enrolls an approver after checking its proof of possession and that it
    /// came from the device the administrator has in hand (`vouch`).
    pub fn enroll(&mut self, candidate: &[u8], vouch: Vouch) -> Result<Hash> {
        let (candidate, key) = EnrollmentCandidate::open(candidate)?;
        let key_id = proto::key_id(&key);
        match vouch {
            Vouch::Fingerprint(fingerprint) => {
                let fingerprint = fingerprint.to_ascii_lowercase();
                if fingerprint.len() < 32 || !hex::encode(key_id).starts_with(&fingerprint) {
                    return Err(Error::Denied("fingerprint must be at least 32 hex digits of the candidate key id"));
                }
            }
            Vouch::Pairing(secret) => {
                if !candidate.proves_pairing(secret) {
                    return Err(Error::Denied("the candidate does not carry this pairing QR's proof"));
                }
            }
        }
        let tx = self.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO approvers (key_id, public_key, label, enrolled_at) VALUES (?1, ?2, ?3, ?4)",
            params![key_id, candidate.public_key, candidate.label, now_unix()],
        )?;
        trust_changed(&tx, &self.me, "DEVICE_ENROLLED", &format!("{} {}", hex::encode(key_id), candidate.label))?;
        tx.commit()?;
        Ok(key_id)
    }

    pub fn revoke(&mut self, key_id: &Hash) -> Result<()> {
        let tx = self.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let n = tx.execute("UPDATE approvers SET revoked = 1 WHERE key_id = ?1 AND revoked = 0", [key_id])?;
        if n == 0 {
            return Err(Error::NotFound);
        }
        trust_changed(&tx, &self.me, "DEVICE_REVOKED", &hex::encode(key_id))?;
        tx.commit()?;
        Ok(())
    }

    pub fn approvers(&self) -> Result<Vec<Approver>> {
        let mut stmt = self.db.prepare("SELECT key_id, label, revoked FROM approvers ORDER BY enrolled_at")?;
        let rows = stmt.query_map([], |r| Ok(Approver { key_id: r.get(0)?, label: r.get(1)?, revoked: r.get(2)? }))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn outbox(&self, limit: usize) -> Result<Vec<OutboxItem>> {
        let mut stmt = self.db.prepare("SELECT id, kind, request_id, message FROM outbox ORDER BY id LIMIT ?1")?;
        let rows = stmt.query_map([limit], |r| {
            Ok(OutboxItem { id: r.get(0)?, kind: r.get(1)?, request_id: r.get(2)?, message: r.get(3)? })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn ack(&mut self, ids: &[i64]) -> Result<()> {
        let tx = self.db.transaction()?;
        for id in ids {
            tx.execute("DELETE FROM outbox WHERE id = ?1", [id])?;
        }
        Ok(tx.commit()?)
    }

    /// Walks the whole audit log: signatures, sequence numbers and hash links.
    pub fn verify_audit(&self) -> Result<u64> {
        let key = self.me.key.verifying_key();
        let mut stmt = self.db.prepare("SELECT sequence, message, hash FROM audit ORDER BY sequence")?;
        let mut rows = stmt.query([])?;
        let (mut expected, mut prev_hash) = (1u64, [0u8; 32]);
        while let Some(row) = rows.next()? {
            let (sequence, message, hash): (u64, Vec<u8>, Hash) = (row.get(0)?, row.get(1)?, row.get(2)?);
            let broken = Error::AuditBroken { sequence };
            let Ok((event, _)) = proto::open::<AuditEvent>(&message, key) else { return Err(broken) };
            if sequence != expected
                || event.sequence != sequence
                || event.prev_hash != prev_hash
                || proto::sha256(&message) != hash
            {
                return Err(broken);
            }
            (expected, prev_hash) = (expected + 1, hash);
        }
        Ok(expected - 1)
    }
}

/// Every trust change invalidates all unconsumed requests (spec 8.3).
fn trust_changed(tx: &Transaction, me: &Identity, event: &str, detail: &str) -> Result<()> {
    tx.execute("UPDATE meta SET value = value + 1 WHERE key = 'trust_revision'", [])?;
    audit(tx, me, event, None, Some(detail))?;
    let pending: Vec<Id> = {
        let mut stmt = tx.prepare("SELECT request_id FROM requests WHERE state = 'pending'")?;
        stmt.query_map([], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?
    };
    for id in pending {
        transition(tx, me, &id, &[State::Pending], State::Invalidated, "REQUEST_INVALIDATED", Some("trust state changed"))?;
    }
    Ok(())
}

fn trust_revision(tx: &Transaction) -> Result<u64> {
    Ok(tx.query_row("SELECT value FROM meta WHERE key = 'trust_revision'", [], |r| r.get(0))?)
}

fn parse_state(s: &str) -> Result<State> {
    State::parse(s).ok_or(Error::Denied("unknown request state in broker database"))
}

/// Moves a request between states and records a signed receipt and audit event
/// in the same transaction.
fn transition(
    tx: &Transaction,
    me: &Identity,
    id: &Id,
    from: &[State],
    to: State,
    event: &str,
    detail: Option<&str>,
) -> Result<()> {
    let (state, epoch, digest, decision_digest, revision): (String, Id, Hash, Option<Hash>, u64) = tx
        .query_row(
            "SELECT state, broker_epoch, digest, decision_digest, revision FROM requests WHERE request_id = ?1",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .optional()?
        .ok_or(Error::NotFound)?;
    if !from.contains(&parse_state(&state)?) {
        return Err(Error::Denied("request is not in a state that allows this"));
    }
    let revision = revision + 1;
    tx.execute(
        "UPDATE requests SET state = ?2, revision = ?3, detail = ?4 WHERE request_id = ?1",
        params![id, to.as_str(), revision, detail],
    )?;
    let receipt = BrokerReceipt {
        version: VERSION,
        kind: BrokerReceipt::TYPE.into(),
        deployment_id: me.deployment_id.clone(),
        host_id: me.host_id.clone(),
        broker_epoch: epoch,
        request_id: *id,
        request_digest: digest,
        decision_digest,
        revision,
        state: to.as_str().into(),
        detail: detail.map(Into::into),
    };
    queue(tx, "receipt", Some(id), &proto::sign(&me.key, &receipt))?;
    audit(tx, me, event, Some(id), detail)
}

/// Appends a signed event to the hash chain. A failure aborts the surrounding
/// transaction, so nothing executes without its audit record.
fn audit(tx: &Transaction, me: &Identity, event: &str, request_id: Option<&Id>, detail: Option<&str>) -> Result<()> {
    let last: Option<(u64, Hash)> = tx
        .query_row("SELECT sequence, hash FROM audit ORDER BY sequence DESC LIMIT 1", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .optional()?;
    let (sequence, prev_hash) = last.map_or((1, [0; 32]), |(s, h)| (s + 1, h));
    let event = AuditEvent {
        version: VERSION,
        kind: AuditEvent::TYPE.into(),
        deployment_id: me.deployment_id.clone(),
        host_id: me.host_id.clone(),
        sequence,
        prev_hash,
        event_type: event.into(),
        request_id: request_id.copied(),
        broker_epoch: me.epoch,
        occurred_at: now_unix(),
        detail: detail.map(Into::into),
    };
    let message = proto::sign(&me.key, &event);
    tx.execute(
        "INSERT INTO audit (sequence, message, hash) VALUES (?1, ?2, ?3)",
        params![sequence, message, proto::sha256(&message)],
    )?;
    queue(tx, "audit", request_id, &message)
}

fn queue(tx: &Transaction, kind: &str, request_id: Option<&Id>, message: &[u8]) -> Result<()> {
    tx.execute(
        "INSERT INTO outbox (kind, request_id, message) VALUES (?1, ?2, ?3)",
        params![kind, request_id, message],
    )?;
    Ok(())
}

pub struct Submitted {
    pub request_id: Id,
    pub message: Vec<u8>,
}

/// An approval that has been durably consumed and may now run, once.
pub struct Dispatch {
    pub request_id: Id,
    pub operation: Operation,
    committed_at: Instant,
    deadline: Instant,
}

impl Dispatch {
    /// Past either the approval deadline or the dispatch timeout: start nothing new.
    pub fn is_late(&self, limits: &Limits) -> bool {
        let now = Instant::now();
        now >= self.deadline || now.duration_since(self.committed_at) > limits.dispatch_timeout
    }
}

pub struct Broker {
    store: Store,
    policy: Policy,
    limits: Limits,
    /// Approval deadlines on the monotonic clock; wall-clock times are only for display.
    deadlines: HashMap<Id, Instant>,
}

impl Broker {
    /// Opens the database and recovers from the previous run: anything pending
    /// is invalidated and anything that may have started becomes unknown.
    pub fn open(path: &Path, key: PrivateKey, config: &Config, limits: Limits) -> Result<Broker> {
        let mut store = Store::open(path, key, &config.deployment_id, &config.host_id)?;
        let tx = store.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let stale: Vec<(Id, String)> = {
            let mut stmt = tx.prepare(
                "SELECT request_id, state FROM requests WHERE state IN ('pending', 'dispatch_committed', 'executing')",
            )?;
            stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<rusqlite::Result<_>>()?
        };
        for (id, state) in stale {
            if parse_state(&state)? == State::Pending {
                transition(&tx, &store.me, &id, &[State::Pending], State::Invalidated, "REQUEST_INVALIDATED", Some("broker restarted"))?;
            } else {
                transition(
                    &tx,
                    &store.me,
                    &id,
                    &[State::DispatchCommitted, State::Executing],
                    State::ExecutionUnknown,
                    "EXECUTION_UNKNOWN",
                    Some("broker restarted before the outcome was recorded"),
                )?;
            }
        }
        tx.commit()?;
        Ok(Broker { store, policy: config.policy.clone(), limits, deadlines: HashMap::new() })
    }

    pub fn limits(&self) -> &Limits {
        &self.limits
    }

    pub fn store(&mut self) -> &mut Store {
        &mut self.store
    }

    pub fn submit(&mut self, caller: Caller, mut operation: Operation) -> Result<Submitted> {
        if !self.policy.allows(&caller.user_sid, &operation) {
            return Err(Error::Denied("local policy does not allow this operation"));
        }
        // Only the broker decides this; approvers trust it because the request is signed.
        if let Operation::ProcessRun(run) = &mut operation {
            run.listed = self.policy.names(&caller.user_sid, run);
        }
        let me = &self.store.me;
        let tx = self.store.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let pending: usize = tx.query_row("SELECT COUNT(*) FROM requests WHERE state = 'pending'", [], |r| r.get(0))?;
        if pending >= self.limits.max_pending {
            return Err(Error::Denied("too many pending requests"));
        }
        let issued_at = now_unix();
        let summary = operation.to_string();
        let request = ApprovalRequest {
            version: VERSION,
            kind: ApprovalRequest::TYPE.into(),
            deployment_id: me.deployment_id.clone(),
            host_id: me.host_id.clone(),
            broker_key_id: me.key_id,
            broker_epoch: me.epoch,
            request_id: proto::random_id(),
            caller,
            execution_identity: operation.execution_identity().into(),
            operation,
            policy_revision: self.policy.revision,
            trust_revision: trust_revision(&tx)?,
            issued_at,
            expires_at: issued_at + self.limits.approval_ttl.as_secs(),
        };
        let id = request.request_id;
        let message = proto::sign(&me.key, &request);
        tx.execute(
            "INSERT INTO requests (request_id, broker_epoch, caller_sid, message, digest, state, revision, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, 'pending', 1, ?6)",
            params![id, me.epoch, request.caller.user_sid, message, Envelope::parse(&message)?.payload_digest(), issued_at],
        )?;
        queue(&tx, "request", Some(&id), &message)?;
        audit(&tx, me, "REQUEST_CREATED", Some(&id), Some(&summary))?;
        tx.commit()?;
        self.deadlines.insert(id, Instant::now() + self.limits.approval_ttl);
        Ok(Submitted { request_id: id, message })
    }

    /// Verifies a signed decision against everything in spec 9.6 and, in one
    /// transaction, records it and consumes the authorization. The first valid
    /// decision the broker commits wins; everything after it is refused.
    pub fn accept_decision(&mut self, bytes: &[u8]) -> Result<Option<Dispatch>> {
        let env = Envelope::parse(bytes)?;
        let me = &self.store.me;
        let tx = self.store.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let public_key: Vec<u8> = tx
            .query_row("SELECT public_key FROM approvers WHERE key_id = ?1 AND revoked = 0", [env.key_id], |r| r.get(0))
            .optional()?
            .ok_or(Error::Denied("decision is not signed by an enrolled approver"))?;
        let key = PublicKey::from_sec1_bytes(&public_key).map_err(|_| Error::Denied("stored approver key is invalid"))?;
        env.verify(&key)?;
        let d: ApprovalDecision = env.decode()?;
        if d.approver_key_id != env.key_id {
            return Err(Error::Denied("approver key id does not match the signer"));
        }
        if d.deployment_id != me.deployment_id || d.host_id != me.host_id {
            return Err(Error::Denied("decision is for another deployment or host"));
        }
        if d.broker_key_id != me.key_id || d.broker_epoch != me.epoch {
            return Err(Error::Denied("decision is for another broker key or broker run"));
        }
        let (state, digest, message): (String, Hash, Vec<u8>) = tx
            .query_row("SELECT state, digest, message FROM requests WHERE request_id = ?1", [d.request_id], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .optional()?
            .ok_or(Error::NotFound)?;
        if digest != d.request_digest {
            return Err(Error::Denied("decision does not match the request contents"));
        }
        if parse_state(&state)? != State::Pending {
            return Err(Error::Denied("request is no longer pending"));
        }
        let request: ApprovalRequest = Envelope::parse(&message)?.decode()?;
        if request.trust_revision != trust_revision(&tx)? {
            return Err(Error::Denied("trust state changed since the request was issued"));
        }
        if request.policy_revision != self.policy.revision
            || !self.policy.allows(&request.caller.user_sid, &request.operation)
        {
            return Err(Error::Denied("local policy no longer allows this operation"));
        }
        let deadline = *self.deadlines.get(&d.request_id).ok_or(Error::Denied("request has expired"))?;
        if Instant::now() >= deadline {
            return Err(Error::Denied("request has expired"));
        }

        let id = d.request_id;
        let decision_digest = proto::sha256(bytes);
        tx.execute(
            "UPDATE requests SET decision = ?2, decision_digest = ?3 WHERE request_id = ?1",
            params![id, bytes, decision_digest],
        )?;
        audit(&tx, me, "DECISION_ACCEPTED", Some(&id), Some(&hex::encode(d.approver_key_id)))?;
        match d.verdict {
            Verdict::Reject => transition(&tx, me, &id, &[State::Pending], State::Rejected, "REQUEST_REJECTED", None)?,
            Verdict::Approve => {
                tx.execute(
                    "INSERT INTO consumptions (request_id, decision_digest, consumed_at) VALUES (?1, ?2, ?3)",
                    params![id, decision_digest, now_unix()],
                )?;
                transition(&tx, me, &id, &[State::Pending], State::DispatchCommitted, "AUTHORIZATION_CONSUMED", None)?;
            }
        }
        tx.commit()?;
        self.deadlines.remove(&id);
        Ok((d.verdict == Verdict::Approve).then(|| Dispatch {
            request_id: id,
            operation: request.operation,
            committed_at: Instant::now(),
            deadline,
        }))
    }

    pub fn begin_execution(&mut self, id: &Id) -> Result<()> {
        let tx = self.store.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        transition(&tx, &self.store.me, id, &[State::DispatchCommitted], State::Executing, "EXECUTION_STARTED", None)?;
        Ok(tx.commit()?)
    }

    pub fn finish(&mut self, id: &Id, state: State, detail: &str) -> Result<()> {
        let event = match state {
            State::NotExecuted => "EXECUTION_NOT_STARTED",
            State::ExecutionUnknown => "EXECUTION_UNKNOWN",
            _ => "EXECUTION_COMPLETED",
        };
        let tx = self.store.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        transition(&tx, &self.store.me, id, &[State::DispatchCommitted, State::Executing], state, event, Some(detail))?;
        Ok(tx.commit()?)
    }

    /// Cancels a pending request. Other users' requests look nonexistent.
    pub fn cancel(&mut self, id: &Id, caller_sid: &str) -> Result<()> {
        self.status(id, caller_sid)?;
        let tx = self.store.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        transition(&tx, &self.store.me, id, &[State::Pending], State::Cancelled, "REQUEST_CANCELLED", None)?;
        tx.commit()?;
        self.deadlines.remove(id);
        Ok(())
    }

    pub fn status(&self, id: &Id, caller_sid: &str) -> Result<(State, Option<String>)> {
        let (state, detail, owner): (String, Option<String>, String) = self
            .store
            .db
            .query_row("SELECT state, detail, caller_sid FROM requests WHERE request_id = ?1", [id], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .optional()?
            .ok_or(Error::NotFound)?;
        if !owner.eq_ignore_ascii_case(caller_sid) {
            return Err(Error::NotFound);
        }
        Ok((parse_state(&state)?, detail))
    }

    pub fn expire_due(&mut self) -> Result<()> {
        let now = Instant::now();
        let due: Vec<Id> = self.deadlines.iter().filter(|(_, d)| **d <= now).map(|(id, _)| *id).collect();
        if due.is_empty() {
            return Ok(());
        }
        let tx = self.store.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        for id in &due {
            match transition(&tx, &self.store.me, id, &[State::Pending], State::Expired, "REQUEST_EXPIRED", None) {
                Ok(()) | Err(Error::Denied(_)) => {}
                Err(e) => return Err(e),
            }
        }
        tx.commit()?;
        for id in &due {
            self.deadlines.remove(id);
        }
        Ok(())
    }

    pub fn pending_ids(&self) -> Result<Vec<Id>> {
        let mut stmt = self
            .store
            .db
            .prepare("SELECT request_id FROM requests WHERE state = 'pending' AND broker_epoch = ?1")?;
        let rows = stmt.query_map([self.store.me.epoch], |r| r.get(0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }
}
