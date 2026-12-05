//! Spec 18 acceptance criteria that do not need Windows. Everything that
//! reaches `deliver_decision` here is what a compromised relay could send.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use peersudo_core::{Broker, Config, Error, Executor, Limits, Outcome, Policy, Rule, Run, Service, Vouch};
use peersudo_protocol::{
    self as proto, ApprovalDecision, ApprovalRequest, BrokerReceipt, Caller, EnrollmentCandidate, Envelope, Operation,
    PrivateKey, State, Verdict,
};
use tempfile::TempDir;

const USER: &str = "S-1-5-21-1000";
const WHOAMI: &str = r"C:\Windows\System32\whoami.exe";

fn run(executable: &str) -> Operation {
    Operation::ProcessRun(proto::ProcessRun {
        executable: executable.into(),
        executable_digest: [9; 32],
        command_line: format!("\"{executable}\" /all"),
        working_directory: r"C:\".into(),
        listed: false,
        stdin: None,
        script: None,
    })
}

struct Mock {
    runs: AtomicUsize,
    prepare: Result<State, String>,
}

impl Executor for &Mock {
    fn prepare(&self, _id: &proto::Id, _op: &Operation) -> Result<Run<'_>, String> {
        let state = self.prepare.clone()?;
        let mock: &Mock = self;
        Ok(Box::new(move |_timeout: Duration| {
            mock.runs.fetch_add(1, Ordering::SeqCst);
            Outcome { state, detail: format!("mock {}", state.as_str()) }
        }))
    }
}

fn mock(prepare: Result<State, String>) -> Mock {
    Mock { runs: AtomicUsize::new(0), prepare }
}

fn config() -> Config {
    Config {
        deployment_id: "home".into(),
        host_id: "pc".into(),
        transport_sid: USER.into(),
        relay: None,
        policy: Policy {
            revision: 1,
            rules: vec![
                Rule {
                    operation: Operation::SERVICE_RESTART.into(),
                    callers: vec![USER.into()],
                    services: vec!["Spooler".into()],
                    executables: vec![],
                },
                Rule {
                    operation: Operation::PROCESS_RUN.into(),
                    callers: vec![USER.into()],
                    services: vec![],
                    executables: vec![WHOAMI.into()],
                },
            ],
        },
    }
}

fn caller() -> Caller {
    Caller { user_sid: USER.into(), logon_sid: None, session_id: 1 }
}

fn restart() -> Operation {
    Operation::service_restart("spooler")
}

struct Host {
    dir: TempDir,
    broker_key: PrivateKey,
    approver: PrivateKey,
}

impl Host {
    fn new() -> Host {
        Host { dir: TempDir::new().unwrap(), broker_key: proto::generate_key(), approver: proto::generate_key() }
    }

    fn open(&self, limits: Limits) -> Broker {
        Broker::open(&self.dir.path().join("broker.db"), self.broker_key.clone(), &config(), limits).unwrap()
    }

    /// A broker with `self.approver` enrolled.
    fn start(&self, limits: Limits) -> Broker {
        let mut broker = self.open(limits);
        enroll(&mut broker, &self.approver);
        broker
    }

    fn db(&self) -> rusqlite::Connection {
        rusqlite::Connection::open(self.dir.path().join("broker.db")).unwrap()
    }
}

fn enroll(broker: &mut Broker, key: &PrivateKey) {
    let candidate = proto::sign(key, &EnrollmentCandidate::new(key.verifying_key(), "phone"));
    let fingerprint = hex::encode(proto::key_id(key.verifying_key()));
    broker.store().enroll(&candidate, Vouch::Fingerprint(&fingerprint)).unwrap();
}

fn decide(approver: &PrivateKey, request: &[u8], verdict: Verdict) -> Vec<u8> {
    decide_with(approver, request, verdict, |_| {})
}

fn decide_with(approver: &PrivateKey, request: &[u8], verdict: Verdict, tweak: impl FnOnce(&mut ApprovalDecision)) -> Vec<u8> {
    let env = Envelope::parse(request).unwrap();
    let req: ApprovalRequest = env.decode().unwrap();
    let mut d = ApprovalDecision::for_request(&req, env.payload_digest(), approver.verifying_key(), verdict);
    tweak(&mut d);
    proto::sign(approver, &d)
}

fn denied<T>(r: peersudo_core::Result<T>) -> bool {
    matches!(r, Err(Error::Denied(_) | Error::NotFound | Error::Protocol(_)))
}

fn state(svc: &Service<&Mock>, id: &proto::Id) -> State {
    svc.status(id, USER).unwrap().0
}

#[test]
fn ac001_approve_executes_once() {
    let host = Host::new();
    let m = mock(Ok(State::Succeeded));
    let svc = Service::new(host.start(Limits::default()), &m);
    let req = svc.submit(caller(), restart()).unwrap();
    let dispatch = svc.deliver_decision(&decide(&host.approver, &req.message, Verdict::Approve)).unwrap();
    svc.dispatch(dispatch.expect("approve yields a dispatch")).unwrap();
    assert_eq!(m.runs.load(Ordering::SeqCst), 1);
    assert_eq!(state(&svc, &req.request_id), State::Succeeded);
}

#[test]
fn ac002_reject_does_not_execute() {
    let host = Host::new();
    let m = mock(Ok(State::Succeeded));
    let svc = Service::new(host.start(Limits::default()), &m);
    let req = svc.submit(caller(), restart()).unwrap();
    assert!(svc.deliver_decision(&decide(&host.approver, &req.message, Verdict::Reject)).unwrap().is_none());
    assert_eq!(state(&svc, &req.request_id), State::Rejected);
    assert_eq!(m.runs.load(Ordering::SeqCst), 0);
}

#[test]
fn ac003_tampered_request_fails_broker_signature() {
    let host = Host::new();
    let mut broker = host.start(Limits::default());
    let req = broker.submit(caller(), restart()).unwrap();
    let pinned = host.broker_key.verifying_key();
    assert!(proto::open::<ApprovalRequest>(&req.message, pinned).is_ok());
    let needle = b"spooler";
    let at = req.message.windows(needle.len()).position(|w| w == needle).unwrap();
    let mut forged = req.message.clone();
    forged[at..at + needle.len()].copy_from_slice(b"sshd\0\0\0");
    assert!(proto::open::<ApprovalRequest>(&forged, pinned).is_err());
}

#[test]
fn ac004_tampered_decision_is_rejected() {
    let host = Host::new();
    let m = mock(Ok(State::Succeeded));
    let svc = Service::new(host.start(Limits::default()), &m);
    let req = svc.submit(caller(), restart()).unwrap();
    let reject = decide(&host.approver, &req.message, Verdict::Reject);
    // The verdict is the payload's last byte, just before the signature's 2-byte header and 64 bytes.
    let mut flipped = reject.clone();
    let at = flipped.len() - 64 - 2 - 1;
    flipped[at] ^= 1; // reject (1) -> approve (0)
    assert!(denied(svc.deliver_decision(&flipped)));
    assert_eq!(state(&svc, &req.request_id), State::Pending);
}

#[test]
fn ac005_unenrolled_key_is_rejected() {
    let host = Host::new();
    let m = mock(Ok(State::Succeeded));
    let svc = Service::new(host.start(Limits::default()), &m);
    let req = svc.submit(caller(), restart()).unwrap();
    let stranger = proto::generate_key();
    assert!(denied(svc.deliver_decision(&decide(&stranger, &req.message, Verdict::Approve))));
    assert_eq!(state(&svc, &req.request_id), State::Pending);
}

#[test]
fn ac006_replayed_decision_executes_at_most_once() {
    let host = Host::new();
    let m = mock(Ok(State::Succeeded));
    let svc = Service::new(host.start(Limits::default()), &m);
    let req = svc.submit(caller(), restart()).unwrap();
    let approve = decide(&host.approver, &req.message, Verdict::Approve);
    let first = svc.deliver_decision(&approve).unwrap().unwrap();
    for _ in 0..3 {
        assert!(denied(svc.deliver_decision(&approve)));
    }
    svc.dispatch(first).unwrap();
    assert!(denied(svc.deliver_decision(&approve)));
    assert_eq!(m.runs.load(Ordering::SeqCst), 1);
}

#[test]
fn ac007_decision_for_another_host_is_rejected() {
    let host = Host::new();
    let m = mock(Ok(State::Succeeded));
    let svc = Service::new(host.start(Limits::default()), &m);
    let req = svc.submit(caller(), restart()).unwrap();
    let other_host = decide_with(&host.approver, &req.message, Verdict::Approve, |d| d.host_id = "other".into());
    let other_deployment = decide_with(&host.approver, &req.message, Verdict::Approve, |d| d.deployment_id = "x".into());
    let other_broker = decide_with(&host.approver, &req.message, Verdict::Approve, |d| d.broker_key_id = [7; 32]);
    for d in [other_host, other_deployment, other_broker] {
        assert!(denied(svc.deliver_decision(&d)));
    }
    assert_eq!(m.runs.load(Ordering::SeqCst), 0);
}

#[test]
fn ac008_decision_cannot_move_to_another_request() {
    let host = Host::new();
    let m = mock(Ok(State::Succeeded));
    let svc = Service::new(host.start(Limits::default()), &m);
    let r1 = svc.submit(caller(), restart()).unwrap();
    let r2 = svc.submit(caller(), restart()).unwrap();
    let r2_digest = Envelope::parse(&r2.message).unwrap().payload_digest();
    let swapped = decide_with(&host.approver, &r1.message, Verdict::Approve, |d| d.request_digest = r2_digest);
    assert!(denied(svc.deliver_decision(&swapped)));
    let retargeted = decide_with(&host.approver, &r1.message, Verdict::Approve, |d| d.request_id = r2.request_id);
    assert!(denied(svc.deliver_decision(&retargeted)));
    assert_eq!(state(&svc, &r1.request_id), State::Pending);
    assert_eq!(state(&svc, &r2.request_id), State::Pending);
}

#[test]
fn ac009_expired_request_is_rejected() {
    let host = Host::new();
    let m = mock(Ok(State::Succeeded));
    let svc = Service::new(host.start(Limits { approval_ttl: Duration::ZERO, ..Limits::default() }), &m);
    let req = svc.submit(caller(), restart()).unwrap();
    assert!(denied(svc.deliver_decision(&decide(&host.approver, &req.message, Verdict::Approve))));
    svc.expire_due().unwrap();
    assert_eq!(state(&svc, &req.request_id), State::Expired);
    assert_eq!(m.runs.load(Ordering::SeqCst), 0);
}

#[test]
fn ac010_restart_invalidates_pending_requests() {
    let host = Host::new();
    let req = host.start(Limits::default()).submit(caller(), restart()).unwrap();
    let m = mock(Ok(State::Succeeded));
    let svc = Service::new(host.open(Limits::default()), &m);
    assert_eq!(state(&svc, &req.request_id), State::Invalidated);
    assert!(denied(svc.deliver_decision(&decide(&host.approver, &req.message, Verdict::Approve))));
    assert_eq!(m.runs.load(Ordering::SeqCst), 0);
}

#[test]
fn ac011_crash_after_consumption_is_unknown_and_never_rerun() {
    let host = Host::new();
    let mut broker = host.start(Limits::default());
    let req = broker.submit(caller(), restart()).unwrap();
    let approve = decide(&host.approver, &req.message, Verdict::Approve);
    let _committed = broker.accept_decision(&approve).unwrap().unwrap();
    drop(broker); // crash before the executor ran

    let m = mock(Ok(State::Succeeded));
    let svc = Service::new(host.open(Limits::default()), &m);
    assert_eq!(state(&svc, &req.request_id), State::ExecutionUnknown);
    assert!(denied(svc.deliver_decision(&approve)));
    assert_eq!(m.runs.load(Ordering::SeqCst), 0);
}

#[test]
fn ac012_first_committed_decision_wins() {
    let host = Host::new();
    let second = proto::generate_key();
    let mut broker = host.start(Limits::default());
    enroll(&mut broker, &second);
    let m = mock(Ok(State::Succeeded));
    let svc = Service::new(broker, &m);

    let a = svc.submit(caller(), restart()).unwrap();
    svc.deliver_decision(&decide(&host.approver, &a.message, Verdict::Reject)).unwrap();
    assert!(denied(svc.deliver_decision(&decide(&second, &a.message, Verdict::Approve))));
    assert_eq!(state(&svc, &a.request_id), State::Rejected);

    let b = svc.submit(caller(), restart()).unwrap();
    let dispatch = svc.deliver_decision(&decide(&second, &b.message, Verdict::Approve)).unwrap().unwrap();
    assert!(denied(svc.deliver_decision(&decide(&host.approver, &b.message, Verdict::Reject))));
    svc.dispatch(dispatch).unwrap();
    assert_eq!(state(&svc, &b.request_id), State::Succeeded);
    assert_eq!(m.runs.load(Ordering::SeqCst), 1);
}

#[test]
fn ac013_revocation_rejects_key_and_invalidates_pending() {
    let host = Host::new();
    let mut broker = host.start(Limits::default());
    let req = broker.submit(caller(), restart()).unwrap();
    broker.store().revoke(&proto::key_id(host.approver.verifying_key())).unwrap();
    assert_eq!(broker.status(&req.request_id, USER).unwrap().0, State::Invalidated);

    let fresh = broker.submit(caller(), restart()).unwrap();
    assert!(denied(broker.accept_decision(&decide(&host.approver, &fresh.message, Verdict::Approve))));
}

#[test]
fn ac013_any_trust_change_invalidates_pending() {
    let host = Host::new();
    let mut broker = host.start(Limits::default());
    let req = broker.submit(caller(), restart()).unwrap();
    enroll(&mut broker, &proto::generate_key());
    assert!(denied(broker.accept_decision(&decide(&host.approver, &req.message, Verdict::Approve))));
    assert_eq!(broker.status(&req.request_id, USER).unwrap().0, State::Invalidated);
}

#[test]
fn ac014_policy_is_enforced_by_the_broker() {
    let host = Host::new();
    let mut broker = host.start(Limits::default());
    assert!(denied(broker.submit(caller(), Operation::service_restart("sshd"))));
    let stranger = Caller { user_sid: "S-1-5-21-2000".into(), ..caller() };
    assert!(denied(broker.submit(stranger, restart())));
    assert!(denied(broker.submit(caller(), run(r"C:\Windows\System32\cmd.exe"))));
    assert!(broker.pending_ids().unwrap().is_empty());
}

#[test]
fn runs_are_signed_with_the_plan_and_the_elevated_identity() {
    let host = Host::new();
    let mut broker = host.start(Limits::default());
    let req = broker.submit(caller(), run(&WHOAMI.to_ascii_uppercase())).unwrap();
    let (signed, _) = proto::open::<ApprovalRequest>(&req.message, host.broker_key.verifying_key()).unwrap();
    let Operation::ProcessRun(plan) = &signed.operation else { panic!("not a run") };
    assert_eq!(plan.executable, WHOAMI.to_ascii_uppercase());
    assert!(plan.listed, "the broker, not the client, marks a named executable as listed");
    assert_eq!(signed.execution_identity, "requester_elevated");
    assert_eq!(Limits::default().timeout_for(&signed.operation), Duration::from_secs(300));

    // A script and the program's input are part of what the approver signs off on.
    let Operation::ProcessRun(mut scripted) = run(WHOAMI) else { unreachable!() };
    scripted.stdin = Some("y\n".into());
    scripted.script = Some(proto::Script {
        path: r"C:\t\script.ps1".into(),
        text: "Remove-Item x\n".into(),
        summary: Some("removes x".into()),
    });
    let req = broker.submit(caller(), Operation::ProcessRun(scripted.clone())).unwrap();
    let (signed, _) = proto::open::<ApprovalRequest>(&req.message, host.broker_key.verifying_key()).unwrap();
    assert_eq!(signed.operation, Operation::ProcessRun(proto::ProcessRun { listed: true, ..scripted }));
}

#[test]
fn ac017_storage_failure_prevents_execution() {
    let host = Host::new();
    let m = mock(Ok(State::Succeeded));
    let svc = Service::new(host.start(Limits::default()), &m);
    let req = svc.submit(caller(), restart()).unwrap();
    host.db()
        .execute_batch("CREATE TRIGGER fail BEFORE INSERT ON consumptions BEGIN SELECT RAISE(ABORT, 'disk full'); END;")
        .unwrap();
    let result = svc.deliver_decision(&decide(&host.approver, &req.message, Verdict::Approve));
    assert!(matches!(result, Err(Error::Storage(_))));
    assert_eq!(state(&svc, &req.request_id), State::Pending);
    assert_eq!(m.runs.load(Ordering::SeqCst), 0);
}

#[test]
fn ac021_failures_and_unknown_outcomes_are_recorded() {
    for (prepare, expected, runs) in [
        (Ok(State::Failed), State::Failed, 1),
        (Ok(State::ExecutionUnknown), State::ExecutionUnknown, 1),
        (Err("access denied".to_string()), State::NotExecuted, 0), // AC-022: the OS refused before any side effect
    ] {
        let host = Host::new();
        let m = mock(prepare);
        let svc = Service::new(host.start(Limits::default()), &m);
        let req = svc.submit(caller(), restart()).unwrap();
        let dispatch = svc.deliver_decision(&decide(&host.approver, &req.message, Verdict::Approve)).unwrap().unwrap();
        svc.dispatch(dispatch).unwrap();
        assert_eq!(state(&svc, &req.request_id), expected);
        assert_eq!(m.runs.load(Ordering::SeqCst), runs);
    }
}

#[test]
fn late_dispatch_does_not_execute() {
    let host = Host::new();
    let m = mock(Ok(State::Succeeded));
    let svc = Service::new(host.start(Limits { dispatch_timeout: Duration::ZERO, ..Limits::default() }), &m);
    let req = svc.submit(caller(), restart()).unwrap();
    let dispatch = svc.deliver_decision(&decide(&host.approver, &req.message, Verdict::Approve)).unwrap().unwrap();
    std::thread::sleep(Duration::from_millis(5));
    svc.dispatch(dispatch).unwrap();
    assert_eq!(state(&svc, &req.request_id), State::NotExecuted);
    assert_eq!(m.runs.load(Ordering::SeqCst), 0);
}

#[test]
fn requests_are_private_to_their_caller() {
    let host = Host::new();
    let m = mock(Ok(State::Succeeded));
    let svc = Service::new(host.start(Limits::default()), &m);
    let req = svc.submit(caller(), restart()).unwrap();
    assert!(matches!(svc.status(&req.request_id, "S-1-5-21-2000"), Err(Error::NotFound)));
    assert!(matches!(svc.cancel(&req.request_id, "S-1-5-21-2000"), Err(Error::NotFound)));
    svc.cancel(&req.request_id, USER).unwrap();
    assert_eq!(state(&svc, &req.request_id), State::Cancelled);
    assert!(denied(svc.deliver_decision(&decide(&host.approver, &req.message, Verdict::Approve))));
}

#[test]
fn pending_requests_are_capped() {
    let host = Host::new();
    let mut broker = host.start(Limits::default());
    for _ in 0..5 {
        broker.submit(caller(), restart()).unwrap();
    }
    assert!(denied(broker.submit(caller(), restart())));
}

#[test]
fn enrollment_requires_fingerprint_and_proof_of_possession() {
    let host = Host::new();
    let mut broker = host.open(Limits::default());
    let key = proto::generate_key();
    let candidate = proto::sign(&key, &EnrollmentCandidate::new(key.verifying_key(), "phone"));
    let fingerprint = hex::encode(proto::key_id(key.verifying_key()));
    let other = hex::encode(proto::key_id(proto::generate_key().verifying_key()));
    assert!(denied(broker.store().enroll(&candidate, Vouch::Fingerprint(&other))));
    assert!(denied(broker.store().enroll(&candidate, Vouch::Fingerprint(&fingerprint[..16]))));
    let forged = proto::sign(&proto::generate_key(), &EnrollmentCandidate::new(key.verifying_key(), "phone"));
    assert!(denied(broker.store().enroll(&forged, Vouch::Fingerprint(&fingerprint))));
    broker.store().enroll(&candidate, Vouch::Fingerprint(&fingerprint[..32])).unwrap();
    assert_eq!(broker.store().approvers().unwrap().len(), 1);
}

/// The relay sees candidates but never the pairing QR, so it cannot make a proof for its own key.
#[test]
fn pairing_enrolls_only_candidates_proving_the_qr_secret() {
    let host = Host::new();
    let mut broker = host.open(Limits::default());
    let secret = proto::random_id();
    let key = proto::generate_key();
    let candidate = |secret: &[u8]| proto::sign(&key, &EnrollmentCandidate::paired(key.verifying_key(), "phone", secret));
    let unpaired = proto::sign(&key, &EnrollmentCandidate::new(key.verifying_key(), "phone"));
    assert!(denied(broker.store().enroll(&unpaired, Vouch::Pairing(&secret))));
    assert!(denied(broker.store().enroll(&candidate(&proto::random_id()), Vouch::Pairing(&secret))));
    let mut moved = EnrollmentCandidate::paired(key.verifying_key(), "phone", &secret);
    let relay_key = proto::generate_key();
    moved.public_key = proto::public_key_bytes(relay_key.verifying_key());
    assert!(denied(broker.store().enroll(&proto::sign(&relay_key, &moved), Vouch::Pairing(&secret))));
    broker.store().enroll(&candidate(&secret), Vouch::Pairing(&secret)).unwrap();
    assert_eq!(broker.store().approvers().unwrap().len(), 1);
}

#[test]
fn receipts_and_audit_are_signed_and_chained() {
    let host = Host::new();
    let m = mock(Ok(State::Succeeded));
    let mut broker = host.start(Limits::default());
    let req = broker.submit(caller(), restart()).unwrap();
    let svc = Service::new(broker, &m);
    let dispatch = svc.deliver_decision(&decide(&host.approver, &req.message, Verdict::Approve)).unwrap().unwrap();
    svc.dispatch(dispatch).unwrap();

    let receipts: Vec<BrokerReceipt> = svc
        .outbox(100)
        .unwrap()
        .into_iter()
        .filter(|item| item.kind == "receipt")
        .map(|item| proto::open::<BrokerReceipt>(&item.message, host.broker_key.verifying_key()).unwrap().0)
        .collect();
    let states: Vec<&str> = receipts.iter().map(|r| r.state.as_str()).collect();
    assert_eq!(states, ["dispatch_committed", "executing", "succeeded"]);
    assert!(receipts.iter().all(|r| r.decision_digest.is_some()));
    drop(svc);

    let audit_ok = host.open(Limits::default()).store().verify_audit().unwrap();
    assert!(audit_ok >= 6, "events: {audit_ok}");

    host.db().execute("DELETE FROM audit WHERE sequence = 3", []).unwrap();
    assert!(matches!(host.open(Limits::default()).store().verify_audit(), Err(Error::AuditBroken { sequence: 4 })));
}
