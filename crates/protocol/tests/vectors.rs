//! Fixed-key test vectors for other implementations (the Android app checks
//! them in its unit tests). ECDSA here is RFC 6979, so the output is stable.
//! The file is written when missing and compared otherwise: delete it to regenerate.

use peersudo_protocol::{
    self as proto, ApprovalDecision, ApprovalRequest, BrokerReceipt, Caller, EnrollmentCandidate, Envelope, Message,
    Operation, PrivateKey, ProcessRun, Script, VERSION, Verdict,
};

const SCRIPT: &str = r"C:\Windows\SystemTemp\PeerSudo\02020202020202020202020202020202\script.ps1";
const PAIRING_SECRET: [u8; 16] = [0x5a; 16];

fn key(seed: &str) -> PrivateKey {
    PrivateKey::from_slice(&proto::sha256(seed.as_bytes())).unwrap()
}

fn vectors() -> serde_json::Value {
    let broker = key("peersudo test broker");
    let approver = key("peersudo test approver");
    let request = ApprovalRequest {
        version: VERSION,
        kind: ApprovalRequest::TYPE.into(),
        deployment_id: "home".into(),
        host_id: "my-pc".into(),
        broker_key_id: proto::key_id(broker.verifying_key()),
        broker_epoch: [0xe0; 16],
        request_id: [0x01; 16],
        caller: Caller {
            user_sid: "S-1-5-21-1-2-3-1001".into(),
            logon_sid: Some("S-1-5-5-0-12345".into()),
            session_id: 1,
        },
        operation: Operation::service_restart("sshd"),
        execution_identity: "delegated_service_account".into(),
        policy_revision: 1,
        trust_revision: 2,
        issued_at: 1_796_210_000,
        expires_at: 1_796_210_120,
    };
    let request_cose = proto::sign(&broker, &request);
    let digest = Envelope::parse(&request_cose).unwrap().payload_digest();
    let decision = |verdict| {
        proto::sign(&approver, &ApprovalDecision::for_request(&request, digest, approver.verifying_key(), verdict))
    };
    let approve = decision(Verdict::Approve);
    let receipt = BrokerReceipt {
        version: VERSION,
        kind: BrokerReceipt::TYPE.into(),
        deployment_id: "home".into(),
        host_id: "my-pc".into(),
        broker_epoch: request.broker_epoch,
        request_id: request.request_id,
        request_digest: digest,
        decision_digest: Some(proto::sha256(&approve)),
        revision: 4,
        state: "succeeded".into(),
        detail: Some("running".into()),
    };
    let candidate = EnrollmentCandidate::new(approver.verifying_key(), "pixel");
    let paired = EnrollmentCandidate::paired(approver.verifying_key(), "pixel", &PAIRING_SECRET);
    let run_request = ApprovalRequest {
        request_id: [0x02; 16],
        operation: Operation::ProcessRun(ProcessRun {
            executable: r"C:\Program Files\PowerShell\7\pwsh.exe".into(),
            executable_digest: [0xab; 32],
            command_line: format!(r#""C:\Program Files\PowerShell\7\pwsh.exe" -NoProfile -File {SCRIPT} "two words""#),
            working_directory: r"C:\Users\me".into(),
            listed: false,
            stdin: Some("y\n".into()),
            script: Some(Script {
                path: SCRIPT.into(),
                text: "Restart-Service sshd\r\n# 再起動\r\n".into(),
                summary: Some("sshd を再起動する".into()),
            }),
        }),
        execution_identity: "requester_elevated".into(),
        ..request.clone()
    };
    let run_cose = proto::sign(&broker, &run_request);
    let run_digest = Envelope::parse(&run_cose).unwrap().payload_digest();
    let run_approve = proto::sign(
        &approver,
        &ApprovalDecision::for_request(&run_request, run_digest, approver.verifying_key(), Verdict::Approve),
    );
    serde_json::json!({
        "broker_private_key": hex::encode(broker.to_bytes()),
        "broker_public_key": hex::encode(proto::public_key_bytes(broker.verifying_key())),
        "broker_key_id": hex::encode(proto::key_id(broker.verifying_key())),
        "approver_private_key": hex::encode(approver.to_bytes()),
        "approver_public_key": hex::encode(proto::public_key_bytes(approver.verifying_key())),
        "approver_key_id": hex::encode(proto::key_id(approver.verifying_key())),
        "request": hex::encode(&request_cose),
        "request_digest": hex::encode(digest),
        "decision_approve": hex::encode(&approve),
        "decision_reject": hex::encode(decision(Verdict::Reject)),
        "receipt": hex::encode(proto::sign(&broker, &receipt)),
        "enrollment_candidate": hex::encode(proto::sign(&approver, &candidate)),
        "pairing_secret": hex::encode(PAIRING_SECRET),
        "enrollment_candidate_paired": hex::encode(proto::sign(&approver, &paired)),
        "run_request": hex::encode(&run_cose),
        "run_request_digest": hex::encode(run_digest),
        "run_decision_approve": hex::encode(&run_approve),
    })
}

#[test]
fn test_vectors_match_the_committed_file() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../specs/test-vectors/v1.json");
    let current = serde_json::to_string_pretty(&vectors()).unwrap() + "\n";
    match std::fs::read_to_string(&path) {
        Ok(committed) => assert_eq!(committed.replace("\r\n", "\n"), current, "delete {} to regenerate", path.display()),
        Err(_) => {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, current).unwrap();
        }
    }
}

#[test]
fn vectors_verify() {
    let v = vectors();
    let bytes = |k: &str| hex::decode(v[k].as_str().unwrap()).unwrap();
    let broker = proto::PublicKey::from_sec1_bytes(&bytes("broker_public_key")).unwrap();
    let approver = proto::PublicKey::from_sec1_bytes(&bytes("approver_public_key")).unwrap();
    let (_, digest) = proto::open::<ApprovalRequest>(&bytes("request"), &broker).unwrap();
    assert_eq!(digest.to_vec(), bytes("request_digest"));
    let (d, _) = proto::open::<ApprovalDecision>(&bytes("decision_approve"), &approver).unwrap();
    assert_eq!(d.verdict, Verdict::Approve);
    proto::open::<BrokerReceipt>(&bytes("receipt"), &broker).unwrap();
    let (plain, _) = EnrollmentCandidate::open(&bytes("enrollment_candidate")).unwrap();
    let (paired, _) = EnrollmentCandidate::open(&bytes("enrollment_candidate_paired")).unwrap();
    assert!(paired.proves_pairing(&PAIRING_SECRET) && !paired.proves_pairing(&[0x5b; 16]));
    assert!(!plain.proves_pairing(&PAIRING_SECRET));
    let (run, run_digest) = proto::open::<ApprovalRequest>(&bytes("run_request"), &broker).unwrap();
    assert_eq!(run_digest.to_vec(), bytes("run_request_digest"));
    let Operation::ProcessRun(r) = &run.operation else { panic!("not a run") };
    assert_eq!((r.working_directory.as_str(), r.stdin.as_deref()), (r"C:\Users\me", Some("y\n")));
    assert_eq!(r.script.as_ref().map(|s| s.path.as_str()), Some(SCRIPT));
    assert_eq!(r.script.as_ref().and_then(|s| s.summary.as_deref()), Some("sshd を再起動する"));
    assert!(!Script::needs_summary(&"x\n".repeat(30)) && Script::needs_summary(&"x\n".repeat(31)));
    assert!(Script::needs_summary(&"x".repeat(2001)));
    let bare = ProcessRun { stdin: None, script: None, ..r.clone() };
    let reencoded = proto::encode(&ApprovalRequest { operation: Operation::ProcessRun(bare.clone()), ..run.clone() });
    let back: ApprovalRequest = minicbor::decode(&reencoded).unwrap();
    assert_eq!(back.operation, Operation::ProcessRun(bare), "the optional fields are left out, not sent empty");
    proto::open::<ApprovalDecision>(&bytes("run_decision_approve"), &approver).unwrap();
}
