//! Fixed-key test vectors for other implementations (the Android app checks
//! them in its unit tests). ECDSA here is RFC 6979, so the output is stable.
//! The file is written when missing and compared otherwise: delete it to regenerate.

use peersudo_protocol::{
    self as proto, ApprovalDecision, ApprovalRequest, BrokerReceipt, Caller, EnrollmentCandidate, Envelope, Message,
    Operation, PrivateKey, VERSION, Verdict,
};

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
    EnrollmentCandidate::open(&bytes("enrollment_candidate")).unwrap();
}
