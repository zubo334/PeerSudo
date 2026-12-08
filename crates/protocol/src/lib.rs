//! PeerSudo authorization protocol v1.
//!
//! Every message is a CBOR map with integer keys, signed as a COSE_Sign1
//! (RFC 9052) with ESP256 (ECDSA P-256 + SHA-256, RFC 9864). See `specs/protocol.cddl`.

use std::fmt;

use hmac::{Hmac, KeyInit, Mac};
use minicbor::{Decode, Decoder, Encode, Encoder};
use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use p256::elliptic_curve::Generate;
use sha2::{Digest, Sha256};

pub use p256::ecdsa::{SigningKey as PrivateKey, VerifyingKey as PublicKey};

pub const VERSION: u32 = 1;
const ALG_ESP256: i64 = -9;
const COSE_SIGN1_TAG: u64 = 18;

pub type Id = [u8; 16];
pub type Hash = [u8; 32];

#[derive(Debug)]
pub enum Error {
    Cbor(String),
    Envelope(&'static str),
    Signature,
    Message(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Cbor(e) => write!(f, "malformed CBOR: {e}"),
            Error::Envelope(e) => write!(f, "malformed COSE_Sign1: {e}"),
            Error::Signature => write!(f, "signature verification failed"),
            Error::Message(e) => write!(f, "invalid message: {e}"),
        }
    }
}

impl std::error::Error for Error {}

impl<E: fmt::Display> From<minicbor::encode::Error<E>> for Error {
    fn from(e: minicbor::encode::Error<E>) -> Self {
        Error::Cbor(e.to_string())
    }
}

impl From<minicbor::decode::Error> for Error {
    fn from(e: minicbor::decode::Error) -> Self {
        Error::Cbor(e.to_string())
    }
}

pub fn sha256(data: &[u8]) -> Hash {
    Sha256::digest(data).into()
}

/// Key ID = SHA-256 of the SEC1 uncompressed public key point.
pub fn key_id(key: &VerifyingKey) -> Hash {
    sha256(key.to_sec1_point(false).as_bytes())
}

pub fn public_key_bytes(key: &VerifyingKey) -> Vec<u8> {
    key.to_sec1_point(false).as_bytes().to_vec()
}

pub fn random_id() -> Id {
    let mut id = [0; 16];
    getrandom::fill(&mut id).expect("the system's random source failed");
    id
}

pub fn generate_key() -> SigningKey {
    SigningKey::generate()
}

/// Request lifecycle states, as reported in signed receipts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Pending,
    Rejected,
    Cancelled,
    Expired,
    Invalidated,
    DispatchCommitted,
    Executing,
    NotExecuted,
    Succeeded,
    Failed,
    ExecutionUnknown,
}

impl State {
    const ALL: [State; 11] = [
        State::Pending,
        State::Rejected,
        State::Cancelled,
        State::Expired,
        State::Invalidated,
        State::DispatchCommitted,
        State::Executing,
        State::NotExecuted,
        State::Succeeded,
        State::Failed,
        State::ExecutionUnknown,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            State::Pending => "pending",
            State::Rejected => "rejected",
            State::Cancelled => "cancelled",
            State::Expired => "expired",
            State::Invalidated => "invalidated",
            State::DispatchCommitted => "dispatch_committed",
            State::Executing => "executing",
            State::NotExecuted => "not_executed",
            State::Succeeded => "succeeded",
            State::Failed => "failed",
            State::ExecutionUnknown => "execution_unknown",
        }
    }

    pub fn parse(s: &str) -> Option<State> {
        State::ALL.into_iter().find(|st| st.as_str() == s)
    }

    pub fn is_terminal(self) -> bool {
        !matches!(self, State::Pending | State::DispatchCommitted | State::Executing)
    }
}

/// Messages that carry `version` and `type` inside the signed payload, which
/// keeps a signature for one message type from being accepted as another.
pub trait Message: Encode<()> + for<'b> Decode<'b, ()> {
    const TYPE: &'static str;
    fn header(&self) -> (u32, &str);
}

macro_rules! message {
    ($t:ty, $name:literal) => {
        impl Message for $t {
            const TYPE: &'static str = $name;
            fn header(&self) -> (u32, &str) {
                (self.version, &self.kind)
            }
        }
    };
}

/// What a request asks for. CBOR: a map whose key 0 is the type (see `specs/protocol.cddl`).
#[derive(Debug, Clone, PartialEq)]
pub enum Operation {
    ServiceRestart { service_name: String },
    ProcessRun(ProcessRun),
}

/// An execution plan fixed by the broker before signing (Phase 9-B §5): the
/// approver sees exactly what will run, and the worker refuses anything else.
#[derive(Debug, Clone, PartialEq)]
pub struct ProcessRun {
    /// Final path of the executable, resolved by the broker.
    pub executable: String,
    /// SHA-256 of the executable's contents.
    pub executable_digest: Hash,
    /// The exact command line handed to CreateProcess.
    pub command_line: String,
    pub working_directory: String,
    /// Whether the broker's local policy names this executable. False means it
    /// is allowed only by `"*"`, and approvers are warned. Set by the broker.
    pub listed: bool,
    /// Everything the program reads on standard input; closed right after.
    pub stdin: Option<String>,
    /// A script the worker writes to a fresh folder only it can write to; the
    /// command line hands its path to the interpreter (`executable`).
    pub script: Option<Script>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Script {
    pub path: String,
    pub text: String,
    /// The requester's own account of what a long script does, shown above it.
    /// Nothing checks it against the text.
    pub summary: Option<String>,
}

impl Script {
    pub const MAX_SUMMARY_CHARS: usize = 500;

    /// Longer than about a phone screen, a script must come with a summary.
    pub fn needs_summary(text: &str) -> bool {
        text.lines().count() > 30 || text.chars().count() > 2000
    }
}

impl Operation {
    pub const SERVICE_RESTART: &'static str = "windows.service.restart";
    pub const PROCESS_RUN: &'static str = "windows.process.run";

    pub fn service_restart(name: &str) -> Operation {
        Operation::ServiceRestart { service_name: name.into() }
    }

    pub fn kind(&self) -> &'static str {
        match self {
            Operation::ServiceRestart { .. } => Self::SERVICE_RESTART,
            Operation::ProcessRun(_) => Self::PROCESS_RUN,
        }
    }

    /// Who the operation runs as, stated in the signed request.
    pub fn execution_identity(&self) -> &'static str {
        match self {
            Operation::ServiceRestart { .. } => "delegated_service_account",
            Operation::ProcessRun(_) => "requester_elevated",
        }
    }
}

impl fmt::Display for Operation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Operation::ServiceRestart { service_name } => write!(f, "restart service {service_name}"),
            Operation::ProcessRun(run) => {
                let unlisted = if run.listed { "" } else { " [not in the host's policy]" };
                write!(f, "run {} (in {}){unlisted}", run.command_line, run.working_directory)?;
                if let Some(script) = &run.script {
                    if let Some(summary) = &script.summary {
                        write!(f, "\n--- summary by the requester (not checked) ---\n{summary}")?;
                    }
                    write!(f, "\n--- {} ---\n{}", script.path, script.text)?;
                }
                if let Some(stdin) = &run.stdin {
                    write!(f, "\n--- standard input ---\n{stdin}")?;
                }
                Ok(())
            }
        }
    }
}

impl<C> Encode<C> for Operation {
    fn encode<W: minicbor::encode::Write>(
        &self,
        e: &mut Encoder<W>,
        _: &mut C,
    ) -> Result<(), minicbor::encode::Error<W::Error>> {
        match self {
            Operation::ServiceRestart { service_name } => {
                e.map(2)?.u8(0)?.str(Self::SERVICE_RESTART)?.u8(1)?.str(service_name)?;
            }
            Operation::ProcessRun(run) => {
                let summary = run.script.as_ref().and_then(|s| s.summary.as_ref());
                let fields =
                    6 + u64::from(run.stdin.is_some()) + 2 * u64::from(run.script.is_some()) + u64::from(summary.is_some());
                e.map(fields)?.u8(0)?.str(Self::PROCESS_RUN)?;
                e.u8(2)?.str(&run.executable)?.u8(3)?.bytes(&run.executable_digest)?;
                e.u8(4)?.str(&run.command_line)?.u8(5)?.str(&run.working_directory)?;
                e.u8(6)?.bool(run.listed)?;
                if let Some(stdin) = &run.stdin {
                    e.u8(7)?.str(stdin)?;
                }
                if let Some(script) = &run.script {
                    e.u8(8)?.str(&script.path)?.u8(9)?.str(&script.text)?;
                }
                if let Some(summary) = summary {
                    e.u8(10)?.str(summary)?;
                }
            }
        }
        Ok(())
    }
}

impl<'b, C> Decode<'b, C> for Operation {
    fn decode(d: &mut Decoder<'b>, _: &mut C) -> Result<Self, minicbor::decode::Error> {
        use minicbor::decode::Error as E;
        let fields = d.map()?.ok_or_else(|| E::message("operation must be a definite map"))?;
        let (mut kind, mut service, mut executable, mut digest, mut command_line, mut cwd, mut listed) =
            (None, None, None, None, None, None, None);
        let (mut stdin, mut script_path, mut script_text, mut summary) = (None, None, None, None);
        for _ in 0..fields {
            match d.u32()? {
                0 => kind = Some(d.str()?),
                1 => service = Some(d.str()?),
                2 => executable = Some(d.str()?),
                3 => digest = Some(d.bytes()?),
                4 => command_line = Some(d.str()?),
                5 => cwd = Some(d.str()?),
                6 => listed = Some(d.bool()?),
                7 => stdin = Some(d.str()?.to_string()),
                8 => script_path = Some(d.str()?),
                9 => script_text = Some(d.str()?),
                10 => summary = Some(d.str()?.to_string()),
                _ => return Err(E::message("unknown operation field")),
            }
        }
        let script = match (script_path, script_text) {
            (Some(path), Some(text)) => Some(Script { path: path.into(), text: text.into(), summary }),
            (None, None) if summary.is_none() => None,
            _ => return Err(E::message("a script needs its path and text, and a summary needs a script")),
        };
        let missing = || E::message("operation field missing");
        match kind {
            Some(Self::SERVICE_RESTART) => Ok(Operation::service_restart(service.ok_or_else(missing)?)),
            Some(Self::PROCESS_RUN) => Ok(Operation::ProcessRun(ProcessRun {
                executable: executable.ok_or_else(missing)?.into(),
                executable_digest: digest
                    .ok_or_else(missing)?
                    .try_into()
                    .map_err(|_| E::message("executable digest must be 32 bytes"))?,
                command_line: command_line.ok_or_else(missing)?.into(),
                working_directory: cwd.ok_or_else(missing)?.into(),
                listed: listed.ok_or_else(missing)?,
                stdin,
                script,
            })),
            _ => Err(E::message("unknown operation type")),
        }
    }
}

/// Caller identity as obtained by the broker from the OS, never from the client.
#[derive(Debug, Clone, PartialEq, Encode, Decode)]
#[cbor(map)]
pub struct Caller {
    #[n(0)]
    pub user_sid: String,
    #[n(1)]
    pub logon_sid: Option<String>,
    #[n(2)]
    pub session_id: u32,
}

#[derive(Debug, Clone, PartialEq, Encode, Decode)]
#[cbor(map)]
pub struct ApprovalRequest {
    #[n(0)]
    pub version: u32,
    #[n(1)]
    pub kind: String,
    #[n(2)]
    pub deployment_id: String,
    #[n(3)]
    pub host_id: String,
    #[cbor(n(4), with = "minicbor::bytes")]
    pub broker_key_id: Hash,
    #[cbor(n(5), with = "minicbor::bytes")]
    pub broker_epoch: Id,
    #[cbor(n(6), with = "minicbor::bytes")]
    pub request_id: Id,
    #[n(7)]
    pub caller: Caller,
    #[n(8)]
    pub operation: Operation,
    #[n(9)]
    pub execution_identity: String,
    #[n(10)]
    pub policy_revision: u64,
    #[n(11)]
    pub trust_revision: u64,
    #[n(12)]
    pub issued_at: u64,
    #[n(13)]
    pub expires_at: u64,
}
message!(ApprovalRequest, "approval_request");

#[derive(Debug, Clone, Copy, PartialEq, Eq, Encode, Decode)]
#[cbor(index_only)]
pub enum Verdict {
    #[n(0)]
    Approve,
    #[n(1)]
    Reject,
}

#[derive(Debug, Clone, PartialEq, Encode, Decode)]
#[cbor(map)]
pub struct ApprovalDecision {
    #[n(0)]
    pub version: u32,
    #[n(1)]
    pub kind: String,
    #[n(2)]
    pub deployment_id: String,
    #[n(3)]
    pub host_id: String,
    #[cbor(n(4), with = "minicbor::bytes")]
    pub broker_key_id: Hash,
    #[cbor(n(5), with = "minicbor::bytes")]
    pub broker_epoch: Id,
    #[cbor(n(6), with = "minicbor::bytes")]
    pub request_id: Id,
    /// SHA-256 of the request's COSE payload bytes.
    #[cbor(n(7), with = "minicbor::bytes")]
    pub request_digest: Hash,
    #[cbor(n(8), with = "minicbor::bytes")]
    pub approver_key_id: Hash,
    #[n(9)]
    pub verdict: Verdict,
}
message!(ApprovalDecision, "approval_decision");

impl ApprovalDecision {
    /// Builds the decision for a request the approver has already verified.
    pub fn for_request(req: &ApprovalRequest, request_digest: Hash, approver: &VerifyingKey, verdict: Verdict) -> Self {
        ApprovalDecision {
            version: VERSION,
            kind: Self::TYPE.into(),
            deployment_id: req.deployment_id.clone(),
            host_id: req.host_id.clone(),
            broker_key_id: req.broker_key_id,
            broker_epoch: req.broker_epoch,
            request_id: req.request_id,
            request_digest,
            approver_key_id: key_id(approver),
            verdict,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Encode, Decode)]
#[cbor(map)]
pub struct BrokerReceipt {
    #[n(0)]
    pub version: u32,
    #[n(1)]
    pub kind: String,
    #[n(2)]
    pub deployment_id: String,
    #[n(3)]
    pub host_id: String,
    #[cbor(n(4), with = "minicbor::bytes")]
    pub broker_epoch: Id,
    #[cbor(n(5), with = "minicbor::bytes")]
    pub request_id: Id,
    #[cbor(n(6), with = "minicbor::bytes")]
    pub request_digest: Hash,
    /// SHA-256 of the accepted decision's COSE_Sign1 bytes.
    #[cbor(n(7), with = "minicbor::bytes")]
    pub decision_digest: Option<Hash>,
    #[n(8)]
    pub revision: u64,
    #[n(9)]
    pub state: String,
    #[n(10)]
    pub detail: Option<String>,
}
message!(BrokerReceipt, "broker_receipt");

#[derive(Debug, Clone, PartialEq, Encode, Decode)]
#[cbor(map)]
pub struct AuditEvent {
    #[n(0)]
    pub version: u32,
    #[n(1)]
    pub kind: String,
    #[n(2)]
    pub deployment_id: String,
    #[n(3)]
    pub host_id: String,
    #[n(4)]
    pub sequence: u64,
    /// SHA-256 of the previous event's COSE_Sign1 bytes (zeros for the first event).
    #[cbor(n(5), with = "minicbor::bytes")]
    pub prev_hash: Hash,
    #[n(6)]
    pub event_type: String,
    #[cbor(n(7), with = "minicbor::bytes")]
    pub request_id: Option<Id>,
    #[cbor(n(8), with = "minicbor::bytes")]
    pub broker_epoch: Id,
    #[n(9)]
    pub occurred_at: u64,
    #[n(10)]
    pub detail: Option<String>,
}
message!(AuditEvent, "audit_event");

/// Self-signed proof that the submitter holds the private key of `public_key`.
#[derive(Debug, Clone, PartialEq, Encode, Decode)]
#[cbor(map)]
pub struct EnrollmentCandidate {
    #[n(0)]
    pub version: u32,
    #[n(1)]
    pub kind: String,
    #[cbor(n(2), with = "minicbor::bytes")]
    pub public_key: Vec<u8>,
    #[n(3)]
    pub label: String,
    /// HMAC-SHA256 of `public_key` under the one-time secret in the broker's
    /// pairing QR: the device read the broker's screen. The relay never sees the secret.
    #[cbor(n(4), with = "minicbor::bytes")]
    pub pairing_proof: Option<Hash>,
}
message!(EnrollmentCandidate, "enrollment_candidate");

impl EnrollmentCandidate {
    pub fn new(key: &VerifyingKey, label: &str) -> Self {
        EnrollmentCandidate {
            version: VERSION,
            kind: Self::TYPE.into(),
            public_key: public_key_bytes(key),
            label: label.into(),
            pairing_proof: None,
        }
    }

    /// A candidate from a device that scanned the pairing QR carrying `secret`.
    pub fn paired(key: &VerifyingKey, label: &str, secret: &[u8]) -> Self {
        let mut candidate = Self::new(key, label);
        candidate.pairing_proof = Some(pairing_mac(secret, &candidate.public_key).finalize().into_bytes().into());
        candidate
    }

    /// Whether the pairing proof was made with `secret`, in constant time.
    pub fn proves_pairing(&self, secret: &[u8]) -> bool {
        self.pairing_proof.is_some_and(|proof| pairing_mac(secret, &self.public_key).verify_slice(&proof).is_ok())
    }

    /// Parses a candidate and checks its proof of possession.
    pub fn open(bytes: &[u8]) -> Result<(Self, VerifyingKey), Error> {
        let env = Envelope::parse(bytes)?;
        let candidate: Self = env.decode()?;
        let key = VerifyingKey::from_sec1_bytes(&candidate.public_key)
            .map_err(|_| Error::Message("invalid public key"))?;
        env.verify(&key)?;
        Ok((candidate, key))
    }
}

fn pairing_mac(secret: &[u8], public_key: &[u8]) -> Hmac<Sha256> {
    let mac = <Hmac<Sha256> as KeyInit>::new_from_slice(secret).expect("HMAC takes keys of any length");
    mac.chain_update(public_key)
}

pub fn encode<T: Encode<()>>(msg: &T) -> Vec<u8> {
    minicbor::to_vec(msg).expect("encoding into a Vec cannot fail")
}

/// Signs a message as a tagged COSE_Sign1 whose protected header carries alg and kid.
pub fn sign<T: Message>(key: &SigningKey, msg: &T) -> Vec<u8> {
    let Ok(cose) = sign_with(key.verifying_key(), msg, |bytes| {
        let signature: Signature = key.sign(bytes);
        Ok::<_, std::convert::Infallible>(signature.to_bytes().into())
    });
    cose
}

/// Like [`sign`], for a key held elsewhere (a TPM): `signer` gets the Sig_structure
/// and returns the ESP256 signature r‖s over its SHA-256.
pub fn sign_with<T: Message, E>(
    key: &VerifyingKey,
    msg: &T,
    signer: impl FnOnce(&[u8]) -> Result<[u8; 64], E>,
) -> Result<Vec<u8>, E> {
    let payload = encode(msg);
    let protected = protected_header(&key_id(key));
    let signature = signer(&sig_structure(&protected, &payload))?;
    let mut e = Encoder::new(Vec::new());
    e.tag(minicbor::data::Tag::new(COSE_SIGN1_TAG))
        .and_then(|e| e.array(4))
        .and_then(|e| e.bytes(&protected))
        .and_then(|e| e.map(0))
        .and_then(|e| e.bytes(&payload))
        .and_then(|e| e.bytes(&signature))
        .expect("encoding into a Vec cannot fail");
    Ok(e.into_writer())
}

fn protected_header(kid: &Hash) -> Vec<u8> {
    let mut e = Encoder::new(Vec::new());
    e.map(2)
        .and_then(|e| e.i64(1))
        .and_then(|e| e.i64(ALG_ESP256))
        .and_then(|e| e.i64(4))
        .and_then(|e| e.bytes(kid))
        .expect("encoding into a Vec cannot fail");
    e.into_writer()
}

fn sig_structure(protected: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut e = Encoder::new(Vec::new());
    e.array(4)
        .and_then(|e| e.str("Signature1"))
        .and_then(|e| e.bytes(protected))
        .and_then(|e| e.bytes(&[]))
        .and_then(|e| e.bytes(payload))
        .expect("encoding into a Vec cannot fail");
    e.into_writer()
}

/// A parsed but not yet verified COSE_Sign1.
#[derive(Debug)]
pub struct Envelope<'a> {
    pub key_id: Hash,
    pub payload: &'a [u8],
    protected: &'a [u8],
    signature: &'a [u8],
}

impl<'a> Envelope<'a> {
    /// Strict parse: tag 18, empty unprotected header, protected header exactly {1: -9, 4: kid}.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, Error> {
        let mut d = Decoder::new(bytes);
        if d.tag()? != minicbor::data::Tag::new(COSE_SIGN1_TAG) {
            return Err(Error::Envelope("missing COSE_Sign1 tag"));
        }
        if d.array()? != Some(4) {
            return Err(Error::Envelope("expected 4-element array"));
        }
        let protected = d.bytes()?;
        if d.map()? != Some(0) {
            return Err(Error::Envelope("unprotected header must be empty"));
        }
        let payload = d.bytes()?;
        let signature = d.bytes()?;
        if d.position() != bytes.len() {
            return Err(Error::Envelope("trailing bytes"));
        }
        let mut h = Decoder::new(protected);
        let alg_ok = h.map()? == Some(2) && h.i64()? == 1 && h.i64()? == ALG_ESP256 && h.i64()? == 4;
        if !alg_ok {
            return Err(Error::Envelope("protected header must be {1: ESP256, 4: kid}"));
        }
        let key_id: Hash = h.bytes()?.try_into().map_err(|_| Error::Envelope("kid must be 32 bytes"))?;
        if h.position() != protected.len() {
            return Err(Error::Envelope("trailing bytes in protected header"));
        }
        Ok(Envelope { key_id, payload, protected, signature })
    }

    pub fn verify(&self, key: &VerifyingKey) -> Result<(), Error> {
        if key_id(key) != self.key_id {
            return Err(Error::Signature);
        }
        let signature = Signature::from_slice(self.signature).map_err(|_| Error::Signature)?;
        key.verify(&sig_structure(self.protected, self.payload), &signature)
            .map_err(|_| Error::Signature)
    }

    pub fn payload_digest(&self) -> Hash {
        sha256(self.payload)
    }

    /// Decodes the payload; callers must `verify` before trusting the result.
    pub fn decode<T: Message>(&self) -> Result<T, Error> {
        let mut d = Decoder::new(self.payload);
        let msg: T = d.decode()?;
        if d.position() != self.payload.len() {
            return Err(Error::Message("trailing bytes in payload"));
        }
        if msg.header() != (VERSION, T::TYPE) {
            return Err(Error::Message("unexpected version or message type"));
        }
        Ok(msg)
    }
}

/// Parses, verifies against `key` and decodes in one step.
pub fn open<T: Message>(bytes: &[u8], key: &VerifyingKey) -> Result<(T, Hash), Error> {
    let env = Envelope::parse(bytes)?;
    env.verify(key)?;
    Ok((env.decode()?, env.payload_digest()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn candidate_bytes(key: &SigningKey) -> Vec<u8> {
        sign(key, &EnrollmentCandidate::new(key.verifying_key(), "phone"))
    }

    #[test]
    fn sign_open_roundtrip() {
        let key = generate_key();
        let bytes = candidate_bytes(&key);
        let (c, digest) = open::<EnrollmentCandidate>(&bytes, key.verifying_key()).unwrap();
        assert_eq!(c.label, "phone");
        assert_eq!(digest, Envelope::parse(&bytes).unwrap().payload_digest());
    }

    #[test]
    fn any_flipped_byte_is_rejected() {
        let key = generate_key();
        let bytes = candidate_bytes(&key);
        for i in 0..bytes.len() {
            let mut bad = bytes.clone();
            bad[i] ^= 0x01;
            assert!(open::<EnrollmentCandidate>(&bad, key.verifying_key()).is_err(), "byte {i}");
        }
    }

    #[test]
    fn wrong_key_and_wrong_type_are_rejected() {
        let key = generate_key();
        let bytes = candidate_bytes(&key);
        assert!(open::<EnrollmentCandidate>(&bytes, generate_key().verifying_key()).is_err());
        assert!(matches!(open::<AuditEvent>(&bytes, key.verifying_key()), Err(Error::Cbor(_) | Error::Message(_))));
    }

    #[test]
    fn absent_optional_fields_are_omitted_not_null() {
        let caller = Caller { user_sid: "S-1-5-18".into(), logon_sid: None, session_id: 0 };
        assert_eq!(encode(&caller)[0], 0xa2, "map of 2 entries, no null for logon_sid");
    }

    #[test]
    fn candidate_proof_of_possession() {
        let key = generate_key();
        assert!(EnrollmentCandidate::open(&candidate_bytes(&key)).is_ok());
        // Claims one key, signed by another.
        let forged = sign(&generate_key(), &EnrollmentCandidate::new(key.verifying_key(), "x"));
        assert!(EnrollmentCandidate::open(&forged).is_err());
    }
}
