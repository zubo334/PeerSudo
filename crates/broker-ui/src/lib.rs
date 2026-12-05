//! What the pairing window decides, apart from the window: the binary needs
//! elevation, and so would its test harness.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use peersudo_protocol::{self as proto, EnrollmentCandidate, Hash, PublicKey};

/// A candidate from the relay whose proof of possession checked out.
pub struct Arrival {
    pub cose: Vec<u8>,
    pub candidate: EnrollmentCandidate,
    pub key_id: Hash,
}

impl Arrival {
    pub fn parse(cose: Vec<u8>) -> Option<Arrival> {
        let (candidate, key) = EnrollmentCandidate::open(&cose).ok()?;
        Some(Arrival { key_id: proto::key_id(&key), cose, candidate })
    }
}

/// What the QR carrying a secret has brought in.
pub enum Pairing<'a> {
    Waiting,
    One(&'a Arrival),
    /// More than one key proved the secret: something besides the device read the QR.
    Leaked(usize),
}

pub fn pairing<'a>(arrivals: &'a [Arrival], secret: &[u8]) -> Pairing<'a> {
    let mut proved: Vec<&Arrival> = arrivals.iter().filter(|a| a.candidate.proves_pairing(secret)).collect();
    // A device that sends twice signs twice; its key stays the same.
    proved.sort_by_key(|a| a.key_id);
    proved.dedup_by_key(|a| a.key_id);
    match proved[..] {
        [] => Pairing::Waiting,
        [one] => Pairing::One(one),
        _ => Pairing::Leaked(proved.len()),
    }
}

/// The pairing QR's text: the token `peersudo-broker identity` prints, plus the one-time secret.
pub fn token(deployment_id: &str, host_id: &str, broker: &PublicKey, relay: &str, secret: &[u8]) -> String {
    let pin = serde_json::json!({
        "deployment_id": deployment_id,
        "host_id": host_id,
        "broker_public_key": B64.encode(proto::public_key_bytes(broker)),
        "relay": relay,
        "pairing": B64.encode(secret),
    });
    B64.encode(pin.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_second_key_proving_the_secret_means_the_qr_leaked() {
        let secret = proto::random_id();
        let (phone, other) = (proto::generate_key(), proto::generate_key());
        let arrival = |key: &proto::PrivateKey, secret: &[u8]| {
            Arrival::parse(proto::sign(key, &EnrollmentCandidate::paired(key.verifying_key(), "phone", secret))).unwrap()
        };
        let mut arrivals = vec![arrival(&phone, &proto::random_id())];
        assert!(matches!(pairing(&arrivals, &secret), Pairing::Waiting));
        arrivals.extend([arrival(&phone, &secret), arrival(&phone, &secret)]);
        let phone_id = proto::key_id(phone.verifying_key());
        assert!(matches!(pairing(&arrivals, &secret), Pairing::One(a) if a.key_id == phone_id));
        arrivals.push(arrival(&other, &secret));
        assert!(matches!(pairing(&arrivals, &secret), Pairing::Leaked(2)));
    }
}
