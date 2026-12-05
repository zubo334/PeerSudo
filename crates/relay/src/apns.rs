//! APNs sender for the iOS app. Like FCM, a notification only tells the user to
//! open the app: it carries no request content (spec 14) and authorizes nothing.

use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use tokio::sync::Mutex;

use crate::now_unix;

/// Devices register `apns:<hex token>` with the relay; anything else is an FCM token.
pub const TOKEN_PREFIX: &str = "apns:";

pub struct Apns {
    http: reqwest::Client,
    key: EncodingKey,
    key_id: String,
    team_id: String,
    /// The iOS app's bundle ID.
    topic: String,
    token: Mutex<Option<(String, Instant)>>,
}

impl Apns {
    /// `path` is the .p8 auth key from the Apple Developer site (Keys, with APNs enabled).
    pub fn load(path: &str, key_id: &str, team_id: &str, topic: &str) -> Result<Apns> {
        let pem = std::fs::read(path).with_context(|| format!("read {path}"))?;
        let key = EncodingKey::from_ec_pem(&pem).context("APNs key is not a .p8 P-256 key")?;
        // APNs speaks HTTP/2 only.
        let http = reqwest::Client::builder().http2_prior_knowledge().timeout(Duration::from_secs(10)).build()?;
        Ok(Apns { http, key, key_id: key_id.into(), team_id: team_id.into(), topic: topic.into(), token: Mutex::new(None) })
    }

    /// The provider token. APNs takes one for an hour and refuses new ones more
    /// often than every 20 minutes, so one is kept for 50.
    async fn provider_token(&self) -> Result<String> {
        let mut cached = self.token.lock().await;
        if let Some((token, valid_until)) = &*cached
            && Instant::now() < *valid_until
        {
            return Ok(token.clone());
        }
        let token = provider_token(&self.key, &self.key_id, &self.team_id, now_unix())?;
        *cached = Some((token.clone(), Instant::now() + Duration::from_secs(50 * 60)));
        Ok(token)
    }

    /// Alerts every registered iPhone. The notification expires with the request.
    pub async fn notify(&self, devices: Vec<String>, ttl_secs: u64) -> Result<()> {
        let token = self.provider_token().await?;
        let expiration = (now_unix() + ttl_secs).to_string();
        let body = serde_json::json!({ "aps": {
            "alert": { "title": "PeerSudo", "body": "承認待ちの要求があります。アプリで内容を確認してください。" },
            "sound": "default",
        }});
        for device in devices {
            // Anyone can register a token, and it goes into the URL.
            if device.is_empty() || !device.chars().all(|c| c.is_ascii_hexdigit()) {
                eprintln!("apns: skipping a token that is not hex");
                continue;
            }
            let sent = self
                .http
                .post(format!("https://api.push.apple.com/3/device/{device}"))
                .header("authorization", format!("bearer {token}"))
                .header("apns-topic", &self.topic)
                .header("apns-push-type", "alert")
                .header("apns-priority", "10")
                .header("apns-expiration", &expiration)
                .json(&body)
                .send()
                .await;
            match sent {
                Ok(r) if r.status().is_success() => eprintln!("NOTIFICATION_DISPATCHED"),
                Ok(r) => eprintln!("apns: {} {}", r.status(), r.text().await.unwrap_or_default()),
                Err(e) => eprintln!("apns: {e}"),
            }
        }
        Ok(())
    }
}

fn provider_token(key: &EncodingKey, key_id: &str, team_id: &str, now: u64) -> Result<String> {
    let mut header = Header::new(Algorithm::ES256);
    header.kid = Some(key_id.into());
    Ok(jsonwebtoken::encode(&header, &serde_json::json!({ "iss": team_id, "iat": now }), key)?)
}

#[cfg(test)]
mod tests {
    use jsonwebtoken::{DecodingKey, Validation};

    use super::*;

    /// A .p8 is a PKCS#8 P-256 key; the token must carry the key ID and verify as ES256.
    #[test]
    fn provider_token_is_es256_with_key_id_and_team() {
        // Throwaway key generated for this test only.
        const P8: &str = "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQggAutCIqss8uNgIKS
Rc8/8Q5f3xH5paKHD4vr2Pr6GN+hRANCAAS0Po2Q72txDK6WdMiqQtHW3YfhNH5F
suW38HNmqpXZb2V7GRNulLiErRBlPyp9VcSCNJO2UOqCrbFmS1ol+bGl
-----END PRIVATE KEY-----";
        const PUBLIC: &str = "-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEtD6NkO9rcQyulnTIqkLR1t2H4TR+
RbLlt/BzZqqV2W9lexkTbpS4hK0QZT8qfVXEgjSTtlDqgq2xZktaJfmxpQ==
-----END PUBLIC KEY-----";
        let key = EncodingKey::from_ec_pem(P8.as_bytes()).unwrap();
        let token = provider_token(&key, "KEY1234567", "TEAM123456", now_unix()).unwrap();
        let header = jsonwebtoken::decode_header(&token).unwrap();
        assert_eq!((header.alg, header.kid.as_deref()), (Algorithm::ES256, Some("KEY1234567")));
        let mut validation = Validation::new(Algorithm::ES256);
        validation.set_required_spec_claims(&["iss"]);
        validation.set_issuer(&["TEAM123456"]);
        let decoding = DecodingKey::from_ec_pem(PUBLIC.as_bytes()).unwrap();
        jsonwebtoken::decode::<serde_json::Value>(&token, &decoding, &validation).unwrap();
    }
}
