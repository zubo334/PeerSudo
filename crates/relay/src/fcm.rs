//! FCM HTTP v1 sender. A notification only tells the app to look at the relay:
//! it carries no request content (spec 14) and authorizes nothing.

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde::Deserialize;
use tokio::sync::Mutex;

/// The service account JSON downloaded from the user's own Firebase project.
#[derive(Deserialize)]
struct ServiceAccount {
    project_id: String,
    client_email: String,
    private_key: String,
    token_uri: String,
}

#[derive(Deserialize)]
struct AccessToken {
    access_token: String,
    expires_in: u64,
}

pub struct Fcm {
    http: reqwest::Client,
    account: ServiceAccount,
    key: EncodingKey,
    token: Mutex<Option<(String, Instant)>>,
}

impl Fcm {
    pub fn load(path: &str) -> Result<Fcm> {
        let json = std::fs::read_to_string(path).with_context(|| format!("read {path}"))?;
        let account: ServiceAccount = serde_json::from_str(&json).context("not a service account key")?;
        let key = EncodingKey::from_rsa_pem(account.private_key.as_bytes()).context("service account private key")?;
        let http = reqwest::Client::builder().timeout(Duration::from_secs(10)).build()?;
        Ok(Fcm { http, account, key, token: Mutex::new(None) })
    }

    async fn access_token(&self) -> Result<String> {
        let mut cached = self.token.lock().await;
        if let Some((token, valid_until)) = &*cached
            && Instant::now() < *valid_until
        {
            return Ok(token.clone());
        }
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        let claims = serde_json::json!({
            "iss": self.account.client_email,
            "scope": "https://www.googleapis.com/auth/firebase.messaging",
            "aud": self.account.token_uri,
            "iat": now,
            "exp": now + 3600,
        });
        let assertion = jsonwebtoken::encode(&Header::new(Algorithm::RS256), &claims, &self.key)?;
        let grant = [("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"), ("assertion", &assertion)];
        let token: AccessToken =
            self.http.post(&self.account.token_uri).form(&grant).send().await?.error_for_status()?.json().await?;
        let valid_until = Instant::now() + Duration::from_secs(token.expires_in.saturating_sub(60));
        *cached = Some((token.access_token.clone(), valid_until));
        Ok(token.access_token)
    }

    /// Wakes every registered device. The TTL never outlives the request.
    pub async fn notify(&self, devices: Vec<String>, ttl_secs: u64) -> Result<()> {
        let access = self.access_token().await?;
        let url = format!("https://fcm.googleapis.com/v1/projects/{}/messages:send", self.account.project_id);
        for device in devices {
            let body = serde_json::json!({ "message": {
                "token": device,
                "data": { "type": "pending_requests_changed" },
                "android": { "priority": "HIGH", "ttl": format!("{ttl_secs}s") },
            }});
            match self.http.post(&url).bearer_auth(&access).json(&body).send().await {
                Ok(r) if r.status().is_success() => eprintln!("NOTIFICATION_DISPATCHED"),
                Ok(r) => eprintln!("fcm: {} {}", r.status(), r.text().await.unwrap_or_default()),
                Err(e) => eprintln!("fcm: {e}"),
            }
        }
        Ok(())
    }
}
