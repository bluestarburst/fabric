//! Per-daemon verification for native presentation calls. Raw identities
//! stay in the scoped future, never in the catalog, outbox or remote frames.
use crate::{FabricError, Result};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use chrono::Utc;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::Deserialize;
use serde_json::Value;
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};
use uuid::Uuid;

#[derive(Clone)]
pub struct CallerVerifier {
    key: VerifyingKey,
    used: Arc<Mutex<HashMap<Uuid, i64>>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Claims {
    version: u8,
    audience: String,
    caller_identity: String,
    tool_name: String,
    arguments: Value,
    issued_at_ms: i64,
    expires_at_ms: i64,
    nonce: Uuid,
}

fn denied() -> FabricError {
    FabricError::PolicyDenied("Native call requires a fresh verified host identity".into())
}

tokio::task_local! { static ACTIVE: (Uuid, String); }

pub struct VerifiedCaller(String);
impl VerifiedCaller {
    #[must_use]
    pub fn subject(&self) -> String {
        format!("host:{}", fabric_protocol::digest_json(&self.0))
    }
    pub async fn scope<F: std::future::Future>(self, request: Uuid, future: F) -> F::Output {
        ACTIVE.scope((request, self.0), future).await
    }
}

pub fn native_identity(request: Uuid) -> Result<String> {
    ACTIVE
        .try_with(|(id, name)| (*id == request).then(|| name.clone()))
        .ok()
        .flatten()
        .ok_or_else(denied)
}

impl CallerVerifier {
    pub fn new(encoded: &str) -> Result<Self> {
        let bytes = B64.decode(encoded).map_err(|_| denied())?;
        let key = VerifyingKey::try_from(bytes.as_slice()).map_err(|_| denied())?;
        Ok(Self {
            key,
            used: Arc::default(),
        })
    }

    pub fn verify(&self, proof: &Value, tool: &str, arguments: &Value) -> Result<VerifiedCaller> {
        let payload = proof["payload"]
            .as_str()
            .filter(|s| s.len() <= 40000)
            .ok_or_else(denied)?;
        let signature = proof["signature"]
            .as_str()
            .filter(|s| s.len() == 86)
            .ok_or_else(denied)?;
        let bytes = B64.decode(payload).map_err(|_| denied())?;
        let sig = B64.decode(signature).map_err(|_| denied())?;
        self.key
            .verify_strict(&bytes, &Signature::from_slice(&sig).map_err(|_| denied())?)
            .map_err(|_| denied())?;
        let c: Claims = serde_json::from_slice(&bytes).map_err(|_| denied())?;
        let now = Utc::now().timestamp_millis();
        if c.version != 1
            || c.audience != "fabric.mcp.caller.v1"
            || c.tool_name != tool
            || &c.arguments != arguments
            || c.caller_identity.is_empty()
            || c.caller_identity.len() > 1024
            || c.issued_at_ms > now
            || c.expires_at_ms <= now
            || c.expires_at_ms.saturating_sub(c.issued_at_ms) > 30_000
        {
            return Err(denied());
        }
        let mut used = self.used.lock().map_err(|_| denied())?;
        used.retain(|_, until| *until > now);
        if used.len() >= 4096 || used.contains_key(&c.nonce) {
            return Err(denied());
        }
        used.insert(c.nonce, c.expires_at_ms);
        Ok(VerifiedCaller(c.caller_identity))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use serde_json::json;

    #[tokio::test]
    async fn proof_binds_the_call_and_is_consumed_across_sessions() {
        let key = SigningKey::generate(&mut rand::rngs::OsRng);
        let verifier = CallerVerifier::new(&B64.encode(key.verifying_key().as_bytes())).unwrap();
        let args = json!({"toolId":"avatar.inspect_placement"});
        let sign = |start| {
            let data = serde_json::to_vec(&json!({"version":1,"audience":"fabric.mcp.caller.v1",
              "callerIdentity":"synthetic-session","toolName":"fabric_call_tool","arguments":args,
              "issuedAtMs":start,"expiresAtMs":start+30000,"nonce":Uuid::new_v4()}))
            .unwrap();
            json!({"payload":B64.encode(&data),"signature":B64.encode(key.sign(&data).to_bytes())})
        };
        let now = Utc::now().timestamp_millis();
        let tool = "fabric_call_tool";
        let proof = sign(now);
        assert!(verifier.verify(&sign(now - 31000), tool, &args).is_err());
        assert!(verifier.verify(&proof, tool, &json!({})).is_err());
        assert!(verifier.verify(&proof, "other", &args).is_err());
        let caller = verifier.verify(&proof, tool, &args).unwrap();
        assert!(verifier.clone().verify(&proof, tool, &args).is_err());
        assert!(!caller.subject().contains("synthetic-session"));
        let id = Uuid::new_v4();
        caller
            .scope(id, async {
                assert_eq!(native_identity(id).unwrap(), "synthetic-session");
                assert!(native_identity(Uuid::new_v4()).is_err());
            })
            .await;
        assert!(native_identity(id).is_err());
    }
}
