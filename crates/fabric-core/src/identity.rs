use std::sync::Arc;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Duration, Utc};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{FabricError, Result};

pub trait SecretStore: Send + Sync {
    fn get(&self, name: &str) -> Result<Option<Vec<u8>>>;
    fn set(&self, name: &str, value: &[u8]) -> Result<()>;
}

#[derive(Debug, Default)]
pub struct KeyringSecretStore;

impl SecretStore for KeyringSecretStore {
    fn get(&self, name: &str) -> Result<Option<Vec<u8>>> {
        let entry = keyring::Entry::new("fabric", name)
            .map_err(|error| FabricError::SecretStore(error.to_string()))?;
        match entry.get_secret() {
            Ok(value) => Ok(Some(value)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(error) => Err(FabricError::SecretStore(error.to_string())),
        }
    }

    fn set(&self, name: &str, value: &[u8]) -> Result<()> {
        keyring::Entry::new("fabric", name)
            .and_then(|entry| entry.set_secret(value))
            .map_err(|error| FabricError::SecretStore(error.to_string()))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ApprovalClaims {
    pub proof_id: Uuid,
    pub subject_digest: String,
    pub action: String,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Clone)]
pub struct FabricIdentity {
    signing_key: Arc<SigningKey>,
}

impl FabricIdentity {
    pub fn load_or_create(store: &dyn SecretStore) -> Result<Self> {
        Self::load_or_create_with_ref(store, "signing-key-v1")
    }

    /// Use an app-owned credential reference while retaining the existing
    /// Fabric identity. The legacy item is read only on the first launch with
    /// a new reference, then copied to the app-owned item by this process.
    pub fn load_or_create_with_ref(store: &dyn SecretStore, key_ref: &str) -> Result<Self> {
        if key_ref.is_empty()
            || key_ref.len() > 128
            || !key_ref
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
        {
            return Err(FabricError::SecretStore(
                "invalid Fabric signing key reference".into(),
            ));
        }
        let bytes = match store.get(key_ref)? {
            Some(bytes) => Some(bytes),
            None if key_ref != "signing-key-v1" => {
                let legacy = store.get("signing-key-v1")?;
                if let Some(bytes) = &legacy {
                    if bytes.len() != 32 {
                        return Err(FabricError::SecretStore(
                            "stored signing key has invalid length".into(),
                        ));
                    }
                    store.set(key_ref, bytes)?;
                }
                legacy
            }
            None => None,
        };
        let signing_key = if let Some(bytes) = bytes {
            let seed: [u8; 32] = bytes.try_into().map_err(|_| {
                FabricError::SecretStore("stored signing key has invalid length".into())
            })?;
            SigningKey::from_bytes(&seed)
        } else {
            let key = SigningKey::generate(&mut OsRng);
            store.set(key_ref, &key.to_bytes())?;
            key
        };
        Ok(Self {
            signing_key: Arc::new(signing_key),
        })
    }

    #[must_use]
    pub fn key_id(&self) -> String {
        fabric_protocol::digest_json(&self.signing_key.verifying_key().to_bytes())[..16].to_owned()
    }

    #[must_use]
    pub fn public_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }

    #[must_use]
    pub fn sign_bytes(&self, bytes: &[u8]) -> String {
        URL_SAFE_NO_PAD.encode(self.signing_key.sign(bytes).to_bytes())
    }

    pub fn verify_bytes(
        verifying_key: &VerifyingKey,
        bytes: &[u8],
        encoded_signature: &str,
    ) -> Result<()> {
        let signature_bytes = URL_SAFE_NO_PAD.decode(encoded_signature).map_err(|error| {
            FabricError::Invalid(format!("invalid signature encoding: {error}"))
        })?;
        let signature = Signature::from_slice(&signature_bytes)
            .map_err(|error| FabricError::Invalid(format!("invalid signature: {error}")))?;
        verifying_key.verify(bytes, &signature).map_err(|error| {
            FabricError::Invalid(format!("signature verification failed: {error}"))
        })
    }

    pub fn issue_approval(&self, subject_digest: String, action: String) -> Result<String> {
        let claims = ApprovalClaims {
            proof_id: Uuid::new_v4(),
            subject_digest,
            action,
            issued_at: Utc::now(),
            expires_at: Utc::now() + Duration::minutes(5),
        };
        let claims =
            serde_json::to_vec(&claims).map_err(|error| FabricError::Invalid(error.to_string()))?;
        Ok(format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(&claims),
            self.sign_bytes(&claims)
        ))
    }

    pub fn verify_approval(
        &self,
        proof: &str,
        expected_digest: &str,
        action: &str,
    ) -> Result<ApprovalClaims> {
        let (payload, signature) = proof
            .split_once('.')
            .ok_or_else(|| FabricError::Invalid("approval proof is malformed".into()))?;
        let payload = URL_SAFE_NO_PAD
            .decode(payload)
            .map_err(|error| FabricError::Invalid(format!("invalid approval payload: {error}")))?;
        Self::verify_bytes(&self.public_key(), &payload, signature)?;
        let claims: ApprovalClaims = serde_json::from_slice(&payload)
            .map_err(|error| FabricError::Invalid(format!("invalid approval claims: {error}")))?;
        if claims.expires_at <= Utc::now() {
            return Err(FabricError::Invalid("approval proof expired".into()));
        }
        if claims.subject_digest != expected_digest || claims.action != action {
            return Err(FabricError::Invalid(
                "approval proof is bound to another action".into(),
            ));
        }
        Ok(claims)
    }
}

#[cfg(test)]
mod signing_key_reference_tests {
    use std::{collections::HashMap, sync::Mutex};

    use super::{FabricIdentity, SecretStore};
    use crate::Result;

    #[derive(Default)]
    struct MemoryStore(Mutex<MemoryState>);

    #[derive(Default)]
    struct MemoryState {
        secrets: HashMap<String, Vec<u8>>,
        reads: Vec<String>,
    }

    impl SecretStore for MemoryStore {
        fn get(&self, name: &str) -> Result<Option<Vec<u8>>> {
            let mut state = self.0.lock().unwrap();
            state.reads.push(name.to_string());
            Ok(state.secrets.get(name).cloned())
        }

        fn set(&self, name: &str, value: &[u8]) -> Result<()> {
            self.0
                .lock()
                .unwrap()
                .secrets
                .insert(name.to_string(), value.to_vec());
            Ok(())
        }
    }

    #[test]
    fn migrates_legacy_identity_once_without_changing_public_key() {
        let store = MemoryStore::default();
        let legacy = FabricIdentity::load_or_create(&store).unwrap();
        let migrated =
            FabricIdentity::load_or_create_with_ref(&store, "assistant.desktop.signing-key-v1")
                .unwrap();
        assert_eq!(legacy.public_key(), migrated.public_key());

        store.0.lock().unwrap().reads.clear();
        let restarted =
            FabricIdentity::load_or_create_with_ref(&store, "assistant.desktop.signing-key-v1")
                .unwrap();
        assert_eq!(legacy.public_key(), restarted.public_key());
        assert_eq!(
            store.0.lock().unwrap().reads,
            vec!["assistant.desktop.signing-key-v1"]
        );
    }

    #[test]
    fn rejects_invalid_reference_without_touching_secret_store() {
        let store = MemoryStore::default();
        assert!(FabricIdentity::load_or_create_with_ref(&store, "../other").is_err());
        assert!(store.0.lock().unwrap().reads.is_empty());
    }
}
