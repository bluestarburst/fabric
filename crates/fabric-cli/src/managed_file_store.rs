//! Owner-only credentials for a desktop application that manages Fabric as a sidecar.
//! Standalone Fabric keeps using the OS credential store.

use std::{
    fs,
    io::{ErrorKind, Read, Write},
    path::PathBuf,
};

#[cfg(unix)]
use anyhow::Context;
use anyhow::Result;
use fabric_core::{FabricError, SecretStore};

const MAX_SECRET_BYTES: u64 = 64 * 1024;

pub struct ManagedFileStore {
    directory: PathBuf,
}

impl ManagedFileStore {
    // Unix initialization can fail. Keep one fallible interface on all targets.
    #[cfg_attr(not(unix), allow(clippy::unnecessary_wraps))]
    pub fn from_env() -> Result<Option<Self>> {
        #[cfg(not(unix))]
        {
            // Desktop hosts without Unix owner-only mode bits keep using the
            // existing OS credential store until an equivalent ACL backend exists.
            Ok(None)
        }
        #[cfg(unix)]
        {
            let directory = match std::env::var_os("FABRIC_MANAGED_SECRET_DIR") {
                Some(directory) if !directory.is_empty() => PathBuf::from(directory),
                _ => return Ok(None),
            };
            Self::new(directory).map(Some)
        }
    }

    #[cfg(unix)]
    pub fn new(directory: PathBuf) -> Result<Self> {
        anyhow::ensure!(
            directory.is_absolute(),
            "managed Fabric secret directory must be absolute"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&directory)
                .with_context(|| {
                    format!(
                        "create managed Fabric secret directory {}",
                        directory.display()
                    )
                })?;
            let metadata = fs::symlink_metadata(&directory)?;
            anyhow::ensure!(
                metadata.is_dir() && !metadata.file_type().is_symlink(),
                "managed Fabric secret directory is not a private directory"
            );
            fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))?;
        }
        Ok(Self { directory })
    }

    fn path(&self, name: &str) -> Result<PathBuf, FabricError> {
        if name.is_empty()
            || name.len() > 128
            || name == "."
            || name == ".."
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
        {
            return Err(FabricError::SecretStore(
                "invalid managed credential name".into(),
            ));
        }
        Ok(self.directory.join(name))
    }
}

impl SecretStore for ManagedFileStore {
    fn get(&self, name: &str) -> fabric_core::Result<Option<Vec<u8>>> {
        let path = self.path(name)?;
        let link_metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(FabricError::SecretStore(error.to_string())),
        };
        if !link_metadata.is_file() || link_metadata.file_type().is_symlink() {
            return Err(FabricError::SecretStore(
                "managed credential is not a regular file".into(),
            ));
        }
        let file = match fs::File::open(&path) {
            Ok(file) => file,
            Err(error) => return Err(FabricError::SecretStore(error.to_string())),
        };
        let metadata = file
            .metadata()
            .map_err(|error| FabricError::SecretStore(error.to_string()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if !metadata.is_file() || metadata.permissions().mode() & 0o077 != 0 {
                return Err(FabricError::SecretStore(
                    "managed credential is not owner-only".into(),
                ));
            }
        }
        if metadata.len() > MAX_SECRET_BYTES {
            return Err(FabricError::SecretStore(
                "managed credential is too large".into(),
            ));
        }
        let mut secret = Vec::new();
        file.take(MAX_SECRET_BYTES + 1)
            .read_to_end(&mut secret)
            .map_err(|error| FabricError::SecretStore(error.to_string()))?;
        if secret.len() as u64 > MAX_SECRET_BYTES {
            return Err(FabricError::SecretStore(
                "managed credential is too large".into(),
            ));
        }
        Ok(Some(secret))
    }

    fn set(&self, name: &str, value: &[u8]) -> fabric_core::Result<()> {
        if value.is_empty() || value.len() as u64 > MAX_SECRET_BYTES {
            return Err(FabricError::SecretStore(
                "managed credential size is invalid".into(),
            ));
        }
        let path = self.path(name)?;
        #[cfg(unix)]
        let file = {
            use std::os::unix::fs::OpenOptionsExt;
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
        };
        #[cfg(not(unix))]
        let file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path);
        let mut file = file.map_err(|error| FabricError::SecretStore(error.to_string()))?;
        if let Err(error) = file.write_all(value).and_then(|()| file.sync_all()) {
            let _ = fs::remove_file(&path);
            return Err(FabricError::SecretStore(error.to_string()));
        }
        Ok(())
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn owner_only_secret_round_trip_and_invalid_names() {
        let directory =
            std::env::temp_dir().join(format!("fabric-managed-{}", uuid::Uuid::new_v4()));
        let store = ManagedFileStore::new(directory.clone()).unwrap();
        assert_eq!(store.get("fabric.daemon.owner-token").unwrap(), None);
        store.set("fabric.daemon.owner-token", b"secret").unwrap();
        assert_eq!(
            store.get("fabric.daemon.owner-token").unwrap(),
            Some(b"secret".to_vec())
        );
        assert!(store.set("../escape", b"secret").is_err());
        assert!(
            store
                .set("fabric.daemon.owner-token", b"replacement")
                .is_err()
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(directory.join("fabric.daemon.owner-token"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn managed_identity_survives_restart_without_keychain() {
        let directory =
            std::env::temp_dir().join(format!("fabric-managed-{}", uuid::Uuid::new_v4()));
        let first = ManagedFileStore::new(directory.clone()).unwrap();
        let original = fabric_core::FabricIdentity::load_or_create_with_ref(
            &first,
            "app.openrtc.assistant.desktop.fabric-signing-key-v1",
        )
        .unwrap();
        let second = ManagedFileStore::new(directory.clone()).unwrap();
        let reopened = fabric_core::FabricIdentity::load_or_create_with_ref(
            &second,
            "app.openrtc.assistant.desktop.fabric-signing-key-v1",
        )
        .unwrap();
        assert_eq!(original.public_key(), reopened.public_key());
        fs::remove_dir_all(directory).unwrap();
    }
}
