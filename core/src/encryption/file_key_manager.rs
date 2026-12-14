use super::{KeyManager, KeyManagerError};
use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use rand::Rng;
use std::env;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

pub struct FileKeyManager {
    cipher: Aes256Gcm,
}

/// Environment variable naming the master key file.
pub const MASTER_KEY_PATH_ENV: &str = "MASTER_KEY_PATH";

impl FileKeyManager {
    /// Load the master key from `MASTER_KEY_PATH` when it is set, otherwise from `master.key`
    /// in the workspace root the binary was built from (the previous, compile-time location).
    pub fn new() -> Result<Self, KeyManagerError> {
        Self::from_path(&Self::configured_path(env::var_os(MASTER_KEY_PATH_ENV)))
    }

    /// Load the master key from a file holding the base64 of 32 bytes.
    pub fn from_path(path: &Path) -> Result<Self, KeyManagerError> {
        let key = Self::load_key(path)?;
        let cipher = Aes256Gcm::new(&(*key).into());
        Ok(Self { cipher })
    }

    /// The path the master key is read from: the configured one, or the build-time default.
    fn configured_path(configured: Option<std::ffi::OsString>) -> PathBuf {
        match configured {
            Some(path) if !path.is_empty() => PathBuf::from(path),
            _ => Self::build_time_path(),
        }
    }

    fn build_time_path() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("Failed to get parent directory")
            .join("master.key")
    }

    fn load_key(key_path: &Path) -> Result<Zeroizing<[u8; 32]>, KeyManagerError> {
        // Wrap in Zeroizing so the string is zeroized after use. The error names the path,
        // never the file's content.
        let key_str = Zeroizing::new(
            std::fs::read_to_string(key_path)
                .map_err(|e| KeyManagerError::LoadKey(format!("{}: {e}", key_path.display())))?,
        );

        let decoded = Zeroizing::new(
            BASE64
                .decode(key_str.trim())
                .map_err(|e| KeyManagerError::LoadKey(e.to_string()))?,
        );
        let key_bytes: [u8; 32] = decoded
            .as_slice()
            .try_into()
            .map_err(|_| KeyManagerError::LoadKey("Invalid key length".to_string()))?;

        Ok(Zeroizing::new(key_bytes))
    }
}

#[async_trait]
impl KeyManager for FileKeyManager {
    async fn encrypt(&self, plaintext_bytes: &[u8]) -> Result<Vec<u8>, KeyManagerError> {
        let nonce = rand::thread_rng().gen::<[u8; 12]>();
        let nonce = Nonce::from_slice(&nonce);

        let ciphertext = self
            .cipher
            .encrypt(nonce, plaintext_bytes)
            .map_err(|e| KeyManagerError::Encrypt(e.to_string()))?;

        // Combine nonce and ciphertext
        let mut result = nonce.to_vec();
        result.extend(ciphertext);
        Ok(result)
    }

    async fn decrypt(
        &self,
        ciphertext_bytes: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, KeyManagerError> {
        if ciphertext_bytes.len() < 12 {
            return Err(KeyManagerError::Decrypt("Ciphertext too short".to_string()));
        }

        let (nonce, encrypted) = ciphertext_bytes.split_at(12);
        let nonce = Nonce::from_slice(nonce);

        let plaintext = self
            .cipher
            .decrypt(nonce, encrypted)
            .map_err(|e| KeyManagerError::Decrypt(e.to_string()))?;

        Ok(Zeroizing::new(plaintext))
    }
}

#[cfg(test)]
mod path_tests {
    use super::*;

    fn write_key(dir: &Path, name: &str, content: &str) -> PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, content).expect("write key file");
        path
    }

    fn temp_dir(label: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("keycast-file-key-{label}-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    #[test]
    fn configured_path_wins_over_the_build_time_default() {
        assert_eq!(
            FileKeyManager::configured_path(Some("/run/secrets/master.key".into())),
            PathBuf::from("/run/secrets/master.key")
        );
        assert_eq!(
            FileKeyManager::configured_path(None),
            FileKeyManager::build_time_path()
        );
        assert_eq!(
            FileKeyManager::configured_path(Some("".into())),
            FileKeyManager::build_time_path()
        );
    }

    #[tokio::test]
    async fn a_key_from_a_runtime_path_round_trips_and_differs_from_another_key() {
        let dir = temp_dir("round-trip");
        let one = write_key(&dir, "one.key", &BASE64.encode([7u8; 32]));
        let two = write_key(&dir, "two.key", &format!("{}\n", BASE64.encode([9u8; 32])));

        let first = FileKeyManager::from_path(&one).expect("first key");
        let second = FileKeyManager::from_path(&two).expect("second key, trailing newline");
        let sealed = first.encrypt(b"secret").await.expect("encrypt");
        assert_eq!(&*first.decrypt(&sealed).await.expect("decrypt"), b"secret");
        assert!(second.decrypt(&sealed).await.is_err());
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn a_missing_or_malformed_key_file_is_refused_without_echoing_its_content() {
        let dir = temp_dir("refused");
        let missing = dir.join("absent.key");
        let error = FileKeyManager::from_path(&missing)
            .err()
            .expect("missing file");
        assert!(format!("{error:?}").contains("absent.key"));

        let short = write_key(&dir, "short.key", &BASE64.encode([1u8; 16]));
        let error = FileKeyManager::from_path(&short).err().expect("short key");
        assert!(format!("{error:?}").contains("Invalid key length"));

        let garbage = write_key(&dir, "garbage.key", "not-base64-secret!");
        let error = FileKeyManager::from_path(&garbage)
            .err()
            .expect("garbage key");
        assert!(!format!("{error:?}").contains("not-base64-secret"));
        std::fs::remove_dir_all(dir).ok();
    }
}

#[cfg(all(test, feature = "integration-tests"))]
mod tests {
    use super::*;
    use nostr::Keys;

    #[tokio::test]
    async fn test_key_encryption_decryption() -> Result<(), KeyManagerError> {
        // Create the key manager
        let key_manager = FileKeyManager::new()?;

        // Generate new Nostr keys
        let keys = Keys::generate();
        let secret_key_bytes = keys.secret_key().secret_bytes();
        let secret_key_vec = secret_key_bytes.to_vec();

        // Encrypt the secret key bytes
        let encrypted = key_manager.encrypt(&secret_key_bytes).await?;

        // Decrypt the encrypted bytes
        let decrypted = key_manager.decrypt(&encrypted).await?;

        // Verify the decrypted bytes match the original (Zeroizing derefs to Vec<u8>)
        assert_eq!(secret_key_vec, *decrypted);

        Ok(())
    }

    #[tokio::test]
    async fn test_encryption_produces_different_ciphertexts() -> Result<(), KeyManagerError> {
        let key_manager = FileKeyManager::new()?;
        let keys = Keys::generate();
        let secret_key_bytes = keys.secret_key().secret_bytes();

        // Encrypt the same data twice
        let encrypted1 = key_manager.encrypt(&secret_key_bytes).await?;
        let encrypted2 = key_manager.encrypt(&secret_key_bytes).await?;

        // Verify we get different ciphertexts (due to different nonces)
        assert_ne!(encrypted1, encrypted2);

        // But both should decrypt to the same original data (Zeroizing derefs to Vec<u8>)
        let decrypted1 = key_manager.decrypt(&encrypted1).await?;
        let decrypted2 = key_manager.decrypt(&encrypted2).await?;
        assert_eq!(*decrypted1, *decrypted2);
        assert_eq!(&*decrypted1, &secret_key_bytes[..]);

        Ok(())
    }
}
