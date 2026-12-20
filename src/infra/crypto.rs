//! AES-256-GCM vault v3 encryption, master key providers, and legacy v1/v2 detection.

use std::fmt;
use std::sync::Mutex;

use aes_gcm::aead::{Aead, KeyInit, OsRng, rand_core::RngCore};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::core::AppError;

pub const VAULT_FORMAT_VERSION: u32 = 3;
pub const VAULT_ALG_AES_256_GCM: &str = "aes-256-gcm";
pub const MASTER_KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 12;

pub const KEYRING_SERVICE: &str = "agy-switch";
pub const KEYRING_USER: &str = "vault-master-key-v3";

/// 32-byte AES-256 master key wrapper that redacts its contents in `Debug`.
#[derive(Clone)]
pub struct MasterKey([u8; MASTER_KEY_LEN]);

impl MasterKey {
    /// Wraps a raw 32-byte key.
    pub fn from_bytes(bytes: [u8; MASTER_KEY_LEN]) -> Self {
        Self(bytes)
    }

    /// Generates a new random 32-byte master key from the OS CSPRNG.
    pub fn generate() -> Self {
        let mut bytes = [0_u8; MASTER_KEY_LEN];
        OsRng.fill_bytes(&mut bytes);
        Self(bytes)
    }

    /// Decodes a base64-encoded 32-byte master key.
    pub fn from_base64(encoded: &str) -> Result<Self, AppError> {
        let decoded = BASE64
            .decode(encoded.trim())
            .map_err(|err| AppError::Crypto(format!("invalid base64 master key: {err}")))?;
        let bytes: [u8; MASTER_KEY_LEN] = decoded.try_into().map_err(|v: Vec<u8>| {
            AppError::Crypto(format!(
                "master key must be {MASTER_KEY_LEN} bytes, got {}",
                v.len()
            ))
        })?;
        Ok(Self(bytes))
    }

    /// Encodes the key as standard base64 for storage inside the OS keychain.
    pub fn to_base64(&self) -> String {
        BASE64.encode(self.0)
    }

    /// Borrows the raw key bytes at the cryptographic boundary.
    pub fn expose_bytes(&self) -> &[u8; MASTER_KEY_LEN] {
        &self.0
    }
}

impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterKey([REDACTED])")
    }
}

/// Source of the 32-byte vault master key.
///
/// Abstracted behind a trait so unit and integration tests can use
/// [`InMemoryKeyProvider`] without touching the real OS keychain.
pub trait KeyProvider: Send + Sync {
    /// Returns the existing master key if present, or `Ok(None)` on first run.
    fn load_key(&self) -> Result<Option<MasterKey>, AppError>;

    /// Returns the existing master key, or generates and persists a new one.
    fn get_or_create_key(&self) -> Result<MasterKey, AppError>;
}

/// OS keychain-backed [`KeyProvider`] using the `keyring` crate.
#[derive(Debug, Clone)]
pub struct KeyringKeyProvider {
    service: String,
    user: String,
}

impl Default for KeyringKeyProvider {
    fn default() -> Self {
        Self::new(KEYRING_SERVICE, KEYRING_USER)
    }
}

impl KeyringKeyProvider {
    pub fn new(service: impl Into<String>, user: impl Into<String>) -> Self {
        Self {
            service: service.into(),
            user: user.into(),
        }
    }

    fn entry(&self) -> Result<keyring::Entry, AppError> {
        keyring::Entry::new(&self.service, &self.user)
            .map_err(|err| AppError::Keyring(format!("failed to open keyring entry: {err}")))
    }
}

impl KeyProvider for KeyringKeyProvider {
    fn load_key(&self) -> Result<Option<MasterKey>, AppError> {
        let entry = self.entry()?;
        match entry.get_password() {
            Ok(encoded) => Ok(Some(MasterKey::from_base64(&encoded)?)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(err) => Err(AppError::Keyring(format!(
                "failed to read master key from keyring: {err}"
            ))),
        }
    }

    fn get_or_create_key(&self) -> Result<MasterKey, AppError> {
        if let Some(existing) = self.load_key()? {
            return Ok(existing);
        }
        let key = MasterKey::generate();
        let entry = self.entry()?;
        entry
            .set_password(&key.to_base64())
            .map_err(|err| AppError::Keyring(format!("failed to store master key: {err}")))?;
        Ok(key)
    }
}

/// In-memory [`KeyProvider`] for isolated tests (never touches OS keychain).
#[derive(Debug, Default)]
pub struct InMemoryKeyProvider {
    key: Mutex<Option<MasterKey>>,
}

impl InMemoryKeyProvider {
    pub fn new(key: MasterKey) -> Self {
        Self {
            key: Mutex::new(Some(key)),
        }
    }

    pub fn empty() -> Self {
        Self {
            key: Mutex::new(None),
        }
    }
}

impl KeyProvider for InMemoryKeyProvider {
    fn load_key(&self) -> Result<Option<MasterKey>, AppError> {
        let guard = self.key.lock().map_err(|_| AppError::LockPoisoned)?;
        Ok(guard.clone())
    }

    fn get_or_create_key(&self) -> Result<MasterKey, AppError> {
        let mut guard = self.key.lock().map_err(|_| AppError::LockPoisoned)?;
        if let Some(existing) = guard.as_ref() {
            return Ok(existing.clone());
        }
        let key = MasterKey::generate();
        *guard = Some(key.clone());
        Ok(key)
    }
}

/// On-disk JSON envelope for Vault v3.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedVaultV3 {
    pub version: u32,
    pub alg: String,
    pub nonce: String,
    pub ciphertext: String,
}

/// Detected on-disk vault format variant.
#[derive(Debug)]
pub enum DetectedVaultFormat {
    V3(EncryptedVaultV3),
    V2Dpapi { protected: String },
    V1Plaintext(Value),
}

/// Encrypts `plaintext` using AES-256-GCM with a fresh random 12-byte nonce.
pub fn encrypt(key: &MasterKey, plaintext: &[u8]) -> Result<EncryptedVaultV3, AppError> {
    let cipher = Aes256Gcm::new(key.expose_bytes().into());
    let mut nonce_bytes = [0_u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(nonce, plaintext)
        .map_err(|err| AppError::Crypto(format!("aes-256-gcm encryption failed: {err}")))?;

    Ok(EncryptedVaultV3 {
        version: VAULT_FORMAT_VERSION,
        alg: VAULT_ALG_AES_256_GCM.to_owned(),
        nonce: BASE64.encode(nonce_bytes),
        ciphertext: BASE64.encode(ciphertext),
    })
}

/// Decrypts a Vault v3 envelope using AES-256-GCM.
pub fn decrypt(key: &MasterKey, envelope: &EncryptedVaultV3) -> Result<Vec<u8>, AppError> {
    if envelope.version != VAULT_FORMAT_VERSION {
        return Err(AppError::VaultCorrupt(format!(
            "unsupported vault version: {}",
            envelope.version
        )));
    }
    if envelope.alg != VAULT_ALG_AES_256_GCM {
        return Err(AppError::VaultCorrupt(format!(
            "unsupported vault algorithm: {}",
            envelope.alg
        )));
    }

    let nonce_vec = BASE64
        .decode(envelope.nonce.trim())
        .map_err(|err| AppError::VaultCorrupt(format!("invalid base64 nonce: {err}")))?;
    let nonce_bytes: [u8; NONCE_LEN] = nonce_vec.try_into().map_err(|v: Vec<u8>| {
        AppError::VaultCorrupt(format!("nonce must be {NONCE_LEN} bytes, got {}", v.len()))
    })?;
    let ciphertext = BASE64
        .decode(envelope.ciphertext.trim())
        .map_err(|err| AppError::VaultCorrupt(format!("invalid base64 ciphertext: {err}")))?;

    let cipher = Aes256Gcm::new(key.expose_bytes().into());
    cipher
        .decrypt(Nonce::from_slice(&nonce_bytes), ciphertext.as_slice())
        .map_err(|err| AppError::Crypto(format!("aes-256-gcm decryption failed: {err}")))
}

/// Classifies raw vault file bytes as v3 AES-GCM, v2 DPAPI, or v1 plaintext.
pub fn detect_vault_format(raw: &[u8]) -> Result<DetectedVaultFormat, AppError> {
    let value: Value = serde_json::from_slice(raw)
        .map_err(|err| AppError::VaultCorrupt(format!("invalid vault json: {err}")))?;

    let Some(obj) = value.as_object() else {
        return Err(AppError::VaultCorrupt(
            "vault root must be a json object".to_owned(),
        ));
    };

    if let Some(version) = obj.get("version").and_then(Value::as_u64) {
        if version == u64::from(VAULT_FORMAT_VERSION) {
            let envelope: EncryptedVaultV3 = serde_json::from_value(value)
                .map_err(|err| AppError::VaultCorrupt(format!("invalid v3 envelope: {err}")))?;
            return Ok(DetectedVaultFormat::V3(envelope));
        }
        if version >= 2
            && let Some(protected) = obj.get("protected").and_then(Value::as_str)
        {
            return Ok(DetectedVaultFormat::V2Dpapi {
                protected: protected.to_owned(),
            });
        }
        return Err(AppError::VaultCorrupt(format!(
            "unrecognized vault version {version}"
        )));
    }

    if obj.get("accounts").is_some_and(Value::is_array) {
        return Ok(DetectedVaultFormat::V1Plaintext(value));
    }

    Err(AppError::VaultCorrupt(
        "unrecognized vault format (missing version and accounts array)".to_owned(),
    ))
}

/// Decrypts a legacy v2 DPAPI-protected base64 blob into plaintext bytes.
pub fn decrypt_legacy_dpapi(protected_b64: &str) -> Result<Vec<u8>, AppError> {
    let encrypted = BASE64
        .decode(protected_b64.trim())
        .map_err(|err| AppError::VaultCorrupt(format!("invalid base64 dpapi blob: {err}")))?;
    unprotect_dpapi_bytes(&encrypted)
}

#[cfg(windows)]
#[allow(
    unsafe_code,
    reason = "Windows DPAPI FFI for legacy v2 vault migration and IDE Local State key decryption"
)]
pub(crate) fn unprotect_dpapi_bytes(input: &[u8]) -> Result<Vec<u8>, AppError> {
    use std::ptr;

    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{CRYPT_INTEGER_BLOB, CryptUnprotectData};

    let cb_data = u32::try_from(input.len())
        .map_err(|_| AppError::VaultCorrupt("dpapi blob exceeds u32::MAX bytes".to_owned()))?;
    let mut in_blob = CRYPT_INTEGER_BLOB {
        cbData: cb_data,
        pbData: input.as_ptr().cast_mut(),
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    };

    // SAFETY:
    // - `in_blob` points to `input`, which is valid for reads of `input.len()` bytes
    //   and lives for the entire `CryptUnprotectData` call. DPAPI does not mutate `pbData`.
    // - `out_blob` is a valid writable stack struct initialized to zero/null.
    // - Optional description, entropy, reserved, and prompt parameters are null as allowed
    //   by the Win32 `CryptUnprotectData` contract.
    let ok = unsafe {
        CryptUnprotectData(
            &raw mut in_blob,
            ptr::null_mut(),
            ptr::null(),
            ptr::null(),
            ptr::null(),
            0,
            &raw mut out_blob,
        )
    };
    if ok == 0 {
        return Err(AppError::Crypto(format!(
            "windows dpapi CryptUnprotectData failed: {}",
            std::io::Error::last_os_error()
        )));
    }

    if out_blob.pbData.is_null() {
        return Err(AppError::Crypto(
            "windows dpapi returned null output buffer".to_owned(),
        ));
    }

    let out_len = usize::try_from(out_blob.cbData)
        .map_err(|_| AppError::Crypto("dpapi output length overflow".to_owned()))?;
    // SAFETY:
    // - `CryptUnprotectData` succeeded and returned a non-null `out_blob.pbData` buffer
    //   allocated by `LocalAlloc` containing `out_len` initialized bytes.
    // - We copy the bytes into an owned `Vec<u8>` before calling `LocalFree` exactly once.
    let plaintext = unsafe {
        let slice = std::slice::from_raw_parts(out_blob.pbData, out_len);
        let vec = slice.to_vec();
        LocalFree(out_blob.pbData.cast());
        vec
    };

    Ok(plaintext)
}

#[cfg(not(windows))]
pub(crate) fn unprotect_dpapi_bytes(_input: &[u8]) -> Result<Vec<u8>, AppError> {
    Err(AppError::Unsupported(
        "legacy Windows DPAPI v2 vault migration is only supported on Windows".to_owned(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn master_key_debug_is_redacted() {
        let key = MasterKey::generate();
        let dbg = format!("{key:?}");
        assert_eq!(dbg, "MasterKey([REDACTED])");
    }

    #[test]
    fn encrypt_produces_unique_nonce_and_ciphertext() {
        let key = MasterKey::generate();
        let plaintext = br#"{"providers":{}}"#;

        let first = encrypt(&key, plaintext).expect("encrypt 1");
        let second = encrypt(&key, plaintext).expect("encrypt 2");

        assert_eq!(first.version, 3);
        assert_eq!(first.alg, "aes-256-gcm");
        assert_ne!(first.nonce, second.nonce);
        assert_ne!(first.ciphertext, second.ciphertext);

        assert_eq!(decrypt(&key, &first).expect("decrypt 1"), plaintext);
        assert_eq!(decrypt(&key, &second).expect("decrypt 2"), plaintext);
    }

    #[test]
    fn decrypt_rejects_wrong_key() {
        let key_a = MasterKey::generate();
        let key_b = MasterKey::generate();
        let env = encrypt(&key_a, b"secret payload").expect("encrypt");
        assert!(decrypt(&key_b, &env).is_err());
    }

    #[test]
    fn detect_format_classifies_v1_v2_and_v3() {
        let v1 = br#"{"accounts":[]}"#;
        assert!(matches!(
            detect_vault_format(v1).expect("v1"),
            DetectedVaultFormat::V1Plaintext(_)
        ));

        let v2 = br#"{"version":2,"protected":"AQID"}"#;
        assert!(matches!(
            detect_vault_format(v2).expect("v2"),
            DetectedVaultFormat::V2Dpapi { .. }
        ));

        let key = MasterKey::generate();
        let v3_json = serde_json::to_vec(&encrypt(&key, b"{}").expect("enc")).expect("json");
        assert!(matches!(
            detect_vault_format(&v3_json).expect("v3"),
            DetectedVaultFormat::V3(_)
        ));
    }
}
