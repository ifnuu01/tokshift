//! AES-256-GCM vault v3 encryption, master key providers, and legacy v1/v2 detection.

use std::fmt;
use std::sync::Mutex;

use aes_gcm::aead::{Aead, KeyInit, OsRng, Payload, rand_core::RngCore};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::core::AppError;

pub const VAULT_FORMAT_VERSION: u32 = 3;
pub const VAULT_ALG_AES_256_GCM: &str = "aes-256-gcm";
pub const VAULT_V3_AAD: &[u8] = b"tokshift:vault:v3:aes-256-gcm";
pub const LEGACY_AISW_VAULT_V3_AAD: &[u8] = b"aisw:vault:v3:aes-256-gcm";
pub const LEGACY_VAULT_V3_AAD: &[u8] = b"agy-switch:vault:v3:aes-256-gcm";
pub const MASTER_KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 12;

pub const KEYRING_SERVICE: &str = "tokshift";
pub const LEGACY_AISW_KEYRING_SERVICE: &str = "aisw";
pub const LEGACY_KEYRING_SERVICE: &str = "agy-switch";
pub const KEYRING_USER: &str = "vault-master-key-v3";

/// 32-byte AES-256 master key wrapper that redacts its contents in `Debug`
/// and zeroes its raw key bytes on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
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

    /// Decodes a base64-encoded 32-byte master key, zeroizing temporary decode buffers.
    pub fn from_base64(encoded: &str) -> Result<Self, AppError> {
        let decoded = Zeroizing::new(
            BASE64
                .decode(encoded.trim())
                .map_err(|err| AppError::Crypto(format!("invalid base64 master key: {err}")))?,
        );
        if decoded.len() != MASTER_KEY_LEN {
            return Err(AppError::Crypto(format!(
                "master key must be {MASTER_KEY_LEN} bytes, got {}",
                decoded.len()
            )));
        }
        let mut bytes = [0_u8; MASTER_KEY_LEN];
        bytes.copy_from_slice(&decoded);
        Ok(Self(bytes))
    }

    /// Encodes the key as standard base64 inside a [`SecretString`] for storage in the OS keychain.
    pub fn to_base64(&self) -> SecretString {
        SecretString::from(BASE64.encode(self.0))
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
            Ok(encoded) => {
                let secret = SecretString::from(encoded);
                Ok(Some(MasterKey::from_base64(secret.expose_secret())?))
            }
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
        let encoded = key.to_base64();
        entry
            .set_password(encoded.expose_secret())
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

/// Encrypts `plaintext` using AES-256-GCM with a fresh random 12-byte nonce
/// and Vault v3 associated authenticated data ([`VAULT_V3_AAD`]).
pub fn encrypt(key: &MasterKey, plaintext: &[u8]) -> Result<EncryptedVaultV3, AppError> {
    let cipher = Aes256Gcm::new(key.expose_bytes().into());
    let mut nonce_bytes = [0_u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let payload = Payload {
        msg: plaintext,
        aad: VAULT_V3_AAD,
    };

    let ciphertext = cipher
        .encrypt(nonce, payload)
        .map_err(|err| AppError::Crypto(format!("aes-256-gcm encryption failed: {err}")))?;

    Ok(EncryptedVaultV3 {
        version: VAULT_FORMAT_VERSION,
        alg: VAULT_ALG_AES_256_GCM.to_owned(),
        nonce: BASE64.encode(nonce_bytes),
        ciphertext: BASE64.encode(ciphertext),
    })
}

/// Decrypts a Vault v3 envelope using AES-256-GCM.
///
/// Verifies canonical [`VAULT_V3_AAD`] first, then falls back to
/// [`LEGACY_AISW_VAULT_V3_AAD`] and [`LEGACY_VAULT_V3_AAD`] for seamless
/// migration from `aisw` and `agy-switch` v3.0.0.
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
    let nonce = Nonce::from_slice(&nonce_bytes);
    let canonical = Payload {
        msg: ciphertext.as_slice(),
        aad: VAULT_V3_AAD,
    };
    if let Ok(plaintext) = cipher.decrypt(nonce, canonical) {
        return Ok(plaintext);
    }

    let legacy_aisw = Payload {
        msg: ciphertext.as_slice(),
        aad: LEGACY_AISW_VAULT_V3_AAD,
    };
    if let Ok(plaintext) = cipher.decrypt(nonce, legacy_aisw) {
        return Ok(plaintext);
    }

    let legacy = Payload {
        msg: ciphertext.as_slice(),
        aad: LEGACY_VAULT_V3_AAD,
    };
    cipher
        .decrypt(nonce, legacy)
        .map_err(|err| AppError::Crypto(format!("aes-256-gcm decryption failed: {err}")))
}

/// Classifies raw vault file bytes as v3 AES-GCM, v2 DPAPI, or v1 plaintext.
pub fn detect_vault_format(raw: &[u8]) -> Result<DetectedVaultFormat, AppError> {
    let value: Value = serde_json::from_slice(raw).map_err(|err| {
        AppError::VaultCorrupt(format!(
            "invalid vault json at line {}, column {}",
            err.line(),
            err.column()
        ))
    })?;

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
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptUnprotectData,
    };

    /// RAII guard that zeroes DPAPI output plaintext before freeing via `LocalFree`.
    struct DpapiOutputGuard {
        ptr: *mut u8,
        len: usize,
    }

    impl Drop for DpapiOutputGuard {
        fn drop(&mut self) {
            if self.ptr.is_null() {
                return;
            }
            // SAFETY:
            // - `self.ptr` was allocated by `CryptUnprotectData` (`LocalAlloc`) and owns `self.len`
            //   initialized, writable bytes.
            // - Zeroing happens before releasing the buffer exactly once with `LocalFree`.
            unsafe {
                if self.len > 0 {
                    std::slice::from_raw_parts_mut(self.ptr, self.len).zeroize();
                }
                LocalFree(self.ptr.cast());
            }
        }
    }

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
    // - `CRYPTPROTECT_UI_FORBIDDEN` prevents blocking modal UI prompts in headless sessions.
    let ok = unsafe {
        CryptUnprotectData(
            &raw mut in_blob,
            ptr::null_mut(),
            ptr::null(),
            ptr::null(),
            ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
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

    let out_len = usize::try_from(out_blob.cbData).unwrap_or(0);
    // Attach RAII guard immediately so `out_blob.pbData` is always zeroized and freed,
    // even on error or allocation failure below.
    let guard = DpapiOutputGuard {
        ptr: out_blob.pbData,
        len: out_len,
    };
    let out_len = usize::try_from(out_blob.cbData)
        .map_err(|_| AppError::Crypto("dpapi output length overflow".to_owned()))?;

    // SAFETY:
    // - `guard.ptr` is non-null, valid for reads of `out_len` initialized bytes, and lives
    //   until `guard` is dropped after this copy completes.
    let plaintext = unsafe { std::slice::from_raw_parts(guard.ptr, out_len).to_vec() };
    drop(guard);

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

    #[test]
    fn base64_roundtrip_uses_secret_string() {
        let key = MasterKey::generate();
        let encoded: SecretString = key.to_base64();
        let decoded = MasterKey::from_base64(encoded.expose_secret()).expect("from_base64");
        assert_eq!(key.expose_bytes(), decoded.expose_bytes());
    }

    #[test]
    fn decrypt_rejects_ciphertext_without_aad() {
        let key = MasterKey::generate();
        let cipher = Aes256Gcm::new(key.expose_bytes().into());
        let nonce_bytes = [7_u8; NONCE_LEN];
        let ciphertext_no_aad = cipher
            .encrypt(Nonce::from_slice(&nonce_bytes), b"legacy no-aad".as_ref())
            .expect("raw encrypt");
        let env = EncryptedVaultV3 {
            version: VAULT_FORMAT_VERSION,
            alg: VAULT_ALG_AES_256_GCM.to_owned(),
            nonce: BASE64.encode(nonce_bytes),
            ciphertext: BASE64.encode(ciphertext_no_aad),
        };
        assert!(decrypt(&key, &env).is_err());
    }

    #[test]
    fn decrypt_accepts_canonical_and_legacy_aads_and_rejects_wrong_key() {
        let key = MasterKey::generate();
        let wrong_key = MasterKey::generate();
        let cipher = Aes256Gcm::new(key.expose_bytes().into());
        let plaintext = br#"{"version":3,"providers":{}}"#;

        for (idx, aad) in [VAULT_V3_AAD, LEGACY_AISW_VAULT_V3_AAD, LEGACY_VAULT_V3_AAD]
            .into_iter()
            .enumerate()
        {
            let nonce_bytes = [u8::try_from(idx + 9).expect("nonce byte"); NONCE_LEN];
            let ct = cipher
                .encrypt(
                    Nonce::from_slice(&nonce_bytes),
                    Payload {
                        msg: plaintext.as_ref(),
                        aad,
                    },
                )
                .expect("encrypt with aad");
            let env = EncryptedVaultV3 {
                version: VAULT_FORMAT_VERSION,
                alg: VAULT_ALG_AES_256_GCM.to_owned(),
                nonce: BASE64.encode(nonce_bytes),
                ciphertext: BASE64.encode(ct),
            };
            assert_eq!(decrypt(&key, &env).expect("aad decrypts"), plaintext);
            assert!(decrypt(&wrong_key, &env).is_err());
        }
    }

    #[test]
    fn master_key_zeroize_clears_raw_bytes() {
        let mut key = MasterKey::from_bytes([0xAB_u8; MASTER_KEY_LEN]);
        key.zeroize();
        assert_eq!(key.expose_bytes(), &[0_u8; MASTER_KEY_LEN]);
    }
}
