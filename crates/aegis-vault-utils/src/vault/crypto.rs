//! Cryptographic primitives and key-slot structures for Aegis vault encryption and decryption.

use aes_gcm::{Aes256Gcm, KeyInit, Nonce, aead::Aead};
use base64::{Engine as _, engine::general_purpose};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::error::{CryptoError, Error, Result};

/// Default Aegis `scrypt` cost parameter `N` (`2^15 = 32768`).
pub const DEFAULT_SCRYPT_N: u32 = 32_768;

/// Default Aegis `scrypt` block size parameter `r` (`8`).
pub const DEFAULT_SCRYPT_R: u32 = 8;

/// Default Aegis `scrypt` parallelization parameter `p` (`1`).
pub const DEFAULT_SCRYPT_P: u32 = 1;

/// AES-256 key length in bytes.
pub const KEY_LEN: usize = 32;

/// AES-GCM nonce length in bytes (96-bit).
pub const NONCE_LEN: usize = 12;

/// AES-GCM authentication tag length in bytes (128-bit).
pub const TAG_LEN: usize = 16;

/// Default `scrypt` salt length in bytes.
pub const SALT_LEN: usize = 32;

/// AES-256-GCM parameters (`nonce` and `tag`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyParams {
    /// 96-bit (12-byte) AES-GCM nonce.
    pub nonce: [u8; NONCE_LEN],
    /// 128-bit (16-byte) AES-GCM authentication tag.
    pub tag: [u8; TAG_LEN],
}

/// `scrypt` key derivation parameters stored in a password slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScryptParams {
    /// Cost parameter `N` (power of two, e.g. `32768`).
    pub n: u32,
    /// Block size parameter `r` (e.g. `8`).
    pub r: u32,
    /// Parallelization parameter `p` (e.g. `1`).
    pub p: u32,
    /// Salt bytes (typically 32 bytes).
    pub salt: Vec<u8>,
}

/// Password-based key-wrapping slot (`type = 1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasswordSlot {
    /// Unique slot UUID (v4).
    pub uuid: Uuid,
    /// AES-256-GCM ciphertext of the 32-byte master key.
    pub key: Vec<u8>,
    /// AES-256-GCM nonce and tag used to wrap `key`.
    pub key_params: KeyParams,
    /// `scrypt` parameters used to derive the wrapping key from the password.
    pub scrypt: ScryptParams,
    /// Whether this slot has been repaired (not affected by historical Aegis issue #95).
    pub repaired: bool,
    /// Whether this slot is a backup-only password slot.
    pub is_backup: bool,
}

/// Master key wrapping slot in an encrypted vault header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Slot {
    /// Raw AES key slot (`type = 0`).
    Raw {
        /// Unique slot UUID (v4).
        uuid: Uuid,
        /// Encrypted master key bytes.
        key: Vec<u8>,
        /// AES-256-GCM parameters for unwrapping `key`.
        key_params: KeyParams,
    },
    /// Password-derived key slot (`type = 1`).
    Password(PasswordSlot),
    /// Android KeyStore biometric key slot (`type = 2`).
    Biometric {
        /// Unique slot UUID (v4).
        uuid: Uuid,
        /// Encrypted master key bytes.
        key: Vec<u8>,
        /// AES-256-GCM parameters for unwrapping `key`.
        key_params: KeyParams,
    },
}

/// Encryption header for an encrypted Aegis vault.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    /// Key slots wrapping the master key.
    pub slots: Vec<Slot>,
    /// AES-256-GCM parameters for the encrypted `db` payload.
    pub params: KeyParams,
}

fn fill_random(dest: &mut [u8]) -> std::result::Result<(), CryptoError> {
    getrandom::fill(dest).map_err(|e| CryptoError::RandomGeneration(e.to_string()))
}

fn scrypt_log_n(n: u32, r: u32, p: u32) -> std::result::Result<scrypt::Params, CryptoError> {
    if n < 2 || !n.is_power_of_two() {
        return Err(CryptoError::InvalidScryptParams {
            n,
            r,
            p,
            reason: "N must be a power of two >= 2".to_string(),
        });
    }
    let log_n = n.trailing_zeros() as u8;
    scrypt::Params::new(log_n, r, p).map_err(|e| CryptoError::InvalidScryptParams {
        n,
        r,
        p,
        reason: e.to_string(),
    })
}

fn derive_key(
    password: &[u8],
    params: &ScryptParams,
) -> std::result::Result<Zeroizing<[u8; KEY_LEN]>, CryptoError> {
    let scrypt_params = scrypt_log_n(params.n, params.r, params.p)?;
    let mut derived = Zeroizing::new([0u8; KEY_LEN]);
    scrypt::scrypt(password, &params.salt, &scrypt_params, derived.as_mut())
        .map_err(|e| CryptoError::KeyDerivation(e.to_string()))?;
    Ok(derived)
}

enum SlotUnwrapError {
    WrongPassword,
    Crypto(CryptoError),
}

fn unwrap_password_slot(
    password: &[u8],
    slot: &PasswordSlot,
) -> std::result::Result<Zeroizing<Vec<u8>>, SlotUnwrapError> {
    let derived_key = derive_key(password, &slot.scrypt).map_err(SlotUnwrapError::Crypto)?;

    let mut ciphertext = Vec::with_capacity(slot.key.len() + TAG_LEN);
    ciphertext.extend_from_slice(&slot.key);
    ciphertext.extend_from_slice(&slot.key_params.tag);

    let cipher = Aes256Gcm::new((&*derived_key).into());
    let nonce = Nonce::from(slot.key_params.nonce);
    cipher
        .decrypt(&nonce, ciphertext.as_ref())
        .map(Zeroizing::new)
        .map_err(|_| SlotUnwrapError::WrongPassword)
}

fn try_unwrap_master_key(password: &str, slots: &[Slot]) -> Result<Zeroizing<[u8; KEY_LEN]>> {
    let password_slots: Vec<&PasswordSlot> = slots
        .iter()
        .filter_map(|s| match s {
            Slot::Password(ps) => Some(ps),
            _ => None,
        })
        .collect();

    if password_slots.is_empty() {
        return Err(Error::NoPasswordSlots);
    }

    let mut last_crypto_err: Option<CryptoError> = None;

    for slot in password_slots {
        match unwrap_password_slot(password.as_bytes(), slot) {
            Ok(raw_key) => {
                let key_len = raw_key.len();
                let key_arr: [u8; KEY_LEN] =
                    raw_key
                        .as_slice()
                        .try_into()
                        .map_err(|_| CryptoError::InvalidLength {
                            field: "master key",
                            expected: KEY_LEN,
                            actual: key_len,
                        })?;
                return Ok(Zeroizing::new(key_arr));
            }
            Err(SlotUnwrapError::WrongPassword) => continue,
            Err(SlotUnwrapError::Crypto(err)) => {
                last_crypto_err = Some(err);
            }
        }
    }

    if let Some(err) = last_crypto_err {
        return Err(Error::Crypto(err));
    }

    Err(Error::WrongPassword)
}

/// Unwrapped vault master key paired with the vault's key slots.
///
/// Returned by [`crate::EncryptedVault::decrypt_with_credentials`], allowing a modified
/// [`crate::Database`] to be re-encrypted with the **same master key and existing slots**
/// (preserving Android biometric slots and backup password slots), or to add new password
/// slots without re-keying.
///
/// The master key is automatically zeroized on drop and redacted in [`std::fmt::Debug`].
#[derive(Clone)]
pub struct VaultCredentials {
    master_key: Zeroizing<[u8; KEY_LEN]>,
    slots: Vec<Slot>,
}

impl std::fmt::Debug for VaultCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultCredentials")
            .field("master_key", &"[REDACTED]")
            .field("slots", &self.slots)
            .finish()
    }
}

impl VaultCredentials {
    /// Return the key slots associated with these credentials.
    pub fn slots(&self) -> &[Slot] {
        &self.slots
    }

    /// Return a mutable reference to the key slots (e.g. to remove a slot).
    pub fn slots_mut(&mut self) -> &mut Vec<Slot> {
        &mut self.slots
    }

    /// Wrap the master key into a new password slot using Aegis's default `scrypt` parameters
    /// (`N = 32768`, `r = 8`, `p = 1`) and append it to [`Self::slots`].
    pub fn add_password_slot(&mut self, password: &str, is_backup: bool) -> Result<()> {
        self.add_password_slot_with_scrypt_params(
            password,
            is_backup,
            DEFAULT_SCRYPT_N,
            DEFAULT_SCRYPT_R,
            DEFAULT_SCRYPT_P,
        )
    }

    /// Wrap the master key into a new password slot using custom `scrypt` parameters
    /// and append it to [`Self::slots`].
    pub fn add_password_slot_with_scrypt_params(
        &mut self,
        password: &str,
        is_backup: bool,
        scrypt_n: u32,
        scrypt_r: u32,
        scrypt_p: u32,
    ) -> Result<()> {
        let slot = create_password_slot(
            &self.master_key,
            password,
            is_backup,
            scrypt_n,
            scrypt_r,
            scrypt_p,
        )?;
        self.slots.push(slot);
        Ok(())
    }

    /// Re-encrypt a [`crate::Database`] using these credentials (same master key and slots,
    /// with a freshly generated 96-bit AES-GCM nonce).
    pub fn encrypt(&self, db: &crate::vault::Database) -> Result<crate::vault::EncryptedVault> {
        let db_json = db.to_json_pretty()?;
        let (params, encrypted_db) = encrypt_payload_with_key(&self.master_key, &db_json)?;
        Ok(crate::vault::EncryptedVault {
            header: Header {
                slots: self.slots.clone(),
                params,
            },
            encrypted_db,
        })
    }
}

fn create_password_slot(
    master_key: &[u8; KEY_LEN],
    password: &str,
    is_backup: bool,
    scrypt_n: u32,
    scrypt_r: u32,
    scrypt_p: u32,
) -> Result<Slot> {
    let _ = scrypt_log_n(scrypt_n, scrypt_r, scrypt_p)?;

    let mut salt = vec![0u8; SALT_LEN];
    fill_random(&mut salt)?;

    let scrypt_params = ScryptParams {
        n: scrypt_n,
        r: scrypt_r,
        p: scrypt_p,
        salt,
    };
    let derived_key = derive_key(password.as_bytes(), &scrypt_params)?;

    let mut key_nonce_bytes = [0u8; NONCE_LEN];
    fill_random(&mut key_nonce_bytes)?;
    let key_cipher = Aes256Gcm::new((&*derived_key).into());
    let wrapped = key_cipher
        .encrypt(&Nonce::from(key_nonce_bytes), master_key.as_slice())
        .map_err(|_| CryptoError::EncryptionFailed)?;

    let (wrapped_key, key_tag_slice) = wrapped.split_at(wrapped.len() - TAG_LEN);
    let key_tag: [u8; TAG_LEN] = key_tag_slice
        .try_into()
        .map_err(|_| CryptoError::EncryptionFailed)?;

    Ok(Slot::Password(PasswordSlot {
        uuid: Uuid::new_v4(),
        key: wrapped_key.to_vec(),
        key_params: KeyParams {
            nonce: key_nonce_bytes,
            tag: key_tag,
        },
        scrypt: scrypt_params,
        repaired: true,
        is_backup,
    }))
}

fn encrypt_payload_with_key(
    master_key: &[u8; KEY_LEN],
    db_json: &str,
) -> Result<(KeyParams, String)> {
    let mut db_nonce_bytes = [0u8; NONCE_LEN];
    fill_random(&mut db_nonce_bytes)?;
    let db_cipher = Aes256Gcm::new(master_key.into());
    let encrypted = db_cipher
        .encrypt(&Nonce::from(db_nonce_bytes), db_json.as_bytes())
        .map_err(|_| CryptoError::EncryptionFailed)?;

    let (db_ciphertext, db_tag_slice) = encrypted.split_at(encrypted.len() - TAG_LEN);
    let db_tag: [u8; TAG_LEN] = db_tag_slice
        .try_into()
        .map_err(|_| CryptoError::EncryptionFailed)?;

    Ok((
        KeyParams {
            nonce: db_nonce_bytes,
            tag: db_tag,
        },
        general_purpose::STANDARD.encode(db_ciphertext),
    ))
}

/// Decrypt an encrypted Aegis database payload into its UTF-8 JSON string and credentials.
pub(crate) fn decrypt_database_with_credentials(
    password: &str,
    header: &Header,
    encrypted_db_b64: &str,
) -> Result<(Zeroizing<String>, VaultCredentials)> {
    let master_key = try_unwrap_master_key(password, &header.slots)?;

    let mut db_cipher = general_purpose::STANDARD
        .decode(encrypted_db_b64)
        .map_err(CryptoError::InvalidBase64)?;
    db_cipher.extend_from_slice(&header.params.tag);

    let cipher = Aes256Gcm::new((&*master_key).into());
    let nonce = Nonce::from(header.params.nonce);
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(&nonce, db_cipher.as_ref())
            .map_err(|_| CryptoError::DecryptionFailed)?,
    );

    let json = String::from_utf8(plaintext.to_vec()).map_err(CryptoError::InvalidUtf8)?;
    let creds = VaultCredentials {
        master_key,
        slots: header.slots.clone(),
    };
    Ok((Zeroizing::new(json), creds))
}

/// Encrypt a database JSON string with a password using the supplied `scrypt` parameters.
pub(crate) fn encrypt_database_json(
    password: &str,
    db_json: &str,
    scrypt_n: u32,
    scrypt_r: u32,
    scrypt_p: u32,
) -> Result<(Header, String)> {
    let mut master_key = Zeroizing::new([0u8; KEY_LEN]);
    fill_random(master_key.as_mut())?;

    let slot = create_password_slot(&master_key, password, false, scrypt_n, scrypt_r, scrypt_p)?;
    let (params, encrypted_b64) = encrypt_payload_with_key(&master_key, db_json)?;

    let header = Header {
        slots: vec![slot],
        params,
    };
    Ok((header, encrypted_b64))
}
