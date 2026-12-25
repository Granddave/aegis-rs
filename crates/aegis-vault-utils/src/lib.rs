//! Rust library for reading, writing, encrypting, decrypting, and generating OTP codes from
//! [Aegis Authenticator](https://github.com/beemdevelopment/Aegis) backup vaults.
//!
//! Supports outer vault version 1 (plaintext and AES-256-GCM / `scrypt` encrypted) and
//! inner database versions 1, 2, and 3 (automatically migrating legacy v2 entry groups
//! into the unified v3 representation).
//!
//! # Example
//! ```no_run
//! use aegis_vault_utils::{VaultFile, otp::generate_otp};
//!
//! fn main() -> aegis_vault_utils::Result<()> {
//!     let contents = std::fs::read_to_string("aegis_encrypted.json").unwrap();
//!     let db = match VaultFile::from_json(&contents)? {
//!         VaultFile::Plain(db) => db,
//!         VaultFile::Encrypted(enc) => enc.decrypt("test")?,
//!     };
//!
//!     for entry in &db.entries {
//!         if let Ok(code) = generate_otp(&entry.info) {
//!             println!("{} ({}): {code}", entry.issuer, entry.name);
//!         }
//!     }
//!
//!     Ok(())
//! }
//! ```

pub mod error;
pub mod otp;
pub mod secret;
pub mod vault;

pub use error::{CryptoError, Error, OtpError, Result};
pub use otp::{
    EntryInfo, HashAlgorithm, HotpInfo, MotpInfo, SteamInfo, TotpInfo, YandexInfo,
    calculate_remaining_time, calculate_remaining_time_at, generate_otp, generate_otp_at,
};
pub use secret::Secret;
pub use vault::{
    DATABASE_VERSION, Database, EncryptedVault, Entry, EntryIcon, Group, Header, IconType,
    KeyParams, PasswordSlot, ScryptParams, Slot, VAULT_VERSION, VaultFile,
};
