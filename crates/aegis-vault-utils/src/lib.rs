#![warn(missing_docs)]

//! Rust library for reading, writing, encrypting, decrypting, and generating OTP codes from
//! [Aegis Authenticator](https://github.com/beemdevelopment/Aegis) backup vaults.
//!
//! Supports outer vault version 1 (plaintext and AES-256-GCM / `scrypt` encrypted),
//! inner database versions 1, 2, and 3 (automatically migrating legacy v2 entry groups
//! into the unified v3 representation), and all 5 Aegis OTP algorithms (TOTP, HOTP,
//! Steam, mOTP, and Yandex).
//!
//! # Example
//! ```no_run
//! use aegis_vault_utils::VaultFile;
//!
//! fn main() -> aegis_vault_utils::Result<()> {
//!     let contents = std::fs::read_to_string("aegis_encrypted.json").unwrap();
//!     let db = match VaultFile::from_json(&contents)? {
//!         VaultFile::Plain(db) => db,
//!         VaultFile::Encrypted(enc) => enc.decrypt("test")?,
//!     };
//!
//!     for entry in &db.entries {
//!         let code = entry.generate_otp()?;
//!         println!("{} ({}): {code}", entry.issuer, entry.name);
//!     }
//!
//!     Ok(())
//! }
//! ```
//!
//! # Generating an OTP directly
//! ```rust
//! use aegis_vault_utils::{EntryInfo, HashAlgorithm, Secret, TotpInfo};
//!
//! let info = EntryInfo::Totp(
//!     TotpInfo::new(
//!         Secret::from_base32("4SJHB4GSD43FZBAI7C2HLRJGPQ")?,
//!         HashAlgorithm::Sha1,
//!         6,
//!         30,
//!     )?,
//! );
//! assert_eq!(info.generate_at(0)?, "591295");
//! assert_eq!(info.remaining_time_at(10), Some(20));
//! # Ok::<(), aegis_vault_utils::OtpError>(())
//! ```

pub mod error;
pub mod otp;
pub mod secret;
pub mod uri;
pub mod vault;

pub use error::{CryptoError, Error, OtpError, Result, UriError};
pub use otp::{EntryInfo, HashAlgorithm, HotpInfo, MotpInfo, SteamInfo, TotpInfo, YandexInfo};
pub use secret::Secret;
pub use vault::{
    DATABASE_VERSION, Database, EncryptedVault, Entry, EntryIcon, Group, Header, IconType,
    KeyParams, PasswordSlot, ScryptParams, Slot, VAULT_VERSION, VaultCredentials, VaultFile,
};
