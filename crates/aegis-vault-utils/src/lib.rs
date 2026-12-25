#![warn(missing_docs)]

//! Rust library for reading, writing, encrypting, decrypting, and generating OTP codes from
//! [Aegis Authenticator](https://github.com/beemdevelopment/Aegis) backup vaults.
//!
//! # Capabilities
//! - **Full Aegis vault compatibility**: parses outer vault v1 (plaintext and AES-256-GCM /
//!   `scrypt` encrypted) and inner database versions **1, 2, and 3** (automatically migrating
//!   legacy v2 entry groups into v3 [`Group`]s), and writes canonical v3 vaults.
//! - **All 5 Aegis OTP algorithms**: TOTP (RFC 6238), HOTP (RFC 4226), Steam Guard, mOTP,
//!   and Yandex OTP (`yaotp`).
//! - **Lossless re-encryption**: [`EncryptedVault::decrypt_with_credentials`] returns
//!   [`VaultCredentials`] so modified databases can be re-encrypted with the same master key
//!   and existing key slots (preserving biometric and backup slots).
//! - **URI import/export**: [`Entry::from_otpauth_uri`] and [`Entry::to_otpauth_uri`] for
//!   `otpauth://` and `motp://` URIs.
//! - **Typed errors & zeroized secrets**: structured `thiserror` errors ([`Error`],
//!   [`CryptoError`], [`OtpError`], [`UriError`]) and `zeroize`-backed [`Secret`]s, PINs,
//!   and master keys with redacted [`std::fmt::Debug`].
//!
//! # Reading and decrypting a vault
//! ```no_run
//! use aegis_vault_utils::{Error, VaultFile};
//!
//! fn main() -> aegis_vault_utils::Result<()> {
//!     let contents = std::fs::read_to_string("aegis_encrypted.json").unwrap();
//!     let db = match VaultFile::from_json(&contents)? {
//!         VaultFile::Plain(db) => db,
//!         VaultFile::Encrypted(enc) => match enc.decrypt("test") {
//!             Ok(db) => db,
//!             Err(Error::WrongPassword) => return Err(Error::WrongPassword),
//!             Err(err) => return Err(err),
//!         },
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
//! # Parsing an `otpauth://` URI and generating an OTP
//! ```rust
//! use aegis_vault_utils::{Database, Entry, Group, VaultFile};
//!
//! let mut db = Database::new();
//! let work = Group::new("Work");
//! let work_id = work.uuid;
//! db.add_group(work);
//!
//! let mut entry = Entry::from_otpauth_uri(
//!     "otpauth://totp/Deno:Mason?secret=4SJHB4GSD43FZBAI7C2HLRJGPQ&issuer=Deno",
//! )?;
//! entry.groups.push(work_id);
//! assert_eq!(entry.generate_otp_at(0)?, "591295");
//! assert_eq!(entry.info.remaining_time_at(10), Some(20));
//! db.add_entry(entry);
//!
//! let json = VaultFile::Plain(db).to_json_pretty()?;
//! assert!(VaultFile::from_json(&json).is_ok());
//! # Ok::<(), aegis_vault_utils::Error>(())
//! ```
//!
//! # Modifying and re-encrypting while preserving existing slots
//! ```no_run
//! use aegis_vault_utils::{Entry, VaultFile};
//!
//! fn main() -> aegis_vault_utils::Result<()> {
//!     let contents = std::fs::read_to_string("aegis_encrypted.json").unwrap();
//!     if let VaultFile::Encrypted(enc) = VaultFile::from_json(&contents)? {
//!         let (mut db, creds) = enc.decrypt_with_credentials("password")?;
//!         db.add_entry(Entry::from_otpauth_uri(
//!             "otpauth://totp/GitHub:alice?secret=4SJHB4GSD43FZBAI7C2HLRJGPQ",
//!         )?);
//!         let updated_json = creds.encrypt(&db)?.into_vault_file().to_json_pretty()?;
//!         std::fs::write("aegis_encrypted.json", updated_json).unwrap();
//!     }
//!     Ok(())
//! }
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
