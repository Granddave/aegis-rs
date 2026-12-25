//! Aegis vault container, database models, serialization, and encryption/decryption.

pub mod crypto;
pub mod icon;
mod raw;

use serde::Serialize;
use serde_json::ser::PrettyFormatter;
use uuid::Uuid;

use crate::error::Result;
use crate::otp::EntryInfo;

pub use crypto::{
    DEFAULT_SCRYPT_N, DEFAULT_SCRYPT_P, DEFAULT_SCRYPT_R, Header, KeyParams, PasswordSlot,
    ScryptParams, Slot, VaultCredentials,
};
pub use icon::{EntryIcon, IconType};

/// Supported outer vault container version.
pub const VAULT_VERSION: u32 = 1;

/// Latest supported inner database version (versions 1, 2, and 3 can be read; serialized as 3).
pub const DATABASE_VERSION: u32 = 3;

/// Top-level Aegis vault backup file, either plaintext or encrypted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VaultFile {
    /// Unencrypted vault containing a parsed [`Database`].
    Plain(Database),
    /// Encrypted vault that can be decrypted with [`EncryptedVault::decrypt`].
    Encrypted(EncryptedVault),
}

impl VaultFile {
    /// Parse an Aegis vault from a UTF-8 JSON string.
    pub fn from_json(json: &str) -> Result<Self> {
        let raw: raw::RawVaultFileIn = serde_json::from_str(json)?;
        Self::try_from(raw)
    }

    /// Parse an Aegis vault from UTF-8 JSON bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let raw: raw::RawVaultFileIn = serde_json::from_slice(bytes)?;
        Self::try_from(raw)
    }

    /// Return `true` if this vault is encrypted.
    pub fn is_encrypted(&self) -> bool {
        matches!(self, Self::Encrypted(_))
    }

    /// Serialize this vault to compact JSON (always writing vault v1 / database v3 format).
    pub fn to_json(&self) -> Result<String> {
        let raw = raw::RawVaultFileOut::from(self);
        Ok(serde_json::to_string(&raw)?)
    }

    /// Serialize this vault to pretty-printed JSON with 4-space indentation (matching Aegis).
    pub fn to_json_pretty(&self) -> Result<String> {
        let raw = raw::RawVaultFileOut::from(self);
        to_json_pretty_4(&raw)
    }
}

/// An encrypted Aegis vault awaiting decryption.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedVault {
    pub(crate) header: Header,
    pub(crate) encrypted_db: String,
}

impl EncryptedVault {
    /// Return the encryption header (key slots and AES-GCM parameters).
    pub fn header(&self) -> &Header {
        &self.header
    }

    /// Return the Base64-encoded ciphertext of the database.
    pub fn encrypted_db(&self) -> &str {
        &self.encrypted_db
    }

    /// Decrypt this vault using a password and parse the resulting [`Database`].
    ///
    /// Returns [`crate::Error::WrongPassword`] if none of the password slots authenticate,
    /// or [`crate::Error::NoPasswordSlots`] if the header has no password slots.
    pub fn decrypt(&self, password: &str) -> Result<Database> {
        let (db, _creds) = self.decrypt_with_credentials(password)?;
        Ok(db)
    }

    /// Decrypt this vault and also return its unwrapped [`VaultCredentials`] (master key + slots)
    /// so modifications can be re-encrypted without replacing existing slots.
    pub fn decrypt_with_credentials(&self, password: &str) -> Result<(Database, VaultCredentials)> {
        let (json, creds) =
            crypto::decrypt_database_with_credentials(password, &self.header, &self.encrypted_db)?;
        let db = Database::from_json(&json)?;
        Ok((db, creds))
    }

    /// Return a copy of this encrypted vault suitable for exporting, matching upstream Aegis:
    ///
    /// - Strips all biometric slots.
    /// - If at least one backup password slot (`is_backup == true`) is present, strips all
    ///   regular password slots (`is_backup == false`).
    pub fn exportable(&self) -> Self {
        let has_backup = self
            .header
            .slots
            .iter()
            .any(|s| matches!(s, Slot::Password(ps) if ps.is_backup));

        let slots = self
            .header
            .slots
            .iter()
            .filter(|s| match s {
                Slot::Biometric { .. } => false,
                Slot::Password(ps) if has_backup && !ps.is_backup => false,
                _ => true,
            })
            .cloned()
            .collect();

        Self {
            header: Header {
                slots,
                params: self.header.params.clone(),
            },
            encrypted_db: self.encrypted_db.clone(),
        }
    }

    /// Wrap this encrypted vault in a [`VaultFile::Encrypted`] for serialization.
    pub fn into_vault_file(self) -> VaultFile {
        VaultFile::Encrypted(self)
    }
}

/// Decrypted Aegis database containing OTP entries and groups.
///
/// Databases from versions 1, 2, and 3 are all normalized into this unified v3 representation
/// on load (including migrating legacy v2 `entry.group` names into [`Database::groups`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Database {
    /// Database version read from JSON (`1`, `2`, or `3`). Always serialized as `3`.
    pub version: u32,
    /// OTP entries stored in the vault.
    pub entries: Vec<Entry>,
    /// Groups defined in the vault.
    pub groups: Vec<Group>,
    /// Whether entry icons have been optimized by Aegis.
    pub icons_optimized: bool,
}

impl Default for Database {
    fn default() -> Self {
        Self::new()
    }
}

impl Database {
    /// Create a new empty v3 [`Database`].
    pub fn new() -> Self {
        Self {
            version: DATABASE_VERSION,
            entries: Vec::new(),
            groups: Vec::new(),
            icons_optimized: true,
        }
    }

    /// Parse a decrypted inner database from JSON (supports DB versions 1, 2, and 3).
    pub fn from_json(json: &str) -> Result<Self> {
        let raw: raw::RawDatabase = serde_json::from_str(json)?;
        Self::try_from(raw)
    }

    /// Serialize this database to compact v3 JSON.
    pub fn to_json(&self) -> Result<String> {
        let raw = raw::RawDatabase::from(self);
        Ok(serde_json::to_string(&raw)?)
    }

    /// Serialize this database to pretty-printed v3 JSON with 4-space indentation.
    pub fn to_json_pretty(&self) -> Result<String> {
        let raw = raw::RawDatabase::from(self);
        to_json_pretty_4(&raw)
    }

    /// Encrypt this database with a password using Aegis's default `scrypt` parameters
    /// (`N = 32768`, `r = 8`, `p = 1`).
    pub fn encrypt(&self, password: &str) -> Result<EncryptedVault> {
        self.encrypt_with_scrypt_params(
            password,
            DEFAULT_SCRYPT_N,
            DEFAULT_SCRYPT_R,
            DEFAULT_SCRYPT_P,
        )
    }

    /// Encrypt this database with a password and custom `scrypt` parameters.
    pub fn encrypt_with_scrypt_params(
        &self,
        password: &str,
        n: u32,
        r: u32,
        p: u32,
    ) -> Result<EncryptedVault> {
        let db_json = self.to_json_pretty()?;
        let (header, encrypted_db) = crypto::encrypt_database_json(password, &db_json, n, r, p)?;
        Ok(EncryptedVault {
            header,
            encrypted_db,
        })
    }

    /// Add an entry to the database, replacing any existing entry with the same UUID.
    pub fn add_entry(&mut self, entry: Entry) {
        if let Some(existing) = self.entries.iter_mut().find(|e| e.uuid == entry.uuid) {
            *existing = entry;
        } else {
            self.entries.push(entry);
        }
    }

    /// Remove an entry by its UUID, returning it if found.
    pub fn remove_entry(&mut self, id: Uuid) -> Option<Entry> {
        let pos = self.entries.iter().position(|e| e.uuid == id)?;
        Some(self.entries.remove(pos))
    }

    /// Look up an entry by its UUID.
    pub fn entry_by_id(&self, id: Uuid) -> Option<&Entry> {
        self.entries.iter().find(|e| e.uuid == id)
    }

    /// Look up a mutable reference to an entry by its UUID.
    pub fn entry_by_id_mut(&mut self, id: Uuid) -> Option<&mut Entry> {
        self.entries.iter_mut().find(|e| e.uuid == id)
    }

    /// Add a group to the database, replacing any existing group with the same UUID.
    pub fn add_group(&mut self, group: Group) {
        if let Some(existing) = self.groups.iter_mut().find(|g| g.uuid == group.uuid) {
            *existing = group;
        } else {
            self.groups.push(group);
        }
    }

    /// Remove a group by its UUID and strip that UUID from every entry's `groups` list.
    pub fn remove_group(&mut self, id: Uuid) -> Option<Group> {
        let pos = self.groups.iter().position(|g| g.uuid == id)?;
        let removed = self.groups.remove(pos);
        for entry in &mut self.entries {
            entry.groups.retain(|g| *g != id);
        }
        Some(removed)
    }

    /// Look up a group by its UUID.
    pub fn group_by_id(&self, id: Uuid) -> Option<&Group> {
        self.groups.iter().find(|g| g.uuid == id)
    }

    /// Look up a mutable reference to a group by its UUID.
    pub fn group_by_id_mut(&mut self, id: Uuid) -> Option<&mut Group> {
        self.groups.iter_mut().find(|g| g.uuid == id)
    }

    /// Look up a group by its exact name.
    pub fn group_by_name(&self, name: &str) -> Option<&Group> {
        self.groups.iter().find(|g| g.name == name)
    }

    /// Iterate over all entries belonging to the given group UUID.
    pub fn entries_in_group(&self, group_id: Uuid) -> impl Iterator<Item = &Entry> {
        self.entries
            .iter()
            .filter(move |e| e.groups.contains(&group_id))
    }
}

/// A named group that entries can belong to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Group {
    /// Unique group UUID (v4).
    pub uuid: Uuid,
    /// Display name of the group.
    pub name: String,
}

impl Group {
    /// Create a new [`Group`] with a freshly generated UUID v4.
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            uuid: Uuid::new_v4(),
            name: name.into(),
        }
    }
}

/// A single OTP entry in an Aegis database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Unique entry UUID (v4).
    pub uuid: Uuid,
    /// Account name (e.g. username or email).
    pub name: String,
    /// Service / issuer name.
    pub issuer: String,
    /// Optional personal note (empty string if unset).
    pub note: String,
    /// Whether the entry is marked as a favorite.
    pub favorite: bool,
    /// Optional decoded icon.
    pub icon: Option<EntryIcon>,
    /// UUIDs of groups this entry belongs to.
    pub groups: Vec<Uuid>,
    /// Algorithm-specific OTP parameters.
    pub info: EntryInfo,
}

impl Entry {
    /// Create a new [`Entry`] with a freshly generated UUID v4 and default metadata.
    pub fn new(name: impl Into<String>, issuer: impl Into<String>, info: EntryInfo) -> Self {
        Self {
            uuid: Uuid::new_v4(),
            name: name.into(),
            issuer: issuer.into(),
            note: String::new(),
            favorite: false,
            icon: None,
            groups: Vec::new(),
            info,
        }
    }

    /// Generate an OTP code for this entry at the current system time (or current counter for HOTP).
    pub fn generate_otp(&self) -> std::result::Result<String, crate::error::OtpError> {
        self.info.generate()
    }

    /// Generate an OTP code for this entry at a specific UNIX timestamp.
    pub fn generate_otp_at(
        &self,
        timestamp: u64,
    ) -> std::result::Result<String, crate::error::OtpError> {
        self.info.generate_at(timestamp)
    }

    /// Parse an `otpauth://` or `motp://` URI into a new [`Entry`].
    pub fn from_otpauth_uri(uri: &str) -> std::result::Result<Self, crate::error::UriError> {
        crate::uri::parse_otpauth_uri(uri)
    }

    /// Export this entry as an `otpauth://` (or `motp://`) URI.
    pub fn to_otpauth_uri(&self) -> String {
        crate::uri::format_otpauth_uri(self)
    }
}

fn to_json_pretty_4<T: Serialize>(value: &T) -> Result<String> {
    let mut buf = Vec::new();
    let formatter = PrettyFormatter::with_indent(b"    ");
    let mut serializer = serde_json::Serializer::with_formatter(&mut buf, formatter);
    value.serialize(&mut serializer)?;
    Ok(String::from_utf8(buf).expect("serde_json always emits valid UTF-8"))
}
