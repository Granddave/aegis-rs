//! Internal wire-format serde representations for Aegis vault JSON (DB v1, v2, v3).

use std::collections::HashSet;

use base64::{Engine as _, engine::general_purpose};
use hex::FromHex;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{CryptoError, Error, OtpError, Result};
use crate::otp::{EntryInfo, HashAlgorithm, HotpInfo, MotpInfo, SteamInfo, TotpInfo, YandexInfo};
use crate::secret::Secret;
use crate::vault::crypto::{
    Header, KeyParams, NONCE_LEN, PasswordSlot, ScryptParams, Slot, TAG_LEN,
};
use crate::vault::icon::{EntryIcon, IconType};
use crate::vault::{
    DATABASE_VERSION, Database, EncryptedVault, Entry, Group, VAULT_VERSION, VaultFile,
};

#[derive(Debug, Deserialize)]
pub(crate) struct RawVaultFileIn {
    pub version: u32,
    pub header: RawHeader,
    pub db: serde_json::Value,
}

#[derive(Debug, Serialize)]
pub(crate) struct RawVaultFileOut {
    pub version: u32,
    pub header: RawHeader,
    pub db: RawVaultDbOut,
}

#[derive(Debug, Deserialize, Serialize)]
pub(crate) struct RawHeader {
    pub slots: Option<Vec<RawSlot>>,
    pub params: Option<RawKeyParams>,
}

#[derive(Debug, Deserialize, Serialize)]
pub(crate) struct RawKeyParams {
    pub nonce: String,
    pub tag: String,
}

#[derive(Debug, Deserialize, Serialize)]
pub(crate) struct RawSlot {
    #[serde(rename = "type")]
    pub slot_type: u32,
    #[serde(default)]
    pub uuid: Option<Uuid>,
    pub key: String,
    pub key_params: RawKeyParams,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub n: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub r: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub salt: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repaired: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_backup: Option<bool>,
}

#[derive(Debug, Serialize)]
#[serde(untagged)]
pub(crate) enum RawVaultDbOut {
    Plain(RawDatabase),
    Encrypted(String),
}

#[derive(Debug, Deserialize, Serialize)]
pub(crate) struct RawDatabase {
    pub version: u32,
    pub entries: Vec<RawEntry>,
    #[serde(default)]
    pub groups: Vec<RawGroup>,
    #[serde(default)]
    pub icons_optimized: bool,
}

#[derive(Debug, Deserialize, Serialize)]
pub(crate) struct RawGroup {
    pub uuid: Uuid,
    pub name: String,
}

#[derive(Debug, Deserialize, Serialize)]
pub(crate) struct RawEntry {
    #[serde(rename = "type")]
    pub entry_type: String,
    #[serde(default)]
    pub uuid: Option<Uuid>,
    pub name: String,
    pub issuer: String,
    #[serde(default)]
    pub note: String,
    #[serde(default)]
    pub favorite: bool,
    #[serde(default)]
    pub icon: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon_mime: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon_hash: Option<String>,
    pub info: RawOtpInfo,
    #[serde(default)]
    pub groups: Option<Vec<Uuid>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
}

#[derive(Debug, Deserialize, Serialize)]
pub(crate) struct RawOtpInfo {
    pub secret: String,
    pub algo: String,
    pub digits: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub period: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub counter: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pin: Option<String>,
}

fn decode_hex_field(field: &'static str, s: &str) -> std::result::Result<Vec<u8>, CryptoError> {
    Vec::from_hex(s).map_err(|source| CryptoError::InvalidHex { field, source })
}

fn decode_fixed_hex<const N: usize>(
    field: &'static str,
    s: &str,
) -> std::result::Result<[u8; N], CryptoError> {
    let bytes = decode_hex_field(field, s)?;
    let actual = bytes.len();
    bytes.try_into().map_err(|_| CryptoError::InvalidLength {
        field,
        expected: N,
        actual,
    })
}

impl TryFrom<RawKeyParams> for KeyParams {
    type Error = Error;

    fn try_from(raw: RawKeyParams) -> Result<Self> {
        Ok(Self {
            nonce: decode_fixed_hex::<NONCE_LEN>("nonce", &raw.nonce)?,
            tag: decode_fixed_hex::<TAG_LEN>("tag", &raw.tag)?,
        })
    }
}

impl From<&KeyParams> for RawKeyParams {
    fn from(params: &KeyParams) -> Self {
        Self {
            nonce: hex::encode(params.nonce),
            tag: hex::encode(params.tag),
        }
    }
}

impl TryFrom<RawSlot> for Slot {
    type Error = Error;

    fn try_from(raw: RawSlot) -> Result<Self> {
        let uuid = raw.uuid.unwrap_or_else(Uuid::new_v4);
        let key = decode_hex_field("slot.key", &raw.key)?;
        let key_params = KeyParams::try_from(raw.key_params)?;

        match raw.slot_type {
            0 => Ok(Slot::Raw {
                uuid,
                key,
                key_params,
            }),
            1 => {
                let n = raw
                    .n
                    .ok_or_else(|| Error::InvalidHeader("password slot missing `n`".to_string()))?;
                let r = raw
                    .r
                    .ok_or_else(|| Error::InvalidHeader("password slot missing `r`".to_string()))?;
                let p = raw
                    .p
                    .ok_or_else(|| Error::InvalidHeader("password slot missing `p`".to_string()))?;
                let salt_hex = raw.salt.ok_or_else(|| {
                    Error::InvalidHeader("password slot missing `salt`".to_string())
                })?;
                let salt = decode_hex_field("slot.salt", &salt_hex)?;

                Ok(Slot::Password(PasswordSlot {
                    uuid,
                    key,
                    key_params,
                    scrypt: ScryptParams { n, r, p, salt },
                    repaired: raw.repaired.unwrap_or(false),
                    is_backup: raw.is_backup.unwrap_or(false),
                }))
            }
            2 => Ok(Slot::Biometric {
                uuid,
                key,
                key_params,
            }),
            other => Err(Error::UnsupportedSlotType(other)),
        }
    }
}

impl From<&Slot> for RawSlot {
    fn from(slot: &Slot) -> Self {
        match slot {
            Slot::Raw {
                uuid,
                key,
                key_params,
            } => Self {
                slot_type: 0,
                uuid: Some(*uuid),
                key: hex::encode(key),
                key_params: key_params.into(),
                n: None,
                r: None,
                p: None,
                salt: None,
                repaired: None,
                is_backup: None,
            },
            Slot::Password(ps) => Self {
                slot_type: 1,
                uuid: Some(ps.uuid),
                key: hex::encode(&ps.key),
                key_params: (&ps.key_params).into(),
                n: Some(ps.scrypt.n),
                r: Some(ps.scrypt.r),
                p: Some(ps.scrypt.p),
                salt: Some(hex::encode(&ps.scrypt.salt)),
                repaired: Some(ps.repaired),
                is_backup: Some(ps.is_backup),
            },
            Slot::Biometric {
                uuid,
                key,
                key_params,
            } => Self {
                slot_type: 2,
                uuid: Some(*uuid),
                key: hex::encode(key),
                key_params: key_params.into(),
                n: None,
                r: None,
                p: None,
                salt: None,
                repaired: None,
                is_backup: None,
            },
        }
    }
}

fn parse_icon(
    icon_b64: Option<&str>,
    icon_mime: Option<&str>,
    icon_hash: Option<&str>,
) -> Option<EntryIcon> {
    let icon_b64 = icon_b64?;
    // Match upstream VaultEntryIcon: default to JPEG when icon_mime is absent;
    // silently ignore unrecognized MIME types or malformed icon encodings for forward compatibility.
    let icon_type = match icon_mime {
        Some(mime) => IconType::from_mime_type(mime)?,
        None => IconType::Jpeg,
    };
    let bytes = general_purpose::STANDARD.decode(icon_b64).ok()?;
    if let Some(hash_hex) = icon_hash {
        let hash_bytes = Vec::from_hex(hash_hex).ok()?;
        let hash: [u8; 32] = hash_bytes.try_into().ok()?;
        Some(EntryIcon::with_hash(bytes, icon_type, hash))
    } else {
        Some(EntryIcon::new(bytes, icon_type))
    }
}

fn parse_otp_info(entry_type: &str, raw: RawOtpInfo) -> std::result::Result<EntryInfo, OtpError> {
    let secret = Secret::from_base32(&raw.secret)?;
    let mut algo = HashAlgorithm::parse(&raw.algo)?;

    // Upstream workaround: if a non-mOTP entry was accidentally saved with MD5, fall back to SHA1.
    if entry_type != "motp" && algo == HashAlgorithm::Md5 {
        algo = HashAlgorithm::Sha1;
    }

    match entry_type {
        "totp" => {
            let period = raw.period.ok_or(OtpError::InvalidPeriod(0))?;
            Ok(EntryInfo::Totp(TotpInfo::new(
                secret, algo, raw.digits, period,
            )?))
        }
        "hotp" => {
            let counter = raw.counter.unwrap_or(0);
            Ok(EntryInfo::Hotp(HotpInfo::new(
                secret, algo, raw.digits, counter,
            )?))
        }
        "steam" => {
            let period = raw.period.unwrap_or(30);
            Ok(EntryInfo::Steam(SteamInfo::new(
                secret, algo, raw.digits, period,
            )?))
        }
        "motp" => {
            let pin = raw.pin.ok_or(OtpError::MissingPin)?;
            Ok(EntryInfo::Motp(MotpInfo::new(secret, pin)))
        }
        "yandex" => {
            let pin = raw.pin.ok_or(OtpError::MissingPin)?;
            Ok(EntryInfo::Yandex(YandexInfo::new(secret, pin)?))
        }
        other => Err(OtpError::UnsupportedType(other.to_string())),
    }
}

impl From<&EntryInfo> for RawOtpInfo {
    fn from(info: &EntryInfo) -> Self {
        match info {
            EntryInfo::Totp(t) => Self {
                secret: t.secret.to_base32(),
                algo: t.algo.as_str().to_string(),
                digits: t.digits,
                period: Some(t.period),
                counter: None,
                pin: None,
            },
            EntryInfo::Hotp(h) => Self {
                secret: h.secret.to_base32(),
                algo: h.algo.as_str().to_string(),
                digits: h.digits,
                period: None,
                counter: Some(h.counter),
                pin: None,
            },
            EntryInfo::Steam(s) => Self {
                secret: s.secret.to_base32(),
                algo: s.algo.as_str().to_string(),
                digits: s.digits,
                period: Some(s.period),
                counter: None,
                pin: None,
            },
            EntryInfo::Motp(m) => Self {
                secret: m.secret.to_base32(),
                algo: m.algo.as_str().to_string(),
                digits: m.digits,
                period: Some(m.period),
                counter: None,
                pin: Some(m.pin.clone()),
            },
            EntryInfo::Yandex(y) => Self {
                secret: y.secret.to_base32(),
                algo: y.algo.as_str().to_string(),
                digits: y.digits,
                period: Some(y.period),
                counter: None,
                pin: Some(y.pin.clone()),
            },
        }
    }
}

impl TryFrom<RawDatabase> for Database {
    type Error = Error;

    fn try_from(raw: RawDatabase) -> Result<Self> {
        if raw.version < 1 || raw.version > DATABASE_VERSION {
            return Err(Error::UnsupportedDatabaseVersion(raw.version));
        }

        // Deduplicate top-level groups by UUID, preserving order.
        let mut groups: Vec<Group> = Vec::with_capacity(raw.groups.len());
        let mut seen_group_ids: HashSet<Uuid> = HashSet::with_capacity(raw.groups.len());
        for g in raw.groups {
            if seen_group_ids.insert(g.uuid) {
                groups.push(Group {
                    uuid: g.uuid,
                    name: g.name,
                });
            }
        }

        let mut entries: Vec<Entry> = Vec::with_capacity(raw.entries.len());
        for raw_entry in raw.entries {
            let uuid = raw_entry.uuid.unwrap_or_else(Uuid::new_v4);
            let info = parse_otp_info(&raw_entry.entry_type, raw_entry.info)?;
            let icon = parse_icon(
                raw_entry.icon.as_deref(),
                raw_entry.icon_mime.as_deref(),
                raw_entry.icon_hash.as_deref(),
            );

            // Resolve groups: v3 `groups` takes precedence; otherwise migrate legacy v2 `group` name.
            let mut entry_groups: Vec<Uuid> = if let Some(group_uuids) = raw_entry.groups {
                group_uuids
            } else if let Some(legacy_group_name) = raw_entry.group {
                let group_uuid =
                    if let Some(existing) = groups.iter().find(|g| g.name == legacy_group_name) {
                        existing.uuid
                    } else {
                        let new_group = Group {
                            uuid: Uuid::new_v4(),
                            name: legacy_group_name,
                        };
                        let id = new_group.uuid;
                        seen_group_ids.insert(id);
                        groups.push(new_group);
                        id
                    };
                vec![group_uuid]
            } else {
                Vec::new()
            };

            // Prune dangling group UUIDs not present in top-level `groups`, and deduplicate.
            let mut seen_entry_groups = HashSet::new();
            entry_groups.retain(|id| seen_group_ids.contains(id) && seen_entry_groups.insert(*id));

            entries.push(Entry {
                uuid,
                name: raw_entry.name,
                issuer: raw_entry.issuer,
                note: raw_entry.note,
                favorite: raw_entry.favorite,
                icon,
                groups: entry_groups,
                info,
            });
        }

        Ok(Database {
            version: raw.version,
            entries,
            groups,
            icons_optimized: raw.icons_optimized,
        })
    }
}

impl From<&Database> for RawDatabase {
    fn from(db: &Database) -> Self {
        let entries = db
            .entries
            .iter()
            .map(|e| {
                let (icon, icon_mime, icon_hash) = match &e.icon {
                    Some(ic) => (
                        Some(general_purpose::STANDARD.encode(&ic.bytes)),
                        Some(ic.icon_type.as_mime_type().to_string()),
                        Some(hex::encode(ic.hash)),
                    ),
                    None => (None, None, None),
                };
                RawEntry {
                    entry_type: e.info.type_id().to_string(),
                    uuid: Some(e.uuid),
                    name: e.name.clone(),
                    issuer: e.issuer.clone(),
                    note: e.note.clone(),
                    favorite: e.favorite,
                    icon,
                    icon_mime,
                    icon_hash,
                    info: (&e.info).into(),
                    groups: Some(e.groups.clone()),
                    group: None,
                }
            })
            .collect();

        let groups = db
            .groups
            .iter()
            .map(|g| RawGroup {
                uuid: g.uuid,
                name: g.name.clone(),
            })
            .collect();

        Self {
            version: DATABASE_VERSION,
            entries,
            groups,
            icons_optimized: db.icons_optimized,
        }
    }
}

impl TryFrom<RawVaultFileIn> for VaultFile {
    type Error = Error;

    fn try_from(raw: RawVaultFileIn) -> Result<Self> {
        if raw.version != VAULT_VERSION {
            return Err(Error::UnsupportedVaultVersion(raw.version));
        }

        match (raw.header.slots, raw.header.params) {
            (None, None) => {
                if !raw.db.is_object() {
                    return Err(Error::InvalidHeader(
                        "empty header requires a plaintext `db` JSON object".to_string(),
                    ));
                }
                let raw_db: RawDatabase = serde_json::from_value(raw.db)?;
                let db = Database::try_from(raw_db)?;
                Ok(VaultFile::Plain(db))
            }
            (Some(raw_slots), Some(raw_params)) => {
                let encrypted_db = match raw.db {
                    serde_json::Value::String(s) => s,
                    _ => {
                        return Err(Error::InvalidHeader(
                            "encrypted header requires a Base64-encoded `db` string".to_string(),
                        ));
                    }
                };
                let slots = raw_slots
                    .into_iter()
                    .map(Slot::try_from)
                    .collect::<Result<Vec<Slot>>>()?;
                let params = KeyParams::try_from(raw_params)?;
                Ok(VaultFile::Encrypted(EncryptedVault {
                    header: Header { slots, params },
                    encrypted_db,
                }))
            }
            _ => Err(Error::InvalidHeader(
                "`slots` and `params` must either both be null or both be present".to_string(),
            )),
        }
    }
}

impl From<&VaultFile> for RawVaultFileOut {
    fn from(vault: &VaultFile) -> Self {
        match vault {
            VaultFile::Plain(db) => Self {
                version: VAULT_VERSION,
                header: RawHeader {
                    slots: None,
                    params: None,
                },
                db: RawVaultDbOut::Plain(db.into()),
            },
            VaultFile::Encrypted(enc) => Self {
                version: VAULT_VERSION,
                header: RawHeader {
                    slots: Some(enc.header.slots.iter().map(RawSlot::from).collect()),
                    params: Some((&enc.header.params).into()),
                },
                db: RawVaultDbOut::Encrypted(enc.encrypted_db.clone()),
            },
        }
    }
}
