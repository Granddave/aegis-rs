//! Entry icon types and SHA-256 hashing.

use sha2::{Digest, Sha256};

/// Image MIME formats supported by Aegis for entry icons.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IconType {
    /// `image/jpeg` (default for DB v1 vaults where `icon_mime` is absent).
    Jpeg,
    /// `image/png`.
    Png,
    /// `image/svg+xml`.
    Svg,
}

impl IconType {
    /// Parse an Aegis icon MIME type string.
    pub fn from_mime_type(mime: &str) -> Option<Self> {
        match mime {
            "image/jpeg" => Some(Self::Jpeg),
            "image/png" => Some(Self::Png),
            "image/svg+xml" => Some(Self::Svg),
            _ => None,
        }
    }

    /// Return the canonical MIME type string for this icon format.
    pub fn as_mime_type(&self) -> &'static str {
        match self {
            Self::Jpeg => "image/jpeg",
            Self::Png => "image/png",
            Self::Svg => "image/svg+xml",
        }
    }
}

/// Decoded icon attached to an Aegis vault entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryIcon {
    /// Raw image bytes (decoded from Base64).
    pub bytes: Vec<u8>,
    /// Image MIME format.
    pub icon_type: IconType,
    /// SHA-256 hash of `icon_type.as_mime_type().as_bytes() || bytes`.
    pub hash: [u8; 32],
}

impl EntryIcon {
    /// Create a new [`EntryIcon`], computing its SHA-256 hash automatically.
    pub fn new(bytes: Vec<u8>, icon_type: IconType) -> Self {
        let hash = Self::compute_hash(&bytes, icon_type);
        Self {
            bytes,
            icon_type,
            hash,
        }
    }

    /// Create an [`EntryIcon`] with a pre-existing hash (e.g. loaded from a v3 vault).
    pub fn with_hash(bytes: Vec<u8>, icon_type: IconType, hash: [u8; 32]) -> Self {
        Self {
            bytes,
            icon_type,
            hash,
        }
    }

    /// Compute the Aegis icon hash: `SHA-256(mime_utf8 || bytes)`.
    pub fn compute_hash(bytes: &[u8], icon_type: IconType) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(icon_type.as_mime_type().as_bytes());
        hasher.update(bytes);
        hasher.finalize().into()
    }
}
