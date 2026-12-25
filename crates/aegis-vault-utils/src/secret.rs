//! Memory-safe container for OTP secret bytes.

use std::fmt;

use data_encoding::BASE32_NOPAD;
use zeroize::{Zeroize, Zeroizing};

use crate::error::OtpError;

/// Decoded OTP secret bytes that are automatically zeroized on drop and redacted in [`fmt::Debug`].
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(Zeroizing<Vec<u8>>);

impl Secret {
    /// Create a [`Secret`] from raw decoded bytes.
    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Decode a Base32-encoded secret string (case-insensitive, tolerating optional padding and whitespace).
    pub fn from_base32(encoded: &str) -> Result<Self, OtpError> {
        let mut normalized: String = encoded
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .map(|c| c.to_ascii_uppercase())
            .collect();
        while normalized.ends_with('=') {
            normalized.pop();
        }

        let decoded = BASE32_NOPAD
            .decode(normalized.as_bytes())
            .map_err(|e| OtpError::InvalidBase32(e.to_string()));
        normalized.zeroize();

        Ok(Self::from_bytes(decoded?))
    }

    /// Return the raw secret bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Encode the secret as unpadded uppercase RFC 4648 Base32 (matching Aegis's vault format).
    pub fn to_base32(&self) -> String {
        BASE32_NOPAD.encode(&self.0)
    }

    /// Return `true` if the secret contains no bytes.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Return the length of the decoded secret in bytes.
    pub fn len(&self) -> usize {
        self.0.len()
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret([REDACTED])")
    }
}

impl Zeroize for Secret {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}
