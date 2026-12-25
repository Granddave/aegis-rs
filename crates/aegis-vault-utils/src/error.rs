//! Typed error definitions for `aegis-vault-utils`.

/// Convenience result alias using [`Error`].
pub type Result<T> = std::result::Result<T, Error>;

/// Top-level error returned by vault parsing, decryption, encryption, and OTP operations.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The outer vault container version is not supported (only version 1 is supported).
    #[error("unsupported vault version: {0} (supported: 1)")]
    UnsupportedVaultVersion(u32),

    /// The inner database version is not supported (only versions 1..=3 are supported).
    #[error("unsupported database version: {0} (supported: 1..=3)")]
    UnsupportedDatabaseVersion(u32),

    /// The vault header and `db` field are inconsistent or malformed.
    #[error("invalid vault header: {0}")]
    InvalidHeader(String),

    /// An unrecognized key slot type was encountered in the vault header.
    #[error("unsupported slot type: {0}")]
    UnsupportedSlotType(u32),

    /// None of the password slots could decrypt the master key with the supplied password.
    #[error("incorrect password")]
    WrongPassword,

    /// The encrypted vault contains no password slots (e.g. only raw or biometric slots).
    #[error("vault has no password slots")]
    NoPasswordSlots,

    /// A cryptographic operation or encoding step failed.
    #[error(transparent)]
    Crypto(#[from] CryptoError),

    /// An OTP entry or OTP generation error occurred.
    #[error(transparent)]
    Otp(#[from] OtpError),

    /// JSON deserialization or serialization failed.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Errors arising from vault encryption, decryption, and binary encoding.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CryptoError {
    /// A hex-encoded field could not be decoded.
    #[error("invalid hex encoding for {field}: {source}")]
    InvalidHex {
        /// Name of the field whose hex decoding failed.
        field: &'static str,
        /// Underlying hex decoding error.
        #[source]
        source: hex::FromHexError,
    },

    /// The Base64-encoded encrypted database could not be decoded.
    #[error("invalid base64 encoding for encrypted database: {0}")]
    InvalidBase64(#[from] base64::DecodeError),

    /// A fixed-size cryptographic value (nonce, tag, or key) had an unexpected length.
    #[error("invalid {field} length: expected {expected} bytes, got {actual}")]
    InvalidLength {
        /// Name of the field with the invalid length.
        field: &'static str,
        /// Expected byte length.
        expected: usize,
        /// Actual byte length encountered.
        actual: usize,
    },

    /// The `scrypt` parameters in a password slot are invalid.
    #[error("invalid scrypt parameters (n={n}, r={r}, p={p}): {reason}")]
    InvalidScryptParams {
        /// Cost parameter `N` (must be a power of two >= 2).
        n: u32,
        /// Block size parameter `r`.
        r: u32,
        /// Parallelization parameter `p`.
        p: u32,
        /// Reason the parameters were rejected.
        reason: String,
    },

    /// `scrypt` key derivation failed.
    #[error("scrypt key derivation failed: {0}")]
    KeyDerivation(String),

    /// OS random number generation failed while encrypting a vault.
    #[error("random number generation failed: {0}")]
    RandomGeneration(String),

    /// AES-256-GCM encryption failed.
    #[error("AES-256-GCM encryption failed")]
    EncryptionFailed,

    /// AES-256-GCM decryption or authentication failed on the database payload.
    #[error("AES-256-GCM decryption failed")]
    DecryptionFailed,

    /// The decrypted database payload was not valid UTF-8.
    #[error("decrypted database is not valid UTF-8: {0}")]
    InvalidUtf8(#[from] std::string::FromUtf8Error),
}

/// Errors arising from OTP entry validation or code generation.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum OtpError {
    /// An OTP secret is empty.
    #[error("OTP secret must not be empty")]
    EmptySecret,

    /// An OTP secret could not be decoded from Base32.
    #[error("invalid Base32 secret: {0}")]
    InvalidBase32(String),

    /// An unrecognized OTP entry type was encountered.
    #[error("unsupported OTP type: {0}")]
    UnsupportedType(String),

    /// An unrecognized hash algorithm name was encountered.
    #[error("unsupported hash algorithm: {0}")]
    UnsupportedAlgorithm(String),

    /// The OTP digit count is outside the valid range (`1..=10`).
    #[error("invalid OTP digit count: {0} (must be between 1 and 10)")]
    InvalidDigits(u32),

    /// The OTP period is outside the valid range (`1..=2147483`).
    #[error("invalid OTP period: {0} (must be between 1 and 2147483)")]
    InvalidPeriod(u32),

    /// A Yandex secret did not have a valid length (16 or 26 bytes).
    #[error("invalid Yandex secret length: {0} bytes (expected 16 or 26)")]
    InvalidYandexSecretLength(usize),

    /// A 26-byte Yandex secret failed its 12-bit checksum check.
    #[error("invalid Yandex secret checksum")]
    InvalidYandexChecksum,

    /// A required PIN was missing for an mOTP or Yandex entry.
    #[error("PIN is required for this OTP type")]
    MissingPin,

    /// Code generation for this OTP type is not implemented yet.
    #[error("OTP generation for type `{0}` is not implemented yet")]
    NotImplemented(&'static str),

    /// The underlying OTP generator returned an error.
    #[error("OTP generation failed: {0}")]
    GenerationFailed(String),
}
