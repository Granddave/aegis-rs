//! OTP entry parameters, validation, and code generation.

use std::time::{SystemTime, UNIX_EPOCH};

use libreauth::{hash::HashFunction, oath::TOTPBuilder};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::OtpError;
use crate::secret::Secret;

/// Maximum allowed TOTP/Steam/mOTP/Yandex period in seconds (`i32::MAX / 1000`),
/// matching upstream Aegis's millisecond overflow guard.
pub const MAX_PERIOD: u32 = (i32::MAX / 1000) as u32;

/// Minimum allowed OTP digit count.
pub const MIN_DIGITS: u32 = 1;

/// Maximum allowed OTP digit count (31-bit dynamic truncation supports at most 10 digits).
pub const MAX_DIGITS: u32 = 10;

/// Length of a raw Yandex OTP secret without checksum.
pub const YANDEX_SECRET_LEN: usize = 16;

/// Length of a full Yandex OTP secret including metadata and 12-bit checksum.
pub const YANDEX_SECRET_FULL_LEN: usize = 26;

/// Hashing algorithm used by an OTP entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HashAlgorithm {
    /// SHA-1 (`"SHA1"`).
    Sha1,
    /// SHA-256 (`"SHA256"`).
    Sha256,
    /// SHA-512 (`"SHA512"`).
    Sha512,
    /// MD5 (`"MD5"`, used by mOTP).
    Md5,
}

impl HashAlgorithm {
    /// Parse an Aegis algorithm string (case-insensitive, stripping an optional `"Hmac"` prefix).
    pub fn parse(s: &str) -> Result<Self, OtpError> {
        let stripped = s
            .strip_prefix("Hmac")
            .or_else(|| s.strip_prefix("hmac"))
            .unwrap_or(s);
        match stripped.to_ascii_uppercase().as_str() {
            "SHA1" => Ok(Self::Sha1),
            "SHA256" => Ok(Self::Sha256),
            "SHA512" => Ok(Self::Sha512),
            "MD5" => Ok(Self::Md5),
            _ => Err(OtpError::UnsupportedAlgorithm(s.to_string())),
        }
    }

    /// Return the canonical Aegis JSON representation (`"SHA1"`, `"SHA256"`, `"SHA512"`, or `"MD5"`).
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Sha1 => "SHA1",
            Self::Sha256 => "SHA256",
            Self::Sha512 => "SHA512",
            Self::Md5 => "MD5",
        }
    }
}

impl TryFrom<HashAlgorithm> for HashFunction {
    type Error = OtpError;

    fn try_from(algo: HashAlgorithm) -> Result<Self, Self::Error> {
        match algo {
            HashAlgorithm::Sha1 => Ok(HashFunction::Sha1),
            HashAlgorithm::Sha256 => Ok(HashFunction::Sha256),
            HashAlgorithm::Sha512 => Ok(HashFunction::Sha512),
            HashAlgorithm::Md5 => Err(OtpError::UnsupportedAlgorithm("MD5".to_string())),
        }
    }
}

/// Validate an OTP digit count against Aegis's bounds (`1..=10`).
pub fn validate_digits(digits: u32) -> Result<u32, OtpError> {
    if (MIN_DIGITS..=MAX_DIGITS).contains(&digits) {
        Ok(digits)
    } else {
        Err(OtpError::InvalidDigits(digits))
    }
}

/// Validate an OTP period against Aegis's bounds (`1..=2_147_483`).
pub fn validate_period(period: u32) -> Result<u32, OtpError> {
    if (1..=MAX_PERIOD).contains(&period) {
        Ok(period)
    } else {
        Err(OtpError::InvalidPeriod(period))
    }
}

/// Validate a Yandex secret (16 bytes raw, or 26 bytes with 12-bit checksum) and return the
/// normalized 16-byte secret, matching upstream `YandexInfo.parseSecret`.
pub fn parse_yandex_secret(secret: Secret) -> Result<Secret, OtpError> {
    let bytes = secret.as_bytes();
    match bytes.len() {
        YANDEX_SECRET_LEN => Ok(secret),
        YANDEX_SECRET_FULL_LEN => {
            verify_yandex_checksum(bytes)?;
            Ok(Secret::from_bytes(bytes[..YANDEX_SECRET_LEN].to_vec()))
        }
        len => Err(OtpError::InvalidYandexSecretLength(len)),
    }
}

fn verify_yandex_checksum(secret: &[u8]) -> Result<(), OtpError> {
    let original_checksum: u16 =
        (u16::from(secret[secret.len() - 2] & 0x0F) << 8) | u16::from(secret[secret.len() - 1]);

    let mut accum: u16 = 0;
    let mut accum_bits: usize = 0;

    let mut input_total_bits = secret.len() * 8 - 12;
    let mut input_index = 0usize;
    let mut input_bits_available = 8usize;

    while input_total_bits > 0 {
        let mut required_bits = (13 - accum_bits).min(input_total_bits);

        while required_bits > 0 {
            let mask = ((1u16 << input_bits_available) - 1) as u8;
            let mut cur_input = secret[input_index] & mask;
            let bits_to_read = required_bits.min(input_bits_available);

            cur_input >>= input_bits_available - bits_to_read;
            accum = (accum << bits_to_read) | u16::from(cur_input);

            input_total_bits -= bits_to_read;
            required_bits -= bits_to_read;
            input_bits_available -= bits_to_read;
            accum_bits += bits_to_read;

            if input_bits_available == 0 {
                input_index += 1;
                input_bits_available = 8;
            }
        }

        if accum_bits == 13 {
            accum ^= 0b1_1000_1111_0011;
        }
        accum_bits = 16 - (accum.leading_zeros() as usize);
    }

    if accum == original_checksum {
        Ok(())
    } else {
        Err(OtpError::InvalidYandexChecksum)
    }
}

/// Time-based One-Time Password (TOTP, [RFC 6238](https://datatracker.ietf.org/doc/html/rfc6238)).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TotpInfo {
    /// Decoded secret bytes.
    pub secret: Secret,
    /// Hash algorithm.
    pub algo: HashAlgorithm,
    /// Number of digits (`1..=10`, default `6`).
    pub digits: u32,
    /// Time step in seconds (`1..=2_147_483`, default `30`).
    pub period: u32,
}

impl TotpInfo {
    /// Construct and validate a [`TotpInfo`].
    pub fn new(
        secret: Secret,
        algo: HashAlgorithm,
        digits: u32,
        period: u32,
    ) -> Result<Self, OtpError> {
        Ok(Self {
            secret,
            algo,
            digits: validate_digits(digits)?,
            period: validate_period(period)?,
        })
    }
}

/// HMAC-based One-Time Password (HOTP, [RFC 4226](https://datatracker.ietf.org/doc/html/rfc4226)).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HotpInfo {
    /// Decoded secret bytes.
    pub secret: Secret,
    /// Hash algorithm.
    pub algo: HashAlgorithm,
    /// Number of digits (`1..=10`, default `6`).
    pub digits: u32,
    /// Counter value.
    pub counter: u64,
}

impl HotpInfo {
    /// Construct and validate a [`HotpInfo`].
    pub fn new(
        secret: Secret,
        algo: HashAlgorithm,
        digits: u32,
        counter: u64,
    ) -> Result<Self, OtpError> {
        Ok(Self {
            secret,
            algo,
            digits: validate_digits(digits)?,
            counter,
        })
    }
}

/// Steam Guard OTP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SteamInfo {
    /// Decoded secret bytes.
    pub secret: Secret,
    /// Hash algorithm (default `SHA1`).
    pub algo: HashAlgorithm,
    /// Number of output characters (default `5`).
    pub digits: u32,
    /// Time step in seconds (default `30`).
    pub period: u32,
}

impl SteamInfo {
    /// Construct and validate a [`SteamInfo`].
    pub fn new(
        secret: Secret,
        algo: HashAlgorithm,
        digits: u32,
        period: u32,
    ) -> Result<Self, OtpError> {
        Ok(Self {
            secret,
            algo,
            digits: validate_digits(digits)?,
            period: validate_period(period)?,
        })
    }
}

/// Mobile-OTP (mOTP).
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct MotpInfo {
    /// Decoded secret bytes.
    pub secret: Secret,
    /// Hash algorithm (fixed `MD5` in Aegis).
    #[zeroize(skip)]
    pub algo: HashAlgorithm,
    /// Number of hex digits (fixed `6` in Aegis).
    #[zeroize(skip)]
    pub digits: u32,
    /// Time step in seconds (fixed `10` in Aegis).
    #[zeroize(skip)]
    pub period: u32,
    /// User PIN (typically 4 digits).
    pub pin: String,
}

impl std::fmt::Debug for MotpInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MotpInfo")
            .field("secret", &self.secret)
            .field("algo", &self.algo)
            .field("digits", &self.digits)
            .field("period", &self.period)
            .field("pin", &"[REDACTED]")
            .finish()
    }
}

impl MotpInfo {
    /// Default mOTP algorithm (`MD5`).
    pub const DEFAULT_ALGO: HashAlgorithm = HashAlgorithm::Md5;
    /// Default mOTP digit count (`6`).
    pub const DEFAULT_DIGITS: u32 = 6;
    /// Default mOTP period (`10` seconds).
    pub const DEFAULT_PERIOD: u32 = 10;

    /// Construct an [`MotpInfo`] using Aegis's fixed mOTP parameters (`MD5`, 6 digits, 10s period).
    pub fn new(secret: Secret, pin: String) -> Self {
        Self {
            secret,
            algo: Self::DEFAULT_ALGO,
            digits: Self::DEFAULT_DIGITS,
            period: Self::DEFAULT_PERIOD,
            pin,
        }
    }
}

/// Yandex OTP (`yaotp`).
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct YandexInfo {
    /// Normalized 16-byte decoded secret.
    pub secret: Secret,
    /// Hash algorithm (fixed `SHA256` in Aegis).
    #[zeroize(skip)]
    pub algo: HashAlgorithm,
    /// Number of output characters (fixed `8` in Aegis).
    #[zeroize(skip)]
    pub digits: u32,
    /// Time step in seconds (fixed `30` in Aegis).
    #[zeroize(skip)]
    pub period: u32,
    /// User PIN (4–16 digits).
    pub pin: String,
}

impl std::fmt::Debug for YandexInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("YandexInfo")
            .field("secret", &self.secret)
            .field("algo", &self.algo)
            .field("digits", &self.digits)
            .field("period", &self.period)
            .field("pin", &"[REDACTED]")
            .finish()
    }
}

impl YandexInfo {
    /// Default Yandex OTP algorithm (`SHA256`).
    pub const DEFAULT_ALGO: HashAlgorithm = HashAlgorithm::Sha256;
    /// Default Yandex OTP length (`8`).
    pub const DEFAULT_DIGITS: u32 = 8;
    /// Default Yandex OTP period (`30` seconds).
    pub const DEFAULT_PERIOD: u32 = 30;

    /// Construct and validate a [`YandexInfo`] (verifying 16/26-byte secret & checksum).
    pub fn new(secret: Secret, pin: String) -> Result<Self, OtpError> {
        let secret = parse_yandex_secret(secret)?;
        Ok(Self {
            secret,
            algo: Self::DEFAULT_ALGO,
            digits: Self::DEFAULT_DIGITS,
            period: Self::DEFAULT_PERIOD,
            pin,
        })
    }
}

/// Algorithm-specific parameters for an Aegis vault entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntryInfo {
    /// Time-based OTP (RFC 6238).
    Totp(TotpInfo),
    /// Counter-based OTP (RFC 4226).
    Hotp(HotpInfo),
    /// Steam Guard OTP.
    Steam(SteamInfo),
    /// Mobile-OTP.
    Motp(MotpInfo),
    /// Yandex OTP.
    Yandex(YandexInfo),
}

impl EntryInfo {
    /// Return the Aegis JSON `"type"` string for this entry.
    pub fn type_id(&self) -> &'static str {
        match self {
            Self::Totp(_) => "totp",
            Self::Hotp(_) => "hotp",
            Self::Steam(_) => "steam",
            Self::Motp(_) => "motp",
            Self::Yandex(_) => "yandex",
        }
    }
}

/// Current UNIX timestamp in seconds.
fn current_unix_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock is before UNIX epoch")
        .as_secs()
}

/// Generate a one-time password for the current system time.
pub fn generate_otp(entry_info: &EntryInfo) -> Result<String, OtpError> {
    generate_otp_at(entry_info, current_unix_timestamp())
}

/// Generate a one-time password at a specific UNIX timestamp (in seconds).
pub fn generate_otp_at(entry_info: &EntryInfo, timestamp: u64) -> Result<String, OtpError> {
    match entry_info {
        EntryInfo::Totp(info) => {
            if info.secret.is_empty() {
                return Err(OtpError::EmptySecret);
            }
            let hash_fn: HashFunction = info.algo.try_into()?;
            let totp = TOTPBuilder::new()
                .timestamp(timestamp as i64)
                .key(info.secret.as_bytes())
                .hash_function(hash_fn)
                .output_len(info.digits as usize)
                .period(info.period)
                .finalize()
                .map_err(|e| OtpError::GenerationFailed(e.to_string()))?;
            Ok(totp.generate())
        }
        other => Err(OtpError::NotImplemented(other.type_id())),
    }
}

/// Calculate the remaining seconds in the current period for time-based OTP entries.
pub fn calculate_remaining_time(entry_info: &EntryInfo) -> Result<u64, OtpError> {
    calculate_remaining_time_at(entry_info, current_unix_timestamp())
}

/// Calculate the remaining seconds in the period at a specific UNIX timestamp (in seconds).
pub fn calculate_remaining_time_at(
    entry_info: &EntryInfo,
    timestamp: u64,
) -> Result<u64, OtpError> {
    let period = match entry_info {
        EntryInfo::Totp(info) => u64::from(info.period),
        EntryInfo::Steam(info) => u64::from(info.period),
        EntryInfo::Motp(info) => u64::from(info.period),
        EntryInfo::Yandex(info) => u64::from(info.period),
        EntryInfo::Hotp(_) => return Err(OtpError::NotImplemented("hotp")),
    };

    Ok(period - (timestamp % period))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn totp_info() -> EntryInfo {
        EntryInfo::Totp(
            TotpInfo::new(
                Secret::from_base32("4SJHB4GSD43FZBAI7C2HLRJGPQ").unwrap(),
                HashAlgorithm::Sha1,
                6,
                30,
            )
            .unwrap(),
        )
    }

    #[test]
    fn test_totp_generate_at() {
        let info = totp_info();
        assert_eq!(generate_otp_at(&info, 0).unwrap(), "591295");
        assert_eq!(generate_otp_at(&info, 10).unwrap(), "591295");
        assert_eq!(generate_otp_at(&info, 50).unwrap(), "526156");
    }

    #[test]
    fn test_totp_time_remaining_at() {
        let info = totp_info();
        assert_eq!(calculate_remaining_time_at(&info, 0).unwrap(), 30);
        assert_eq!(calculate_remaining_time_at(&info, 10).unwrap(), 20);
        assert_eq!(calculate_remaining_time_at(&info, 50).unwrap(), 10);
    }

    #[test]
    fn test_secret_redacted_debug() {
        let secret = Secret::from_base32("4SJHB4GSD43FZBAI7C2HLRJGPQ").unwrap();
        let dbg = format!("{secret:?}");
        assert_eq!(dbg, "Secret([REDACTED])");
        assert!(!dbg.contains("4SJHB4"));
        assert_eq!(secret.to_base32(), "4SJHB4GSD43FZBAI7C2HLRJGPQ");
    }

    #[test]
    fn test_validation_bounds() {
        assert!(matches!(
            validate_digits(0),
            Err(OtpError::InvalidDigits(0))
        ));
        assert!(matches!(
            validate_digits(11),
            Err(OtpError::InvalidDigits(11))
        ));
        assert_eq!(validate_digits(6).unwrap(), 6);
        assert_eq!(validate_digits(10).unwrap(), 10);

        assert!(matches!(
            validate_period(0),
            Err(OtpError::InvalidPeriod(0))
        ));
        assert!(matches!(
            validate_period(MAX_PERIOD + 1),
            Err(OtpError::InvalidPeriod(_))
        ));
        assert_eq!(validate_period(30).unwrap(), 30);
    }

    #[test]
    fn test_yandex_secret_validation() {
        // 16-byte secret (QR code, no checksum)
        let s16 = Secret::from_bytes(vec![1u8; 16]);
        assert_eq!(parse_yandex_secret(s16).unwrap().len(), 16);

        // Wrong length
        let bad_len = Secret::from_bytes(vec![1u8; 10]);
        assert!(matches!(
            parse_yandex_secret(bad_len),
            Err(OtpError::InvalidYandexSecretLength(10))
        ));

        // 26-byte secret with invalid checksum (all zeros except last byte = 1)
        let mut bad_crc = vec![0u8; 26];
        bad_crc[25] = 1;
        assert!(matches!(
            parse_yandex_secret(Secret::from_bytes(bad_crc)),
            Err(OtpError::InvalidYandexChecksum)
        ));

        // 26-byte all-zero secret has checksum 0
        let zero_26 = vec![0u8; 26];
        assert_eq!(
            parse_yandex_secret(Secret::from_bytes(zero_26))
                .unwrap()
                .len(),
            16
        );
    }
}
