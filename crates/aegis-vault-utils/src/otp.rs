//! OTP entry parameters, validation, and code generation for all 5 Aegis OTP types
//! (TOTP, HOTP, Steam, mOTP, and Yandex).

use std::time::{SystemTime, UNIX_EPOCH};

use hmac::{Hmac, KeyInit, Mac};
use md5::Md5;
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha512};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::OtpError;
use crate::secret::Secret;

/// Maximum allowed time-based OTP period in seconds (`i32::MAX / 1000`),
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

const STEAM_ALPHABET: &[u8; 26] = b"23456789BCDFGHJKMNPQRTVWXY";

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

/// Current UNIX timestamp in seconds.
fn current_unix_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock is before UNIX epoch")
        .as_secs()
}

fn hmac_counter(key: &[u8], algo: HashAlgorithm, counter: u64) -> Result<Vec<u8>, OtpError> {
    let msg = counter.to_be_bytes();
    match algo {
        HashAlgorithm::Sha1 => {
            let mut mac =
                Hmac::<Sha1>::new_from_slice(key).expect("HMAC accepts keys of any length");
            mac.update(&msg);
            Ok(mac.finalize().into_bytes().to_vec())
        }
        HashAlgorithm::Sha256 => {
            let mut mac =
                Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts keys of any length");
            mac.update(&msg);
            Ok(mac.finalize().into_bytes().to_vec())
        }
        HashAlgorithm::Sha512 => {
            let mut mac =
                Hmac::<Sha512>::new_from_slice(key).expect("HMAC accepts keys of any length");
            mac.update(&msg);
            Ok(mac.finalize().into_bytes().to_vec())
        }
        HashAlgorithm::Md5 => Err(OtpError::UnsupportedAlgorithm("MD5".to_string())),
    }
}

fn hotp_truncated(secret: &Secret, algo: HashAlgorithm, counter: u64) -> Result<u32, OtpError> {
    if secret.is_empty() {
        return Err(OtpError::EmptySecret);
    }
    let hash = hmac_counter(secret.as_bytes(), algo, counter)?;
    let offset = (hash[hash.len() - 1] & 0x0f) as usize;
    let code = (u32::from(hash[offset] & 0x7f) << 24)
        | (u32::from(hash[offset + 1]) << 16)
        | (u32::from(hash[offset + 2]) << 8)
        | u32::from(hash[offset + 3]);
    Ok(code)
}

fn format_decimal_otp(code: u32, digits: u32) -> Result<String, OtpError> {
    validate_digits(digits)?;
    let val = u64::from(code) % 10u64.pow(digits);
    Ok(format!("{val:0width$}", width = digits as usize))
}

fn format_steam_otp(mut code: u32, digits: u32) -> Result<String, OtpError> {
    validate_digits(digits)?;
    let mut out = String::with_capacity(digits as usize);
    for _ in 0..digits {
        out.push(STEAM_ALPHABET[(code % 26) as usize] as char);
        code /= 26;
    }
    Ok(out)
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

    /// Generate a TOTP code for the current system time.
    pub fn generate(&self) -> Result<String, OtpError> {
        self.generate_at(current_unix_timestamp())
    }

    /// Generate a TOTP code at a specific UNIX timestamp (in seconds).
    pub fn generate_at(&self, timestamp: u64) -> Result<String, OtpError> {
        let period = u64::from(validate_period(self.period)?);
        let code = hotp_truncated(&self.secret, self.algo, timestamp / period)?;
        format_decimal_otp(code, self.digits)
    }

    /// Return the remaining seconds in the current period.
    pub fn remaining_time(&self) -> u64 {
        self.remaining_time_at(current_unix_timestamp())
    }

    /// Return the remaining seconds in the period at a specific UNIX timestamp.
    pub fn remaining_time_at(&self, timestamp: u64) -> u64 {
        let period = u64::from(self.period.max(1));
        period - (timestamp % period)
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

    /// Generate an HOTP code for the current `counter` value without mutating `self`.
    pub fn generate(&self) -> Result<String, OtpError> {
        let code = hotp_truncated(&self.secret, self.algo, self.counter)?;
        format_decimal_otp(code, self.digits)
    }

    /// Increment the HOTP counter by 1 (saturating at `u64::MAX`) and return the new counter.
    pub fn increment_counter(&mut self) -> u64 {
        self.counter = self.counter.saturating_add(1);
        self.counter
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

    /// Generate a Steam Guard code for the current system time.
    pub fn generate(&self) -> Result<String, OtpError> {
        self.generate_at(current_unix_timestamp())
    }

    /// Generate a Steam Guard code at a specific UNIX timestamp (in seconds).
    pub fn generate_at(&self, timestamp: u64) -> Result<String, OtpError> {
        let period = u64::from(validate_period(self.period)?);
        let code = hotp_truncated(&self.secret, self.algo, timestamp / period)?;
        format_steam_otp(code, self.digits)
    }

    /// Return the remaining seconds in the current period.
    pub fn remaining_time(&self) -> u64 {
        self.remaining_time_at(current_unix_timestamp())
    }

    /// Return the remaining seconds in the period at a specific UNIX timestamp.
    pub fn remaining_time_at(&self, timestamp: u64) -> u64 {
        let period = u64::from(self.period.max(1));
        period - (timestamp % period)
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

    /// Generate an mOTP code for the current system time.
    pub fn generate(&self) -> Result<String, OtpError> {
        self.generate_at(current_unix_timestamp())
    }

    /// Generate an mOTP code at a specific UNIX timestamp (in seconds).
    pub fn generate_at(&self, timestamp: u64) -> Result<String, OtpError> {
        if self.secret.is_empty() {
            return Err(OtpError::EmptySecret);
        }
        let digits = validate_digits(self.digits)? as usize;
        let period = u64::from(validate_period(self.period)?);
        let counter = timestamp / period;

        let secret_hex = Zeroizing::new(hex::encode(self.secret.as_bytes()));
        let to_digest = Zeroizing::new(format!("{counter}{}{}", &*secret_hex, self.pin));

        let digest_hex = match self.algo {
            HashAlgorithm::Md5 => hex::encode(Md5::digest(to_digest.as_bytes())),
            HashAlgorithm::Sha1 => hex::encode(Sha1::digest(to_digest.as_bytes())),
            HashAlgorithm::Sha256 => hex::encode(Sha256::digest(to_digest.as_bytes())),
            HashAlgorithm::Sha512 => hex::encode(Sha512::digest(to_digest.as_bytes())),
        };

        Ok(digest_hex[..digits].to_string())
    }

    /// Return the remaining seconds in the current period.
    pub fn remaining_time(&self) -> u64 {
        self.remaining_time_at(current_unix_timestamp())
    }

    /// Return the remaining seconds in the period at a specific UNIX timestamp.
    pub fn remaining_time_at(&self, timestamp: u64) -> u64 {
        let period = u64::from(self.period.max(1));
        period - (timestamp % period)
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

    /// Generate a Yandex OTP code for the current system time.
    pub fn generate(&self) -> Result<String, OtpError> {
        self.generate_at(current_unix_timestamp())
    }

    /// Generate a Yandex OTP code at a specific UNIX timestamp (in seconds),
    /// matching upstream `YAOTP.generateOTP`.
    pub fn generate_at(&self, timestamp: u64) -> Result<String, OtpError> {
        if self.secret.is_empty() {
            return Err(OtpError::EmptySecret);
        }
        let digits = validate_digits(self.digits)?;
        let period = u64::from(validate_period(self.period)?);

        // Key derivation: SHA-256(pin_utf8 || secret), stripping a leading 0x00 byte if present.
        let mut pin_and_secret = Zeroizing::new(Vec::with_capacity(
            self.pin.len() + self.secret.as_bytes().len(),
        ));
        pin_and_secret.extend_from_slice(self.pin.as_bytes());
        pin_and_secret.extend_from_slice(self.secret.as_bytes());

        let key_hash: Zeroizing<[u8; 32]> = Zeroizing::new(Sha256::digest(&*pin_and_secret).into());
        let key: &[u8] = if key_hash[0] == 0 {
            &key_hash[1..]
        } else {
            &key_hash[..]
        };

        let counter = timestamp / period;
        let hash = hmac_counter(key, self.algo, counter)?;
        let offset = (hash[hash.len() - 1] & 0x0f) as usize;
        let mut truncated = [0u8; 8];
        truncated.copy_from_slice(&hash[offset..offset + 8]);
        truncated[0] &= 0x7f;
        let otp = u64::from_be_bytes(truncated);

        // Base-26 ('a'..'z'), most-significant character first.
        let mut code = otp % 26u64.pow(digits);
        let mut chars = vec![b'a'; digits as usize];
        for i in (0..digits as usize).rev() {
            chars[i] = b'a' + (code % 26) as u8;
            code /= 26;
        }
        Ok(String::from_utf8(chars).expect("ASCII 'a'..'z' is valid UTF-8"))
    }

    /// Return the remaining seconds in the current period.
    pub fn remaining_time(&self) -> u64 {
        self.remaining_time_at(current_unix_timestamp())
    }

    /// Return the remaining seconds in the period at a specific UNIX timestamp.
    pub fn remaining_time_at(&self, timestamp: u64) -> u64 {
        let period = u64::from(self.period.max(1));
        period - (timestamp % period)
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

    /// Generate an OTP code for the current system time (or current counter for HOTP).
    pub fn generate(&self) -> Result<String, OtpError> {
        self.generate_at(current_unix_timestamp())
    }

    /// Generate an OTP code at a specific UNIX timestamp (for HOTP, `timestamp` is ignored).
    pub fn generate_at(&self, timestamp: u64) -> Result<String, OtpError> {
        match self {
            Self::Totp(info) => info.generate_at(timestamp),
            Self::Hotp(info) => info.generate(),
            Self::Steam(info) => info.generate_at(timestamp),
            Self::Motp(info) => info.generate_at(timestamp),
            Self::Yandex(info) => info.generate_at(timestamp),
        }
    }

    /// Return the time step period in seconds for time-based OTP entries, or `None` for HOTP.
    pub fn period(&self) -> Option<u32> {
        match self {
            Self::Totp(info) => Some(info.period),
            Self::Steam(info) => Some(info.period),
            Self::Motp(info) => Some(info.period),
            Self::Yandex(info) => Some(info.period),
            Self::Hotp(_) => None,
        }
    }

    /// Return the remaining seconds in the current period, or `None` for counter-based HOTP.
    pub fn remaining_time(&self) -> Option<u64> {
        self.remaining_time_at(current_unix_timestamp())
    }

    /// Return the remaining seconds in the period at a specific UNIX timestamp, or `None` for HOTP.
    pub fn remaining_time_at(&self, timestamp: u64) -> Option<u64> {
        match self {
            Self::Totp(info) => Some(info.remaining_time_at(timestamp)),
            Self::Steam(info) => Some(info.remaining_time_at(timestamp)),
            Self::Motp(info) => Some(info.remaining_time_at(timestamp)),
            Self::Yandex(info) => Some(info.remaining_time_at(timestamp)),
            Self::Hotp(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn test_empty_secret_rejected_on_generate() {
        let totp = TotpInfo::new(Secret::from_bytes(vec![]), HashAlgorithm::Sha1, 6, 30).unwrap();
        assert!(matches!(totp.generate_at(0), Err(OtpError::EmptySecret)));

        let hotp = HotpInfo::new(Secret::from_bytes(vec![]), HashAlgorithm::Sha1, 6, 0).unwrap();
        assert!(matches!(hotp.generate(), Err(OtpError::EmptySecret)));

        let motp = MotpInfo::new(Secret::from_bytes(vec![]), "1234".to_string());
        assert!(matches!(motp.generate_at(0), Err(OtpError::EmptySecret)));
    }
}
