//! Parsing and formatting of `otpauth://` and `motp://` URIs, matching upstream Aegis's
//! `GoogleAuthInfo`.

use std::collections::HashMap;

use data_encoding::BASE32_NOPAD;
use zeroize::Zeroizing;

use crate::error::{OtpError, UriError};
use crate::otp::{EntryInfo, HashAlgorithm, HotpInfo, MotpInfo, SteamInfo, TotpInfo, YandexInfo};
use crate::secret::Secret;
use crate::vault::Entry;

/// Parse an `otpauth://` or `motp://` URI into a new [`Entry`].
///
/// Supported URI forms (matching upstream Aegis):
/// - `otpauth://totp/<label>?secret=<base32>&issuer=<issuer>&algorithm=<algo>&digits=<n>&period=<s>`
/// - `otpauth://hotp/<label>?secret=<base32>&counter=<n>&issuer=<issuer>&algorithm=<algo>&digits=<n>`
/// - `otpauth://steam/<label>?secret=<base32>&issuer=<issuer>&algorithm=<algo>&digits=<n>&period=<s>`
/// - `otpauth://yaotp/<label>?secret=<base32>&pin=<base32-utf8>&issuer=<issuer>`
/// - `motp:///<label>?secret=<hex>&issuer=<issuer>` (also accepts `motp://<label>?secret=<hex>`)
pub fn parse_otpauth_uri(uri: &str) -> Result<Entry, UriError> {
    let uri = uri.trim();
    let (scheme, rest) = uri
        .split_once("://")
        .ok_or_else(|| UriError::Malformed("missing `://` scheme separator".to_string()))?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "otpauth" && scheme != "motp" {
        return Err(UriError::UnsupportedScheme(scheme));
    }

    // Strip optional `#fragment`.
    let rest = rest.split('#').next().unwrap_or(rest);
    let (authority_and_path, query_str) = match rest.split_once('?') {
        Some((ap, q)) => (ap, Some(q)),
        None => (rest, None),
    };

    let (otp_type, raw_label) = if scheme == "motp" {
        let label = if let Some(stripped) = authority_and_path.strip_prefix('/') {
            stripped
        } else if let Some((_host, path)) = authority_and_path.split_once('/') {
            path
        } else {
            authority_and_path
        };
        ("motp".to_string(), label)
    } else {
        let (host, path) = match authority_and_path.split_once('/') {
            Some((h, p)) => (h, p),
            None => (authority_and_path, ""),
        };
        if host.is_empty() {
            return Err(UriError::Malformed("missing OTP type host".to_string()));
        }
        (host.to_ascii_lowercase(), path)
    };

    let params = parse_query(query_str.unwrap_or(""))?;

    let raw_secret = params
        .get("secret")
        .ok_or(UriError::MissingParameter("secret"))?;

    let secret = if scheme == "motp" {
        let bytes = hex::decode(raw_secret.trim()).map_err(|e| UriError::InvalidParameter {
            param: "secret",
            reason: e.to_string(),
        })?;
        Secret::from_bytes(bytes)
    } else {
        // Upstream tolerates whitespace and dashes in otpauth secrets.
        let cleaned = Zeroizing::new(raw_secret.replace('-', ""));
        Secret::from_base32(&cleaned)?
    };

    if secret.is_empty() {
        return Err(UriError::Otp(OtpError::EmptySecret));
    }

    let algo_param = match params.get("algorithm") {
        Some(a) => Some(HashAlgorithm::parse(a)?),
        None => None,
    };
    let digits_param = match params.get("digits") {
        Some(d) => Some(parse_u32("digits", d)?),
        None => None,
    };

    let mut default_issuer = String::new();
    let info = match otp_type.as_str() {
        "totp" => {
            let period = match params.get("period") {
                Some(p) => parse_u32("period", p)?,
                None => 30,
            };
            let algo = algo_param.unwrap_or(HashAlgorithm::Sha1);
            let digits = digits_param.unwrap_or(6);
            EntryInfo::Totp(TotpInfo::new(secret, algo, digits, period)?)
        }
        "steam" => {
            let period = match params.get("period") {
                Some(p) => parse_u32("period", p)?,
                None => 30,
            };
            let algo = algo_param.unwrap_or(HashAlgorithm::Sha1);
            let digits = digits_param.unwrap_or(5);
            EntryInfo::Steam(SteamInfo::new(secret, algo, digits, period)?)
        }
        "hotp" => {
            let raw_counter = params
                .get("counter")
                .ok_or(UriError::MissingParameter("counter"))?;
            let counter = parse_u64("counter", raw_counter)?;
            let algo = algo_param.unwrap_or(HashAlgorithm::Sha1);
            let digits = digits_param.unwrap_or(6);
            EntryInfo::Hotp(HotpInfo::new(secret, algo, digits, counter)?)
        }
        "yaotp" => {
            let pin = match params.get("pin") {
                Some(raw_pin) => {
                    let cleaned = Zeroizing::new(raw_pin.replace('-', ""));
                    let pin_secret =
                        Secret::from_base32(&cleaned).map_err(|e| UriError::InvalidParameter {
                            param: "pin",
                            reason: e.to_string(),
                        })?;
                    String::from_utf8(pin_secret.as_bytes().to_vec()).map_err(|e| {
                        UriError::InvalidParameter {
                            param: "pin",
                            reason: e.to_string(),
                        }
                    })?
                }
                None => String::new(),
            };
            default_issuer = "Yandex".to_string();
            let mut yandex = YandexInfo::new(secret, pin)?;
            if let Some(a) = algo_param {
                yandex.algo = a;
            }
            if let Some(d) = digits_param {
                yandex.digits = crate::otp::validate_digits(d)?;
            }
            EntryInfo::Yandex(yandex)
        }
        "motp" => {
            let pin = params.get("pin").cloned().unwrap_or_default();
            let mut motp = MotpInfo::new(secret, pin);
            if let Some(a) = algo_param {
                motp.algo = a;
            }
            if let Some(d) = digits_param {
                motp.digits = crate::otp::validate_digits(d)?;
            }
            EntryInfo::Motp(motp)
        }
        other => return Err(UriError::UnsupportedType(other.to_string())),
    };

    let label = percent_decode(raw_label)?;
    let (issuer, name) = if label.contains(':') {
        let parts: Vec<&str> = label.split(':').collect();
        if parts.len() == 2 {
            (parts[0].to_string(), parts[1].to_string())
        } else {
            (default_issuer, label)
        }
    } else {
        let issuer = if !default_issuer.is_empty() {
            default_issuer
        } else {
            params.get("issuer").cloned().unwrap_or_default()
        };
        (issuer, label)
    };

    Ok(Entry::new(name, issuer, info))
}

/// Format an [`Entry`] as a canonical `otpauth://` (or `motp://`) URI, matching upstream Aegis.
pub fn format_otpauth_uri(entry: &Entry) -> String {
    let label = if !entry.issuer.is_empty() {
        format!(
            "{}:{}",
            percent_encode(&entry.issuer),
            percent_encode(&entry.name)
        )
    } else {
        percent_encode(&entry.name)
    };

    let mut params: Vec<(&'static str, String)> = Vec::new();
    let prefix = match &entry.info {
        EntryInfo::Motp(m) => {
            params.push(("secret", hex::encode(m.secret.as_bytes())));
            if !m.pin.is_empty() {
                params.push(("pin", m.pin.clone()));
            }
            format!("motp:///{label}")
        }
        EntryInfo::Totp(t) => {
            params.push(("secret", t.secret.to_base32()));
            params.push(("algorithm", t.algo.as_str().to_string()));
            params.push(("digits", t.digits.to_string()));
            params.push(("period", t.period.to_string()));
            format!("otpauth://totp/{label}")
        }
        EntryInfo::Hotp(h) => {
            params.push(("secret", h.secret.to_base32()));
            params.push(("algorithm", h.algo.as_str().to_string()));
            params.push(("digits", h.digits.to_string()));
            params.push(("counter", h.counter.to_string()));
            format!("otpauth://hotp/{label}")
        }
        EntryInfo::Steam(s) => {
            params.push(("secret", s.secret.to_base32()));
            params.push(("algorithm", s.algo.as_str().to_string()));
            params.push(("digits", s.digits.to_string()));
            params.push(("period", s.period.to_string()));
            format!("otpauth://steam/{label}")
        }
        EntryInfo::Yandex(y) => {
            params.push(("secret", y.secret.to_base32()));
            params.push(("algorithm", y.algo.as_str().to_string()));
            params.push(("digits", y.digits.to_string()));
            params.push(("period", y.period.to_string()));
            if !y.pin.is_empty() {
                params.push(("pin", BASE32_NOPAD.encode(y.pin.as_bytes())));
            }
            format!("otpauth://yaotp/{label}")
        }
    };

    if !entry.issuer.is_empty() {
        params.push(("issuer", entry.issuer.clone()));
    }

    let query = params
        .into_iter()
        .map(|(k, v)| format!("{k}={}", percent_encode(&v)))
        .collect::<Vec<String>>()
        .join("&");

    format!("{prefix}?{query}")
}

fn parse_u32(param: &'static str, value: &str) -> Result<u32, UriError> {
    value.parse::<u32>().map_err(|_| UriError::InvalidInteger {
        param,
        value: value.to_string(),
    })
}

fn parse_u64(param: &'static str, value: &str) -> Result<u64, UriError> {
    value.parse::<u64>().map_err(|_| UriError::InvalidInteger {
        param,
        value: value.to_string(),
    })
}

fn parse_query(query: &str) -> Result<HashMap<String, String>, UriError> {
    let mut map = HashMap::new();
    if query.is_empty() {
        return Ok(map);
    }
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        let key = percent_decode(k)?.to_ascii_lowercase();
        let val = percent_decode(v)?;
        map.entry(key).or_insert(val);
    }
    Ok(map)
}

fn percent_decode(input: &str) -> Result<String, UriError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(UriError::InvalidEncoding(input.to_string()));
            }
            let hi = hex_nibble(bytes[i + 1])
                .ok_or_else(|| UriError::InvalidEncoding(input.to_string()))?;
            let lo = hex_nibble(bytes[i + 2])
                .ok_or_else(|| UriError::InvalidEncoding(input.to_string()))?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|e| UriError::InvalidEncoding(e.to_string()))
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push_str(&format!("{b:02X}"));
        }
    }
    out
}
