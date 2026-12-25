use aegis_vault_utils::{
    EntryInfo, HashAlgorithm, HotpInfo, MotpInfo, OtpError, Secret, SteamInfo, TotpInfo,
    YandexInfo, otp::parse_yandex_secret,
};

#[test]
fn hotp_rfc4226_upstream_vectors() {
    // Upstream HOTPTest.java / RFC 4226 Appendix D
    let secret = Secret::from_bytes(b"12345678901234567890".to_vec());
    let expected = [
        "755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871",
        "520489",
    ];

    let mut hotp = HotpInfo::new(secret, HashAlgorithm::Sha1, 6, 0).unwrap();
    for (i, exp) in expected.iter().enumerate() {
        assert_eq!(hotp.counter, i as u64);
        assert_eq!(hotp.generate().unwrap(), *exp);
        let entry_info = EntryInfo::Hotp(hotp.clone());
        assert_eq!(entry_info.generate_at(12345).unwrap(), *exp);
        assert_eq!(entry_info.period(), None);
        assert_eq!(entry_info.remaining_time_at(12345), None);
        hotp.increment_counter();
    }
}

#[test]
fn totp_rfc6238_upstream_vectors() {
    // Upstream TOTPTest.java / RFC 6238 Appendix B
    let seed_sha1 = b"12345678901234567890".to_vec();
    let seed_sha256 = b"12345678901234567890123456789012".to_vec();
    let seed_sha512 = b"1234567890123456789012345678901234567890123456789012345678901234".to_vec();

    let vectors: &[(u64, &str, HashAlgorithm)] = &[
        (59, "94287082", HashAlgorithm::Sha1),
        (59, "46119246", HashAlgorithm::Sha256),
        (59, "90693936", HashAlgorithm::Sha512),
        (1_111_111_109, "07081804", HashAlgorithm::Sha1),
        (1_111_111_109, "68084774", HashAlgorithm::Sha256),
        (1_111_111_109, "25091201", HashAlgorithm::Sha512),
        (1_111_111_111, "14050471", HashAlgorithm::Sha1),
        (1_111_111_111, "67062674", HashAlgorithm::Sha256),
        (1_111_111_111, "99943326", HashAlgorithm::Sha512),
        (1_234_567_890, "89005924", HashAlgorithm::Sha1),
        (1_234_567_890, "91819424", HashAlgorithm::Sha256),
        (1_234_567_890, "93441116", HashAlgorithm::Sha512),
        (2_000_000_000, "69279037", HashAlgorithm::Sha1),
        (2_000_000_000, "90698825", HashAlgorithm::Sha256),
        (2_000_000_000, "38618901", HashAlgorithm::Sha512),
        (20_000_000_000, "65353130", HashAlgorithm::Sha1),
        (20_000_000_000, "77737706", HashAlgorithm::Sha256),
        (20_000_000_000, "47863826", HashAlgorithm::Sha512),
    ];

    for &(time, expected, algo) in vectors {
        let seed = match algo {
            HashAlgorithm::Sha1 => seed_sha1.clone(),
            HashAlgorithm::Sha256 => seed_sha256.clone(),
            HashAlgorithm::Sha512 => seed_sha512.clone(),
            HashAlgorithm::Md5 => unreachable!(),
        };
        let info = TotpInfo::new(Secret::from_bytes(seed), algo, 8, 30).unwrap();
        assert_eq!(info.generate_at(time).unwrap(), expected);
        assert_eq!(EntryInfo::Totp(info).generate_at(time).unwrap(), expected);
    }
}

#[test]
fn steam_guard_vectors() {
    // RFC 4226 test secret:
    // counter = 0 (t = 0..29): 31-bit truncated value = 0x4c93cf18 (1284755224) -> "GG5F5"
    // counter = 1 (t = 30..59): 31-bit truncated value = 0x41397eea (1094287082) -> "PV9M4"
    let secret = Secret::from_bytes(b"12345678901234567890".to_vec());
    let steam = SteamInfo::new(secret, HashAlgorithm::Sha1, 5, 30).unwrap();
    assert_eq!(steam.generate_at(0).unwrap(), "GG5F5");
    assert_eq!(steam.generate_at(29).unwrap(), "GG5F5");
    assert_eq!(steam.remaining_time_at(29), 1);

    assert_eq!(steam.generate_at(30).unwrap(), "PV9M4");
    assert_eq!(EntryInfo::Steam(steam).generate_at(30).unwrap(), "PV9M4");
}

#[test]
fn motp_upstream_vectors() {
    // Upstream MOTPTest.java
    let vectors: &[(u64, &str, &str, &str)] = &[
        (165_892_298, "e7d8b6", "1234", "e3152afee62599c8"),
        (123_456_789, "4ebfb2", "1234", "e3152afee62599c8"),
        (165_954_002 * 10, "ced7b1", "9999", "bbb1912bb5c515be"),
        (165_954_002 * 10 + 2, "ced7b1", "9999", "bbb1912bb5c515be"),
        (165_953_987 * 10, "1a14f8", "9999", "bbb1912bb5c515be"),
        (165_953_987 * 10 + 8, "1a14f8", "9999", "bbb1912bb5c515be"),
    ];

    for &(time, expected, pin, secret_hex) in vectors {
        let secret = Secret::from_bytes(hex::decode(secret_hex).unwrap());
        let motp = MotpInfo::new(secret, pin.to_string());
        assert_eq!(motp.generate_at(time).unwrap(), expected);
        assert_eq!(EntryInfo::Motp(motp).generate_at(time).unwrap(), expected);
    }
}

#[test]
fn yandex_upstream_vectors_and_secret_checksums() {
    // Upstream YandexInfoTest.java
    let valid_full = Secret::from_base32("LA2V6KMCGYMWWVEW64RNP3JA3IAAAAAAHTSG4HRZPI").unwrap();
    let valid_qr = Secret::from_base32("LA2V6KMCGYMWWVEW64RNP3JA3I").unwrap();
    let invalid_crc = Secret::from_base32("AA2V6KMCGYMWWVEW64RNP3JA3IAAAAAAHTSG4HRZPI").unwrap();
    let invalid_len = Secret::from_base32("AA2V6KMCGJA3IAAAAAAHTSG4HRZPI").unwrap();

    assert_eq!(parse_yandex_secret(valid_full).unwrap(), valid_qr);
    assert_eq!(parse_yandex_secret(valid_qr.clone()).unwrap(), valid_qr);
    assert!(matches!(
        parse_yandex_secret(invalid_crc),
        Err(OtpError::InvalidYandexChecksum)
    ));
    assert!(matches!(
        parse_yandex_secret(invalid_len),
        Err(OtpError::InvalidYandexSecretLength(_))
    ));

    // Upstream YAOTPTest.java
    let vectors: &[(&str, &str, u64, &str)] = &[
        (
            "5239",
            "6SB2IKNM6OBZPAVBVTOHDKS4FAAAAAAADFUTQMBTRY",
            1_641_559_648,
            "umozdicq",
        ),
        (
            "7586",
            "LA2V6KMCGYMWWVEW64RNP3JA3IAAAAAAHTSG4HRZPI",
            1_581_064_020,
            "oactmacq",
        ),
        (
            "7586",
            "LA2V6KMCGYMWWVEW64RNP3JA3IAAAAAAHTSG4HRZPI",
            1_581_090_810,
            "wemdwrix",
        ),
        (
            "5210481216086702",
            "JBGSAU4G7IEZG6OY4UAXX62JU4AAAAAAHTSG4HXU3M",
            1_581_091_469,
            "dfrpywob",
        ),
        (
            "5210481216086702",
            "JBGSAU4G7IEZG6OY4UAXX62JU4AAAAAAHTSG4HXU3M",
            1_581_093_059,
            "vunyprpd",
        ),
    ];

    for &(pin, secret_b32, timestamp, expected) in vectors {
        let secret = Secret::from_base32(secret_b32).unwrap();
        let yandex = YandexInfo::new(secret, pin.to_string()).unwrap();
        assert_eq!(yandex.generate_at(timestamp).unwrap(), expected);
        assert_eq!(
            EntryInfo::Yandex(yandex).generate_at(timestamp).unwrap(),
            expected
        );
    }
}
