use aegis_vault_utils::{
    Entry, EntryInfo, HashAlgorithm, HotpInfo, MotpInfo, OtpError, Secret, SteamInfo, UriError,
    YandexInfo,
};

#[test]
fn parse_and_roundtrip_totp_uri() {
    let uri = "otpauth://totp/GitHub:alice%40example.com?secret=4SJH-B4GS-D43F-ZBAI-7C2H-LRJG-PQ&issuer=GitHub&algorithm=SHA256&digits=8&period=60";
    let entry = Entry::from_otpauth_uri(uri).unwrap();
    assert_eq!(entry.issuer, "GitHub");
    assert_eq!(entry.name, "alice@example.com");
    match &entry.info {
        EntryInfo::Totp(t) => {
            assert_eq!(t.secret.to_base32(), "4SJHB4GSD43FZBAI7C2HLRJGPQ");
            assert_eq!(t.algo, HashAlgorithm::Sha256);
            assert_eq!(t.digits, 8);
            assert_eq!(t.period, 60);
        }
        other => panic!("expected TOTP, got {other:?}"),
    }

    let exported = entry.to_otpauth_uri();
    let reparsed = Entry::from_otpauth_uri(&exported).unwrap();
    assert_eq!(reparsed.issuer, entry.issuer);
    assert_eq!(reparsed.name, entry.name);
    assert_eq!(reparsed.info, entry.info);
}

#[test]
fn parse_and_roundtrip_hotp_uri() {
    let uri = "otpauth://hotp/My%20Account?secret=4SJHB4GSD43FZBAI7C2HLRJGPQ&issuer=Corp%20VPN&counter=42";
    let entry = Entry::from_otpauth_uri(uri).unwrap();
    assert_eq!(entry.issuer, "Corp VPN");
    assert_eq!(entry.name, "My Account");
    assert!(matches!(
        entry.info,
        EntryInfo::Hotp(HotpInfo {
            counter: 42,
            digits: 6,
            algo: HashAlgorithm::Sha1,
            ..
        })
    ));

    let reparsed = Entry::from_otpauth_uri(&entry.to_otpauth_uri()).unwrap();
    assert_eq!(reparsed.issuer, entry.issuer);
    assert_eq!(reparsed.name, entry.name);
    assert_eq!(reparsed.info, entry.info);
}

#[test]
fn parse_and_roundtrip_steam_uri() {
    let uri = "otpauth://steam/Steam:gamer?secret=JRZCL47CMXVOQMNPZR2F7J4RGI";
    let entry = Entry::from_otpauth_uri(uri).unwrap();
    assert_eq!(entry.issuer, "Steam");
    assert_eq!(entry.name, "gamer");
    assert!(matches!(
        entry.info,
        EntryInfo::Steam(SteamInfo {
            digits: 5,
            period: 30,
            algo: HashAlgorithm::Sha1,
            ..
        })
    ));

    let reparsed = Entry::from_otpauth_uri(&entry.to_otpauth_uri()).unwrap();
    assert_eq!(reparsed.info, entry.info);
}

#[test]
fn parse_and_roundtrip_yandex_uri() {
    let entry = Entry::new(
        "dasha",
        "Yandex",
        EntryInfo::Yandex(
            YandexInfo::new(
                Secret::from_base32("LA2V6KMCGYMWWVEW64RNP3JA3IAAAAAAHTSG4HRZPI").unwrap(),
                "7586".to_string(),
            )
            .unwrap(),
        ),
    );
    let uri = entry.to_otpauth_uri();
    assert!(uri.starts_with("otpauth://yaotp/"));
    let reparsed = Entry::from_otpauth_uri(&uri).unwrap();
    assert_eq!(reparsed.issuer, "Yandex");
    assert_eq!(reparsed.name, "dasha");
    assert_eq!(reparsed.info, entry.info);
    assert_eq!(reparsed.generate_otp_at(1_581_064_020).unwrap(), "oactmacq");
}

#[test]
fn parse_and_roundtrip_motp_uri() {
    let uri = "motp:///Legacy:charlie?secret=e3152afee62599c8&pin=1234";
    let entry = Entry::from_otpauth_uri(uri).unwrap();
    assert_eq!(entry.issuer, "Legacy");
    assert_eq!(entry.name, "charlie");
    assert!(matches!(
        &entry.info,
        EntryInfo::Motp(MotpInfo { pin, .. }) if pin == "1234"
    ));
    assert_eq!(entry.generate_otp_at(165_892_298).unwrap(), "e7d8b6");

    let reparsed = Entry::from_otpauth_uri(&entry.to_otpauth_uri()).unwrap();
    assert_eq!(reparsed.issuer, entry.issuer);
    assert_eq!(reparsed.name, entry.name);
    assert_eq!(reparsed.info, entry.info);
}

#[test]
fn uri_error_cases() {
    let err = Entry::from_otpauth_uri(
        "otpauth://totp/test:test?secret=&algorithm=SHA1&digits=6&period=30",
    )
    .unwrap_err();
    assert!(matches!(err, UriError::Otp(OtpError::EmptySecret)));

    assert!(matches!(
        Entry::from_otpauth_uri("otpauth://totp/test:test"),
        Err(UriError::MissingParameter("secret"))
    ));

    assert!(matches!(
        Entry::from_otpauth_uri("otpauth://hotp/test:test?secret=4SJHB4GSD43FZBAI7C2HLRJGPQ"),
        Err(UriError::MissingParameter("counter"))
    ));

    assert!(matches!(
        Entry::from_otpauth_uri("https://example.com/totp?secret=AA"),
        Err(UriError::UnsupportedScheme(_))
    ));

    assert!(matches!(
        Entry::from_otpauth_uri("otpauth://unknown/a:b?secret=4SJHB4GSD43FZBAI7C2HLRJGPQ"),
        Err(UriError::UnsupportedType(_))
    ));
}
