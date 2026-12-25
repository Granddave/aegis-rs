use aegis_vault_utils::{
    CryptoError, DATABASE_VERSION, Database, Entry, EntryIcon, EntryInfo, Error, Group,
    HashAlgorithm, HotpInfo, IconType, MotpInfo, OtpError, Secret, Slot, SteamInfo, TotpInfo,
    VaultFile, YandexInfo,
};
use uuid::Uuid;

const UPSTREAM_V1_PLAIN: &str = include_str!("fixtures/aegis_plain.json");
const UPSTREAM_V2_GROUPED: &str = include_str!("fixtures/aegis_plain_grouped_v2.json");
const UPSTREAM_ENCRYPTED: &str = include_str!("fixtures/aegis_encrypted.json");
const SYNTH_V3_PLAIN: &str = include_str!("fixtures/aegis_plain_v3.json");

#[test]
fn parse_upstream_db_v1_and_roundtrip_to_v3() {
    let vault = VaultFile::from_json(UPSTREAM_V1_PLAIN).expect("failed to parse v1 vault");
    assert!(!vault.is_encrypted());

    let VaultFile::Plain(db) = vault else {
        panic!("expected plaintext vault");
    };

    assert_eq!(db.version, 1);
    assert_eq!(db.entries.len(), 7);
    assert!(db.groups.is_empty());
    assert!(!db.icons_optimized);

    let totp_count = db
        .entries
        .iter()
        .filter(|e| matches!(e.info, EntryInfo::Totp(_)))
        .count();
    let hotp_count = db
        .entries
        .iter()
        .filter(|e| matches!(e.info, EntryInfo::Hotp(_)))
        .count();
    let steam_count = db
        .entries
        .iter()
        .filter(|e| matches!(e.info, EntryInfo::Steam(_)))
        .count();
    assert_eq!((totp_count, hotp_count, steam_count), (3, 3, 1));

    // Verify first entry fields and v1 defaults
    let first = &db.entries[0];
    assert_eq!(
        first.uuid,
        Uuid::parse_str("3ae6f1ad-2e65-4ed2-a953-1ec0dff2386d").unwrap()
    );
    assert_eq!(first.name, "Mason");
    assert_eq!(first.issuer, "Deno");
    assert_eq!(first.note, "");
    assert!(!first.favorite);
    assert!(first.icon.is_none());
    assert!(first.groups.is_empty());

    // Round-trip through v3 JSON
    let json = VaultFile::Plain(db.clone()).to_json_pretty().unwrap();
    let VaultFile::Plain(reloaded) = VaultFile::from_json(&json).unwrap() else {
        panic!("expected plaintext vault after round-trip");
    };
    assert_eq!(reloaded.version, DATABASE_VERSION);
    assert_eq!(reloaded.entries, db.entries);
    assert_eq!(reloaded.groups, db.groups);
    assert_eq!(reloaded.icons_optimized, db.icons_optimized);
}

fn assert_v2_migrated_groups(db: &Database) {
    // Matches upstream VaultTest.java checkGroups() assertions
    assert_eq!(db.groups.len(), 2);

    let group1: Vec<&Group> = db.groups.iter().filter(|g| g.name == "group1").collect();
    assert_eq!(group1.len(), 1);
    let group1_id = group1[0].uuid;

    let group2: Vec<&Group> = db.groups.iter().filter(|g| g.name == "group2").collect();
    assert_eq!(group2.len(), 1);
    let group2_id = group2[0].uuid;

    let in_group1 = db
        .entries
        .iter()
        .filter(|e| e.groups.contains(&group1_id))
        .count();
    let in_group2 = db
        .entries
        .iter()
        .filter(|e| e.groups.contains(&group2_id))
        .count();
    let in_no_group = db.entries.iter().filter(|e| e.groups.is_empty()).count();

    assert_eq!(in_group1, 2);
    assert_eq!(in_group2, 1);
    assert_eq!(in_no_group, db.entries.len() - 3);
}

#[test]
fn parse_upstream_db_v2_group_migration_and_roundtrip() {
    let VaultFile::Plain(db) = VaultFile::from_json(UPSTREAM_V2_GROUPED).unwrap() else {
        panic!("expected plaintext vault");
    };
    assert_eq!(db.version, 2);
    assert_v2_migrated_groups(&db);

    // Serialize to v3 and reload — identical groups & UUIDs must survive
    let v3_json = VaultFile::Plain(db.clone()).to_json_pretty().unwrap();
    let VaultFile::Plain(reloaded) = VaultFile::from_json(&v3_json).unwrap() else {
        panic!("expected plaintext vault");
    };
    assert_eq!(reloaded.version, 3);
    assert_v2_migrated_groups(&reloaded);
    assert_eq!(reloaded.groups, db.groups);
    assert_eq!(reloaded.entries, db.entries);
}

#[test]
fn parse_synthesized_db_v3_all_features_and_roundtrip() {
    let VaultFile::Plain(db) = VaultFile::from_json(SYNTH_V3_PLAIN).unwrap() else {
        panic!("expected plaintext vault");
    };

    assert_eq!(db.version, 3);
    assert!(db.icons_optimized);
    // All 3 groups preserved, including EmptyGroup
    assert_eq!(db.groups.len(), 3);
    assert_eq!(db.entries.len(), 5);

    // Entry 0: TOTP, favorite, note, JPEG icon with computed hash, dangling group pruned
    let alice = &db.entries[0];
    assert!(alice.favorite);
    assert_eq!(alice.note, "Primary account");
    assert_eq!(alice.groups.len(), 1);
    assert_eq!(db.group_by_id(alice.groups[0]).unwrap().name, "Personal");
    let alice_icon = alice.icon.as_ref().expect("JPEG icon should parse");
    assert_eq!(alice_icon.icon_type, IconType::Jpeg);
    assert_eq!(
        alice_icon.hash,
        EntryIcon::compute_hash(&alice_icon.bytes, IconType::Jpeg)
    );

    // Entry 1: HOTP, PNG icon
    let bob = &db.entries[1];
    assert!(matches!(
        bob.info,
        EntryInfo::Hotp(HotpInfo { counter: 42, .. })
    ));
    assert_eq!(bob.icon.as_ref().unwrap().icon_type, IconType::Png);

    // Entry 2: Steam, SVG icon
    let gamer = &db.entries[2];
    assert!(matches!(
        gamer.info,
        EntryInfo::Steam(SteamInfo {
            digits: 5,
            period: 30,
            ..
        })
    ));
    assert_eq!(gamer.icon.as_ref().unwrap().icon_type, IconType::Svg);

    // Entry 3: mOTP, unknown image/webp icon silently ignored (upstream forward-compat behavior)
    let charlie = &db.entries[3];
    assert!(matches!(charlie.info, EntryInfo::Motp(MotpInfo { ref pin, .. }) if pin == "1234"));
    assert!(charlie.icon.is_none());
    let charlie_dbg = format!("{:?}", charlie.info);
    assert!(!charlie_dbg.contains("1234"));

    // Entry 4: Yandex, 16-byte secret, redacted PIN
    let dasha = &db.entries[4];
    assert!(matches!(dasha.info, EntryInfo::Yandex(YandexInfo { ref pin, .. }) if pin == "5678"));
    let dasha_dbg = format!("{:?}", dasha.info);
    assert!(!dasha_dbg.contains("5678"));

    // Full v3 round-trip equality
    let json = VaultFile::Plain(db.clone()).to_json_pretty().unwrap();
    let VaultFile::Plain(reloaded) = VaultFile::from_json(&json).unwrap() else {
        panic!("expected plaintext vault");
    };
    assert_eq!(reloaded, db);
}

#[test]
fn decrypt_upstream_encrypted_vault_and_wrong_password() {
    let vault = VaultFile::from_json(UPSTREAM_ENCRYPTED).expect("failed to parse encrypted vault");
    assert!(vault.is_encrypted());

    let VaultFile::Encrypted(enc) = vault else {
        panic!("expected encrypted vault");
    };

    assert_eq!(enc.header().slots.len(), 1);
    match &enc.header().slots[0] {
        Slot::Password(ps) => {
            assert_eq!(ps.scrypt.n, 32768);
            assert_eq!(ps.scrypt.r, 8);
            assert_eq!(ps.scrypt.p, 1);
            assert!(ps.repaired);
            assert!(!ps.is_backup);
        }
        other => panic!("expected password slot, got {other:?}"),
    }

    // Wrong password returns typed Error::WrongPassword
    let err = enc.decrypt("definitely-wrong").unwrap_err();
    assert!(matches!(err, Error::WrongPassword), "got: {err:?}");

    // Correct password ("test") succeeds
    let db = enc.decrypt("test").expect("failed to decrypt with 'test'");
    assert_eq!(db.entries.len(), 7);
    assert_eq!(db.entries[0].issuer, "Deno");
    assert_eq!(db.entries[0].name, "Mason");
}

#[test]
fn encrypt_and_decrypt_roundtrip() {
    let VaultFile::Plain(mut db) = VaultFile::from_json(SYNTH_V3_PLAIN).unwrap() else {
        panic!("expected plaintext vault");
    };
    let custom_group = Group::new("CryptoTest");
    let custom_group_id = custom_group.uuid;
    db.groups.push(custom_group);
    let mut extra = Entry::new(
        "new@example.com",
        "Example",
        EntryInfo::Totp(
            TotpInfo::new(
                Secret::from_base32("4SJHB4GSD43FZBAI7C2HLRJGPQ").unwrap(),
                HashAlgorithm::Sha256,
                8,
                60,
            )
            .unwrap(),
        ),
    );
    extra.groups.push(custom_group_id);
    db.entries.push(extra);

    // Use N=1024 for fast test execution
    let encrypted = db
        .encrypt_with_scrypt_params("s3cr3t-p@ss", 1024, 8, 1)
        .expect("encryption failed");
    let json = encrypted.into_vault_file().to_json_pretty().unwrap();

    let VaultFile::Encrypted(parsed) = VaultFile::from_json(&json).unwrap() else {
        panic!("expected encrypted vault");
    };
    assert!(matches!(parsed.decrypt("bad"), Err(Error::WrongPassword)));

    let decrypted = parsed.decrypt("s3cr3t-p@ss").expect("decryption failed");
    assert_eq!(decrypted, db);
}

#[test]
fn encrypt_with_default_aegis_scrypt_params() {
    let db = Database::new();
    let encrypted = db.encrypt("hunter2").expect("default encryption failed");
    let json = encrypted.into_vault_file().to_json().unwrap();
    let VaultFile::Encrypted(parsed) = VaultFile::from_json(&json).unwrap() else {
        panic!("expected encrypted vault");
    };
    let decrypted = parsed
        .decrypt("hunter2")
        .expect("default decryption failed");
    assert_eq!(decrypted, db);
}

#[test]
fn multiple_slots_biometric_and_no_password_slots() {
    let db = Database::new();
    let enc = db
        .encrypt_with_scrypt_params("second-pass", 1024, 8, 1)
        .unwrap();
    let other_enc = db
        .encrypt_with_scrypt_params("first-pass", 1024, 8, 1)
        .unwrap();

    // Only biometric slot => Error::NoPasswordSlots
    let bio_only = VaultFile::from_json(
        &VaultFile::Encrypted(enc.clone())
            .to_json()
            .unwrap()
            .replace(r#""type":1"#, r#""type":2"#),
    )
    .unwrap();
    let VaultFile::Encrypted(bio_only_enc) = bio_only else {
        panic!("expected encrypted");
    };
    assert!(matches!(
        bio_only_enc.decrypt("anything"),
        Err(Error::NoPasswordSlots)
    ));

    // Multi-slot decryption skips biometric (with missing uuid) & mismatched password slot, succeeds on matching slot
    let mut v: serde_json::Value =
        serde_json::from_str(&VaultFile::Encrypted(enc).to_json().unwrap()).unwrap();
    let other_v: serde_json::Value =
        serde_json::from_str(&VaultFile::Encrypted(other_enc).to_json().unwrap()).unwrap();
    let mut slots = vec![
        serde_json::json!({
            "type": 2,
            "key": "aa".repeat(32),
            "key_params": {
                "nonce": "11".repeat(12),
                "tag": "22".repeat(16)
            }
        }),
        other_v["header"]["slots"][0].clone(),
        v["header"]["slots"][0].clone(),
    ];
    // Also remove uuid from slot 0 to verify optional slot uuid auto-generation
    v["header"]["slots"] = serde_json::Value::Array(std::mem::take(&mut slots));

    let VaultFile::Encrypted(multi_enc) = VaultFile::from_json(&v.to_string()).unwrap() else {
        panic!("expected encrypted");
    };
    assert_eq!(multi_enc.header().slots.len(), 3);
    assert_eq!(multi_enc.decrypt("second-pass").unwrap(), db);
}

#[test]
fn legacy_quirks_missing_uuid_default_jpeg_and_md5_fallback() {
    let json = r#"{
        "version": 1,
        "header": { "slots": null, "params": null },
        "db": {
            "version": 1,
            "entries": [
                {
                    "type": "totp",
                    "name": "Legacy",
                    "issuer": "OldService",
                    "icon": "/9j/4AAQSkZJRg==",
                    "info": {
                        "secret": "4sjhb4gsd43fzbai7c2hlrjgpq==",
                        "algo": "MD5",
                        "digits": 6,
                        "period": 30
                    }
                }
            ]
        }
    }"#;

    let VaultFile::Plain(db) = VaultFile::from_json(json).unwrap() else {
        panic!("expected plaintext vault");
    };
    let entry = &db.entries[0];
    // Missing UUID was auto-generated as non-nil v4
    assert!(!entry.uuid.is_nil());
    // Missing icon_mime defaulted to JPEG
    assert_eq!(entry.icon.as_ref().unwrap().icon_type, IconType::Jpeg);
    // Non-mOTP MD5 fell back to SHA1, lowercase padded Base32 decoded cleanly
    match &entry.info {
        EntryInfo::Totp(t) => {
            assert_eq!(t.algo, HashAlgorithm::Sha1);
            assert_eq!(t.secret.to_base32(), "4SJHB4GSD43FZBAI7C2HLRJGPQ");
        }
        other => panic!("expected TOTP, got {other:?}"),
    }
}

#[test]
fn error_cases_return_typed_errors() {
    // Unsupported vault version
    let err = VaultFile::from_json(
        r#"{"version": 2, "header": {"slots": null, "params": null}, "db": {"version": 3, "entries": []}}"#,
    )
    .unwrap_err();
    assert!(matches!(err, Error::UnsupportedVaultVersion(2)));

    // Unsupported DB version (too high)
    let err = VaultFile::from_json(
        r#"{"version": 1, "header": {"slots": null, "params": null}, "db": {"version": 4, "entries": []}}"#,
    )
    .unwrap_err();
    assert!(matches!(err, Error::UnsupportedDatabaseVersion(4)));

    // Unsupported DB version (0)
    let err = VaultFile::from_json(
        r#"{"version": 1, "header": {"slots": null, "params": null}, "db": {"version": 0, "entries": []}}"#,
    )
    .unwrap_err();
    assert!(matches!(err, Error::UnsupportedDatabaseVersion(0)));

    // Inconsistent header: empty header with encrypted db string
    let err = VaultFile::from_json(
        r#"{"version": 1, "header": {"slots": null, "params": null}, "db": "AAAA"}"#,
    )
    .unwrap_err();
    assert!(matches!(err, Error::InvalidHeader(_)));

    // Inconsistent header: slots present, params null
    let err = VaultFile::from_json(
        r#"{"version": 1, "header": {"slots": [], "params": null}, "db": "AAAA"}"#,
    )
    .unwrap_err();
    assert!(matches!(err, Error::InvalidHeader(_)));

    // Unsupported slot type
    let err = VaultFile::from_json(&format!(
        r#"{{"version": 1, "header": {{"slots": [{{"type": 99, "key": "aa", "key_params": {{"nonce": "{}", "tag": "{}"}}}}], "params": {{"nonce": "{}", "tag": "{}"}}}}, "db": "AAAA"}}"#,
        "11".repeat(12),
        "22".repeat(16),
        "11".repeat(12),
        "22".repeat(16),
    ))
    .unwrap_err();
    assert!(matches!(err, Error::UnsupportedSlotType(99)));

    // Invalid nonce length
    let err = VaultFile::from_json(
        r#"{"version": 1, "header": {"slots": [], "params": {"nonce": "abcd", "tag": "22222222222222222222222222222222"}}, "db": "AAAA"}"#,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        Error::Crypto(CryptoError::InvalidLength { field: "nonce", .. })
    ));

    // Invalid digits
    let err = VaultFile::from_json(
        r#"{"version": 1, "header": {"slots": null, "params": null}, "db": {"version": 3, "entries": [{"type": "totp", "name": "a", "issuer": "b", "info": {"secret": "4SJHB4GSD43FZBAI7C2HLRJGPQ", "algo": "SHA1", "digits": 12, "period": 30}}]}}"#,
    )
    .unwrap_err();
    assert!(matches!(err, Error::Otp(OtpError::InvalidDigits(12))));

    // Invalid Base32 secret
    let err = VaultFile::from_json(
        r#"{"version": 1, "header": {"slots": null, "params": null}, "db": {"version": 3, "entries": [{"type": "totp", "name": "a", "issuer": "b", "info": {"secret": "NOT!BASE32!", "algo": "SHA1", "digits": 6, "period": 30}}]}}"#,
    )
    .unwrap_err();
    assert!(matches!(err, Error::Otp(OtpError::InvalidBase32(_))));

    // Invalid scrypt N (not a power of two)
    let err = Database::new()
        .encrypt_with_scrypt_params("pass", 3000, 8, 1)
        .unwrap_err();
    assert!(matches!(
        err,
        Error::Crypto(CryptoError::InvalidScryptParams { n: 3000, .. })
    ));

    // Malformed plaintext db reports specific field error instead of untagged enum error
    let err = VaultFile::from_json(
        r#"{"version": 1, "header": {"slots": null, "params": null}, "db": {"version": 3}}"#,
    )
    .unwrap_err();
    assert!(matches!(err, Error::Json(_)));
    let msg = err.to_string();
    assert!(
        msg.contains("entries"),
        "expected field-level error, got: {msg}"
    );
    assert!(!msg.contains("untagged"), "got vague untagged error: {msg}");

    // Tampered encrypted database payload returns CryptoError::DecryptionFailed
    let enc = Database::new()
        .encrypt_with_scrypt_params("pass", 1024, 8, 1)
        .unwrap();
    let mut raw: serde_json::Value =
        serde_json::from_str(&enc.into_vault_file().to_json().unwrap()).unwrap();
    raw["header"]["params"]["tag"] = serde_json::Value::String("00".repeat(16));
    let VaultFile::Encrypted(tampered) = VaultFile::from_json(&raw.to_string()).unwrap() else {
        panic!("expected encrypted vault");
    };
    assert!(matches!(
        tampered.decrypt("pass"),
        Err(Error::Crypto(CryptoError::DecryptionFailed))
    ));
}

#[test]
fn serialized_v3_json_omits_icon_metadata_when_icon_is_null() {
    let mut db = Database::new();
    db.entries.push(Entry::new(
        "user",
        "Service",
        EntryInfo::Totp(
            TotpInfo::new(
                Secret::from_base32("4SJHB4GSD43FZBAI7C2HLRJGPQ").unwrap(),
                HashAlgorithm::Sha1,
                6,
                30,
            )
            .unwrap(),
        ),
    ));
    let json = VaultFile::Plain(db).to_json().unwrap();
    let val: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(val["version"], 1);
    assert_eq!(val["db"]["version"], 3);
    let entry_obj = val["db"]["entries"][0].as_object().unwrap();
    assert_eq!(entry_obj.get("icon"), Some(&serde_json::Value::Null));
    assert!(!entry_obj.contains_key("icon_mime"));
    assert!(!entry_obj.contains_key("icon_hash"));
}

#[test]
fn database_mutation_helpers_and_group_cleanup() {
    let mut db = Database::new();
    let work = Group::new("Work");
    let work_id = work.uuid;
    db.add_group(work);
    assert_eq!(db.group_by_id(work_id).unwrap().name, "Work");

    // Rename via group_by_id_mut and verify group_by_name
    db.group_by_id_mut(work_id).unwrap().name = "Office".to_string();
    assert_eq!(db.group_by_id(work_id).unwrap().name, "Office");
    assert_eq!(db.group_by_name("Office").unwrap().uuid, work_id);
    assert!(db.group_by_name("Work").is_none());

    let mut entry = Entry::new(
        "alice",
        "GitHub",
        EntryInfo::Totp(
            TotpInfo::new(
                Secret::from_base32("4SJHB4GSD43FZBAI7C2HLRJGPQ").unwrap(),
                HashAlgorithm::Sha1,
                6,
                30,
            )
            .unwrap(),
        ),
    );
    let entry_id = entry.uuid;
    entry.groups.push(work_id);
    db.add_entry(entry);

    assert_eq!(db.entries_in_group(work_id).count(), 1);
    db.entry_by_id_mut(entry_id).unwrap().favorite = true;
    assert!(db.entry_by_id(entry_id).unwrap().favorite);

    // Removing the group cleans up entry.groups automatically
    let removed_group = db.remove_group(work_id).unwrap();
    assert_eq!(removed_group.name, "Office");
    assert!(db.entry_by_id(entry_id).unwrap().groups.is_empty());

    // Removing the entry works
    assert!(db.remove_entry(entry_id).is_some());
    assert!(db.entry_by_id(entry_id).is_none());
}

#[test]
fn encrypted_vault_exportable_strips_biometric_and_regular_when_backup_exists() {
    let db = Database::new();
    let base = db
        .encrypt_with_scrypt_params("regular", 1024, 8, 1)
        .unwrap();
    let mut raw: serde_json::Value =
        serde_json::from_str(&base.into_vault_file().to_json().unwrap()).unwrap();

    // Case 1: Biometric + regular password slot => keeps regular, strips biometric
    let regular_slot = raw["header"]["slots"][0].clone();
    let bio_slot = serde_json::json!({
        "type": 2,
        "key": "aa".repeat(32),
        "key_params": { "nonce": "11".repeat(12), "tag": "22".repeat(16) }
    });
    raw["header"]["slots"] = serde_json::Value::Array(vec![bio_slot.clone(), regular_slot.clone()]);
    let VaultFile::Encrypted(enc1) = VaultFile::from_json(&raw.to_string()).unwrap() else {
        panic!("expected encrypted");
    };
    let exp1 = enc1.exportable();
    assert_eq!(exp1.header().slots.len(), 1);
    assert!(matches!(&exp1.header().slots[0], Slot::Password(ps) if !ps.is_backup));

    // Case 2: Biometric + regular + backup password slot => keeps ONLY backup slot
    let mut backup_slot = regular_slot.clone();
    backup_slot["uuid"] = serde_json::Value::String(Uuid::new_v4().to_string());
    backup_slot["is_backup"] = serde_json::Value::Bool(true);
    raw["header"]["slots"] = serde_json::Value::Array(vec![bio_slot, regular_slot, backup_slot]);
    let VaultFile::Encrypted(enc2) = VaultFile::from_json(&raw.to_string()).unwrap() else {
        panic!("expected encrypted");
    };
    let exp2 = enc2.exportable();
    assert_eq!(exp2.header().slots.len(), 1);
    assert!(matches!(&exp2.header().slots[0], Slot::Password(ps) if ps.is_backup));
}

#[test]
fn credentials_preserve_slots_on_reencrypt_and_support_backup_slot() {
    let db = Database::new();
    let base = db
        .encrypt_with_scrypt_params("main-pass", 1024, 8, 1)
        .unwrap();
    let mut raw: serde_json::Value =
        serde_json::from_str(&base.into_vault_file().to_json().unwrap()).unwrap();

    // Attach a biometric slot alongside the password slot
    let regular_slot = raw["header"]["slots"][0].clone();
    let bio_slot = serde_json::json!({
        "type": 2,
        "key": "aa".repeat(32),
        "key_params": { "nonce": "11".repeat(12), "tag": "22".repeat(16) }
    });
    raw["header"]["slots"] = serde_json::Value::Array(vec![bio_slot, regular_slot]);

    let VaultFile::Encrypted(enc) = VaultFile::from_json(&raw.to_string()).unwrap() else {
        panic!("expected encrypted");
    };
    let original_nonce = enc.header().params.nonce;

    // Decrypt with credentials, mutate DB, add a backup password slot, and re-encrypt
    let (mut decrypted, mut creds) = enc.decrypt_with_credentials("main-pass").unwrap();
    assert!(format!("{creds:?}").contains("[REDACTED]"));

    decrypted.add_entry(Entry::new(
        "alice",
        "GitHub",
        EntryInfo::Totp(
            TotpInfo::new(
                Secret::from_base32("4SJHB4GSD43FZBAI7C2HLRJGPQ").unwrap(),
                HashAlgorithm::Sha1,
                6,
                30,
            )
            .unwrap(),
        ),
    ));
    creds
        .add_password_slot_with_scrypt_params("backup-pass", true, 1024, 8, 1)
        .unwrap();

    let reencrypted = creds.encrypt(&decrypted).unwrap();
    // Fresh GCM nonce generated, all 3 slots preserved (biometric + regular + backup)
    assert_ne!(reencrypted.header().params.nonce, original_nonce);
    assert_eq!(reencrypted.header().slots.len(), 3);
    assert_eq!(reencrypted.decrypt("main-pass").unwrap(), decrypted);
    assert_eq!(reencrypted.decrypt("backup-pass").unwrap(), decrypted);

    // Exportable copy keeps only the backup slot and still decrypts with backup-pass
    let exported = reencrypted.exportable();
    assert_eq!(exported.header().slots.len(), 1);
    assert_eq!(exported.decrypt("backup-pass").unwrap(), decrypted);
    assert!(matches!(
        exported.decrypt("main-pass"),
        Err(Error::WrongPassword)
    ));
}
