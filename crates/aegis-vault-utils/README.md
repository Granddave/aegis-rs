[![ci](https://github.com/Granddave/aegis-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/Granddave/aegis-rs/actions)
[![dependency status](https://deps.rs/repo/github/granddave/aegis-rs/status.svg)](https://deps.rs/repo/github/granddave/aegis-rs)
[![Crates.io Version](https://img.shields.io/crates/v/aegis-vault-utils)](https://crates.io/crates/aegis-vault-utils)
[![docs.rs](https://img.shields.io/docsrs/aegis-vault-utils)](https://docs.rs/aegis-vault-utils)
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](https://www.gnu.org/licenses/gpl-3.0)

# aegis-vault-utils

Rust library for reading, writing, encrypting, decrypting, and generating OTP codes from [Aegis Authenticator](https://github.com/beemdevelopment/Aegis) backup vaults.

## Features

- **Full Aegis vault compatibility**: reads outer vault v1 (plaintext and AES-256-GCM / `scrypt` encrypted) and inner database versions **1, 2, and 3** (automatically migrating legacy v2 entry groups into v3 groups), and writes canonical v3 vaults.
- **All 5 Aegis OTP algorithms**: TOTP (RFC 6238), HOTP (RFC 4226), Steam Guard, mOTP, and Yandex OTP (`yaotp`).
- **Encryption & serialization**: create, modify, encrypt (`scrypt` + AES-256-GCM), re-encrypt while preserving existing master key & slots (`VaultCredentials`), and export Aegis vaults (including `exportable()` slot filtering).
- **`otpauth://` & `motp://` URIs**: parse and export standard OTP URIs for all 5 types.
- **Typed errors & memory hygiene**: structured `thiserror` error types (`Error`, `CryptoError`, `OtpError`, `UriError`) and `zeroize`-backed secrets, PINs, and master keys with redacted `Debug`.

## Usage

```sh
cargo add aegis-vault-utils
```

### Read, decrypt, and generate OTPs

```rust,no_run
use aegis_vault_utils::{Error, VaultFile};

fn main() -> aegis_vault_utils::Result<()> {
    let contents = std::fs::read_to_string("aegis-backup.json").unwrap();
    let db = match VaultFile::from_json(&contents)? {
        VaultFile::Plain(db) => db,
        VaultFile::Encrypted(enc) => match enc.decrypt("password") {
            Ok(db) => db,
            Err(Error::WrongPassword) => {
                eprintln!("Incorrect password");
                return Err(Error::WrongPassword);
            }
            Err(err) => return Err(err),
        },
    };

    for entry in &db.entries {
        let code = entry.generate_otp()?;
        println!("{} ({}): {code}", entry.issuer, entry.name);
    }
    Ok(())
}
```

### Create, modify, and encrypt a vault

```rust
use aegis_vault_utils::{Database, Entry, Group};

let mut db = Database::new();
let work = Group::new("Work");
let work_id = work.uuid;
db.add_group(work);

let mut entry = Entry::from_otpauth_uri(
    "otpauth://totp/GitHub:alice?secret=4SJHB4GSD43FZBAI7C2HLRJGPQ&issuer=GitHub",
)?;
entry.groups.push(work_id);
db.add_entry(entry);

let encrypted = db.encrypt("my-strong-password")?;
let json = encrypted.into_vault_file().to_json_pretty()?;
# let _ = json;
# Ok::<(), aegis_vault_utils::Error>(())
```

See the [API documentation on docs.rs](https://docs.rs/aegis-vault-utils) for full details.

## Used in

- [aegis-rs](https://github.com/Granddave/aegis-rs) (CLI tool in this workspace)

## License

This project is licensed under the GNU General Public License v3.0. See the [LICENSE](../../LICENSE) file for details.