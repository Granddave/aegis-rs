# Aegis Vault Format & Version Compatibility

This document describes the [Aegis Authenticator](https://github.com/beemdevelopment/Aegis) vault file format across all vault and database versions, including migration rules and edge cases verified against upstream Aegis's Java implementation (`VaultFile`, `Vault`, `VaultEntry`, `VaultGroup`, `VaultEntryIcon`, `Slot`, `PasswordSlot`, and `OtpInfo`).

Upstream also maintains an overview in [`docs/vault.md`](https://github.com/beemdevelopment/Aegis/blob/master/docs/vault.md), which focuses on the latest format (DB v3). This reference additionally documents historical versions (DB v1 and v2), undocumented fields, validation bounds, and compatibility quirks so `aegis-vault-utils` can faithfully support every Aegis vault in the wild.

---

## 1. Outer Vault File (`VaultFile`)

An Aegis backup file is a UTF-8 JSON object:

```json
{
  "version": 1,
  "header": {
    "slots": null,
    "params": null
  },
  "db": { }
}
```

### Top-level fields

| Field | Type | Description |
|---|---|---|
| `version` | integer | Vault container version. Only **`1`** exists; versions `> 1` are unsupported. |
| `header` | object | Encryption metadata (`slots` and `params`). Both are `null` for plaintext vaults. |
| `db` | object \| string | Plaintext JSON object when `header` is empty (`slots == null && params == null`); Base64-encoded (standard, padded) AES-256-GCM ciphertext string when encrypted. |

### Header (`header`)

- **Plaintext vault:** `slots` is `null` and `params` is `null`.
- **Encrypted vault:**
  - `slots`: array of key slots wrapping the 256-bit (32-byte) master key.
  - `params`: AES-256-GCM parameters for decrypting `db`:
    ```json
    {
      "nonce": "<24-char hex (12 bytes)>",
      "tag": "<32-char hex (16 bytes)>"
    }
    ```

### Key Slots (`header.slots[]`)

Each slot wraps a copy of the 32-byte master key with AES-256-GCM. All binary fields (`key`, `nonce`, `tag`, `salt`) are hex-encoded strings.

| `type` | Name | Description |
|---|---|---|
| `0` | Raw | Raw AES-256 key credential (base format for all slots). |
| `1` | Password | Key derived from a password via `scrypt`. |
| `2` | Biometric | Key backed by Android KeyStore (same JSON shape as Raw). |

Common fields for all slots:

| Field | Type | Required | Notes |
|---|---|---|---|
| `type` | integer | Yes | `0`, `1`, or `2`. |
| `uuid` | string (UUID v4) | Optional on read | Older vaults may omit `uuid`; upstream generates a random UUID v4 if absent. Always written on save. |
| `key` | hex string | Yes | AES-256-GCM ciphertext of the 32-byte master key. |
| `key_params` | object | Yes | `{ "nonce": "<hex>", "tag": "<hex>" }` for unwrapping `key`. |

Additional fields for Password slots (`type == 1`):

| Field | Type | Default on read | Notes |
|---|---|---|---|
| `n` | integer | Required | `scrypt` cost parameter (power of two; Aegis default `32768` = 2^15). |
| `r` | integer | Required | `scrypt` block size (Aegis default `8`). |
| `p` | integer | Required | `scrypt` parallelization (Aegis default `1`). |
| `salt` | hex string | Required | 32-byte (64 hex chars) `scrypt` salt. |
| `repaired` | boolean | `false` | Indicates the slot is not affected by historical upstream issue #95. Written on save. |
| `is_backup` | boolean | `false` | Marks a backup-only password slot (when exporting, Aegis strips non-backup password slots if a backup slot exists). Written on save. |

#### Decryption flow
1. Iterate through password slots (`type == 1`).
2. For each slot, derive a 32-byte key with `scrypt(password_utf8, salt_bytes, N, r, p)`.
3. Attempt AES-256-GCM decryption of `key` using `key_params.nonce` and `key_params.tag`.
   - If authentication fails, try the next password slot (a vault may have multiple password slots).
   - If all password slots fail authentication, the password is wrong.
   - If there are no password slots (only raw/biometric), password decryption is not possible.
4. Base64-decode `db`, then AES-256-GCM decrypt it with the unwrapped master key using `header.params.nonce` and `header.params.tag`.
5. Decode the resulting bytes as UTF-8 JSON to obtain the inner database.

---

## 2. Inner Database (`db`) — Versions 1, 2, and 3

```json
{
  "version": 3,
  "entries": [],
  "groups": [],
  "icons_optimized": true
}
```

Upstream Aegis supports database versions **`1`**, **`2`**, and **`3`** (versions `> 3` are rejected). All three versions are parsed into a single unified v3 model on load, migrating older fields automatically.

### Version Comparison Matrix

| Field | DB v1 | DB v2 | DB v3 (current) | Read default / migration rule |
|---|---|---|---|---|
| `version` | `1` | `2` | `3` | Reject if `> 3` (or `< 1`). Written as `3`. |
| `entries` | Required | Required | Required | Array of entry objects. |
| `groups` | Absent | Absent | Present | Optional on read (default `[]`). Deduplicated by UUID. |
| `icons_optimized` | Absent | Absent | Present | Optional on read (default `false` when omitted; `true` for newly created vaults). Written on save. |
| `entries[].uuid` | Optional | Present | Present | Generate a random UUID v4 if absent. |
| `entries[].name` | Required | Required | Required | Account name string. |
| `entries[].issuer` | Required | Required | Required | Service/issuer string. |
| `entries[].note` | Absent | Optional | Present | Default `""` if omitted. |
| `entries[].favorite` | Absent | Optional | Present | Default `false` if omitted. |
| `entries[].group` | Absent | Optional `string \| null` | Absent | **Legacy v2 group name.** Migrated into top-level `groups` and `entries[].groups` (see below). Ignored if `entries[].groups` is present. |
| `entries[].groups` | Absent | Absent | Present (`string[]`) | List of group UUIDs. Any UUID not present in top-level `groups` is pruned on load. |
| `entries[].icon` | `base64 \| null` | `base64 \| null` | `base64 \| null` | Base64-encoded image bytes. |
| `entries[].icon_mime` | Absent | `string \| null` | `string \| null` | Defaults to `"image/jpeg"` when `icon` is non-null and `icon_mime` is absent/null. |
| `entries[].icon_hash` | Absent | Absent | `hex \| null` | Computed if absent when `icon` is non-null (see [Icons](#4-icons)). |

### Legacy Group Migration (DB v2 → v3)

In DB v2, each entry could belong to at most one group stored as a plain string (`"group": "Personal"` or `"group": null`). DB v3 replaced this with top-level `groups` (`{ "uuid": "...", "name": "..." }`) and per-entry `groups: [uuid, ...]`.

On load, upstream applies the following rules per entry:
1. If `entries[].groups` is present, parse those UUIDs and ignore any legacy `group` field.
2. Otherwise, if `entries[].group` is a non-null string:
   - Look up an existing group in top-level `groups` with an exact matching `name`.
   - If found, add its UUID to `entry.groups`.
   - If not found, create a new group `{ uuid: new_v4(), name }` in top-level `groups` and add its UUID to `entry.groups`.
3. After resolving groups, prune any UUID in `entry.groups` that does not exist in top-level `groups`.

---

## 3. Groups (`db.groups[]`)

```json
{
  "uuid": "01234567-89ab-cdef-0123-456789abcdef",
  "name": "Personal"
}
```

- Every group has a UUID v4 (`uuid`) and display name (`name`).
- When serializing, all groups are preserved even if no entries currently reference them.

---

## 4. Icons (`icon`, `icon_mime`, `icon_hash`)

| MIME type | Format |
|---|---|
| `image/jpeg` | JPEG (default in DB v1 when `icon_mime` is omitted) |
| `image/png` | PNG |
| `image/svg+xml` | SVG |

- `icon`: Standard Base64-encoded image bytes, or `null` when absent.
- `icon_hash`: Hex-encoded SHA-256 hash computed over the UTF-8 MIME type string concatenated with the raw decoded image bytes:
  ```text
  icon_hash = hex(SHA-256(icon_mime.as_bytes() || icon_bytes))
  ```
- **Forward-compatibility quirk:** Upstream silently ignores icon parsing errors (e.g., an unrecognized future MIME type like `image/webp`) and treats the entry's icon as absent rather than failing to open the vault.
- **Serialization quirk:** When `icon` is `null`, upstream writes `"icon": null` and omits `icon_mime` and `icon_hash` (though older exports may explicitly include `"icon_mime": null` / `"icon_hash": null`).

---

## 5. OTP Entries (`entries[].type` and `entries[].info`)

### Common `info` fields

| Field | Type | Validation / Notes |
|---|---|---|
| `secret` | string | Base32-encoded secret bytes (non-empty for OTP generation). |
| `algo` | string | Hash algorithm: `"SHA1"`, `"SHA256"`, `"SHA512"`, or `"MD5"` (case-insensitive; upstream also strips an optional `"Hmac"` prefix). |
| `digits` | integer | Number of output characters/digits: **`1..=10`**. |

> **Upstream quirk (MD5 fallback):** Because of a historical Aegis UI bug where non-mOTP entries could accidentally be saved with `"algo": "MD5"`, upstream automatically replaces `"MD5"` with `"SHA1"` whenever `type != "motp"`.

### Entry Types

#### `totp` — Time-based OTP (RFC 6238)
- Extra `info` field: `period` (integer seconds, valid range `1..=2_147_483`, i.e. `i32::MAX / 1000`; default `30`).
- Algorithms: `SHA1` (default), `SHA256`, `SHA512`.
- Default digits: `6`.

#### `hotp` — HMAC-based OTP (RFC 4226)
- Extra `info` field: `counter` (non-negative 64-bit integer; default `0`).
- Algorithms: `SHA1` (default), `SHA256`, `SHA512`.
- Default digits: `6`.

#### `steam` — Steam Guard OTP
- Extra `info` field: `period` (integer seconds; default `30`).
- Defaults: `algo = "SHA1"`, `digits = 5`, `period = 30`.
- Uses the same HMAC-TOTP step as `totp`, but encodes the 31-bit truncated integer in base-26 using the Steam alphabet:
  `23456789BCDFGHJKMNPQRTVWXY` (least-significant digit first).

#### `motp` — Mobile-OTP
- Extra `info` field: `pin` (string, typically 4 digits).
- Fixed parameters: `algo = "MD5"`, `digits = 6`, `period = 10`.
- Code is the first `digits` lowercase hex characters of `MD5((timestamp / period).to_string() || hex(secret) || pin)`.

#### `yandex` — Yandex OTP (`yaotp`)
- Extra `info` field: `pin` (string, 4–16 digits).
- Fixed parameters: `algo = "SHA256"`, `digits = 8`, `period = 30`.
- **Secret length & checksum:** Decoded Base32 secret is either:
  - **16 bytes** (raw secret from QR code; no checksum), or
  - **26 bytes** (16-byte secret + extra data + 12-bit checksum using polynomial `0b1_1000_1111_0011`; validated on load and truncated to the first 16 bytes).
- Key derivation: `key = SHA-256(pin_utf8 || secret)` (if `key[0] == 0`, strip that leading zero byte).
- Computes `hash = HMAC-SHA256(key, counter_be_u64)` where `counter = floor(timestamp / period)`, dynamically truncates 63 bits (`hash[offset] &= 0x7f`, big-endian `u64` at `offset = hash[last] & 0x0f`), and encodes `otp % 26^digits` in base-26 (`a`–`z`, most-significant character first).