# `NZCB` v2 Encrypted Backup Format Specification

This document defines the authoritative binary envelope, key derivation, AEAD framing, canonical JSON payload (`schemaVersion: 2`), and cross-platform interoperability contract shared between **`nirzor-clipboard-ios-pwa`** (Web Crypto) and future **Android Studio / Kotlin** (`javax.crypto`) clients.

- File extension: **`.nzcb`**
- MIME type on export: `application/octet-stream`
- Machine-readable deterministic test vectors: [`spec/test-vectors/nzcb-v2-vectors.json`](../spec/test-vectors/nzcb-v2-vectors.json)
- Zero personal data, zero hardcoded encryption keys, zero recovery backdoors.

---

## 1. Binary Envelope Layout (38-Byte Header + AEAD Payload)

All multi-byte integer fields are **unsigned big-endian**.

| Byte Offset | Length | Field | Encoding / Type | Required Value / Constraint |
| --- | --- | --- | --- | --- |
| `0..3` | 4 B | `magic` | ASCII | `"NZCB"` (`0x4E 0x5A 0x43 0x42`) |
| `4` | 1 B | `version` | `uint8` | `0x02` (reject any other value) |
| `5` | 1 B | `kdfId` | `uint8` | `0x01` = `PBKDF2-HMAC-SHA256` (`0x02` = Android Keystore wrapped DEK, **rejected by browser**) |
| `6..9` | 4 B | `iterations` | `uint32` BE | **Write:** `600,000` (`0x00 0x09 0x27 0xC0`). **Read bounds:** `[100,000, 2,000,000]` |
| `10..25` | 16 B | `salt` | raw bytes | Fresh CSPRNG bytes per export — NEVER reused |
| `26..37` | 12 B | `iv` | raw bytes | Fresh CSPRNG 96-bit GCM nonce per export — NEVER reused |
| **`0..37`** | **38 B** | **`header` (AAD)** | raw bytes | **Entire 38-byte header MUST be supplied verbatim as `AES-256-GCM` AAD** |
| `38..N-17` | `L` B | `ciphertext` | raw bytes | `AES-256-GCM` ciphertext of UTF-8 plaintext JSON (`L === plaintext.byteLength`) |
| `N-16..N-1` | 16 B | `tag` | raw bytes | 128-bit GCM authentication tag, appended immediately after ciphertext |

### Size & DoS Safety Guards

- **Minimum valid size:** `38 + 16 = 54` bytes (empty plaintext). Files `< 54` bytes are rejected **before** running PBKDF2.
- **Maximum read/write size:** `25 * 1024 * 1024` bytes (`25 MiB`) to prevent OOM tab crashes on **iPhone 11 / iOS 26 WebKit**.
- **Iteration bounds:** Read `iterations` as an **unsigned** 32-bit big-endian integer (`DataView.getUint32(6, false)` / Kotlin `.int.toLong() and 0xFFFFFFFFL`). Reject `0`, `< 100,000`, `> 2,000,000`, or `0xFFFFFFFF` **before** calling PBKDF2 to prevent CPU DoS.
- **Key derivation:**
  - Algorithm: `PBKDF2-HMAC-SHA256` (`kdfId = 0x01`)
  - Input password bytes: `UTF-8(passphrase.normalize("NFC"))`
  - Empty passphrase rejected
  - Output key length: **256 bits** (32 bytes)
- **Cipher:** `AES-256-GCM`, 12-byte IV, **128-bit** tag, **full 38-byte header (`bytes[0..37]`) as AAD**.
- Any single-bit flip in bytes `0..37` (magic, version, kdfId, iterations, salt, IV), ciphertext, or 16-byte tag MUST fail authentication.

### Unsupported Legacy / Device-Bound Formats

| Format | Detection | Browser Behavior |
| --- | --- | --- |
| Android Keystore backup (`kdfId = 0x02`) | `"NZCB"` + `version=0x02` + `kdfId=0x02` | Reject with `keystore_backup_unsupported` — device-bound key cannot leave Android hardware keystore |
| Legacy `PHASE_04` `.enc` (`[12B IV][ct+tag]`) | Missing `"NZCB"` magic and `length >= 28` | Reject with `legacy_enc_unsupported` — **no hardcoded legacy key is ever embedded in this public PWA**; migrate on Android |
| Malformed / truncated input | Missing magic + `length < 28`, or `"NZCB"` + `length < 54` | Reject with `file_too_small` |
| Oversized input | `length > 25 MiB` | Reject with `file_too_large` |

> **Error code note:** `invalid_magic` exists in `NzcbErrorCode` for strict callers distinguishing invalid magic bytes from legacy `.enc` payloads. When importing files in the PWA, missing magic with `length >= 28` maps to `legacy_enc_unsupported` so users migrating from `PHASE_04` `.enc` receive actionable guidance.

---

## 2. Plaintext JSON Payload (`schemaVersion: 2`)

All strings written by this PWA are valid UTF-8 and **NFC-normalized**. All timestamps are **Unix epoch milliseconds** (non-negative safe integers, never ISO-8601 strings). Entity `id` values are lowercase UUID v4 strings.

### 2.1 Top-Level Object (`BackupPayloadV2`)

| Field | Type | Required (v2) | Notes |
| --- | --- | --- | --- |
| `schemaVersion` | `integer` | Yes | Strictly integer `2` (reject `<= 0`, floats, strings, booleans, `null`, `>= 3`). Legacy `1` is read-only plaintext import |
| `app` | `string` | Yes | Non-empty app identifier, e.g. `"NIRZOR Clipboard Studio"` |
| `exportedAt` | `integer` | Yes | Export Unix epoch ms |
| `checksumAlgorithm` | `string` | Yes | Must be `"SHA-256-JCS-V1"` |
| `clipCount` | `integer` | Yes | Must equal `clips.length` |
| `noteCount` | `integer` | Yes | Must equal `notes.length` |
| `tagCount` | `integer` | Yes | Must equal `tags.length` |
| `categoryCount` | `integer` | Optional (write Yes) | If present, must equal `categories.length` |
| `clips` | `ClipItem[]` | Yes | Array of clipboard entries |
| `notes` | `VaultNote[]` | Yes | Array of vault notes |
| `tags` | `TagItem[]` | Yes | Array of tag definitions |
| `categories` | `CategoryItem[]` | Optional (write Yes) | Built-in/custom categories (`ignoreUnknownKeys = true` safe on Android) |
| `metadata` | `BackupMetadata` | Optional (write Yes) | Non-sensitive export metadata (zero PII or device identifiers) |
| `checksum` | `string` | Yes | 64 lowercase hex chars (`SHA-256-JCS-V1` over root excluding `"checksum"`) |

### 2.2 `ClipItem` (`clips[]`) — Parity with `PHASE_04` `Models.kt` / `Entities.kt`

| Field | Type | Nullable | Notes / Import Policy |
| --- | --- | --- | --- |
| `id` | `string` | No | UUID v4 |
| `shortCode` | `string` | No | `"CLP-" + 5 uppercase hex chars` (unique index on Android; regenerate on collision) |
| `text` | `string` | No | Raw NFC-normalized clipboard content (note: canonical field name is **`text`**, not `content`) |
| `normalizedHash` | `string` | No | Full 64 lowercase hex `SHA-256(UTF-8(text.normalize("NFC").trim()))` |
| `title` | `string \| null` | Yes | Optional title (auto-generated from first non-blank line, ≤ 45 code points + `"..."`) |
| `tags` | `string[]` | No | Trimmed, lowercase, NFC, deduplicated JSON array (never `"|||"`) |
| `categoryId` | `string \| null` | Yes | Matches `categories[].id` or `null` |
| `source` | `ClipSource` | No | `"KEYBOARD" \| "CLIPBOARD" \| "SHARE_INTENT" \| "ACCESSIBILITY"` (unknown → `"KEYBOARD"`) |
| `createdAt` | `integer` | No | Safe non-negative epoch ms |
| `updatedAt` | `integer` | No | Safe non-negative epoch ms |
| `pinned` | `boolean` | No | Pinned items sort first and are exempt from TTL/retention sweeps |
| `archived` | `boolean` | No | Separated from active list |
| `sensitivity` | `SensitivityLevel` | No | `"NORMAL" \| "SENSITIVE" \| "EXCLUDED"`. **Unknown MUST fail closed to `"SENSITIVE"`** |
| `syncState` | `SyncState` | No | `"LOCAL_ONLY" \| "QUEUED" \| "SYNCED" \| "CONFLICT" \| "FAILED"`. **Reset to `"LOCAL_ONLY"` on import** |
| `expiresAt` | `integer \| null` | Yes | Optional expiry epoch ms (`null` = never expires) |

### 2.3 `VaultNote` (`notes[]`) — Parity with `PHASE_04` `Models.kt` / `Entities.kt`

| Field | Type | Nullable | Notes |
| --- | --- | --- | --- |
| `id` | `string` | No | UUID v4 |
| `title` | `string` | No | Required note title |
| `content` | `string` | No | NFC-normalized note body (note: canonical field name is **`content`**) |
| `tags` | `string[]` | No | Trimmed, lowercase, NFC, deduplicated |
| `sourceClipId` | `string \| null` | Yes | Optional `ClipItem.id` reference (preserved even if source clip absent) |
| `createdAt` | `integer` | No | Safe non-negative epoch ms |
| `updatedAt` | `integer` | No | Safe non-negative epoch ms |
| `pinned` | `boolean` | No | Pinned notes sort first |
| `archived` | `boolean` | No | Archived state |
| `expiresAt` | `integer \| null` | Yes | Optional expiry epoch ms |

*(Deliberately omits `categoryId`, `sensitivity`, and `syncState` for exact Android Room parity.)*

### 2.4 `TagItem` (`tags[]`) & `CategoryItem` (`categories[]`)

| Field | `TagItem` | `CategoryItem` |
| --- | --- | --- |
| `id` | UUID v4 string | Built-in slug (`general`, `otp`, `link`, `email`, `phone`, `color`, `code`, `note`, `secret`) or UUID v4 |
| `name` | Lowercase trimmed NFC tag label | Display name (UI localizes built-in IDs) |
| `colorHex` | `#RRGGBB` (default `#0284C7`) | `#RRGGBB` (default `#0284C7`) |
| `createdAt` | Safe non-negative epoch ms | Safe non-negative epoch ms |

### 2.5 `BackupMetadata` (`metadata`)

| Field | Type | Example |
| --- | --- | --- |
| `platform` | `string` | `"ios-pwa"` or `"android"` |
| `appVersion` | `string` | `"1.0.0"` |
| `encryptionEnvelope` | `string` | `"NZCB-v2-PBKDF2-SHA256-AES256GCM"` (or `"NONE"`) |
| `locale` | `string` | `"bn"` or `"en"` (external tags like `"bn-BD"` / `"en-US"` accepted and normalized after checksum check) |

---

## 3. Canonical Checksum (`SHA-256-JCS-V1`)

1. Take the **raw parsed root JSON object** excluding **only** the top-level `"checksum"` property.
   - **Critical importer rule:** Verify the checksum over the raw input object **before** injecting defaults for omitted optional fields (`categories`, `categoryCount`, `metadata`).
2. Serialize recursively with **zero insignificant whitespace**:
   - **Objects:** Sort own property keys lexicographically by **UTF-16 code unit order** (JS default `.sort()` / Kotlin `String.compareTo()`; **never** `localeCompare` or `Collator`). Omit `undefined` properties.
   - **Arrays:** Preserve element order.
   - **Strings:** Standard RFC 8259 escaping (`\"`, `\\`, `\b`, `\f`, `\n`, `\r`, `\t`, control chars `U+0000..U+001F` as lowercase `\u00xx`). **Do NOT escape `/`**. Emit non-ASCII characters (Bengali, emoji) as **raw UTF-8**.
   - **Numbers:** Exact integer decimal representation; reject `NaN`/`Infinity`; serialize `-0` as `0`.
   - **Booleans / null:** `true`, `false`, `null`.
3. Compute `SHA-256` over the UTF-8 bytes and format as **64 lowercase hexadecimal characters** (`Locale.ROOT` in Kotlin). Compare case-insensitively (`^[0-9a-fA-F]{64}$`).

### Legacy `schemaVersion: 1` (Read-Only Migration Import)

Legacy `PHASE_04` PR #2 plaintext JSON backups (`schemaVersion: 1`) use a truncated 16-hex SHA-256 checksum over `clips.toString() + notes.toString()`. Because Android's `org.json.JSONArray.toString()` escapes `/` as `\/` while JavaScript's `JSON.stringify()` leaves `/` unescaped, `verifyBackupPayload` strictly checks the standard unescaped concatenation first and falls back to the exact `org.json` `\/`-escaped concatenation (with an explicit warning), **never** bypassing checksum validation.

---

## 4. Cross-Platform Interoperability Snippets

### 4.1 Android / Kotlin (`javax.crypto`)

> **Important API 26+ Warning vs `PHASE_04` `minSdk 24`:**
> `SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")` requires **Android API 26+ (Android 8.0)**. If the Android app keeps `minSdk = 24`, either raise `minSdk` to `26` or implement an **RFC 8018 PBKDF2-HMAC-SHA256** fallback over `javax.crypto.Mac.getInstance("HmacSHA256")` (available since API 1) for API 24–25.
>
> **Critical JCE/Kotlin Traps:**
> - `PBEKeySpec(chars, salt, iterations.toInt(), 256)` — final parameter is **bits (256)**, NOT bytes (32).
> - `GCMParameterSpec(128, iv)` — tag length is **bits (128)**.
> - `cipher.updateAAD(header)` **MUST** be called **before** `doFinal(ciphertextAndTag)`.
> - Normalize passphrase to **NFC** before `.toCharArray()` (modern Android Conscrypt / OpenJDK 21 encodes `char[]` as UTF-8, matching Web Crypto `TextEncoder`). Verify Vector 2 on target Android API levels!
> - **Do NOT** use `org.json.JSONObject.toString()` for `SHA-256-JCS-V1` (it escapes `/` as `\/` and does not sort keys by UTF-16 code unit).
> - Always format hex with `Locale.ROOT`.
> - Run 600,000 PBKDF2 iterations on `Dispatchers.Default` (never the UI thread).

```kotlin
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.text.Normalizer
import java.util.Arrays
import java.util.Locale
import javax.crypto.Cipher
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

private const val NZCB_HEADER_BYTES = 38
private const val NZCB_MIN_BYTES = 54
private const val NZCB_MAX_BYTES = 25 * 1024 * 1024
private const val NZCB_MIN_ITERATIONS = 100_000L
private const val NZCB_MAX_ITERATIONS = 2_000_000L

fun decryptNzcbV2Api26(data: ByteArray, passphrase: String): ByteArray {
    require(data.size in NZCB_MIN_BYTES..NZCB_MAX_BYTES) { "Invalid NZCB file size" }
    val magic = String(data, 0, 4, Charsets.US_ASCII)
    require(magic == "NZCB") { "Invalid NZCB magic" }

    val version = data[4].toInt() and 0xFF
    val kdfId = data[5].toInt() and 0xFF
    require(version == 2) { "Unsupported NZCB version: $version" }
    require(kdfId == 1) { "Unsupported KDF id: $kdfId" }

    // Unsigned 32-bit big-endian read (prevents 0xFFFFFFFF -> -1)
    val iterations = ByteBuffer.wrap(data, 6, 4).order(ByteOrder.BIG_ENDIAN).int.toLong() and 0xFFFFFFFFL
    require(iterations in NZCB_MIN_ITERATIONS..NZCB_MAX_ITERATIONS) {
        "Iteration count out of safe bounds: $iterations"
    }

    val header = data.copyOfRange(0, NZCB_HEADER_BYTES)
    val salt = data.copyOfRange(10, 26)
    val iv = data.copyOfRange(26, 38)
    val ciphertextAndTag = data.copyOfRange(NZCB_HEADER_BYTES, data.size)

    val chars = Normalizer.normalize(passphrase, Normalizer.Form.NFC).toCharArray()
    val spec = PBEKeySpec(chars, salt, iterations.toInt(), 256) // bits, NOT bytes!
    val keyBytes: ByteArray
    try {
        // NOTE: Requires API 26+. Use RFC 8018 Mac("HmacSHA256") fallback on API 24-25.
        val factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
        keyBytes = factory.generateSecret(spec).encoded
    } finally {
        spec.clearPassword()
        Arrays.fill(chars, '\u0000')
    }

    return try {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(keyBytes, "AES"), GCMParameterSpec(128, iv))
        cipher.updateAAD(header) // MUST precede doFinal()
        cipher.doFinal(ciphertextAndTag) // JCE expects 16B GCM tag appended
    } finally {
        Arrays.fill(keyBytes, 0.toByte())
    }
}

fun ByteArray.toLowerHex(): String =
    joinToString("") { "%02x".format(Locale.ROOT, it) }

/**
 * RFC 8018 PBKDF2-HMAC-SHA256 fallback for Android API 24-25 (`minSdk 24`),
 * where `SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")` is unavailable.
 * Uses `Mac.getInstance("HmacSHA256")` (API 1+) and produces identical 256-bit keys.
 * Callers must pass NFC-normalized UTF-8 bytes and zero `passwordUtf8` in `finally`.
 */
fun pbkdf2HmacSha256Fallback(
    passwordUtf8: ByteArray,
    salt: ByteArray,
    iterations: Int,
    dkLenBytes: Int = 32,
): ByteArray {
    require(iterations >= 1) { "iterations must be >= 1" }
    require(passwordUtf8.isNotEmpty()) { "passwordUtf8 must not be empty" }
    require(dkLenBytes >= 1) { "dkLenBytes must be >= 1" }
    val mac = javax.crypto.Mac.getInstance("HmacSHA256")
    mac.init(SecretKeySpec(passwordUtf8, "HmacSHA256"))
    val hLen = mac.macLength // 32 bytes for SHA-256
    val blocks = (dkLenBytes + hLen - 1) / hLen
    val out = ByteArray(blocks * hLen)
    return try {
        for (blockIndex in 1..blocks) {
            mac.reset()
            mac.update(salt)
            mac.update(ByteBuffer.allocate(4).order(ByteOrder.BIG_ENDIAN).putInt(blockIndex).array())
            var u = mac.doFinal()
            val t = u.copyOf()
            for (i in 2..iterations) {
                mac.reset()
                u = mac.doFinal(u)
                for (j in t.indices) {
                    t[j] = (t[j].toInt() xor u[j].toInt()).toByte()
                }
            }
            System.arraycopy(t, 0, out, (blockIndex - 1) * hLen, hLen)
            Arrays.fill(u, 0.toByte())
            Arrays.fill(t, 0.toByte())
        }
        out.copyOf(dkLenBytes)
    } finally {
        Arrays.fill(out, 0.toByte())
    }
}
```

### 4.2 Node.js (`node:crypto`) — Separate Auth Tag Pitfall

Unlike Web Crypto (`crypto.subtle`) and Java JCE (`Cipher.doFinal`), Node.js `createCipheriv('aes-256-gcm')` does **not** append the 16-byte authentication tag automatically:

```ts
// Encrypt: append cipher.getAuthTag() after cipher.final()
const key = crypto.pbkdf2Sync(Buffer.from(pass.normalize('NFC'), 'utf8'), salt, iterations, 32, 'sha256');
const cipher = crypto.createCipheriv('aes-256-gcm', key, iv, { authTagLength: 16 });
cipher.setAAD(header);
const ct = Buffer.concat([cipher.update(plaintext), cipher.final()]);
const nzcb = Buffer.concat([header, ct, cipher.getAuthTag()]);

// Decrypt: slice final 16 bytes for decipher.setAuthTag(tag)
const tag = nzcb.subarray(nzcb.length - 16);
const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv, { authTagLength: 16 });
decipher.setAAD(header);
decipher.setAuthTag(tag);
const plaintext = Buffer.concat([decipher.update(nzcb.subarray(38, nzcb.length - 16)), decipher.final()]);
```

### 4.3 Python (`cryptography`)

`AESGCM(key).decrypt(iv, ciphertext_and_tag, header)` accepts the 16-byte tag appended directly to ciphertext, matching Web Crypto and Java JCE.

---

## 5. Deterministic Test Vectors Summary

All vectors live in [`spec/test-vectors/nzcb-v2-vectors.json`](../spec/test-vectors/nzcb-v2-vectors.json) and use **synthetic data only**. Verified identically across **Web Crypto**, **Node.js 22 `node:crypto`**, **Python 3.12 `cryptography`**, and **OpenJDK 21 `javax.crypto`**:

| Vector | Purpose | Iterations | Bytes | Header / Checksum Prefix |
| --- | --- | --- | --- | --- |
| `vector1_full_v2_ascii_600k` | Full `schemaVersion: 2` JSON (`বাংলা লেখা 🐟`, quotes, backslashes, `\n`, URL, `null`, OTP sensitive clip, `expiresAt`) | `600,000` | `2,147 B` | checksum `053fbb5b016a599a...f779a3d4` |
| `vector2_bengali_passphrase_nfc_nfd_600k` | Bengali Unicode passphrase (`NFC !== NFD`) proving identical `nzcbHex` after `NFC` normalization | `600,000` | `120 B` | header `4e5a43420201000927c0...1d1e1f20` |
| `vector2b_java21_bengali_passphrase_600k` | Cross-runtime 82B ct+tag vector (`"বাংলা-Passphrase-2026!@#"`, matching OpenJDK 21 / Node 22 / Python) | `600,000` | `120 B` | ct+tag `d25c831367d5accf...404675c1` |
| `vector3_empty_vault_v2_and_legacy_ref` | Empty v2 vault + legacy PR #2 `SHA-256("[][]")` reference | `600,000` | `478 B` | checksum `01c681b3932e2fe6...3b8c8277`; legacy16 `821bf06b4dcb406e` |
| `vector4_key_order_equivalence` | Reordered object keys produce identical `canonicalJson` and checksum (unescaped `/`, raw UTF-8 Bengali) | N/A | N/A | checksum `5ff202ffbe1a95e4...2f2f34fd` |

> **NEVER** reuse any test-vector `salt` or `iv` in production exports.
