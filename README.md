# Nirzor Clipboard Vault (`nirzor-clipboard-ios-pwa`)

Offline-first, zero-backend, zero-runtime-dependency **iOS 26 PWA + iOS Shortcuts** clipboard vault built with Vanilla TypeScript, Vite, IndexedDB, and Web Crypto — using the Android-compatible **`NZCB` v2** encrypted backup envelope (`PBKDF2-SHA256` `600,000` iterations + `AES-256-GCM` with full 38-byte header as AAD).

- **Live App (GitHub Pages):** `https://engrnirzorme02.github.io/nirzor-clipboard-ios-pwa/`
- **Bengali Setup Guide (iPhone 11 / iOS 26):** [docs/IOS_SETUP_GUIDE_BN.md](docs/IOS_SETUP_GUIDE_BN.md)
- **Cross-Platform Crypto & Payload Spec:** [docs/NZCB_FORMAT_SPEC.md](docs/NZCB_FORMAT_SPEC.md)
- **Cross-Platform Test Vectors:** [spec/test-vectors/nzcb-v2-vectors.json](spec/test-vectors/nzcb-v2-vectors.json)

## Features

- **100% On-Device Offline Storage:** IndexedDB (`clips`, `notes`, `tags`, `categories`, `meta`), Service Worker precaching with update prompt, zero server requests, strict CSP, zero `innerHTML`, zero inline scripts/styles.
- **Honest iOS 26 Capture:** 1-Tap Paste with inline fallback textarea, iOS Shortcuts URL fragment capture (`#action=save&text=...`, preserving literal `+` for `+880` phone numbers, instant `history.replaceState` scrubbing, safe default `autoSave=0` preview dialog), and manual quick-add.
- **Smart On-Device Detection:** ReDoS-safe detection for OTPs (EN+BN digits `০-৯`, auto-`SENSITIVE` masked preview & short TTL), URLs (`http`/`https`/`ftp` only), emails (`mailto:`), Bangladesh `+880`/`01[3-9]` phone numbers (`tel:`), hex/RGB color swatches (CSSOM), JSON, code, Markdown, JWTs, and secrets.
- **Organization & Notes:** Pin-first sorting, archive, undo delete, unique `CLP-XXXXX` short codes, deduplication via SHA-256 `normalizedHash`, JSON-array tags (preserving `"|||"` verbatim), custom categories, linked `VaultNote` items preserving `sourceClipId`, and safe expiration/retention sweep (`retentionDays <= 0` is a safe no-op; pinned items exempt).
- **Android-Compatible `NZCB` v2 Encrypted Backup:**
  - Header (38 bytes, big-endian, passed verbatim as `AES-256-GCM` AAD): `["NZCB"][0x02][0x01][iterations=600000 BE u32][16B salt][12B IV]` + `[ciphertext + 16B tag]`
  - NFC-normalized UTF-8 passphrase with Web Worker offload & cancel support
  - Canonical `schemaVersion: 2` JSON payload with `SHA-256-JCS-V1` 64-hex checksum
  - Atomic `MERGE` (`SKIP_DUPLICATES` / `OVERWRITE` / `KEEP_BOTH` on both clips & notes) and two-step confirmed `REPLACE`
- **Bilingual UI:** Bengali (default) and English 1-tap toggle, Light/Dark/System themes, accessible `>= 44px` touch targets, Bengali line-height tuning, and IME composition guard.

## Development & Verification

Requires Node.js 22+ and Python 3.12 (for icon generation and optional Playwright E2E).

```bash
npm ci
npm run typecheck
npm test
npm run build
```

Cross-platform crypto oracle self-check (Python `cryptography`):

```bash
python3 -B tests/e2e/test_pwa_e2e.py --self-check-crypto
```

Local Playwright E2E suite (Chromium + WebKit):

```bash
python3 -B tests/e2e/test_pwa_e2e.py --mode local --dist dist --browser both
```

## Security & Privacy

No personal data, API keys, signing keys, or third-party credentials are stored in this repository. All vault data stays exclusively on the user's device unless exported manually as an encrypted `.nzcb` backup.

## License

[MIT](LICENSE)
