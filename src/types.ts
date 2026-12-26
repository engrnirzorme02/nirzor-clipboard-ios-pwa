/**
 * Frozen domain and interface contracts for `nirzor-clipboard-ios-pwa`.
 *
 * Parity target: Android `PHASE_04` (`Models.kt`, `Entities.kt`, `BackupRepository.kt`)
 * elevated to unified `schemaVersion: 2` inside the `NZCB` v2 binary envelope.
 *
 * Do NOT change enum literal strings or `ClipItem` / `VaultNote` / `TagItem` field
 * names without updating `docs/NZCB_FORMAT_SPEC.md` and Android import parity tests.
 */

/** Android `PHASE_04` `ClipSource` enum values. PWA emits only the first three. */
export type ClipSource = 'KEYBOARD' | 'CLIPBOARD' | 'SHARE_INTENT' | 'ACCESSIBILITY';

/** Android `PHASE_04` `SensitivityLevel` enum values. Unknown values on import fail closed to `'SENSITIVE'`. */
export type SensitivityLevel = 'NORMAL' | 'SENSITIVE' | 'EXCLUDED';

/** Android `PHASE_04` `SyncState` enum values. Reset to `'LOCAL_ONLY'` on import. */
export type SyncState = 'LOCAL_ONLY' | 'QUEUED' | 'SYNCED' | 'CONFLICT' | 'FAILED';

/** Duplicate resolution strategy applied to both clips and notes during `MERGE` restore. */
export type DuplicateStrategy = 'SKIP_DUPLICATES' | 'OVERWRITE' | 'KEEP_BOTH';

/** Restore mode for verified backup imports. */
export type RestoreMode = 'MERGE' | 'REPLACE';

/** Built-in stable category slugs. UI localizes built-in names into Bengali/English. */
export type BuiltInCategoryId =
  | 'general'
  | 'otp'
  | 'link'
  | 'email'
  | 'phone'
  | 'color'
  | 'code'
  | 'note'
  | 'secret';

/** Supported UI locales. Default is `'bn'` (Bengali) with 1-tap toggle to `'en'`. */
export type Locale = 'bn' | 'en';

/**
 * Primary clipboard entry matching Android `PHASE_04` `Models.kt:26-49` / `Entities.kt:23-39` 1:1.
 * Timestamps are Unix epoch milliseconds (non-negative safe integers).
 */
export interface ClipItem {
  /** Lowercase UUID v4 primary key. */
  id: string;
  /** Unique `"CLP-" + 5 uppercase hex chars` lookup code (Android unique index). */
  shortCode: string;
  /** Raw NFC-normalized clipboard content. */
  text: string;
  /** Lowercase 64-hex SHA-256 of UTF-8 `text.normalize('NFC').trim()`. */
  normalizedHash: string;
  /** Optional display title (auto-generated from first non-blank line, capped at 45 chars + "..."). */
  title: string | null;
  /** Trimmed, lowercase, NFC-normalized, deduplicated tag names (stored as JSON array, never `"|||"`). */
  tags: string[];
  /** Category ID referencing `CategoryItem.id` (e.g. built-in slug or custom ID). */
  categoryId: string | null;
  /** Origin source matching Android `ClipSource` enum. */
  source: ClipSource;
  /** Creation Unix epoch timestamp in milliseconds. */
  createdAt: number;
  /** Last modification Unix epoch timestamp in milliseconds. */
  updatedAt: number;
  /** Pinned clips sort first and are exempt from auto-retention/expiry sweeps. */
  pinned: boolean;
  /** Archived clips are separated from the primary active list. */
  archived: boolean;
  /** Sensitivity classification; unknown values on import MUST default to `'SENSITIVE'`. */
  sensitivity: SensitivityLevel;
  /** Synchronization status; reset to `'LOCAL_ONLY'` on import. */
  syncState: SyncState;
  /** Optional TTL expiration Unix epoch timestamp in milliseconds (`null` = never expires). */
  expiresAt: number | null;
}

/**
 * Vault note matching Android `PHASE_04` `Models.kt:51-62` / `Entities.kt:80-91` 1:1.
 * Deliberately omits `categoryId`, `sensitivity`, and `syncState` for exact Room parity.
 */
export interface VaultNote {
  /** Lowercase UUID v4 primary key. */
  id: string;
  /** Required non-null note title. */
  title: string;
  /** NFC-normalized note body. */
  content: string;
  /** Trimmed, lowercase, NFC-normalized, deduplicated tag names. */
  tags: string[];
  /** Optional `ClipItem.id` reference preserved even if the source clip is absent/skipped. */
  sourceClipId: string | null;
  /** Creation Unix epoch timestamp in milliseconds. */
  createdAt: number;
  /** Last modification Unix epoch timestamp in milliseconds. */
  updatedAt: number;
  /** Pinned notes sort first. */
  pinned: boolean;
  /** Archived notes are separated from active notes. */
  archived: boolean;
  /** Optional TTL expiration Unix epoch timestamp in milliseconds (`null` = never expires). */
  expiresAt: number | null;
}

/** Tag definition matching Android `PHASE_04` `Models.kt:64-69` / `Entities.kt:122-127` 1:1. */
export interface TagItem {
  /** Lowercase UUID v4 primary key. */
  id: string;
  /** Trimmed, lowercase, NFC-normalized tag label. */
  name: string;
  /** Color swatch formatted as `#RRGGBB` (default `"#0284C7"`). */
  colorHex: string;
  /** Creation Unix epoch timestamp in milliseconds. */
  createdAt: number;
}

/** Category definition (optional v2 studio extension; Android `ignoreUnknownKeys` safe). */
export interface CategoryItem {
  /** Stable built-in slug (`BuiltInCategoryId`) or UUID v4 for custom categories. */
  id: string;
  /** Canonical display name (UI localizes built-in IDs). */
  name: string;
  /** Color swatch formatted as `#RRGGBB`. */
  colorHex: string;
  /** Creation Unix epoch timestamp in milliseconds. */
  createdAt: number;
}

/** Non-sensitive export metadata (contains zero PII or device identifiers). */
export interface BackupMetadata {
  /** Origin platform label, e.g. `"ios-pwa"` or `"android"`. */
  platform: string;
  /** Semantic app version, e.g. `"1.0.0"`. */
  appVersion: string;
  /** Envelope identifier, e.g. `"NZCB-v2-PBKDF2-SHA256-AES256GCM"` or `"NONE"`. */
  encryptionEnvelope: string;
  /** UI locale active at export time. */
  locale: Locale;
}

/**
 * Canonical plaintext JSON backup payload (`schemaVersion: 2`) stored inside `NZCB` v2.
 * Note: `categories`, `categoryCount`, and `metadata` are optional on external v2 input
 * and normalized when returned by `verifyBackupPayload`.
 */
export interface BackupPayloadV2 {
  schemaVersion: 2;
  app: string;
  exportedAt: number;
  checksumAlgorithm: 'SHA-256-JCS-V1';
  clipCount: number;
  noteCount: number;
  tagCount: number;
  categoryCount: number;
  clips: ClipItem[];
  notes: VaultNote[];
  tags: TagItem[];
  categories: CategoryItem[];
  metadata: BackupMetadata;
  /** Full 64-char lowercase hex SHA-256 of canonical JSON without `checksum`. */
  checksum: string;
}

/** Legacy Android `PHASE_04` PR #2 plaintext JSON backup (`schemaVersion: 1`, read-only import). */
export interface LegacyBackupPayloadV1 {
  schemaVersion: 1;
  app: string;
  exportedAt: number;
  clipCount: number;
  noteCount: number;
  clips: Partial<ClipItem>[];
  notes: Partial<VaultNote>[];
  /** Legacy 16-hex truncated SHA-256 over `clipsArray.toString() + notesArray.toString()`. */
  checksum: string;
}

/** Parsed iOS Shortcuts / URL capture intent (from `#action=save&...` or `?action=save&...`). */
export interface CaptureIntent {
  action: 'save' | 'new' | 'paste';
  text: string;
  title: string;
  category: string | null;
  tags: string[];
  source: string;
  pin: boolean;
  sensitive: boolean | null;
  expiresAt: number | null;
  autoSave: boolean;
  truncated: boolean;
}

/** Entity types produced by the ReDoS-safe local smart detector. */
export type DetectedEntityType =
  | 'otp'
  | 'url'
  | 'email'
  | 'phone'
  | 'color'
  | 'json'
  | 'code'
  | 'markdown'
  | 'secret'
  | 'jwt';

/** Single detected entity inside a clip. */
export interface DetectedEntity {
  type: DetectedEntityType;
  value: string;
  normalized?: string;
  label?: string;
  /** Validated safe action href (`http(s):`, `ftp:`, `mailto:`, `tel:` only — never `javascript:`/`data:`). */
  safeHref?: string;
}

/** Aggregate result from `detectClipMeta(text)`. */
export interface DetectionResult {
  categoryId: BuiltInCategoryId;
  suggestedTags: string[];
  suggestedSensitivity: SensitivityLevel;
  suggestedTtlMs: number | null;
  entities: DetectedEntity[];
  primaryColor: string | null;
}

/** Stable error codes thrown by `NZCB` v2 encryption/decryption routines. */
export type NzcbErrorCode =
  | 'insecure_context'
  | 'file_too_small'
  | 'file_too_large'
  | 'legacy_enc_unsupported'
  | 'invalid_magic'
  | 'unsupported_version'
  | 'unsupported_kdf'
  | 'keystore_backup_unsupported'
  | 'invalid_iterations'
  | 'empty_passphrase'
  | 'wrong_passphrase_or_tampered'
  | 'cancelled';

/** Typed error for `NZCB` v2 binary envelope & Web Crypto failures. */
export class NzcbError extends Error {
  readonly code: NzcbErrorCode;

  constructor(code: NzcbErrorCode, message?: string) {
    super(message ?? code);
    this.name = 'NzcbError';
    this.code = code;
  }
}

/** Optional overrides for `NZCB` v2 encryption (used by deterministic test-vector verification). */
export interface NzcbEncryptOptions {
  /** PBKDF2-HMAC-SHA256 iterations (defaults to `600_000`). */
  iterations?: number;
  /** Optional 16-byte CSPRNG salt override (testing only — NEVER reuse in production). */
  salt?: Uint8Array;
  /** Optional 12-byte GCM nonce override (testing only — NEVER reuse in production). */
  iv?: Uint8Array;
  /** Optional cancellation signal for Web Worker operations. */
  signal?: AbortSignal;
}

/** Optional overrides for `NZCB` v2 decryption bounds and cancellation. */
export interface NzcbDecryptOptions {
  /** Minimum allowed PBKDF2 iteration count (defaults to `100_000`). */
  minIterations?: number;
  /** Maximum allowed PBKDF2 iteration count (defaults to `2_000_000`). */
  maxIterations?: number;
  /** Optional cancellation signal for Web Worker operations. */
  signal?: AbortSignal;
}

/** Outcome of validating a parsed backup JSON payload prior to IndexedDB writes. */
export interface BackupVerificationResult {
  valid: boolean;
  schemaVersion?: 1 | 2;
  isLegacyV1?: boolean;
  checksumValid?: boolean;
  payload?: BackupPayloadV2;
  warnings: string[];
  error?: string;
}

/** Read-only summary presented in the Import Preview confirmation `<dialog>`. */
export interface ImportPreview {
  schemaVersion: 1 | 2;
  isLegacyV1: boolean;
  app: string;
  exportedAt: number;
  platform: string | null;
  clipCount: number;
  noteCount: number;
  tagCount: number;
  categoryCount: number;
  duplicateClipCount: number;
  duplicateNoteCount: number;
  warnings: string[];
}

/** Counts returned after an atomic `commitImport` IndexedDB transaction succeeds. */
export interface ImportCommitResult {
  mode: RestoreMode;
  strategy: DuplicateStrategy;
  clipsAdded: number;
  clipsUpdated: number;
  clipsSkipped: number;
  notesAdded: number;
  notesUpdated: number;
  notesSkipped: number;
  tagsAdded: number;
  categoriesAdded: number;
  shortCodesRegenerated: number;
  warnings: string[];
}

/** Local non-sensitive UI preferences stored outside the encrypted backup. */
export interface VaultPreferences {
  locale: Locale;
  theme: 'system' | 'light' | 'dark';
  /** Auto-retention window in days (`<= 0` is a safe no-op). */
  retentionDays: number;
  dismissIosBanner: boolean;
}

/** On-device persistence and standalone installation snapshot. */
export interface StorageStatus {
  supported: boolean;
  persisted: boolean;
  usageBytes: number | null;
  quotaBytes: number | null;
  isStandalone: boolean;
}
