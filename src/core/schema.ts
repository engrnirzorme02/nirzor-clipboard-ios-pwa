/**
 * Pure, browser-safe canonical JSON (`SHA-256-JCS-V1`) serializer and
 * backup payload builder/verifier supporting unified `schemaVersion: 2`
 * and read-only legacy `PHASE_04` PR #2 `schemaVersion: 1`.
 */

import type {
  BackupMetadata,
  BackupPayloadV2,
  BackupVerificationResult,
  CategoryItem,
  ClipItem,
  ClipSource,
  Locale,
  SensitivityLevel,
  TagItem,
  VaultNote,
} from '../types';

const HEX64_RE = /^[0-9a-fA-F]{64}$/;
const HEX16_RE = /^[0-9a-fA-F]{16}$/;
const COLOR_HEX_RE = /^#[0-9a-fA-F]{6}$/;

const VALID_SOURCES = new Set<ClipSource>([
  'KEYBOARD',
  'CLIPBOARD',
  'SHARE_INTENT',
  'ACCESSIBILITY',
]);

const VALID_SENSITIVITIES = new Set<SensitivityLevel>(['NORMAL', 'SENSITIVE', 'EXCLUDED']);

/** Built-in stable category definitions matching `BuiltInCategoryId`. */
export const DEFAULT_CATEGORIES: readonly CategoryItem[] = Object.freeze([
  { id: 'general', name: 'General', colorHex: '#64748B', createdAt: 0 },
  { id: 'otp', name: 'OTP', colorHex: '#DC2626', createdAt: 0 },
  { id: 'link', name: 'Link', colorHex: '#0284C7', createdAt: 0 },
  { id: 'email', name: 'Email', colorHex: '#0D9488', createdAt: 0 },
  { id: 'phone', name: 'Phone', colorHex: '#059669', createdAt: 0 },
  { id: 'color', name: 'Color', colorHex: '#7C3AED', createdAt: 0 },
  { id: 'code', name: 'Code', colorHex: '#2563EB', createdAt: 0 },
  { id: 'note', name: 'Note', colorHex: '#D97706', createdAt: 0 },
  { id: 'secret', name: 'Secret', colorHex: '#B91C1C', createdAt: 0 },
]);

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isSafeNonNegInt(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}

function isStringArray(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((item) => typeof item === 'string');
}

function toArrayBufferBytes(input: string | Uint8Array): Uint8Array<ArrayBuffer> {
  if (typeof input === 'string') {
    const encoded = new TextEncoder().encode(input);
    const out = new Uint8Array(new ArrayBuffer(encoded.byteLength));
    out.set(encoded);
    return out;
  }
  const out = new Uint8Array(new ArrayBuffer(input.byteLength));
  out.set(new Uint8Array(input.buffer, input.byteOffset, input.byteLength));
  return out;
}

function bytesToHexLower(bytes: Uint8Array): string {
  let hex = '';
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i] ?? 0;
    hex += b.toString(16).padStart(2, '0');
  }
  return hex;
}

/**
 * Recursive `SHA-256-JCS-V1` canonical JSON serializer:
 * - UTF-16 code-unit key sort (JS default `.sort()`, NOT `localeCompare`)
 * - Zero insignificant whitespace
 * - RFC 8259 string escaping, `/` unescaped, raw UTF-8 non-ASCII
 * - Rejects `NaN`/`Infinity`; serializes `-0` as `0`
 * - Preserves strings verbatim without mutating caller input
 */
export function canonicalizeJson(value: unknown): string {
  if (value === null) return 'null';

  const kind = typeof value;
  if (kind === 'boolean') return value ? 'true' : 'false';
  if (kind === 'number') {
    if (!Number.isFinite(value as number)) {
      throw new TypeError('Non-finite number is not permitted in canonical JSON.');
    }
    if (Object.is(value, -0)) return '0';
    return JSON.stringify(value);
  }
  if (kind === 'string') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    const parts: string[] = [];
    for (let i = 0; i < value.length; i++) {
      const el = value[i];
      if (el === undefined) {
        parts.push('null');
      } else {
        parts.push(canonicalizeJson(el));
      }
    }
    return `[${parts.join(',')}]`;
  }
  if (isPlainObject(value)) {
    const keys = Object.keys(value)
      .filter((key) => value[key] !== undefined)
      .sort();
    const parts: string[] = [];
    for (const key of keys) {
      parts.push(`${JSON.stringify(key)}:${canonicalizeJson(value[key])}`);
    }
    return `{${parts.join(',')}}`;
  }

  throw new TypeError(`Unsupported value type in canonical JSON: ${kind}`);
}

/** Computes lowercase 64-hex SHA-256 digest via Web Crypto. */
export async function sha256Hex(input: string | Uint8Array): Promise<string> {
  if (!globalThis.crypto?.subtle) {
    throw new Error('Web Crypto subtle API is unavailable (requires HTTPS or localhost).');
  }
  const bytes = toArrayBufferBytes(input);
  const digest = await globalThis.crypto.subtle.digest('SHA-256', bytes);
  return bytesToHexLower(new Uint8Array(digest));
}

/** Computes full 64-hex SHA-256 of UTF-8 `text.normalize('NFC').trim()`. */
export async function computeNormalizedHash(text: string): Promise<string> {
  return sha256Hex(text.normalize('NFC').trim());
}

/** Generates `"CLP-" + 5 uppercase hex chars` derived from a UUID (or CSPRNG fallback). */
export function generateShortCode(uuid?: string): string {
  const source =
    uuid ??
    (typeof globalThis.crypto?.randomUUID === 'function'
      ? globalThis.crypto.randomUUID()
      : '');
  let hex = source.replace(/[^0-9a-fA-F]/g, '').toUpperCase();
  if (hex.length < 5) {
    if (globalThis.crypto?.getRandomValues) {
      const rand = new Uint8Array(4);
      globalThis.crypto.getRandomValues(rand);
      hex += bytesToHexLower(rand).toUpperCase();
    } else {
      throw new Error('Cannot generate shortCode: insufficient UUID hex and no CSPRNG.');
    }
  }
  return `CLP-${hex.slice(0, 5)}`;
}

/** Trims, lowercases, NFC-normalizes, drops blanks, and deduplicates tags in order. */
export function normalizeTags(tags: string[]): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  for (const tag of tags) {
    const norm = tag.trim().toLowerCase().normalize('NFC');
    if (norm.length === 0 || seen.has(norm)) continue;
    seen.add(norm);
    out.push(norm);
  }
  return out;
}

function mapClipSource(raw: unknown, warnings: string[], label: string): ClipSource {
  if (typeof raw === 'string' && VALID_SOURCES.has(raw as ClipSource)) {
    return raw as ClipSource;
  }
  if (raw !== undefined) {
    warnings.push(`${label}: unknown source mapped to KEYBOARD.`);
  }
  return 'KEYBOARD';
}

function mapSensitivity(raw: unknown, warnings: string[], label: string): SensitivityLevel {
  if (typeof raw === 'string' && VALID_SENSITIVITIES.has(raw as SensitivityLevel)) {
    return raw as SensitivityLevel;
  }
  if (raw !== undefined) {
    warnings.push(`${label}: unknown sensitivity failed closed to SENSITIVE.`);
  }
  return 'SENSITIVE';
}

function mapLocale(raw: unknown, warnings: string[]): Locale {
  if (typeof raw === 'string') {
    const lower = raw.trim().toLowerCase();
    if (lower === 'bn' || lower.startsWith('bn-') || lower.startsWith('bn_')) return 'bn';
    if (lower === 'en' || lower.startsWith('en-') || lower.startsWith('en_')) return 'en';
    if (lower.length > 0) {
      warnings.push(`metadata.locale "${raw}" normalized to "en".`);
    }
  }
  return 'en';
}

function normalizeColorHex(raw: unknown, warnings: string[], label: string): string {
  if (typeof raw === 'string' && COLOR_HEX_RE.test(raw)) {
    return raw.toUpperCase();
  }
  warnings.push(`${label}: invalid colorHex defaulted to #0284C7.`);
  return '#0284C7';
}

function stripChecksumKey(obj: Record<string, unknown>): Record<string, unknown> {
  const clone = Object.create(null) as Record<string, unknown>;
  for (const key of Object.keys(obj)) {
    if (key === 'checksum') continue;
    clone[key] = obj[key];
  }
  return clone;
}

/** Input options for constructing a canonical `schemaVersion: 2` backup payload. */
export interface BuildBackupInput {
  clips: ClipItem[];
  notes: VaultNote[];
  tags: TagItem[];
  categories?: CategoryItem[];
  metadata?: Partial<BackupMetadata>;
  exportedAt?: number;
  app?: string;
}

/** Builds a normalized `BackupPayloadV2` with a full `SHA-256-JCS-V1` 64-hex checksum. */
export async function buildBackupPayload(data: BuildBackupInput): Promise<BackupPayloadV2> {
  const exportedAt = data.exportedAt ?? Date.now();
  const app = (data.app ?? 'NIRZOR Clipboard Studio').normalize('NFC');
  const categoriesSource = data.categories ?? DEFAULT_CATEGORIES;

  const clips: ClipItem[] = [];
  for (const clip of data.clips) {
    const text = clip.text.normalize('NFC');
    const normalizedHash = HEX64_RE.test(clip.normalizedHash)
      ? clip.normalizedHash.toLowerCase()
      : await computeNormalizedHash(text);
    const title = clip.title !== null ? clip.title.normalize('NFC') : null;
    const categoryId = clip.categoryId !== null ? clip.categoryId.normalize('NFC') : null;
    clips.push({
      id: clip.id,
      shortCode: clip.shortCode,
      text,
      normalizedHash,
      title,
      tags: normalizeTags(clip.tags),
      categoryId,
      source: VALID_SOURCES.has(clip.source) ? clip.source : 'KEYBOARD',
      createdAt: clip.createdAt,
      updatedAt: clip.updatedAt,
      pinned: clip.pinned,
      archived: clip.archived,
      sensitivity: VALID_SENSITIVITIES.has(clip.sensitivity) ? clip.sensitivity : 'SENSITIVE',
      syncState: clip.syncState,
      expiresAt: clip.expiresAt,
    });
  }

  const notes: VaultNote[] = data.notes.map((note) => ({
    id: note.id,
    title: note.title.normalize('NFC'),
    content: note.content.normalize('NFC'),
    tags: normalizeTags(note.tags),
    sourceClipId: note.sourceClipId,
    createdAt: note.createdAt,
    updatedAt: note.updatedAt,
    pinned: note.pinned,
    archived: note.archived,
    expiresAt: note.expiresAt,
  }));

  const tags: TagItem[] = data.tags.map((tag) => ({
    id: tag.id,
    name: tag.name.trim().toLowerCase().normalize('NFC'),
    colorHex: COLOR_HEX_RE.test(tag.colorHex) ? tag.colorHex.toUpperCase() : '#0284C7',
    createdAt: tag.createdAt,
  }));

  const categories: CategoryItem[] = categoriesSource.map((cat) => ({
    id: cat.id.normalize('NFC'),
    name: cat.name.normalize('NFC'),
    colorHex: COLOR_HEX_RE.test(cat.colorHex) ? cat.colorHex.toUpperCase() : '#0284C7',
    createdAt: cat.createdAt,
  }));

  const metadata: BackupMetadata = {
    platform: (data.metadata?.platform ?? 'ios-pwa').normalize('NFC'),
    appVersion: (data.metadata?.appVersion ?? '1.0.0').normalize('NFC'),
    encryptionEnvelope: (
      data.metadata?.encryptionEnvelope ?? 'NZCB-v2-PBKDF2-SHA256-AES256GCM'
    ).normalize('NFC'),
    locale: data.metadata?.locale === 'en' ? 'en' : 'bn',
  };

  const withoutChecksum = {
    schemaVersion: 2 as const,
    app,
    exportedAt,
    checksumAlgorithm: 'SHA-256-JCS-V1' as const,
    clipCount: clips.length,
    noteCount: notes.length,
    tagCount: tags.length,
    categoryCount: categories.length,
    clips,
    notes,
    tags,
    categories,
    metadata,
  };

  const checksum = await sha256Hex(canonicalizeJson(withoutChecksum));
  return { ...withoutChecksum, checksum };
}

function fail(
  error: string,
  warnings: string[] = [],
  schemaVersion?: 1 | 2,
  checksumValid?: boolean,
): BackupVerificationResult {
  return {
    valid: false,
    schemaVersion,
    isLegacyV1: schemaVersion === 1,
    checksumValid,
    warnings,
    error,
  };
}

async function validateAndNormalizeClip(
  item: unknown,
  index: number,
  isV1: boolean,
  warnings: string[],
): Promise<{ clip?: ClipItem; error?: string }> {
  const label = `clips[${index}]`;
  if (!isPlainObject(item)) return { error: `${label} must be an object.` };

  if (typeof item.id !== 'string' || item.id.trim().length === 0) {
    return { error: `${label}.id must be a non-empty string.` };
  }
  if (typeof item.text !== 'string') {
    return { error: `${label}.text must be a string.` };
  }
  if (!isSafeNonNegInt(item.createdAt) || !isSafeNonNegInt(item.updatedAt)) {
    return { error: `${label} timestamps must be non-negative safe integers.` };
  }
  if (typeof item.pinned !== 'boolean' || typeof item.archived !== 'boolean') {
    return { error: `${label}.pinned and archived must be booleans.` };
  }

  let shortCode: string;
  if (typeof item.shortCode === 'string' && item.shortCode.trim().length > 0) {
    shortCode = item.shortCode;
  } else if (isV1) {
    shortCode = generateShortCode(item.id);
    warnings.push(`${label}: missing shortCode regenerated.`);
  } else {
    return { error: `${label}.shortCode must be a non-empty string.` };
  }

  let tags: string[];
  if (item.tags === undefined && isV1) {
    tags = [];
  } else if (isStringArray(item.tags)) {
    tags = normalizeTags(item.tags);
  } else {
    return { error: `${label}.tags must be an array of strings.` };
  }

  if (item.title !== undefined && item.title !== null && typeof item.title !== 'string') {
    return { error: `${label}.title must be a string or null.` };
  }
  if (
    item.categoryId !== undefined &&
    item.categoryId !== null &&
    typeof item.categoryId !== 'string'
  ) {
    return { error: `${label}.categoryId must be a string or null.` };
  }
  if (
    item.expiresAt !== undefined &&
    item.expiresAt !== null &&
    !isSafeNonNegInt(item.expiresAt)
  ) {
    return { error: `${label}.expiresAt must be a non-negative safe integer or null.` };
  }

  let normalizedHash: string;
  if (typeof item.normalizedHash === 'string' && HEX64_RE.test(item.normalizedHash)) {
    normalizedHash = item.normalizedHash.toLowerCase();
  } else {
    normalizedHash = await computeNormalizedHash(item.text);
    warnings.push(`${label}: normalizedHash recomputed to 64-hex SHA-256.`);
  }

  const sensitivity =
    item.sensitivity === undefined && isV1
      ? 'NORMAL'
      : mapSensitivity(item.sensitivity, warnings, label);
  const source =
    item.source === undefined && isV1 ? 'KEYBOARD' : mapClipSource(item.source, warnings, label);

  if (item.syncState !== undefined && item.syncState !== 'LOCAL_ONLY') {
    const syncLabel =
      typeof item.syncState === 'string' ||
      typeof item.syncState === 'number' ||
      typeof item.syncState === 'boolean' ||
      item.syncState === null
        ? String(item.syncState)
        : typeof item.syncState;
    warnings.push(`${label}: syncState reset from ${syncLabel} to LOCAL_ONLY.`);
  }

  return {
    clip: {
      id: item.id,
      shortCode,
      text: item.text.normalize('NFC'),
      normalizedHash,
      title: typeof item.title === 'string' ? item.title.normalize('NFC') : null,
      tags,
      categoryId: typeof item.categoryId === 'string' ? item.categoryId.normalize('NFC') : null,
      source,
      createdAt: item.createdAt,
      updatedAt: item.updatedAt,
      pinned: item.pinned,
      archived: item.archived,
      sensitivity,
      syncState: 'LOCAL_ONLY',
      expiresAt: typeof item.expiresAt === 'number' ? item.expiresAt : null,
    },
  };
}

function validateAndNormalizeNote(
  item: unknown,
  index: number,
  isV1: boolean,
): { note?: VaultNote; error?: string } {
  const label = `notes[${index}]`;
  if (!isPlainObject(item)) return { error: `${label} must be an object.` };

  if (typeof item.id !== 'string' || item.id.trim().length === 0) {
    return { error: `${label}.id must be a non-empty string.` };
  }
  if (typeof item.title !== 'string') {
    return { error: `${label}.title must be a string.` };
  }
  if (typeof item.content !== 'string') {
    return { error: `${label}.content must be a string.` };
  }
  if (!isSafeNonNegInt(item.createdAt) || !isSafeNonNegInt(item.updatedAt)) {
    return { error: `${label} timestamps must be non-negative safe integers.` };
  }
  if (typeof item.pinned !== 'boolean' || typeof item.archived !== 'boolean') {
    return { error: `${label}.pinned and archived must be booleans.` };
  }

  let tags: string[];
  if (item.tags === undefined && isV1) {
    tags = [];
  } else if (isStringArray(item.tags)) {
    tags = normalizeTags(item.tags);
  } else {
    return { error: `${label}.tags must be an array of strings.` };
  }

  if (
    item.sourceClipId !== undefined &&
    item.sourceClipId !== null &&
    typeof item.sourceClipId !== 'string'
  ) {
    return { error: `${label}.sourceClipId must be a string or null.` };
  }
  if (
    item.expiresAt !== undefined &&
    item.expiresAt !== null &&
    !isSafeNonNegInt(item.expiresAt)
  ) {
    return { error: `${label}.expiresAt must be a non-negative safe integer or null.` };
  }

  return {
    note: {
      id: item.id,
      title: item.title.normalize('NFC'),
      content: item.content.normalize('NFC'),
      tags,
      sourceClipId: typeof item.sourceClipId === 'string' ? item.sourceClipId : null,
      createdAt: item.createdAt,
      updatedAt: item.updatedAt,
      pinned: item.pinned,
      archived: item.archived,
      expiresAt: typeof item.expiresAt === 'number' ? item.expiresAt : null,
    },
  };
}

function validateAndNormalizeTag(
  item: unknown,
  index: number,
  warnings: string[],
): { tag?: TagItem; error?: string } {
  const label = `tags[${index}]`;
  if (!isPlainObject(item)) return { error: `${label} must be an object.` };
  if (typeof item.id !== 'string' || item.id.trim().length === 0) {
    return { error: `${label}.id must be a non-empty string.` };
  }
  if (typeof item.name !== 'string' || item.name.trim().length === 0) {
    return { error: `${label}.name must be a non-empty string.` };
  }
  if (item.colorHex !== undefined && typeof item.colorHex !== 'string') {
    return { error: `${label}.colorHex must be a string.` };
  }
  if (!isSafeNonNegInt(item.createdAt)) {
    return { error: `${label}.createdAt must be a non-negative safe integer.` };
  }

  return {
    tag: {
      id: item.id,
      name: item.name.trim().toLowerCase().normalize('NFC'),
      colorHex: normalizeColorHex(item.colorHex, warnings, label),
      createdAt: item.createdAt,
    },
  };
}

function validateAndNormalizeCategory(
  item: unknown,
  index: number,
  warnings: string[],
): { category?: CategoryItem; error?: string } {
  const label = `categories[${index}]`;
  if (!isPlainObject(item)) return { error: `${label} must be an object.` };
  if (typeof item.id !== 'string' || item.id.trim().length === 0) {
    return { error: `${label}.id must be a non-empty string.` };
  }
  if (typeof item.name !== 'string' || item.name.trim().length === 0) {
    return { error: `${label}.name must be a non-empty string.` };
  }
  if (item.colorHex !== undefined && typeof item.colorHex !== 'string') {
    return { error: `${label}.colorHex must be a string.` };
  }
  if (!isSafeNonNegInt(item.createdAt)) {
    return { error: `${label}.createdAt must be a non-negative safe integer.` };
  }

  return {
    category: {
      id: item.id.normalize('NFC'),
      name: item.name.normalize('NFC'),
      colorHex: normalizeColorHex(item.colorHex, warnings, label),
      createdAt: item.createdAt,
    },
  };
}

async function verifyV2(raw: Record<string, unknown>): Promise<BackupVerificationResult> {
  const warnings: string[] = [];

  if (raw.checksumAlgorithm !== 'SHA-256-JCS-V1') {
    return fail('Unsupported or missing checksumAlgorithm (expected SHA-256-JCS-V1).', warnings, 2, false);
  }
  if (typeof raw.checksum !== 'string' || !HEX64_RE.test(raw.checksum)) {
    return fail('Invalid or missing 64-hex SHA-256 checksum.', warnings, 2, false);
  }

  // CRITICAL: Hash the RAW input object (excluding ONLY top-level `checksum`)
  // BEFORE injecting defaults for optional fields (`categories`, `categoryCount`, `metadata`).
  let canonicalRaw: string;
  try {
    canonicalRaw = canonicalizeJson(stripChecksumKey(raw));
  } catch (err) {
    return fail(
      err instanceof Error ? err.message : 'Failed to canonicalize backup JSON.',
      warnings,
      2,
      false,
    );
  }

  const computedChecksum = await sha256Hex(canonicalRaw);
  if (computedChecksum !== raw.checksum.toLowerCase()) {
    return fail('Checksum mismatch: backup JSON was modified or corrupted.', warnings, 2, false);
  }

  if (typeof raw.app !== 'string' || raw.app.trim().length === 0) {
    return fail('app must be a non-empty string.', warnings, 2, true);
  }
  if (!isSafeNonNegInt(raw.exportedAt)) {
    return fail('exportedAt must be a non-negative safe integer.', warnings, 2, true);
  }

  if (!Array.isArray(raw.clips) || !Array.isArray(raw.notes) || !Array.isArray(raw.tags)) {
    return fail('clips, notes, and tags must be arrays in schemaVersion 2.', warnings, 2, true);
  }

  if (raw.clipCount !== raw.clips.length) {
    return fail('clipCount does not match clips.length.', warnings, 2, true);
  }
  if (raw.noteCount !== raw.notes.length) {
    return fail('noteCount does not match notes.length.', warnings, 2, true);
  }
  if (raw.tagCount !== raw.tags.length) {
    return fail('tagCount does not match tags.length.', warnings, 2, true);
  }

  let rawCategories: unknown[] = [];
  if (raw.categories !== undefined) {
    if (!Array.isArray(raw.categories)) {
      return fail('categories must be an array when present.', warnings, 2, true);
    }
    rawCategories = raw.categories;
  }
  if (raw.categoryCount !== undefined) {
    if (!isSafeNonNegInt(raw.categoryCount) || raw.categoryCount !== rawCategories.length) {
      return fail('categoryCount does not match categories.length.', warnings, 2, true);
    }
  }

  const clips: ClipItem[] = [];
  for (let i = 0; i < raw.clips.length; i++) {
    const res = await validateAndNormalizeClip(raw.clips[i], i, false, warnings);
    if (res.error || !res.clip) return fail(res.error ?? 'Invalid clip.', warnings, 2, true);
    clips.push(res.clip);
  }

  const notes: VaultNote[] = [];
  for (let i = 0; i < raw.notes.length; i++) {
    const res = validateAndNormalizeNote(raw.notes[i], i, false);
    if (res.error || !res.note) return fail(res.error ?? 'Invalid note.', warnings, 2, true);
    notes.push(res.note);
  }

  const tags: TagItem[] = [];
  for (let i = 0; i < raw.tags.length; i++) {
    const res = validateAndNormalizeTag(raw.tags[i], i, warnings);
    if (res.error || !res.tag) return fail(res.error ?? 'Invalid tag.', warnings, 2, true);
    tags.push(res.tag);
  }

  const categories: CategoryItem[] = [];
  for (let i = 0; i < rawCategories.length; i++) {
    const res = validateAndNormalizeCategory(rawCategories[i], i, warnings);
    if (res.error || !res.category) {
      return fail(res.error ?? 'Invalid category.', warnings, 2, true);
    }
    categories.push(res.category);
  }

  let metadata: BackupMetadata;
  if (raw.metadata === undefined) {
    metadata = {
      platform: 'unknown',
      appVersion: '0.0.0',
      encryptionEnvelope: 'NZCB-v2-PBKDF2-SHA256-AES256GCM',
      locale: 'en',
    };
  } else if (isPlainObject(raw.metadata)) {
    metadata = {
      platform: typeof raw.metadata.platform === 'string' ? raw.metadata.platform : 'unknown',
      appVersion: typeof raw.metadata.appVersion === 'string' ? raw.metadata.appVersion : '0.0.0',
      encryptionEnvelope:
        typeof raw.metadata.encryptionEnvelope === 'string'
          ? raw.metadata.encryptionEnvelope
          : 'NZCB-v2-PBKDF2-SHA256-AES256GCM',
      locale: mapLocale(raw.metadata.locale, warnings),
    };
  } else {
    return fail('metadata must be an object when present.', warnings, 2, true);
  }

  const payload: BackupPayloadV2 = {
    schemaVersion: 2,
    app: raw.app,
    exportedAt: raw.exportedAt,
    checksumAlgorithm: 'SHA-256-JCS-V1',
    clipCount: clips.length,
    noteCount: notes.length,
    tagCount: tags.length,
    categoryCount: categories.length,
    clips,
    notes,
    tags,
    categories,
    metadata,
    checksum: computedChecksum,
  };

  return {
    valid: true,
    schemaVersion: 2,
    isLegacyV1: false,
    checksumValid: true,
    payload,
    warnings,
  };
}

async function verifyLegacyV1(raw: Record<string, unknown>): Promise<BackupVerificationResult> {
  const warnings: string[] = [
    'Legacy v1 backup uses a truncated 16-hex SHA-256 checksum (read-only migration import).',
  ];

  if (typeof raw.app !== 'string' || raw.app.trim().length === 0) {
    return fail('app must be a non-empty string.', warnings, 1, false);
  }
  if (!isSafeNonNegInt(raw.exportedAt)) {
    return fail('exportedAt must be a non-negative safe integer.', warnings, 1, false);
  }
  if (!Array.isArray(raw.clips) || !Array.isArray(raw.notes)) {
    return fail('clips and notes must be arrays in schemaVersion 1.', warnings, 1, false);
  }
  if (raw.clipCount !== raw.clips.length) {
    return fail('clipCount does not match clips.length.', warnings, 1, false);
  }
  if (raw.noteCount !== raw.notes.length) {
    return fail('noteCount does not match notes.length.', warnings, 1, false);
  }
  if (typeof raw.checksum !== 'string' || !HEX16_RE.test(raw.checksum)) {
    return fail('Invalid or missing 16-hex legacy v1 checksum.', warnings, 1, false);
  }

  const rawConcat = `${JSON.stringify(raw.clips)}${JSON.stringify(raw.notes)}`;
  const target = raw.checksum.toLowerCase();
  const digestStandard = (await sha256Hex(rawConcat)).slice(0, 16);

  let checksumMatched = digestStandard === target;
  if (!checksumMatched && rawConcat.includes('/')) {
    // Android `org.json.JSONArray.toString()` escapes `/` as `\/`.
    const orgJsonEscaped = rawConcat.replace(/\//g, '\\/');
    const digestOrgJson = (await sha256Hex(orgJsonEscaped)).slice(0, 16);
    if (digestOrgJson === target) {
      checksumMatched = true;
      warnings.push('Matched legacy v1 checksum using Android org.json \\/ escaping.');
    }
  }

  if (!checksumMatched) {
    return fail('Legacy v1 checksum mismatch.', warnings, 1, false);
  }

  const clips: ClipItem[] = [];
  for (let i = 0; i < raw.clips.length; i++) {
    const res = await validateAndNormalizeClip(raw.clips[i], i, true, warnings);
    if (res.error || !res.clip) return fail(res.error ?? 'Invalid legacy clip.', warnings, 1, true);
    clips.push(res.clip);
  }

  const notes: VaultNote[] = [];
  for (let i = 0; i < raw.notes.length; i++) {
    const res = validateAndNormalizeNote(raw.notes[i], i, true);
    if (res.error || !res.note) return fail(res.error ?? 'Invalid legacy note.', warnings, 1, true);
    notes.push(res.note);
  }

  const payload: BackupPayloadV2 = {
    schemaVersion: 2,
    app: raw.app,
    exportedAt: raw.exportedAt,
    checksumAlgorithm: 'SHA-256-JCS-V1',
    clipCount: clips.length,
    noteCount: notes.length,
    tagCount: 0,
    categoryCount: 0,
    clips,
    notes,
    tags: [],
    categories: [],
    metadata: {
      platform: 'android-legacy-v1',
      appVersion: '1.0.0',
      encryptionEnvelope: 'NONE',
      locale: 'en',
    },
    checksum: await sha256Hex(
      canonicalizeJson({
        schemaVersion: 2,
        app: raw.app,
        exportedAt: raw.exportedAt,
        checksumAlgorithm: 'SHA-256-JCS-V1',
        clipCount: clips.length,
        noteCount: notes.length,
        tagCount: 0,
        categoryCount: 0,
        clips,
        notes,
        tags: [],
        categories: [],
        metadata: {
          platform: 'android-legacy-v1',
          appVersion: '1.0.0',
          encryptionEnvelope: 'NONE',
          locale: 'en',
        },
      }),
    ),
  };

  return {
    valid: true,
    schemaVersion: 1,
    isLegacyV1: true,
    checksumValid: true,
    payload,
    warnings,
  };
}

/**
 * Verifies an untrusted parsed JSON backup payload strictly before any IndexedDB write.
 * Supports `schemaVersion: 2` (`SHA-256-JCS-V1`) and read-only legacy `schemaVersion: 1`.
 */
export async function verifyBackupPayload(raw: unknown): Promise<BackupVerificationResult> {
  if (!isPlainObject(raw)) {
    return fail('Backup payload must be a JSON object.');
  }

  const version = raw.schemaVersion;
  if (typeof version !== 'number' || !Number.isInteger(version)) {
    return fail('schemaVersion must be integer 1 or 2.');
  }
  if (version === 2) {
    return verifyV2(raw);
  }
  if (version === 1) {
    return verifyLegacyV1(raw);
  }
  return fail(`Unsupported schemaVersion: ${version}.`);
}
