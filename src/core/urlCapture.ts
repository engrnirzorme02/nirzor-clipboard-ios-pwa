/**
 * Pure, browser-safe RFC 3986 URL capture parser for iOS Shortcuts.
 *
 * CRITICAL: Never uses `URLSearchParams`, because `URLSearchParams` turns literal `+`
 * into spaces and silently corrupts Bangladesh `+880` phone numbers and base64 payloads.
 */

import type { CaptureIntent } from '../types';

const MAX_CAPTURE_PARAMS = 20;
const MAX_CAPTURE_TEXT_CHARS = 16_384;
const MAX_CAPTURE_TITLE_CHARS = 120;
const MAX_CAPTURE_TAGS = 10;
const MAX_CAPTURE_SOURCE_CHARS = 40;
const MIN_EXPIRES_SECONDS = 60;
const MAX_EXPIRES_SECONDS = 365 * 24 * 60 * 60;

const PERCENT_SEQUENCE_RE = /(?:%[0-9a-fA-F]{2})+/g;
const SHORTCUT_PLACEHOLDER_RE = /^(?:\[[^\]]+\]|\{\{[^}]+\}\})$/;

/** Options for building a ready-to-paste iOS Shortcuts URL template. */
export interface ShortcutUrlOptions {
  textPlaceholder?: string;
  action?: 'save' | 'new' | 'paste';
  title?: string;
  category?: string;
  tags?: string[];
  source?: string;
  pin?: boolean;
  sensitive?: boolean;
  expiresIn?: string;
  autoSave?: boolean;
  useFragment?: boolean;
}

function safeDecodeURIComponent(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    // Fallback decodes valid percent-encoded UTF-8 sequences while preserving malformed `%` verbatim.
    return value.replace(PERCENT_SEQUENCE_RE, (chunk) => {
      try {
        return decodeURIComponent(chunk);
      } catch {
        return chunk;
      }
    });
  }
}

function sliceSafeCodeUnits(value: string, maxUnits: number): string {
  if (value.length <= maxUnits) return value;
  const endCode = value.charCodeAt(maxUnits - 1);
  // Avoid splitting a UTF-16 surrogate pair.
  if (endCode >= 0xd800 && endCode <= 0xdbff) {
    return value.slice(0, maxUnits - 1);
  }
  return value.slice(0, maxUnits);
}

/**
 * Parses `key=value&...` strictly per RFC 3986 without turning `+` into spaces.
 * Caps parameter count at 20, normalizes `\r\n`→`\n`, and NFC-normalizes values.
 */
export function parseRawParams(raw: string): Map<string, string> {
  const result = new Map<string, string>();
  let cleaned = raw;
  if (cleaned.startsWith('#') || cleaned.startsWith('?')) {
    cleaned = cleaned.slice(1);
  }
  if (cleaned.length === 0) return result;

  const segments = cleaned.split('&');
  let processed = 0;

  for (const segment of segments) {
    if (segment.length === 0) continue;
    if (processed >= MAX_CAPTURE_PARAMS) break;
    processed++;

    const eqIndex = segment.indexOf('=');
    const rawKey = eqIndex === -1 ? segment : segment.slice(0, eqIndex);
    const rawValue = eqIndex === -1 ? '' : segment.slice(eqIndex + 1);

    const key = safeDecodeURIComponent(rawKey).trim().normalize('NFC');
    if (key.length === 0) continue;

    const value = safeDecodeURIComponent(rawValue).replace(/\r\n?/g, '\n').normalize('NFC');
    const existing = result.get(key);
    if (existing === undefined || (existing.length === 0 && value.length > 0)) {
      result.set(key, value);
    }
  }

  return result;
}

function parseBooleanFlag(raw: string | undefined): boolean | null {
  if (raw === undefined) return null;
  const normalized = raw.trim().toLowerCase();
  if (normalized === '1' || normalized === 'true') return true;
  if (normalized === '0' || normalized === 'false') return false;
  return null;
}

function parseExpiresAt(raw: string | undefined, now: number): number | null {
  if (raw === undefined) return null;
  const trimmed = raw.trim().toLowerCase();
  if (trimmed.length === 0) return null;

  let seconds: number;
  const unitMatch = /^(\d+)\s*([smhd])$/.exec(trimmed);
  if (unitMatch) {
    const amount = Number(unitMatch[1]);
    const unit = unitMatch[2];
    const mult =
      unit === 's' ? 1 : unit === 'm' ? 60 : unit === 'h' ? 3600 : 86_400;
    seconds = amount * mult;
  } else if (/^\d+$/.test(trimmed)) {
    seconds = Number(trimmed);
  } else {
    return null;
  }

  if (!Number.isFinite(seconds)) return null;
  const clamped = Math.min(MAX_EXPIRES_SECONDS, Math.max(MIN_EXPIRES_SECONDS, Math.trunc(seconds)));
  return now + clamped * 1000;
}

function extractTagsParam(raw: string | undefined): string[] {
  if (raw === undefined || raw.length === 0) return [];
  const tags: string[] = [];
  const seen = new Set<string>();
  for (const part of raw.split(',')) {
    const norm = part.trim().toLowerCase().normalize('NFC');
    if (norm.length === 0 || seen.has(norm)) continue;
    seen.add(norm);
    tags.push(norm);
    if (tags.length >= MAX_CAPTURE_TAGS) break;
  }
  return tags;
}

function extractHashCandidate(hash: string): string | null {
  if (hash.length === 0) return null;
  const stripped = hash.startsWith('#') ? hash.slice(1) : hash;
  if (stripped.startsWith('/capture?')) {
    return stripped.slice('/capture?'.length);
  }
  if (stripped.startsWith('capture?')) {
    return stripped.slice('capture?'.length);
  }
  if (stripped.includes('=')) {
    return stripped;
  }
  return null;
}

function extractSearchCandidate(search: string): string | null {
  if (search.length === 0) return null;
  const stripped = search.startsWith('?') ? search.slice(1) : search;
  return stripped.includes('=') ? stripped : null;
}

function hasCaptureKey(params: Map<string, string>): boolean {
  return params.has('action') || params.has('text');
}

/**
 * Parses capture intent from URL hash fragment (preferred for privacy) or query string.
 * Supports `#action=save&text=...`, `#text=...`, `#/capture?...`, `?action=save&...`, `?text=...`.
 */
export function parseCaptureLocation(
  search: string,
  hash: string,
  now: number = Date.now(),
): CaptureIntent | null {
  const hashCandidate = extractHashCandidate(hash);
  let params: Map<string, string> | null = null;
  if (hashCandidate !== null) {
    const hashParams = parseRawParams(hashCandidate);
    if (hasCaptureKey(hashParams)) {
      params = hashParams;
    }
  }
  if (params === null) {
    const searchCandidate = extractSearchCandidate(search);
    if (searchCandidate !== null) {
      const searchParams = parseRawParams(searchCandidate);
      if (searchParams.size > 0) {
        params = searchParams;
      }
    }
  }
  if (params === null || params.size === 0) return null;

  const rawAction = (params.get('action') ?? '').trim().toLowerCase();
  const hasText = params.has('text');

  let action: 'save' | 'new' | 'paste';
  if (rawAction === 'save' || rawAction === 'new' || rawAction === 'paste') {
    action = rawAction;
  } else if (rawAction.length === 0 && hasText) {
    action = 'save';
  } else {
    return null;
  }

  const fullText = params.get('text') ?? '';
  const truncated = fullText.length > MAX_CAPTURE_TEXT_CHARS;
  const text = truncated ? sliceSafeCodeUnits(fullText, MAX_CAPTURE_TEXT_CHARS) : fullText;

  const title = sliceSafeCodeUnits((params.get('title') ?? '').trim(), MAX_CAPTURE_TITLE_CHARS);
  const rawCategory = (params.get('category') ?? '').trim().toLowerCase().normalize('NFC');
  const category = rawCategory.length > 0 ? rawCategory : null;
  const tags = extractTagsParam(params.get('tags'));
  const rawSource = (params.get('source') ?? '').trim();
  const source =
    rawSource.length > 0 ? sliceSafeCodeUnits(rawSource, MAX_CAPTURE_SOURCE_CHARS) : 'shortcut';

  const pin = parseBooleanFlag(params.get('pin')) === true;
  const sensitive = parseBooleanFlag(params.get('sensitive'));
  const expiresAt = parseExpiresAt(params.get('expiresIn')?.trim() || params.get('ttl'), now);
  const autoSave = parseBooleanFlag(params.get('autoSave')) === true;

  return {
    action,
    text,
    title,
    category,
    tags,
    source,
    pin,
    sensitive,
    expiresAt,
    autoSave,
    truncated,
  };
}

/** Builds a Shortcut URL template, defaulting to the privacy-safe `#` fragment. */
export function buildShortcutUrl(baseUrl: string, opts: ShortcutUrlOptions = {}): string {
  const hashPos = baseUrl.indexOf('#');
  const queryPos = baseUrl.indexOf('?');
  let cutPos = baseUrl.length;
  if (hashPos !== -1) cutPos = Math.min(cutPos, hashPos);
  if (queryPos !== -1) cutPos = Math.min(cutPos, queryPos);
  const cleanBase = baseUrl.slice(0, cutPos);

  const action = opts.action ?? 'save';
  const useFragment = opts.useFragment ?? true;
  const parts: string[] = [`action=${encodeURIComponent(action)}`];

  if (opts.textPlaceholder !== undefined && opts.textPlaceholder.length > 0) {
    const encoded = SHORTCUT_PLACEHOLDER_RE.test(opts.textPlaceholder)
      ? opts.textPlaceholder
      : encodeURIComponent(opts.textPlaceholder);
    parts.push(`text=${encoded}`);
  }
  if (opts.title !== undefined && opts.title.length > 0) {
    parts.push(`title=${encodeURIComponent(opts.title)}`);
  }
  if (opts.category !== undefined && opts.category.length > 0) {
    parts.push(`category=${encodeURIComponent(opts.category)}`);
  }
  if (opts.tags !== undefined && opts.tags.length > 0) {
    const normalizedTags = opts.tags
      .map((tag) => tag.trim().toLowerCase().normalize('NFC'))
      .filter((tag) => tag.length > 0)
      .slice(0, MAX_CAPTURE_TAGS);
    if (normalizedTags.length > 0) {
      parts.push(`tags=${encodeURIComponent(normalizedTags.join(','))}`);
    }
  }
  if (opts.source !== undefined && opts.source.length > 0) {
    parts.push(`source=${encodeURIComponent(opts.source)}`);
  }
  if (opts.pin === true) {
    parts.push('pin=1');
  }
  if (opts.sensitive === true) {
    parts.push('sensitive=1');
  } else if (opts.sensitive === false) {
    parts.push('sensitive=0');
  }
  if (opts.expiresIn !== undefined && opts.expiresIn.length > 0) {
    parts.push(`expiresIn=${encodeURIComponent(opts.expiresIn)}`);
  }
  if (opts.autoSave === true) {
    parts.push('autoSave=1');
  }

  return `${cleanBase}${useFragment ? '#' : '?'}${parts.join('&')}`;
}

/** Synchronously removes capture payloads from the browser address bar and history entry. */
export function scrubCaptureUrl(): void {
  if (typeof window === 'undefined' || !window.location || !window.history?.replaceState) {
    return;
  }
  if (window.location.search.length > 0 || window.location.hash.length > 0) {
    window.history.replaceState(null, '', window.location.pathname);
  }
}
