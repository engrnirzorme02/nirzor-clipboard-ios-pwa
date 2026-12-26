/**
 * Pure, browser-safe, ReDoS-safe local smart entity detector.
 *
 * Uses linear scanning and bounded character classes so hostile 100k+ char inputs
 * complete in milliseconds on mobile WebKit (iPhone 11).
 */

import type {
  BuiltInCategoryId,
  DetectedEntity,
  DetectionResult,
  SensitivityLevel,
} from '../types';

const MAX_ENTITIES_PER_TYPE = 20;
const MAX_JSON_PARSE_LENGTH = 100_000;
const MAX_TITLE_CODE_POINTS = 45;
const OTP_TTL_MS = 10 * 60 * 1000;

const BD_OPERATORS: Record<string, string> = {
  '13': 'BD · Grameenphone',
  '14': 'BD · Banglalink',
  '15': 'BD · Teletalk',
  '16': 'BD · Airtel',
  '17': 'BD · Grameenphone',
  '18': 'BD · Robi',
  '19': 'BD · Banglalink',
};

const EN_OTP_KEYWORD_RE =
  /\b(?:otp|one[\s-]time(?:\s+(?:password|passcode|code))?|verification\s+code|verify\s+code|security\s+code|login\s+code|auth(?:entication)?\s+code|passcode|verify|verification|code|pin|2fa|mfa|tfa)\b/i;

const BN_OTP_KEYWORDS = [
  'ওটিপি',
  'কোড',
  'ভেরিফিকেশন',
  'পিন',
  'পাসকোড',
  'যাচাই',
  'সুরক্ষা কোড',
  'ওয়ান টাইম',
  'ওয়ান টাইম',
];

const SECRET_PREFIXES = [
  { prefix: 'sk_live_', minTail: 6, label: 'API Key (live)' },
  { prefix: 'sk_test_', minTail: 6, label: 'API Key (test)' },
  { prefix: 'sk-proj-', minTail: 6, label: 'API Key' },
  { prefix: 'sk-ant-', minTail: 6, label: 'API Key' },
  { prefix: 'ghp_', minTail: 6, label: 'GitHub Token' },
  { prefix: 'github_pat_', minTail: 6, label: 'GitHub PAT' },
  { prefix: 'AIza', minTail: 8, label: 'API Key' },
] as const;

const PEM_BEGIN_MARKERS = [
  '-----BEGIN PRIVATE KEY-----',
  '-----BEGIN RSA PRIVATE KEY-----',
  '-----BEGIN EC PRIVATE KEY-----',
  '-----BEGIN OPENSSH PRIVATE KEY-----',
  '-----BEGIN ENCRYPTED PRIVATE KEY-----',
  '-----BEGIN DSA PRIVATE KEY-----',
  '-----BEGIN PGP PRIVATE KEY BLOCK-----',
] as const;

const MAX_SECRET_VALUE_LENGTH = 256;

const SECRET_ASSIGNMENT_PATTERNS: ReadonlyArray<{ re: RegExp; label: string }> = [
  { re: /\bbearer\s+[A-Za-z0-9._\-~+/=]{8,}/i, label: 'Bearer Token' },
  { re: /\b(?:client_secret|secret)['"`]?\s*[:=]\s*['"`]?[^\s,;'"`]{1,}/i, label: 'Secret' },
  { re: /\b(?:api_key|api-key|apikey)['"`]?\s*[:=]\s*['"`]?[^\s,;'"`]{4,}/i, label: 'API Key' },
  { re: /\b(?:password|passwd|passphrase)['"`]?\s*[:=]\s*['"`]?[^\s,;'"`]{1,}/i, label: 'Password' },
  { re: /\bprivate_key['"`]?\s*[:=]\s*['"`]?[^\s,;'"`]{4,}/i, label: 'Private Key' },
  { re: /\b(?:access_token|auth_token|token)['"`]?\s*[:=]\s*['"`]?[^\s,;'"`]{4,}/i, label: 'Token' },
  { re: /\bcv[vc]\s*[:=]\s*\d{3,4}\b/i, label: 'CVV' },
  { re: /\bcv[vc]\s+\d{3,4}\b/i, label: 'CVV' },
];

const RGB_COLOR_RE =
  /\brgba?\(\s*(\d{1,3})\s*,\s*(\d{1,3})\s*,\s*(\d{1,3})(?:\s*,\s*(0|1|0?\.\d{1,4}|1\.0{1,4}))?\s*\)/gi;

const HEX_COLOR_RE = /#(?:[0-9a-fA-F]{8}|[0-9a-fA-F]{6}|[0-9a-fA-F]{4}|[0-9a-fA-F]{3})\b/g;

const CURRENCY_CHARS = new Set(['$', '৳', '€', '£', '₹', '¥']);

interface Span {
  start: number;
  end: number;
}

/** Converts Bengali Unicode digits (`০`–`৯`) to ASCII digits (`0`–`9`). */
export function normalizeBengaliDigits(s: string): string {
  let out = '';
  for (let i = 0; i < s.length; i++) {
    const code = s.charCodeAt(i);
    if (code >= 0x09e6 && code <= 0x09ef) {
      out += String.fromCharCode(code - 0x09e6 + 0x30);
    } else {
      out += s[i] ?? '';
    }
  }
  return out;
}

/**
 * Validates an external URL via `new URL()`, permitting only `http:`, `https:`, and `ftp:`.
 * Strictly rejects `javascript:`, `data:`, `vbscript:`, `file:`, malformed schemes, and hostless URLs.
 */
export function isSafeExternalUrl(raw: string): string | null {
  const candidate = raw.trim();
  if (candidate.length === 0 || candidate.length > 8192) return null;

  for (let i = 0; i < candidate.length; i++) {
    const code = candidate.charCodeAt(i);
    if (code <= 0x20 || code === 0x7f) return null;
  }

  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    return null;
  }

  const protocol = parsed.protocol.toLowerCase();
  if (protocol !== 'http:' && protocol !== 'https:' && protocol !== 'ftp:') {
    return null;
  }
  if (parsed.hostname.length === 0) {
    return null;
  }

  return parsed.href;
}

/** Generates a concise display title from the first non-blank line (capped at 45 code points + `"..."`). */
export function generateClipTitle(text: string): string | null {
  const normalized = text.normalize('NFC').replace(/\r\n?/g, '\n');
  const lines = normalized.split('\n');
  for (const line of lines) {
    const trimmed = line.trim();
    if (trimmed.length === 0) continue;
    const codePoints = Array.from(trimmed);
    if (codePoints.length <= MAX_TITLE_CODE_POINTS) {
      return trimmed;
    }
    return `${codePoints.slice(0, MAX_TITLE_CODE_POINTS).join('')}...`;
  }
  return null;
}

function isAsciiLetter(code: number): boolean {
  return (code >= 0x41 && code <= 0x5a) || (code >= 0x61 && code <= 0x7a);
}

function isAsciiDigit(code: number): boolean {
  return code >= 0x30 && code <= 0x39;
}

function isAsciiAlnum(code: number): boolean {
  return isAsciiLetter(code) || isAsciiDigit(code);
}

function isEmailLocalChar(code: number): boolean {
  return (
    isAsciiAlnum(code) ||
    code === 0x2e || // .
    code === 0x5f || // _
    code === 0x25 || // %
    code === 0x2b || // +
    code === 0x2d // -
  );
}

function isEmailDomainChar(code: number): boolean {
  return isAsciiAlnum(code) || code === 0x2e || code === 0x2d;
}

function isTokenChar(code: number): boolean {
  return (
    isAsciiAlnum(code) ||
    code === 0x5f || // _
    code === 0x2d // -
  );
}

function isBase64UrlChar(code: number): boolean {
  return isAsciiAlnum(code) || code === 0x2d || code === 0x5f;
}

function isWhitespaceCode(code: number): boolean {
  return (
    code === 0x20 ||
    code === 0x09 ||
    code === 0x0a ||
    code === 0x0d ||
    code === 0x0c ||
    code === 0x0b ||
    code === 0xa0
  );
}

function isInsideSpans(pos: number, spans: readonly Span[]): boolean {
  for (const span of spans) {
    if (pos >= span.start && pos < span.end) return true;
  }
  return false;
}

function stripTrailingUrlPunct(raw: string): string {
  let parenBalance = 0;
  let bracketBalance = 0;
  let braceBalance = 0;
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if (ch === '(') parenBalance++;
    else if (ch === ')') parenBalance--;
    else if (ch === '[') bracketBalance++;
    else if (ch === ']') bracketBalance--;
    else if (ch === '{') braceBalance++;
    else if (ch === '}') braceBalance--;
  }

  let end = raw.length;
  while (end > 0) {
    const ch = raw[end - 1];
    if (ch === '.' || ch === ',' || ch === ';' || ch === ':' || ch === '!' || ch === '?') {
      end--;
      continue;
    }
    if (ch === ')' && parenBalance < 0) {
      parenBalance++;
      end--;
      continue;
    }
    if (ch === ']' && bracketBalance < 0) {
      bracketBalance++;
      end--;
      continue;
    }
    if (ch === '}' && braceBalance < 0) {
      braceBalance++;
      end--;
      continue;
    }
    break;
  }
  return raw.slice(0, end);
}

function detectUrls(text: string): { entities: DetectedEntity[]; spans: Span[] } {
  const lower = text.toLowerCase();
  const entities: DetectedEntity[] = [];
  const spans: Span[] = [];
  const seen = new Set<string>();
  const invalidRaw = new Set<string>();
  const schemes = ['https://', 'http://', 'ftp://'];
  const nextIndices = [-2, -2, -2];

  let cursor = 0;
  while (cursor < text.length && entities.length < MAX_ENTITIES_PER_TYPE) {
    let nextIdx = -1;
    let matchedSchemeLen = 0;
    for (let s = 0; s < schemes.length; s++) {
      const scheme = schemes[s];
      if (!scheme) continue;
      let idx = nextIndices[s] ?? -1;
      if (idx === -1) continue;
      if (idx === -2 || idx < cursor) {
        idx = lower.indexOf(scheme, cursor);
        nextIndices[s] = idx;
      }
      if (idx !== -1 && (nextIdx === -1 || idx < nextIdx)) {
        nextIdx = idx;
        matchedSchemeLen = scheme.length;
      }
    }
    if (nextIdx === -1) break;

    if (nextIdx > 0) {
      const prevCode = text.charCodeAt(nextIdx - 1);
      if (isAsciiAlnum(prevCode) || prevCode === 0x5f) {
        cursor = nextIdx + matchedSchemeLen;
        continue;
      }
    }

    let end = nextIdx + matchedSchemeLen;
    while (end < text.length) {
      const code = text.charCodeAt(end);
      if (
        isWhitespaceCode(code) ||
        code < 0x20 ||
        code === 0x3c || // <
        code === 0x3e || // >
        code === 0x22 || // "
        code === 0x27 || // '
        code === 0x60 // `
      ) {
        break;
      }
      end++;
    }

    const cleaned = stripTrailingUrlPunct(text.slice(nextIdx, end));
    if (cleaned.length > matchedSchemeLen && !invalidRaw.has(cleaned)) {
      const safeHref = isSafeExternalUrl(cleaned);
      if (safeHref !== null) {
        if (!seen.has(safeHref)) {
          seen.add(safeHref);
          entities.push({ type: 'url', value: cleaned, safeHref });
          spans.push({ start: nextIdx, end: nextIdx + cleaned.length });
        }
      } else if (invalidRaw.size < 256) {
        invalidRaw.add(cleaned);
      }
    }
    cursor = Math.max(nextIdx + matchedSchemeLen, end);
  }

  return { entities, spans };
}

function isValidEmailDomain(domain: string): boolean {
  if (domain.length < 3 || domain.length > 253) return false;
  if (domain.startsWith('.') || domain.endsWith('.') || domain.includes('..')) return false;
  const labels = domain.split('.');
  if (labels.length < 2) return false;
  for (const label of labels) {
    if (label.length === 0 || label.length > 63) return false;
    if (label.startsWith('-') || label.endsWith('-')) return false;
  }
  const tld = labels[labels.length - 1] ?? '';
  if (tld.length < 2 || tld.length > 24) return false;
  for (let i = 0; i < tld.length; i++) {
    if (!isAsciiLetter(tld.charCodeAt(i))) return false;
  }
  return true;
}

function detectEmails(text: string, urlSpans: readonly Span[]): DetectedEntity[] {
  const entities: DetectedEntity[] = [];
  const seen = new Set<string>();
  let atIdx = text.indexOf('@');

  while (atIdx !== -1 && entities.length < MAX_ENTITIES_PER_TYPE) {
    if (isInsideSpans(atIdx, urlSpans)) {
      atIdx = text.indexOf('@', atIdx + 1);
      continue;
    }

    // RFC 5321 local-part max 64 chars — strictly bounded O(1) backward scan.
    let start = atIdx;
    const minStart = Math.max(0, atIdx - 64);
    while (start > minStart && isEmailLocalChar(text.charCodeAt(start - 1))) {
      start--;
    }
    const localOverflow = start > 0 && isEmailLocalChar(text.charCodeAt(start - 1));
    if (localOverflow || start === atIdx) {
      atIdx = text.indexOf('@', atIdx + 1);
      continue;
    }

    // RFC 5321 domain max 253 chars — strictly bounded O(1) forward scan.
    let end = atIdx + 1;
    const maxEnd = Math.min(text.length, atIdx + 1 + 253);
    while (end < maxEnd && isEmailDomainChar(text.charCodeAt(end))) {
      end++;
    }
    const domainOverflow = end < text.length && isEmailDomainChar(text.charCodeAt(end));
    if (domainOverflow) {
      atIdx = text.indexOf('@', end);
      continue;
    }
    while (end > atIdx + 1 && text.charCodeAt(end - 1) === 0x2e) {
      end--;
    }

    const local = text.slice(start, atIdx);
    const domain = text.slice(atIdx + 1, end);

    if (
      !local.startsWith('.') &&
      !local.endsWith('.') &&
      !local.includes('..') &&
      isValidEmailDomain(domain)
    ) {
      const value = `${local}@${domain}`;
      const lowerValue = value.toLowerCase();
      if (!seen.has(lowerValue)) {
        seen.add(lowerValue);
        entities.push({
          type: 'email',
          value,
          normalized: lowerValue,
          safeHref: `mailto:${lowerValue}`,
        });
      }
      atIdx = text.indexOf('@', end);
    } else {
      atIdx = text.indexOf('@', atIdx + 1);
    }
  }

  return entities;
}

function isPhoneLeadingBoundary(code: number): boolean {
  return !isAsciiAlnum(code) && code !== 0x5f && code !== 0x2f && code !== 0x23 && code !== 0x2e;
}

function isPhoneTrailingBoundary(code: number): boolean {
  return !isAsciiAlnum(code) && code !== 0x5f && code !== 0x2e;
}

function classifyPhone(rawDigits: string, hasPlus: boolean): { normalized: string; label?: string } | null {
  // Bangladesh mobile: +880 / 00880 / 880 / 0 + 1[3-9]XXXXXXXX
  // Explicitly excludes closed 011 and spare 010/012.
  let bdSub: string | null = null;
  if (hasPlus && /^8801[3-9]\d{8}$/.test(rawDigits)) {
    bdSub = rawDigits.slice(3);
  } else if (!hasPlus && /^008801[3-9]\d{8}$/.test(rawDigits)) {
    bdSub = rawDigits.slice(5);
  } else if (!hasPlus && /^8801[3-9]\d{8}$/.test(rawDigits)) {
    bdSub = rawDigits.slice(3);
  } else if (!hasPlus && /^01[3-9]\d{8}$/.test(rawDigits)) {
    bdSub = rawDigits.slice(1);
  }

  if (bdSub !== null) {
    const opPrefix = bdSub.slice(0, 2);
    return {
      normalized: `+880${bdSub}`,
      label: BD_OPERATORS[opPrefix] ?? 'BD Mobile',
    };
  }

  // Explicitly reject closed/spare BD prefixes (010, 011, 012) even with +880.
  if (
    (hasPlus && /^8801[012]\d{8}$/.test(rawDigits)) ||
    (!hasPlus && /^(?:00880|880|0)1[012]\d{8}$/.test(rawDigits))
  ) {
    return null;
  }

  // Bangladesh BTCL landline (Dhaka 02 area code): +880-2-XXXXXXX(X) / 02-XXXXXXX(X)
  let btclRest: string | null = null;
  if (hasPlus && /^8802\d{7,8}$/.test(rawDigits)) {
    btclRest = rawDigits.slice(4);
  } else if (!hasPlus && /^008802\d{7,8}$/.test(rawDigits)) {
    btclRest = rawDigits.slice(6);
  } else if (!hasPlus && /^8802\d{7,8}$/.test(rawDigits)) {
    btclRest = rawDigits.slice(4);
  } else if (!hasPlus && /^02\d{7,8}$/.test(rawDigits)) {
    btclRest = rawDigits.slice(2);
  }

  if (btclRest !== null) {
    return {
      normalized: `+8802${btclRest}`,
      label: 'BD · BTCL',
    };
  }

  // International E.164 (requires explicit leading '+').
  if (hasPlus && /^[1-9]\d{6,14}$/.test(rawDigits)) {
    return { normalized: `+${rawDigits}` };
  }

  return null;
}

function detectPhones(
  originalText: string,
  digitNorm: string,
  urlSpans: readonly Span[],
): { entities: DetectedEntity[]; spans: Span[] } {
  const entities: DetectedEntity[] = [];
  const spans: Span[] = [];
  const seen = new Set<string>();
  const len = digitNorm.length;
  let i = 0;

  while (i < len && entities.length < MAX_ENTITIES_PER_TYPE) {
    const code = digitNorm.charCodeAt(i);
    if (code !== 0x2b && !isAsciiDigit(code)) {
      i++;
      continue;
    }

    if (isInsideSpans(i, urlSpans)) {
      i++;
      continue;
    }

    if (i > 0 && !isPhoneLeadingBoundary(digitNorm.charCodeAt(i - 1))) {
      // Advance past '+' or the leading digit so we never stall on tokens like `user+tag`.
      i++;
      while (i < len && isAsciiDigit(digitNorm.charCodeAt(i))) i++;
      continue;
    }

    const start = i;
    const hasPlus = code === 0x2b;
    let digits = '';
    let lastDigitPos = -1;
    let sepRun = 0;
    let openParens = 0;
    let closeParens = 0;
    let j = hasPlus ? i + 1 : i;

    while (j < len && j - start <= 26) {
      const c = digitNorm.charCodeAt(j);
      if (isAsciiDigit(c)) {
        digits += digitNorm[j] ?? '';
        lastDigitPos = j;
        sepRun = 0;
        j++;
        if (digits.length > 16) break;
        continue;
      }
      if (c === 0x20 || c === 0x2d || c === 0x28 || c === 0x29) {
        if (j === start || (hasPlus && j === start + 1 && c !== 0x20 && c !== 0x28)) break;
        if (c === 0x28) openParens++;
        if (c === 0x29) {
          closeParens++;
          if (closeParens > openParens) break;
        }
        sepRun++;
        if (sepRun > 2) break;
        j++;
        continue;
      }
      break;
    }

    const end = lastDigitPos + 1;
    if (
      lastDigitPos !== -1 &&
      digits.length >= 7 &&
      digits.length <= 15 &&
      openParens === closeParens &&
      (end >= len || isPhoneTrailingBoundary(digitNorm.charCodeAt(end)))
    ) {
      const rawSlice = originalText.slice(start, end);
      const normSlice = digitNorm.slice(start, end);
      // Exclude ISO date patterns like 2026-12-25 or 25-12-2026.
      const isDateLike = /^\d{4}-\d{2}-\d{2}$/.test(normSlice) || /^\d{2}-\d{2}-\d{4}$/.test(normSlice);
      if (!isDateLike) {
        const classified = classifyPhone(digits, hasPlus);
        if (classified !== null && !seen.has(classified.normalized)) {
          seen.add(classified.normalized);
          entities.push({
            type: 'phone',
            value: rawSlice,
            normalized: classified.normalized,
            label: classified.label,
            safeHref: `tel:${classified.normalized}`,
          });
          spans.push({ start, end });
        }
      }
      i = Math.max(start + 1, end);
    } else {
      i = Math.max(start + 1, end > start ? end : i + 1);
    }
  }

  return { entities, spans };
}

function detectColors(
  text: string,
  urlSpans: readonly Span[],
): { entities: DetectedEntity[]; primaryColor: string | null } {
  const matches: Array<{ index: number; entity: DetectedEntity }> = [];
  const seen = new Set<string>();

  HEX_COLOR_RE.lastIndex = 0;
  let hexMatch: RegExpExecArray | null;
  while ((hexMatch = HEX_COLOR_RE.exec(text)) !== null && matches.length < MAX_ENTITIES_PER_TYPE) {
    const idx = hexMatch.index;
    if (isInsideSpans(idx, urlSpans)) continue;
    if (idx > 0) {
      const prev = text.charCodeAt(idx - 1);
      if (isAsciiAlnum(prev) || prev === 0x5f || prev === 0x26 || prev === 0x2f || prev === 0x3f) {
        continue;
      }
    }
    const raw = hexMatch[0];
    const norm = raw.toLowerCase();
    if (!seen.has(norm)) {
      seen.add(norm);
      matches.push({ index: idx, entity: { type: 'color', value: raw, normalized: norm } });
    }
  }

  RGB_COLOR_RE.lastIndex = 0;
  let rgbMatch: RegExpExecArray | null;
  while ((rgbMatch = RGB_COLOR_RE.exec(text)) !== null && matches.length < MAX_ENTITIES_PER_TYPE) {
    const idx = rgbMatch.index;
    if (isInsideSpans(idx, urlSpans)) continue;
    const r = Number(rgbMatch[1]);
    const g = Number(rgbMatch[2]);
    const b = Number(rgbMatch[3]);
    const alphaRaw = rgbMatch[4];
    if (r > 255 || g > 255 || b > 255) continue;
    if (alphaRaw !== undefined) {
      const a = Number(alphaRaw);
      if (!Number.isFinite(a) || a < 0 || a > 1) continue;
    }
    const raw = rgbMatch[0];
    const norm = raw.toLowerCase().replace(/\s+/g, '');
    if (!seen.has(norm)) {
      seen.add(norm);
      matches.push({ index: idx, entity: { type: 'color', value: raw, normalized: norm } });
    }
  }

  matches.sort((a, b) => a.index - b.index);
  const entities = matches.map((m) => m.entity);
  return {
    entities,
    primaryColor: entities[0]?.value ?? null,
  };
}

function decodeBase64UrlToUtf8(segment: string): string | null {
  try {
    const padded = segment.replace(/-/g, '+').replace(/_/g, '/');
    const padLen = (4 - (padded.length % 4)) % 4;
    const b64 = padded + '='.repeat(padLen);
    if (typeof atob !== 'function') return null;
    const binary = atob(b64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    return null;
  }
}

function detectJwts(text: string): DetectedEntity[] {
  const entities: DetectedEntity[] = [];
  const seen = new Set<string>();
  let pos = text.indexOf('eyJ');

  while (pos !== -1 && entities.length < MAX_ENTITIES_PER_TYPE) {
    if (pos > 0 && isBase64UrlChar(text.charCodeAt(pos - 1))) {
      pos = text.indexOf('eyJ', pos + 3);
      continue;
    }

    let end = pos;
    let dots = 0;
    while (end < text.length && end - pos <= 8192) {
      const code = text.charCodeAt(end);
      if (isBase64UrlChar(code)) {
        end++;
        continue;
      }
      if (code === 0x2e && dots < 2) {
        dots++;
        end++;
        continue;
      }
      break;
    }

    const token = text.slice(pos, end);
    if (dots === 2 && token.length > 50) {
      const parts = token.split('.');
      const headerSeg = parts[0] ?? '';
      const payloadSeg = parts[1] ?? '';
      const sigSeg = parts[2] ?? '';
      if (headerSeg.length >= 10 && payloadSeg.length >= 10 && sigSeg.length >= 16) {
        const headerText = decodeBase64UrlToUtf8(headerSeg);
        if (headerText !== null) {
          try {
            const parsed: unknown = JSON.parse(headerText);
            if (
              typeof parsed === 'object' &&
              parsed !== null &&
              !Array.isArray(parsed) &&
              ('alg' in parsed || 'typ' in parsed)
            ) {
              if (!seen.has(token)) {
                seen.add(token);
                entities.push({ type: 'jwt', value: token, label: 'JWT' });
              }
            }
          } catch {
            // Invalid JSON header; ignore.
          }
        }
      }
    }

    pos = text.indexOf('eyJ', Math.max(pos + 3, end));
  }

  return entities;
}

function detectSecrets(text: string): DetectedEntity[] {
  const entities: DetectedEntity[] = [];
  const seen = new Set<string>();

  for (const { prefix, minTail, label } of SECRET_PREFIXES) {
    let idx = text.indexOf(prefix);
    while (idx !== -1 && entities.length < MAX_ENTITIES_PER_TYPE) {
      if (idx > 0 && isTokenChar(text.charCodeAt(idx - 1))) {
        idx = text.indexOf(prefix, idx + prefix.length);
        continue;
      }
      let end = idx + prefix.length;
      while (
        end < text.length &&
        end - idx < MAX_SECRET_VALUE_LENGTH &&
        isTokenChar(text.charCodeAt(end))
      ) {
        end++;
      }
      if (end - (idx + prefix.length) >= minTail) {
        const val = text.slice(idx, end);
        if (!seen.has(val)) {
          seen.add(val);
          entities.push({ type: 'secret', value: val, label });
        }
      }
      idx = text.indexOf(prefix, Math.max(idx + prefix.length, end));
    }
  }

  for (const marker of PEM_BEGIN_MARKERS) {
    if (text.includes(marker) && !seen.has(marker)) {
      seen.add(marker);
      entities.push({ type: 'secret', value: marker, label: 'Private Key' });
    }
  }

  const sliceCodeUnitsSafe = (s: string, maxLen: number): string => {
    if (s.length <= maxLen) return s;
    const last = s.charCodeAt(maxLen - 1);
    return s.slice(0, last >= 0xd800 && last <= 0xdbff ? maxLen - 1 : maxLen);
  };

  for (const { re, label } of SECRET_ASSIGNMENT_PATTERNS) {
    const match = re.exec(text);
    if (match) {
      const val = sliceCodeUnitsSafe(match[0], MAX_SECRET_VALUE_LENGTH);
      if (!seen.has(val)) {
        seen.add(val);
        entities.push({ type: 'secret', value: val, label });
      }
    }
  }

  return entities;
}

function isLikelyYear(digits: string): boolean {
  if (digits.length !== 4) return false;
  const n = Number(digits);
  return n >= 1990 && n <= 2099;
}

function detectOtps(
  originalText: string,
  digitNorm: string,
  urlSpans: readonly Span[],
  phoneSpans: readonly Span[],
): DetectedEntity[] {
  const hasKeyword =
    EN_OTP_KEYWORD_RE.test(digitNorm) ||
    BN_OTP_KEYWORDS.some((kw) => originalText.includes(kw));
  if (!hasKeyword) return [];

  const entities: DetectedEntity[] = [];
  const seen = new Set<string>();
  const len = digitNorm.length;
  let i = 0;

  while (i < len && entities.length < MAX_ENTITIES_PER_TYPE) {
    if (!isAsciiDigit(digitNorm.charCodeAt(i))) {
      i++;
      continue;
    }

    const start = i;
    while (i < len && isAsciiDigit(digitNorm.charCodeAt(i))) i++;
    const end = i;
    const digitLen = end - start;

    if (digitLen < 4 || digitLen > 8) continue;
    if (isInsideSpans(start, urlSpans) || isInsideSpans(start, phoneSpans)) continue;

    // Exclude decimals, hyphenated dates, slash dates, currency amounts, and alphanumeric tokens.
    if (start > 0) {
      const prevChar = digitNorm[start - 1] ?? '';
      const prevCode = digitNorm.charCodeAt(start - 1);
      if (CURRENCY_CHARS.has(prevChar)) continue;
      if (prevChar === '.' && start >= 2 && isAsciiDigit(digitNorm.charCodeAt(start - 2))) continue;
      if (isAsciiLetter(prevCode)) {
        const isStandaloneG =
          prevCode === 0x47 && (start === 1 || !isAsciiLetter(digitNorm.charCodeAt(start - 2)));
        if (!isStandaloneG) continue;
      }
      if (prevChar === '-' && start >= 2) {
        const beforeDash = digitNorm.charCodeAt(start - 2);
        if (isAsciiDigit(beforeDash)) continue;
      }
      if (prevChar === '/' && start >= 2 && isAsciiDigit(digitNorm.charCodeAt(start - 2))) {
        continue;
      }
    }

    if (end < len) {
      const nextChar = digitNorm[end] ?? '';
      const nextCode = digitNorm.charCodeAt(end);
      if (nextChar === '.' && end + 1 < len && isAsciiDigit(digitNorm.charCodeAt(end + 1))) continue;
      if (nextChar === '-' && end + 1 < len && isAsciiDigit(digitNorm.charCodeAt(end + 1))) continue;
      if (nextChar === '/' && end + 1 < len && isAsciiDigit(digitNorm.charCodeAt(end + 1))) continue;
      if (isAsciiLetter(nextCode)) continue;
      if (CURRENCY_CHARS.has(nextChar)) continue;
    }

    const tailAfter = digitNorm.slice(end, Math.min(len, end + 10));
    if (/^\s*(?:tk|bdt|usd|eur|gbp|inr|টাকা)\b/i.test(tailAfter) || /^\s*টাকা/.test(originalText.slice(end, end + 10))) {
      continue;
    }

    const asciiCode = digitNorm.slice(start, end);
    if (isLikelyYear(asciiCode)) continue;

    if (!seen.has(asciiCode)) {
      seen.add(asciiCode);
      entities.push({
        type: 'otp',
        value: originalText.slice(start, end),
        normalized: asciiCode,
        label: 'OTP',
      });
    }
  }

  return entities;
}

function isJsonContainer(trimmed: string): boolean {
  if (trimmed.length < 2 || trimmed.length > MAX_JSON_PARSE_LENGTH) return false;
  const first = trimmed[0];
  const last = trimmed[trimmed.length - 1];
  if (!((first === '{' && last === '}') || (first === '[' && last === ']'))) {
    return false;
  }
  try {
    const parsed: unknown = JSON.parse(trimmed);
    return typeof parsed === 'object' && parsed !== null;
  } catch {
    return false;
  }
}

function looksLikeCode(trimmed: string): boolean {
  if (trimmed.includes('```')) return true;

  let signals = 0;
  const strongPrefixes = ['#!/', 'import ', 'export default ', 'export function ', 'export const ', 'public static void ', 'CREATE TABLE '];
  for (const marker of strongPrefixes) {
    if (trimmed.includes(marker)) return true;
  }

  const indicators = [
    'const ',
    'let ',
    'var ',
    'function ',
    'function(',
    'class ',
    'interface ',
    'type ',
    'def ',
    'fun ',
    'val ',
    'package ',
    'return ',
    ' => ',
    '===',
    '!==',
    'SELECT ',
    'INSERT INTO ',
    'UPDATE ',
    'DELETE FROM ',
    '</',
    '/>',
  ];
  for (const ind of indicators) {
    if (trimmed.includes(ind)) {
      signals++;
      if (signals >= 2) return true;
    }
  }

  if (trimmed.includes('{') && trimmed.includes('}') && trimmed.includes(';')) {
    return true;
  }
  if (/\bSELECT\b/i.test(trimmed) && /\bFROM\b/i.test(trimmed)) {
    return true;
  }

  return false;
}

function looksLikeMarkdown(trimmed: string): boolean {
  const lines = trimmed.split('\n');
  let signals = 0;
  let hasHeading = false;

  for (let i = 0; i < Math.min(lines.length, 60); i++) {
    const line = (lines[i] ?? '').trimStart();
    if (/^#{1,6}\s+\S/.test(line)) {
      hasHeading = true;
      signals++;
    } else if (/^(?:[-*+]|\d+\.)\s+\S/.test(line)) {
      signals++;
    } else if (/^>\s+\S/.test(line)) {
      signals++;
    } else if (line.startsWith('```')) {
      signals += 2;
    }
    if (signals >= 2) return true;
  }

  if (trimmed.includes('**') && trimmed.indexOf('**', trimmed.indexOf('**') + 2) !== -1) {
    signals++;
  }
  const openBracket = trimmed.indexOf('[');
  if (openBracket !== -1) {
    const closeBracket = trimmed.indexOf('](', openBracket + 1);
    if (closeBracket !== -1 && trimmed.indexOf(')', closeBracket + 2) !== -1) {
      signals++;
    }
  }

  return hasHeading || signals >= 2;
}

function pushUniqueTag(tags: string[], seen: Set<string>, rawTag: string): void {
  const normalized = rawTag.trim().toLowerCase().normalize('NFC');
  if (normalized.length === 0 || seen.has(normalized)) return;
  seen.add(normalized);
  tags.push(normalized);
}

/**
 * Classifies clipboard text into a category, suggested tags, sensitivity level,
 * suggested TTL, detected entities, and optional primary color swatch.
 */
export function detectClipMeta(text: string): DetectionResult {
  const nfc = text.normalize('NFC');
  const trimmed = nfc.trim();

  if (trimmed.length === 0) {
    return {
      categoryId: 'general',
      suggestedTags: [],
      suggestedSensitivity: 'NORMAL',
      suggestedTtlMs: null,
      entities: [],
      primaryColor: null,
    };
  }

  const digitNorm = normalizeBengaliDigits(trimmed);
  const { entities: urlEntities, spans: urlSpans } = detectUrls(trimmed);
  const emailEntities = detectEmails(trimmed, urlSpans);
  const { entities: phoneEntities, spans: phoneSpans } = detectPhones(trimmed, digitNorm, urlSpans);
  const { entities: colorEntities, primaryColor } = detectColors(trimmed, urlSpans);
  const jwtEntities = detectJwts(trimmed);
  const secretEntities = detectSecrets(trimmed);
  const otpEntities = detectOtps(trimmed, digitNorm, urlSpans, phoneSpans);

  const jsonDetected = isJsonContainer(trimmed);
  const codeDetected = !jsonDetected && looksLikeCode(trimmed);
  const markdownDetected = !jsonDetected && !codeDetected && looksLikeMarkdown(trimmed);

  const entities: DetectedEntity[] = [
    ...secretEntities,
    ...jwtEntities,
    ...otpEntities,
    ...urlEntities,
    ...emailEntities,
    ...phoneEntities,
    ...colorEntities,
  ];

  if (jsonDetected) {
    entities.push({ type: 'json', value: 'JSON' });
  } else if (codeDetected) {
    entities.push({ type: 'code', value: 'Code' });
  } else if (markdownDetected) {
    entities.push({ type: 'markdown', value: 'Markdown' });
  }

  const hasSecret = secretEntities.length > 0 || jwtEntities.length > 0;
  const hasOtp = otpEntities.length > 0;

  let categoryId: BuiltInCategoryId = 'general';
  if (hasSecret) {
    categoryId = 'secret';
  } else if (hasOtp) {
    categoryId = 'otp';
  } else if (urlEntities.length > 0) {
    categoryId = 'link';
  } else if (emailEntities.length > 0) {
    categoryId = 'email';
  } else if (phoneEntities.length > 0) {
    categoryId = 'phone';
  } else if (colorEntities.length > 0) {
    categoryId = 'color';
  } else if (jsonDetected || codeDetected) {
    categoryId = 'code';
  } else if (markdownDetected) {
    categoryId = 'note';
  }

  const suggestedTags: string[] = [];
  const seenTags = new Set<string>();
  for (const entity of entities) {
    pushUniqueTag(suggestedTags, seenTags, entity.type === 'url' ? 'link' : entity.type);
  }
  if (jsonDetected) {
    pushUniqueTag(suggestedTags, seenTags, 'code');
  }

  const suggestedSensitivity: SensitivityLevel = hasSecret || hasOtp ? 'SENSITIVE' : 'NORMAL';
  const suggestedTtlMs: number | null = hasOtp ? OTP_TTL_MS : null;

  return {
    categoryId,
    suggestedTags,
    suggestedSensitivity,
    suggestedTtlMs,
    entities,
    primaryColor,
  };
}
