import { describe, expect, it, vi } from 'vitest';
import {
  buildShortcutUrl,
  parseCaptureLocation,
  parseRawParams,
  scrubCaptureUrl,
} from '../src/core/urlCapture';

describe('parseRawParams', () => {
  it('preserves literal + characters (never corrupts +880 phone numbers)', () => {
    const params = parseRawParams('#action=save&text=+8801712-345678&note=a+b+c');
    expect(params.get('action')).toBe('save');
    expect(params.get('text')).toBe('+8801712-345678');
    expect(params.get('note')).toBe('a+b+c');
  });

  it('safely decodes valid UTF-8 and malformed percent sequences without throwing', () => {
    const params = parseRawParams('text=100%25%20done%20%E0%A6%AC%E0%A6%BE%E0%A6%82%E0%A6%B2%E0%A6%BE&bad=%E0%A4');
    expect(params.get('text')).toBe('100% done বাংলা');
    expect(params.get('bad')).toBe('%E0%A4');
  });

  it('normalizes CRLF to LF, splits on first =, and caps params at 20', () => {
    const many = Array.from({ length: 25 }, (_, i) => `k${i}=v${i}=x`).join('&');
    const params = parseRawParams(`line=a%0D%0Ab&${many}`);
    expect(params.get('line')).toBe('a\nb');
    expect(params.get('k0')).toBe('v0=x');
    expect(params.size).toBe(20);
  });

  it('keeps first non-empty value for duplicate keys', () => {
    const params = parseRawParams('text=&text=first&text=second');
    expect(params.get('text')).toBe('first');
  });
});

describe('parseCaptureLocation', () => {
  const fixedNow = 1_766_620_800_000;

  it('supports primary #action=save, shorthand #text=, #/capture?, and ? fallbacks', () => {
    expect(parseCaptureLocation('', '#action=save&text=+8801712345678', fixedNow)).toMatchObject({
      action: 'save',
      text: '+8801712345678',
      source: 'shortcut',
      autoSave: false,
      sensitive: null,
      pin: false,
      truncated: false,
    });

    expect(parseCaptureLocation('', '#text=hello%20world', fixedNow)).toMatchObject({
      action: 'save',
      text: 'hello world',
    });

    expect(parseCaptureLocation('', '#/capture?action=new&text=draft', fixedNow)).toMatchObject({
      action: 'new',
      text: 'draft',
    });

    expect(parseCaptureLocation('?action=paste&source=backtap', '', fixedNow)).toMatchObject({
      action: 'paste',
      source: 'backtap',
    });

    expect(parseCaptureLocation('?text=query%2Bfallback', '', fixedNow)).toMatchObject({
      action: 'save',
      text: 'query+fallback',
    });
  });

  it('parses metadata flags, NFC tags, and clamped expiresIn / ttl presets', () => {
    const intent = parseCaptureLocation(
      '',
      '#action=save&text=secret&title=My%20Title&category=OTP&tags=Work,%20work,%E0%A6%AC%E0%A6%BE%E0%A6%82%E0%A6%B2%E0%A6%BE&source=share-sheet&pin=1&sensitive=true&ttl=15m&autoSave=1',
      fixedNow,
    );
    expect(intent).toEqual({
      action: 'save',
      text: 'secret',
      title: 'My Title',
      category: 'otp',
      tags: ['work', 'বাংলা'],
      source: 'share-sheet',
      pin: true,
      sensitive: true,
      expiresAt: fixedNow + 15 * 60 * 1000,
      autoSave: true,
      truncated: false,
    });

    // Lower clamp: 60s
    expect(parseCaptureLocation('', '#text=x&expiresIn=5', fixedNow)?.expiresAt).toBe(
      fixedNow + 60 * 1000,
    );
    // Upper clamp: 365d
    expect(parseCaptureLocation('', '#text=x&expiresIn=9999d', fixedNow)?.expiresAt).toBe(
      fixedNow + 365 * 86_400 * 1000,
    );
    // Explicit sensitive=0 -> false; omitted -> null
    expect(parseCaptureLocation('', '#text=x&sensitive=0', fixedNow)?.sensitive).toBe(false);
    expect(parseCaptureLocation('', '#text=x&sensitive=false', fixedNow)?.sensitive).toBe(false);
    expect(parseCaptureLocation('', '#text=x', fixedNow)?.sensitive).toBeNull();
  });

  it('defaults autoSave to false unless explicitly 1 or true', () => {
    expect(parseCaptureLocation('', '#action=save&text=hi', fixedNow)?.autoSave).toBe(false);
    expect(parseCaptureLocation('', '#action=save&text=hi&autoSave=0', fixedNow)?.autoSave).toBe(false);
    expect(parseCaptureLocation('', '#action=save&text=hi&autoSave=false', fixedNow)?.autoSave).toBe(false);
    expect(parseCaptureLocation('', '#action=save&text=hi&autoSave=yes', fixedNow)?.autoSave).toBe(false);
    expect(parseCaptureLocation('', '#action=save&text=hi&autoSave=true', fixedNow)?.autoSave).toBe(true);
  });

  it('decodes %0A multiline text and falls back to query string when hash has no params', () => {
    const multiline = parseCaptureLocation('', '#action=save&text=line1%0Aline2%0A%E0%A6%AC%E0%A6%BE%E0%A6%82%E0%A6%B2%E0%A6%BE', fixedNow);
    expect(multiline?.text).toBe('line1\nline2\nবাংলা');

    const fallback = parseCaptureLocation('?text=%2B8801712345678', '#section-top', fixedNow);
    expect(fallback).toMatchObject({
      action: 'save',
      text: '+8801712345678',
      autoSave: false,
    });

    const hashWithEqFallback = parseCaptureLocation(
      '?action=save&text=secret',
      '#section=foo',
      fixedNow,
    );
    expect(hashWithEqFallback).toMatchObject({
      action: 'save',
      text: 'secret',
      autoSave: false,
    });

    // Hash with explicit capture key (even unsupported action) still takes precedence.
    expect(parseCaptureLocation('?action=save&text=secret', '#action=delete', fixedNow)).toBeNull();

    // Empty or whitespace expiresIn falls back to ttl.
    expect(parseCaptureLocation('', '#text=x&expiresIn=&ttl=15m', fixedNow)?.expiresAt).toBe(
      fixedNow + 15 * 60 * 1000,
    );
    expect(parseCaptureLocation('', '#text=x&expiresIn=%20&ttl=10m', fixedNow)?.expiresAt).toBe(
      fixedNow + 10 * 60 * 1000,
    );
  });

  it('truncates text over 16,384 chars and sets truncated=true without splitting surrogates', () => {
    const over = 'x'.repeat(16_400);
    const parsed = parseCaptureLocation('', `#text=${over}`, fixedNow);
    expect(parsed?.truncated).toBe(true);
    expect(parsed?.text.length).toBe(16_384);

    const emojiBoundary = `${'a'.repeat(16_383)}🐟z`;
    const parsedEmoji = parseCaptureLocation('', `#text=${encodeURIComponent(emojiBoundary)}`, fixedNow);
    expect(parsedEmoji?.truncated).toBe(true);
    expect(parsedEmoji?.text.length).toBe(16_383);
  });

  it('returns null safely for unknown actions or empty locations', () => {
    expect(parseCaptureLocation('', '', fixedNow)).toBeNull();
    expect(parseCaptureLocation('', '#section-top', fixedNow)).toBeNull();
    expect(parseCaptureLocation('', '#action=delete', fixedNow)).toBeNull();
    expect(parseCaptureLocation('', '#action=delete&text=hello', fixedNow)).toBeNull();
  });

  it('caps tags at 10, title at 120 chars, and source at 40 chars', () => {
    const twelveTags = Array.from({ length: 12 }, (_, i) => `t${i}`).join(',');
    const longTitle = 'T'.repeat(150);
    const longSource = 'S'.repeat(80);
    const parsed = parseCaptureLocation(
      '',
      `#text=ok&tags=${twelveTags}&title=${longTitle}&source=${longSource}`,
      fixedNow,
    );
    expect(parsed?.tags).toHaveLength(10);
    expect(parsed?.title).toHaveLength(120);
    expect(parsed?.source).toHaveLength(40);
  });
});

describe('buildShortcutUrl', () => {
  it('defaults to privacy-safe # fragment and preserves Shortcut placeholder verbatim', () => {
    const url = buildShortcutUrl('https://engrnirzorme02.github.io/nirzor-clipboard-ios-pwa/', {
      textPlaceholder: '[Encoded]',
      source: 'shortcut',
      tags: ['BD', 'Work'],
      pin: true,
      sensitive: true,
      expiresIn: '24h',
    });
    expect(url).toBe(
      'https://engrnirzorme02.github.io/nirzor-clipboard-ios-pwa/#action=save&text=[Encoded]&tags=bd%2Cwork&source=shortcut&pin=1&sensitive=1&expiresIn=24h',
    );

    const mustache = buildShortcutUrl('https://example.com/app/', {
      textPlaceholder: '{{text}}',
    });
    expect(mustache).toBe('https://example.com/app/#action=save&text={{text}}');
  });

  it('encodes literal + values cleanly and supports query fallback', () => {
    const url = buildShortcutUrl('https://example.com/app/#old', {
      textPlaceholder: '+8801712345678',
      useFragment: false,
      autoSave: true,
    });
    expect(url).toBe('https://example.com/app/?action=save&text=%2B8801712345678&autoSave=1');
  });
});

describe('scrubCaptureUrl', () => {
  it('replaces URL synchronously with pathname when search or hash is present', () => {
    const replaceState = vi.fn();
    vi.stubGlobal('window', {
      location: { pathname: '/nirzor-clipboard-ios-pwa/', search: '', hash: '#text=secret-otp' },
      history: { replaceState },
    });
    try {
      scrubCaptureUrl();
      expect(replaceState).toHaveBeenCalledTimes(1);
      expect(replaceState).toHaveBeenCalledWith(null, '', '/nirzor-clipboard-ios-pwa/');
    } finally {
      vi.unstubAllGlobals();
    }
  });
});
