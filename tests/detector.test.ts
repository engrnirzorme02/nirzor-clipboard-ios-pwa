import { describe, expect, it } from 'vitest';
import {
  detectClipMeta,
  generateClipTitle,
  isSafeExternalUrl,
  normalizeBengaliDigits,
} from '../src/core/detector';

describe('normalizeBengaliDigits', () => {
  it('converts Bengali digits 0-9 while preserving surrounding text', () => {
    expect(normalizeBengaliDigits('ওটিপি ৪৮২৯১০, নম্বর ০১৭১২-৩৪৫৬৭৮')).toBe(
      'ওটিপি 482910, নম্বর 01712-345678',
    );
  });
});

describe('isSafeExternalUrl', () => {
  it('allows http, https, and ftp URLs with hostnames', () => {
    expect(isSafeExternalUrl('https://example.com/a?b=1')).toBe('https://example.com/a?b=1');
    expect(isSafeExternalUrl('http://localhost:3000/test')).toBe('http://localhost:3000/test');
    expect(isSafeExternalUrl('ftp://files.example.com/pub')).toBe('ftp://files.example.com/pub');
  });

  it('blocks javascript, data, vbscript, file, malformed, and whitespace URLs', () => {
    expect(isSafeExternalUrl('javascript:alert(1)')).toBeNull();
    expect(isSafeExternalUrl('JAVASCRIPT:alert(1)')).toBeNull();
    expect(isSafeExternalUrl('data:text/html,<script>alert(1)</script>')).toBeNull();
    expect(isSafeExternalUrl('vbscript:msgbox(1)')).toBeNull();
    expect(isSafeExternalUrl('file:///etc/passwd')).toBeNull();
    expect(isSafeExternalUrl('https://example.com/with space')).toBeNull();
    expect(isSafeExternalUrl('not-a-url')).toBeNull();
  });
});

describe('generateClipTitle', () => {
  it('picks first non-blank line, NFC-normalizes, and caps at 45 code points with ellipsis', () => {
    expect(generateClipTitle('  \n\n  Hello World  \nSecond')).toBe('Hello World');
    expect(generateClipTitle('   \n\t  ')).toBeNull();
    const long = 'A'.repeat(45) + 'BCDEF';
    expect(generateClipTitle(long)).toBe(`${'A'.repeat(45)}...`);
    expect(generateClipTitle('A'.repeat(45))).toBe('A'.repeat(45));
  });

  it('does not split surrogate pairs when truncating emoji titles', () => {
    const emojiLine = '🐟'.repeat(46);
    const title = generateClipTitle(emojiLine);
    expect(title).toBe(`${'🐟'.repeat(45)}...`);
  });
});

describe('detectClipMeta — OTP & sensitivity', () => {
  it('detects EN and BN contextual OTP codes including Bengali digits and preserves original text', () => {
    const en = detectClipMeta('Your verification code is 482910. Do not share.');
    expect(en.categoryId).toBe('otp');
    expect(en.suggestedSensitivity).toBe('SENSITIVE');
    expect(en.suggestedTtlMs).toBe(10 * 60 * 1000);
    expect(en.suggestedTags).toContain('otp');
    expect(en.entities.find((e) => e.type === 'otp')?.value).toBe('482910');

    const bn = detectClipMeta('আপনার ওটিপি ৪৮২৯১০ — কাউকে দেবেন না');
    expect(bn.categoryId).toBe('otp');
    expect(bn.suggestedSensitivity).toBe('SENSITIVE');
    expect(bn.suggestedTtlMs).toBe(600_000);
    const otpEntity = bn.entities.find((e) => e.type === 'otp');
    expect(otpEntity?.value).toBe('৪৮২৯১০');
    expect(otpEntity?.normalized).toBe('482910');

    const google = detectClipMeta('G-928374 is your Google verification code.');
    expect(google.categoryId).toBe('otp');
    expect(google.entities.find((e) => e.type === 'otp')?.normalized).toBe('928374');
  });

  it('does not false-positive on years, prices, currency, random long numbers, or IMG tokens', () => {
    expect(detectClipMeta('2026').categoryId).toBe('general');
    expect(detectClipMeta('1999').categoryId).toBe('general');
    expect(detectClipMeta('$100').categoryId).toBe('general');
    expect(detectClipMeta('৳500').categoryId).toBe('general');
    expect(detectClipMeta('Your verification expires in 2026').entities.some((e) => e.type === 'otp')).toBe(false);
    expect(detectClipMeta('Verification fee ৳5000').entities.some((e) => e.type === 'otp')).toBe(false);
    expect(detectClipMeta('Code reference 1234567890123').entities.some((e) => e.type === 'otp')).toBe(false);
    expect(detectClipMeta('Your photo code IMG12345').entities.some((e) => e.type === 'otp')).toBe(false);
  });
});

describe('detectClipMeta — URL, Email, Phone (BD + Intl)', () => {
  it('extracts safe URLs and refuses javascript:/data: links', () => {
    const res = detectClipMeta('Visit https://example.com/a?b=1, and skip javascript:alert(1)');
    expect(res.categoryId).toBe('link');
    expect(res.suggestedTags).toContain('link');
    const urls = res.entities.filter((e) => e.type === 'url');
    expect(urls).toHaveLength(1);
    expect(urls[0]?.safeHref).toBe('https://example.com/a?b=1');

    const bad = detectClipMeta('javascript:alert(1) data:text/html,hi');
    expect(bad.entities.filter((e) => e.type === 'url')).toHaveLength(0);
    expect(bad.categoryId).toBe('general');
  });

  it('detects email addresses linearly with mailto href', () => {
    const res = detectClipMeta('Write to test.user+tag@example.org.');
    expect(res.categoryId).toBe('email');
    const email = res.entities.find((e) => e.type === 'email');
    expect(email?.value).toBe('test.user+tag@example.org');
    expect(email?.safeHref).toBe('mailto:test.user+tag@example.org');

    const plusDigits = detectClipMeta('Contact user+8801712345678@example.com.');
    expect(plusDigits.categoryId).toBe('email');
    expect(plusDigits.entities.find((e) => e.type === 'email')?.value).toBe('user+8801712345678@example.com');
  });

  it('detects Bangladesh mobile numbers with operator hints and Bengali digits, excludes 011/010/012', () => {
    const gp = detectClipMeta('+880 1712-345678');
    expect(gp.categoryId).toBe('phone');
    expect(gp.entities[0]).toMatchObject({
      type: 'phone',
      normalized: '+8801712345678',
      label: 'BD · Grameenphone',
      safeHref: 'tel:+8801712345678',
    });

    const bnPhone = detectClipMeta('০১৭১২-৩৪৫৬৭৮');
    expect(bnPhone.categoryId).toBe('phone');
    expect(bnPhone.entities[0]?.value).toBe('০১৭১২-৩৪৫৬৭৮');
    expect(bnPhone.entities[0]?.normalized).toBe('+8801712345678');

    expect(detectClipMeta('01312345678').entities[0]?.label).toBe('BD · Grameenphone');
    expect(detectClipMeta('01412345678').entities[0]?.label).toBe('BD · Banglalink');
    expect(detectClipMeta('01512345678').entities[0]?.label).toBe('BD · Teletalk');
    expect(detectClipMeta('01612345678').entities[0]?.label).toBe('BD · Airtel');
    expect(detectClipMeta('01812345678').entities[0]?.label).toBe('BD · Robi');
    expect(detectClipMeta('01912345678').entities[0]?.label).toBe('BD · Banglalink');

    // Closed Citycell 011 and spare 010/012 MUST NOT match.
    expect(detectClipMeta('01199123456').entities.filter((e) => e.type === 'phone')).toHaveLength(0);
    expect(detectClipMeta('+8801199123456').entities.filter((e) => e.type === 'phone')).toHaveLength(0);
    expect(detectClipMeta('01012345678').entities.filter((e) => e.type === 'phone')).toHaveLength(0);
    expect(detectClipMeta('01212345678').entities.filter((e) => e.type === 'phone')).toHaveLength(0);
  });

  it('detects BTCL landlines and international E.164 numbers while ignoring ISO dates', () => {
    const btcl = detectClipMeta('+880-2-9551234');
    expect(btcl.categoryId).toBe('phone');
    expect(btcl.entities[0]?.normalized).toBe('+88029551234');
    expect(btcl.entities[0]?.label).toBe('BD · BTCL');

    const intl = detectClipMeta('Call +1 (415) 555-0199');
    expect(intl.categoryId).toBe('phone');
    expect(intl.entities[0]?.normalized).toBe('+14155550199');
    expect(intl.entities[0]?.safeHref).toBe('tel:+14155550199');

    expect(detectClipMeta('2026-12-25').entities.filter((e) => e.type === 'phone')).toHaveLength(0);
  });
});

describe('detectClipMeta — Color, JSON, Code, Markdown, JWT, Secret', () => {
  it('detects valid hex/rgb/rgba colors and rejects out-of-range channels', () => {
    const hex = detectClipMeta('Accent #0F766E');
    expect(hex.categoryId).toBe('color');
    expect(hex.primaryColor).toBe('#0F766E');

    const short = detectClipMeta('#abc #abcd #11223344');
    expect(short.entities.filter((e) => e.type === 'color')).toHaveLength(3);

    const rgb = detectClipMeta('rgba(15, 118, 110, 0.8)');
    expect(rgb.categoryId).toBe('color');
    expect(rgb.primaryColor).toBe('rgba(15, 118, 110, 0.8)');

    expect(detectClipMeta('rgb(999, 0, 0)').entities.filter((e) => e.type === 'color')).toHaveLength(0);
    expect(detectClipMeta('rgba(10, 20, 30, 1.5)').entities.filter((e) => e.type === 'color')).toHaveLength(0);
  });

  it('does not treat URL hex fragment as color', () => {
    const res = detectClipMeta('https://example.com/page#abcdef');
    expect(res.entities.some((e) => e.type === 'color')).toBe(false);
    expect(res.categoryId).toBe('link');
  });

  it('detects valid JSON, code snippets, and markdown', () => {
    const json = detectClipMeta('{"hello":"world","count":2}');
    expect(json.categoryId).toBe('code');
    expect(json.suggestedTags).toContain('json');
    expect(json.suggestedTags).toContain('code');

    const code = detectClipMeta('export const add = (a: number, b: number) => a + b;\nreturn add(1, 2);');
    expect(code.categoryId).toBe('code');
    expect(code.suggestedTags).toContain('code');

    const md = detectClipMeta('# Heading\n- first item\n- second item');
    expect(md.categoryId).toBe('note');
    expect(md.suggestedTags).toContain('markdown');
  });

  it('detects JWT and secret signatures while avoiding false positives on standalone words', () => {
    // Synthetic dummy unsigned JWT (alg: HS256) for unit test only.
    const hdr = Buffer.from('{"alg":"HS256","typ":"JWT"}').toString('base64url');
    const pay = Buffer.from('{"sub":"demo-user","iat":1700000000}').toString('base64url');
    const fakeJwt = `${hdr}.${pay}.synthetic_signature_segment_123456`;

    const jwtRes = detectClipMeta(fakeJwt);
    expect(jwtRes.categoryId).toBe('secret');
    expect(jwtRes.suggestedSensitivity).toBe('SENSITIVE');
    expect(jwtRes.suggestedTags).toContain('jwt');

    const samples = [
      ['sk', 'live', 'synthetic123456'].join('_'),
      ['sk', 'test', 'synthetic123456'].join('_'),
      ['sk', 'proj', 'synthetic123456'].join('-'),
      ['sk', 'ant', 'synthetic123456'].join('-'),
      ['ghp', 'synthetic1234567890'].join('_'),
      ['github', 'pat', 'synthetic123456'].join('_'),
      'AI' + 'zaSyntheticKey12345',
      'Bearer ' + 'syntheticTokenValue99',
      'api_' + 'key=synthetic123',
      'api_' + 'key=' + '"xyz' + '12345"',
      'pass' + 'word: syntheticValue',
      'pass' + 'word: ' + '"12' + '345"',
      'sec' + 'ret=syntheticValue',
      'private_' + 'key: syntheticKeyData',
      'tok' + 'en=synthetic999',
      '-----BEGIN ' + 'PRIVATE KEY-----',
      'CV' + 'V: 123',
    ];
    for (const sample of samples) {
      const res = detectClipMeta(sample);
      expect(res.suggestedSensitivity, `expected SENSITIVE for ${sample}`).toBe('SENSITIVE');
      expect(res.categoryId, `expected secret for ${sample}`).toBe('secret');
    }

    // JSON-quoted credential keys must be detected; empty JSON password stays NORMAL code.
    const jsonSecrets = [
      JSON.stringify({ ['pass' + 'word']: 'mysecretvalue' }),
      JSON.stringify({ ['api_' + 'key']: 'abcd1234' }),
    ];
    for (const sample of jsonSecrets) {
      const res = detectClipMeta(sample);
      expect(res.suggestedSensitivity, `expected SENSITIVE for ${sample}`).toBe('SENSITIVE');
      expect(res.categoryId, `expected secret for ${sample}`).toBe('secret');
    }
    const emptyJsonPw = JSON.stringify({ ['pass' + 'word']: '' });
    expect(detectClipMeta(emptyJsonPw)).toMatchObject({
      categoryId: 'code',
      suggestedSensitivity: 'NORMAL',
    });

    // Long secret assignment values are capped without splitting emoji surrogate pairs.
    const hugeSecret = 'pass' + 'word=' + 'a'.repeat(5_000);
    const hugeRes = detectClipMeta(hugeSecret);
    expect(hugeRes.suggestedSensitivity).toBe('SENSITIVE');
    expect(hugeRes.entities.find((e) => e.type === 'secret')?.value.length).toBeLessThanOrEqual(256);

    const emojiSecret = 'pass' + 'word=' + '🔐'.repeat(200);
    const emojiVal = detectClipMeta(emojiSecret).entities.find((e) => e.type === 'secret')?.value ?? '';
    expect(emojiVal.length).toBeLessThanOrEqual(256);
    expect(emojiVal.length).toBeGreaterThan(250);
    const lastUnit = emojiVal.charCodeAt(emojiVal.length - 1);
    expect(lastUnit < 0xd800 || lastUnit > 0xdbff).toBe(true);

    // Must NOT false-positive on standalone or quoted standalone words!
    for (const word of ['Password', '"Password"', 'Contact', '"Contact"']) {
      expect(detectClipMeta(word)).toMatchObject({
        categoryId: 'general',
        suggestedSensitivity: 'NORMAL',
      });
    }
  });
});

describe('detectClipMeta — ReDoS resistance', () => {
  it('completes hostile 100,000-character input well under 200ms', () => {
    const hostile = `${'a'.repeat(99_999)}@`;
    const start = performance.now();
    const res = detectClipMeta(hostile);
    const elapsedMs = performance.now() - start;

    expect(res.entities.filter((e) => e.type === 'email')).toHaveLength(0);
    expect(elapsedMs).toBeLessThan(200);
  });

  it('completes hostile 100,000-character email-like tail quickly', () => {
    const hostile = `${'a'.repeat(99_990)}@example.com`;
    const start = performance.now();
    detectClipMeta(hostile);
    const elapsedMs = performance.now() - start;
    expect(elapsedMs).toBeLessThan(200);
  });

  it('trims hostile trailing URL delimiter runs in linear time', () => {
    for (const delim of [')', ']', '}']) {
      const hostile = `https://example.com/${delim.repeat(50_000)}`;
      const start = performance.now();
      const res = detectClipMeta(hostile);
      const elapsedMs = performance.now() - start;

      expect(res.entities.find((e) => e.type === 'url')?.value).toBe('https://example.com/');
      expect(elapsedMs).toBeLessThan(200);
    }
  });

  it('scans 10,000 invalid https:// prefixes in linear time (<200ms)', () => {
    const hostile = 'https://: '.repeat(10_000);
    const start = performance.now();
    const res = detectClipMeta(hostile);
    const elapsedMs = performance.now() - start;

    expect(res.categoryId).toBe('general');
    expect(elapsedMs).toBeLessThan(200);
  });

  it('handles repeated secret keywords and hash runs in linear time', () => {
    const cases = [
      'password '.repeat(12_000),
      'bearer '.repeat(14_000),
      '#'.repeat(100_000),
    ];
    for (const hostile of cases) {
      const start = performance.now();
      detectClipMeta(hostile);
      expect(performance.now() - start).toBeLessThan(100);
    }
  });
});
