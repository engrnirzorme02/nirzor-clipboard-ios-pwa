import { describe, expect, it } from 'vitest';
import vectorsDoc from '../spec/test-vectors/nzcb-v2-vectors.json';
import {
  buildBackupPayload,
  canonicalizeJson,
  computeNormalizedHash,
  generateShortCode,
  normalizeTags,
  sha256Hex,
  verifyBackupPayload,
} from '../src/core/schema';
import type { ClipItem, TagItem, VaultNote } from '../src/types';

function makeClip(overrides: Partial<ClipItem> = {}): ClipItem {
  return {
    id: '11111111-1111-4111-8111-111111111111',
    shortCode: 'CLP-11111',
    text: 'বাংলা লেখা 🐟\n"quoted" path\\to\\file\nhttps://example.com/a?b=1',
    normalizedHash: '',
    title: 'বাংলা লেখা 🐟',
    tags: ['বাংলা', 'test'],
    categoryId: 'link',
    source: 'SHARE_INTENT',
    createdAt: 1_766_620_000_000,
    updatedAt: 1_766_620_100_000,
    pinned: true,
    archived: false,
    sensitivity: 'NORMAL',
    syncState: 'LOCAL_ONLY',
    expiresAt: null,
    ...overrides,
  };
}

function makeNote(overrides: Partial<VaultNote> = {}): VaultNote {
  return {
    id: '33333333-3333-4333-8333-333333333333',
    title: 'Test Note / নোট',
    content: 'Line 1\nLine 2\\end',
    tags: ['note', 'বাংলা'],
    sourceClipId: '11111111-1111-4111-8111-111111111111',
    createdAt: 1_766_620_300_000,
    updatedAt: 1_766_620_400_000,
    pinned: false,
    archived: false,
    expiresAt: null,
    ...overrides,
  };
}

function makeTag(overrides: Partial<TagItem> = {}): TagItem {
  return {
    id: '44444444-4444-4444-8444-444444444444',
    name: 'বাংলা',
    colorHex: '#0D9488',
    createdAt: 1_766_620_000_000,
    ...overrides,
  };
}

async function reSignV2(obj: Record<string, unknown>): Promise<Record<string, unknown>> {
  const without: Record<string, unknown> = {};
  for (const key of Object.keys(obj)) {
    if (key !== 'checksum') without[key] = obj[key];
  }
  const checksum = await sha256Hex(canonicalizeJson(without));
  return { ...without, checksum };
}

describe('canonicalizeJson (SHA-256-JCS-V1)', () => {
  it('sorts object keys by UTF-16 code unit order (astral surrogate < BMP U+E000), preserves array order, and matches vector4', async () => {
    const v4 = vectorsDoc.vectors.vector4_key_order_equivalence;
    const canonA = canonicalizeJson(v4.inputA);
    const canonB = canonicalizeJson(v4.inputB);
    expect(canonA).toBe(v4.canonicalJson);
    expect(canonB).toBe(v4.canonicalJson);
    expect(await sha256Hex(canonA)).toBe(v4.checksum);

    // UTF-16 order: "😀" (0xD83D 0xDE00) MUST sort before "\uE000" (0xE000).
    const utf16Obj = { '\uE000': 1, '😀': 2, b: 3, A: 4 };
    const utf16Canon = canonicalizeJson(utf16Obj);
    expect(utf16Canon).toBe('{"A":4,"b":3,"😀":2,"\uE000":1}');
  });

  it('keeps forward slash unescaped, emits raw UTF-8 Bengali, and uses RFC 8259 control escapes', () => {
    const sample = {
      url: 'https://example.com/a/b?c=1',
      bn: 'বাংলা',
      ctrl: 'a"b\\c\b\f\n\r\t\x00\x1f',
      undefOmitted: undefined,
      arr: [1, undefined, null, true, false],
    };
    const canon = canonicalizeJson(sample);
    expect(canon).toBe(
      '{"arr":[1,null,null,true,false],"bn":"বাংলা","ctrl":"a\\"b\\\\c\\b\\f\\n\\r\\t\\u0000\\u001f","url":"https://example.com/a/b?c=1"}',
    );
    expect(canon).not.toContain('\\/');
  });

  it('serializes -0 as 0 and rejects NaN, Infinity, -Infinity, and unsupported types', () => {
    expect(canonicalizeJson({ zero: -0 })).toBe('{"zero":0}');
    expect(() => canonicalizeJson(Number.NaN)).toThrow(TypeError);
    expect(() => canonicalizeJson(Number.POSITIVE_INFINITY)).toThrow(TypeError);
    expect(() => canonicalizeJson(Number.NEGATIVE_INFINITY)).toThrow(TypeError);
    expect(() => canonicalizeJson(1n as unknown)).toThrow(TypeError);
    expect(() => canonicalizeJson((() => 1) as unknown)).toThrow(TypeError);
    expect(() => canonicalizeJson(undefined)).toThrow(TypeError);
  });
});

describe('sha256Hex, computeNormalizedHash, generateShortCode, normalizeTags', () => {
  it('computes identical 64-hex normalizedHash for trimmed NFC and NFD Bengali text', async () => {
    const nfc = '  কোড-বাংলা  '.normalize('NFC');
    const nfd = '  কোড-বাংলা  '.normalize('NFD');
    expect(nfc).not.toBe(nfd);

    const h1 = await computeNormalizedHash(nfc);
    const h2 = await computeNormalizedHash(nfd);
    expect(h1).toMatch(/^[0-9a-f]{64}$/);
    expect(h1).toBe(h2);

    // Subarray view with non-zero byteOffset must hash strictly the sliced window.
    const backing = new Uint8Array([0xff, 0xaa, ...new TextEncoder().encode('[][]'), 0xbb]);
    const slice = backing.subarray(2, 6);
    expect((await sha256Hex(slice)).slice(0, 16)).toBe('821bf06b4dcb406e');
  });

  it('generates CLP-XXXXX short codes from UUID hex and CSPRNG fallback', () => {
    expect(generateShortCode('a1b2c3d4-0000-4000-8000-000000000000')).toBe('CLP-A1B2C');
    expect(generateShortCode('ab')).toMatch(/^CLP-[0-9A-F]{5}$/);
    expect(generateShortCode()).toMatch(/^CLP-[0-9A-F]{5}$/);
  });

  it('normalizes tags via trim/lowercase/NFC dedup and never splits on ||| delimiter', () => {
    const result = normalizeTags(['  Work ', 'work', 'কোড'.normalize('NFD'), 'কোড'.normalize('NFC'), '   ', 'a|||b', 'A|||B']);
    expect(result).toEqual(['work', 'কোড'.normalize('NFC'), 'a|||b']);
  });
});

describe('buildBackupPayload & verifyBackupPayload', () => {
  it('builds Android PHASE_04 parity payload with exact field sets and valid SHA-256-JCS-V1 checksum', async () => {
    const payload = await buildBackupPayload({
      clips: [makeClip({ tags: [' Work ', 'a|||b', 'work'] })],
      notes: [makeNote()],
      tags: [makeTag({ colorHex: '#0d9488' })],
      exportedAt: 1_766_620_800_000,
      metadata: { platform: 'ios-pwa', appVersion: '1.0.0', locale: 'bn' },
    });

    expect(payload.schemaVersion).toBe(2);
    expect(payload.checksumAlgorithm).toBe('SHA-256-JCS-V1');
    expect(payload.clipCount).toBe(1);
    expect(payload.noteCount).toBe(1);
    expect(payload.tagCount).toBe(1);
    expect(payload.categoryCount).toBe(9);
    expect(payload.checksum).toMatch(/^[0-9a-f]{64}$/);
    expect(payload.clips[0]?.normalizedHash).toMatch(/^[0-9a-f]{64}$/);
    expect(payload.clips[0]?.tags).toEqual(['work', 'a|||b']);
    expect(payload.tags[0]?.colorHex).toBe('#0D9488');

    // Exact Models.kt / Entities.kt field parity.
    expect(Object.keys(payload.clips[0] ?? {}).sort()).toEqual([
      'archived',
      'categoryId',
      'createdAt',
      'expiresAt',
      'id',
      'normalizedHash',
      'pinned',
      'sensitivity',
      'shortCode',
      'source',
      'syncState',
      'tags',
      'text',
      'title',
      'updatedAt',
    ]);
    expect(Object.keys(payload.notes[0] ?? {}).sort()).toEqual([
      'archived',
      'content',
      'createdAt',
      'expiresAt',
      'id',
      'pinned',
      'sourceClipId',
      'tags',
      'title',
      'updatedAt',
    ]);

    const verified = await verifyBackupPayload(payload);
    expect(verified.valid).toBe(true);
    expect(verified.schemaVersion).toBe(2);
    expect(verified.isLegacyV1).toBe(false);
    expect(verified.checksumValid).toBe(true);
    expect(verified.payload?.clips[0]?.tags).toEqual(['work', 'a|||b']);
  });

  it('verifies vector1 and vector3 payloads verbatim, including uppercase checksum and reordered keys', async () => {
    const v1 = vectorsDoc.vectors.vector1_full_v2_ascii_600k;
    const v1Res = await verifyBackupPayload(v1.payload);
    expect(v1Res.valid).toBe(true);
    expect(v1Res.checksumValid).toBe(true);
    expect(v1Res.payload?.checksum).toBe(v1.checksum);

    const v1Upper = { ...v1.payload, checksum: v1.checksum.toUpperCase() };
    expect((await verifyBackupPayload(v1Upper)).valid).toBe(true);

    // Reverse top-level key insertion order.
    const reordered: Record<string, unknown> = {};
    for (const key of Object.keys(v1.payload).reverse()) {
      reordered[key] = (v1.payload as Record<string, unknown>)[key];
    }
    expect((await verifyBackupPayload(reordered)).valid).toBe(true);

    const v3 = vectorsDoc.vectors.vector3_empty_vault_v2_and_legacy_ref;
    const v3Res = await verifyBackupPayload(v3.payload);
    expect(v3Res.valid).toBe(true);
    expect(v3Res.payload?.checksum).toBe(v3.checksum);
  });

  it('accepts v2 payload omitting optional categories, categoryCount, and metadata when raw checksum matches', async () => {
    const full = await buildBackupPayload({ clips: [], notes: [], tags: [], exportedAt: 1_766_620_800_000 });
    const minimalRaw = await reSignV2({
      schemaVersion: 2,
      app: full.app,
      exportedAt: full.exportedAt,
      checksumAlgorithm: 'SHA-256-JCS-V1',
      clipCount: 0,
      noteCount: 0,
      tagCount: 0,
      clips: [],
      notes: [],
      tags: [],
    });
    const res = await verifyBackupPayload(minimalRaw);
    expect(res.valid).toBe(true);
    expect(res.payload?.categories).toEqual([]);
    expect(res.payload?.categoryCount).toBe(0);
    expect(res.payload?.metadata.platform).toBe('unknown');

    // Declaring categoryCount without categories array must fail.
    const badCatCount = await reSignV2({ ...minimalRaw, categoryCount: 1 });
    expect((await verifyBackupPayload(badCatCount)).valid).toBe(false);
  });

  it('fails closed for unknown sensitivity, resets syncState to LOCAL_ONLY, and maps unknown source to KEYBOARD', async () => {
    const clip = makeClip({
      normalizedHash: await computeNormalizedHash(makeClip().text),
      sensitivity: 'TOP_SECRET' as unknown as ClipItem['sensitivity'],
      syncState: 'SYNCED' as unknown as ClipItem['syncState'],
      source: 'FUTURE_SOURCE' as unknown as ClipItem['source'],
    });
    const raw: Record<string, unknown> = {
      schemaVersion: 2,
      app: 'Android Test',
      exportedAt: 1_766_620_800_000,
      checksumAlgorithm: 'SHA-256-JCS-V1',
      clipCount: 1,
      noteCount: 0,
      tagCount: 0,
      clips: [clip],
      notes: [],
      tags: [],
    };
    const signed = await reSignV2(raw);
    const res = await verifyBackupPayload(signed);

    expect(res.valid).toBe(true);
    expect(res.payload?.clips[0]?.sensitivity).toBe('SENSITIVE');
    expect(res.payload?.clips[0]?.syncState).toBe('LOCAL_ONLY');
    expect(res.payload?.clips[0]?.source).toBe('KEYBOARD');
    expect(res.warnings.length).toBeGreaterThanOrEqual(3);
  });

  it('rejects tampered payloads, invalid schemaVersion, count mismatches, bad types, and non-safe integer timestamps', async () => {
    const base = await buildBackupPayload({
      clips: [makeClip()],
      notes: [makeNote()],
      tags: [makeTag()],
      exportedAt: 1_766_620_800_000,
    });

    // Tampered text without re-signing.
    const tampered = structuredClone(base);
    tampered.clips[0]!.text = 'tampered!';
    const tamperedRes = await verifyBackupPayload(tampered);
    expect(tamperedRes.valid).toBe(false);
    expect(tamperedRes.checksumValid).toBe(false);

    // Invalid schemaVersion values.
    for (const badSv of [0, -1, 3, 2.5, '2', true, false, null, undefined]) {
      const r = await verifyBackupPayload({ ...base, schemaVersion: badSv });
      expect(r.valid, `expected schemaVersion=${String(badSv)} to fail`).toBe(false);
    }

    // Count mismatches (re-signed so count check itself fires).
    for (const field of ['clipCount', 'noteCount', 'tagCount', 'categoryCount'] as const) {
      const bad = await reSignV2({ ...base, [field]: 99 });
      expect((await verifyBackupPayload(bad)).valid, `${field} mismatch`).toBe(false);
    }

    // Non-array collections.
    for (const field of ['clips', 'notes', 'tags', 'categories'] as const) {
      const bad = await reSignV2({ ...base, [field]: {} });
      expect((await verifyBackupPayload(bad)).valid, `${field} non-array`).toBe(false);
    }

    // Non-safe / bool / float / negative timestamps.
    for (const badTs of [-1, 1.5, true, '1766620800000', Number.MAX_SAFE_INTEGER + 1]) {
      const bad = await reSignV2({ ...base, exportedAt: badTs });
      expect((await verifyBackupPayload(bad)).valid, `exportedAt=${String(badTs)}`).toBe(false);
    }
    const badClipTs = structuredClone(base) as unknown as Record<string, unknown>;
    (badClipTs.clips as Array<Record<string, unknown>>)[0]!.createdAt = true;
    expect((await verifyBackupPayload(await reSignV2(badClipTs))).valid).toBe(false);

    // Non-finite numbers inside payload fail canonicalization cleanly.
    const nanPayload = { ...base, extra: Number.NaN };
    expect((await verifyBackupPayload(nanPayload)).valid).toBe(false);

    // Non-object roots.
    expect((await verifyBackupPayload(null)).valid).toBe(false);
    expect((await verifyBackupPayload([])).valid).toBe(false);
    expect((await verifyBackupPayload('string')).valid).toBe(false);
  });

  it('supports read-only legacy schemaVersion 1 import including org.json \\/-escaped checksums', async () => {
    const emptyV1 = {
      schemaVersion: 1,
      app: 'Clipboard Vault',
      exportedAt: 1_766_620_000_000,
      clipCount: 0,
      noteCount: 0,
      clips: [],
      notes: [],
      checksum: vectorsDoc.vectors.vector3_empty_vault_v2_and_legacy_ref.legacyV1EmptyArrayChecksum16,
    };
    const emptyRes = await verifyBackupPayload(emptyV1);
    expect(emptyRes.valid).toBe(true);
    expect(emptyRes.schemaVersion).toBe(1);
    expect(emptyRes.isLegacyV1).toBe(true);
    expect(emptyRes.checksumValid).toBe(true);
    expect(emptyRes.payload?.schemaVersion).toBe(2);

    // Android org.json escapes `/` as `\/` in clips[].text.
    const legacyClips = [
      {
        id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
        text: 'https://example.com/path?x=1',
        createdAt: 1_766_620_000_000,
        updatedAt: 1_766_620_000_000,
        pinned: false,
        archived: false,
        sensitivity: 'UNKNOWN_LEVEL',
      },
    ];
    const escapedConcat = `${JSON.stringify(legacyClips)}[]`.replace(/\//g, '\\/');
    const orgJsonChecksum = (await sha256Hex(escapedConcat)).slice(0, 16);
    const v1Res = await verifyBackupPayload({
      schemaVersion: 1,
      app: 'Clipboard Vault',
      exportedAt: 1_766_620_000_000,
      clipCount: 1,
      noteCount: 0,
      clips: legacyClips,
      notes: [],
      checksum: orgJsonChecksum,
    });
    expect(v1Res.valid).toBe(true);
    expect(v1Res.isLegacyV1).toBe(true);
    expect(v1Res.warnings.some((w) => w.includes('org.json'))).toBe(true);
    expect(v1Res.payload?.clips[0]?.shortCode).toMatch(/^CLP-[0-9A-F]{5}$/);
    expect(v1Res.payload?.clips[0]?.normalizedHash).toMatch(/^[0-9a-f]{64}$/);
    expect(v1Res.payload?.clips[0]?.sensitivity).toBe('SENSITIVE');

    // Wrong legacy v1 checksum rejected.
    expect((await verifyBackupPayload({ ...emptyV1, checksum: '0'.repeat(16) })).valid).toBe(false);
  });

  it('preserves own __proto__ keys during canonical checksum verification without prototype pollution', async () => {
    const base = await buildBackupPayload({
      clips: [makeClip()],
      notes: [],
      tags: [],
      exportedAt: 1_766_620_800_000,
    });
    const baseJson = JSON.stringify(base);

    const unsignedProtoObj = JSON.parse(`{"__proto__":{"isAdmin":true},${baseJson.slice(1)}`);
    expect(Object.prototype.hasOwnProperty.call(unsignedProtoObj, '__proto__')).toBe(true);
    const unsignedRes = await verifyBackupPayload(unsignedProtoObj);
    expect(unsignedRes.valid).toBe(false);
    expect(unsignedRes.checksumValid).toBe(false);
    expect(({} as Record<string, unknown>).isAdmin).toBeUndefined();

    const unsignedProtoNull = JSON.parse(`{"__proto__":null,${baseJson.slice(1)}`);
    const unsignedNullRes = await verifyBackupPayload(unsignedProtoNull);
    expect(unsignedNullRes.valid).toBe(false);
    expect(unsignedNullRes.checksumValid).toBe(false);

    const withoutObj: Record<string, unknown> = { ...base };
    delete withoutObj.checksum;
    const withoutJson = JSON.stringify(withoutObj);
    const signedInput = JSON.parse(
      `{"__proto__":{"isAdmin":true},${withoutJson.slice(1)}`,
    ) as Record<string, unknown>;
    const protoChecksum = await sha256Hex(canonicalizeJson(signedInput));
    const signedWithProto = JSON.parse(
      `{"checksum":${JSON.stringify(protoChecksum)},"__proto__":{"isAdmin":true},${withoutJson.slice(1)}`,
    );
    const signedRes = await verifyBackupPayload(signedWithProto);
    expect(signedRes.valid).toBe(true);
    expect(signedRes.checksumValid).toBe(true);
    expect(({} as Record<string, unknown>).isAdmin).toBeUndefined();
  });

  it('resets non-string syncState values to LOCAL_ONLY and emits a warning', async () => {
    const clip = makeClip({
      normalizedHash: await computeNormalizedHash(makeClip().text),
      syncState: 999 as unknown as ClipItem['syncState'],
    });
    const signed = await reSignV2({
      schemaVersion: 2,
      app: 'Android Test',
      exportedAt: 1_766_620_800_000,
      checksumAlgorithm: 'SHA-256-JCS-V1',
      clipCount: 1,
      noteCount: 0,
      tagCount: 0,
      clips: [clip],
      notes: [],
      tags: [],
    });
    const res = await verifyBackupPayload(signed);
    expect(res.valid).toBe(true);
    expect(res.payload?.clips[0]?.syncState).toBe('LOCAL_ONLY');
    expect(res.warnings.some((w) => w.includes('syncState') && w.includes('999'))).toBe(true);
  });

  it('handles JSON.parse syncState objects with null/primitive toString/valueOf in v2 and legacy v1 without throwing', async () => {
    const clipText = makeClip().text;
    const normHash = await computeNormalizedHash(clipText);
    const clipTemplate = makeClip({ normalizedHash: normHash });

    for (const rawSync of ['{"toString":null}', '{"toString":"x","valueOf":"y"}']) {
      // Signed v2 wire JSON.
      const clipJson = JSON.stringify(clipTemplate).replace(
        '"syncState":"LOCAL_ONLY"',
        `"syncState":${rawSync}`,
      );
      const unsignedJson = `{"schemaVersion":2,"app":"Android Test","exportedAt":1766620800000,"checksumAlgorithm":"SHA-256-JCS-V1","clipCount":1,"noteCount":0,"tagCount":0,"clips":[${clipJson}],"notes":[],"tags":[]}`;
      const v2Checksum = await sha256Hex(canonicalizeJson(JSON.parse(unsignedJson)));
      const v2Wire = JSON.parse(
        `{"checksum":${JSON.stringify(v2Checksum)},${unsignedJson.slice(1)}`,
      );
      const v2Res = await verifyBackupPayload(v2Wire);
      expect(v2Res.valid, `v2 ${rawSync}`).toBe(true);
      expect(v2Res.payload?.clips[0]?.syncState, `v2 ${rawSync}`).toBe('LOCAL_ONLY');
      expect(
        v2Res.warnings.some(
          (w) => w.includes('syncState') && w.includes('object') && w.includes('LOCAL_ONLY'),
        ),
        `v2 warning ${rawSync}`,
      ).toBe(true);

      // Legacy v1 wire JSON.
      const legacyClipsJson = `[{"id":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","text":"hello","createdAt":1766620000000,"updatedAt":1766620000000,"pinned":false,"archived":false,"syncState":${rawSync}}]`;
      const v1Checksum = (await sha256Hex(`${legacyClipsJson}[]`)).slice(0, 16);
      const v1Wire = JSON.parse(
        `{"schemaVersion":1,"app":"Clipboard Vault","exportedAt":1766620000000,"clipCount":1,"noteCount":0,"clips":${legacyClipsJson},"notes":[],"checksum":${JSON.stringify(v1Checksum)}}`,
      );
      const v1Res = await verifyBackupPayload(v1Wire);
      expect(v1Res.valid, `v1 ${rawSync}`).toBe(true);
      expect(v1Res.isLegacyV1, `v1 ${rawSync}`).toBe(true);
      expect(v1Res.payload?.clips[0]?.syncState, `v1 ${rawSync}`).toBe('LOCAL_ONLY');
      expect(
        v1Res.warnings.some(
          (w) => w.includes('syncState') && w.includes('object') && w.includes('LOCAL_ONLY'),
        ),
        `v1 warning ${rawSync}`,
      ).toBe(true);
    }
  });
});
