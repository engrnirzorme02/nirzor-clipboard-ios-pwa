import { afterEach, describe, expect, it, vi } from 'vitest';
import vectorsDoc from '../spec/test-vectors/nzcb-v2-vectors.json';
import { verifyBackupPayload } from '../src/core/schema';
import { decryptNzcbAsync, encryptNzcbAsync } from '../src/crypto/cryptoClient';
import {
  NZCB_DEFAULT_ITERATIONS,
  NZCB_HEADER_BYTES,
  NZCB_KDF_KEYSTORE,
  NZCB_KDF_PBKDF2_SHA256,
  NZCB_MAX_BYTES,
  NZCB_MAX_ITERATIONS,
  NZCB_MIN_BYTES,
  NZCB_MIN_ITERATIONS,
  NZCB_TAG_BYTES,
  NZCB_VERSION,
  decryptNzcb,
  encryptNzcb,
  parseNzcbHeader,
} from '../src/crypto/nzcb';
import { NzcbError } from '../src/types';

function hexToBytes(hex: string): Uint8Array<ArrayBuffer> {
  const bytes = new Uint8Array(new ArrayBuffer(hex.length / 2));
  for (let i = 0; i < hex.length; i += 2) {
    bytes[i / 2] = Number.parseInt(hex.slice(i, i + 2), 16);
  }
  return bytes;
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

async function expectNzcbErrorCode(
  fn: () => Promise<unknown> | unknown,
  expectedCode: string,
): Promise<void> {
  try {
    await fn();
  } catch (err) {
    expect(err).toBeInstanceOf(NzcbError);
    expect((err as NzcbError).code).toBe(expectedCode);
    return;
  }
  throw new Error(`Expected NzcbError("${expectedCode}"), but succeeded.`);
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('NZCB v2 header layout & constants', () => {
  it('writes exact 38-byte header with 600,000 BE uint32 default iterations and unique salt/IV', async () => {
    const empty = new Uint8Array(0);
    const enc1 = await encryptNzcb(empty, 'TestPass-2026!');
    const enc2 = await encryptNzcb(empty, 'TestPass-2026!');

    expect(enc1.byteLength).toBe(NZCB_MIN_BYTES);
    expect(enc1.byteLength).toBe(NZCB_HEADER_BYTES + NZCB_TAG_BYTES);
    expect(new TextDecoder().decode(enc1.subarray(0, 4))).toBe('NZCB');
    expect(enc1[4]).toBe(NZCB_VERSION);
    expect(enc1[5]).toBe(NZCB_KDF_PBKDF2_SHA256);

    const view = new DataView(enc1.buffer, enc1.byteOffset, enc1.byteLength);
    expect(view.getUint32(6, false)).toBe(NZCB_DEFAULT_ITERATIONS);
    expect(bytesToHex(enc1.subarray(6, 10))).toBe('000927c0');

    // Fresh CSPRNG salt (16B) and IV (12B) per export.
    expect(bytesToHex(enc1.subarray(10, 26))).not.toBe(bytesToHex(enc2.subarray(10, 26)));
    expect(bytesToHex(enc1.subarray(26, 38))).not.toBe(bytesToHex(enc2.subarray(26, 38)));

    const dec = await decryptNzcb(enc1, 'TestPass-2026!');
    expect(dec.byteLength).toBe(0);
  });

  it('handles subarray views with non-zero byteOffset without leaking outer bytes', async () => {
    const rawPt = new TextEncoder().encode('hello বাংলা');
    const ptBacking = new Uint8Array([0xee, 0xdd, ...rawPt, 0xcc]);
    const saltBacking = new Uint8Array([0xff, ...Array.from({ length: 16 }, (_, i) => i + 1), 0xaa]);
    const ivBacking = new Uint8Array([0xbb, ...Array.from({ length: 12 }, (_, i) => i + 20), 0x99]);

    const enc = await encryptNzcb(ptBacking.subarray(2, 2 + rawPt.byteLength), 'SlicePass-2026', {
      iterations: NZCB_MIN_ITERATIONS,
      salt: saltBacking.subarray(1, 17),
      iv: ivBacking.subarray(1, 13),
    });

    const encBacking = new Uint8Array(enc.byteLength + 7);
    encBacking.fill(0x55);
    encBacking.set(enc, 3);
    const dec = await decryptNzcb(encBacking.subarray(3, 3 + enc.byteLength), 'SlicePass-2026');
    expect(bytesToHex(dec)).toBe(bytesToHex(rawPt));
  });
});

describe('NZCB v2 AAD tamper & authentication checks', () => {
  it('rejects bit-flips at ALL 38 header offsets, ciphertext, and 16B GCM tag', async () => {
    const plaintext = new TextEncoder().encode('{"ok":true,"msg":"ওটিপি ১২৩৪৫৬"}');
    const pass = 'AadTamperTest-2026!';
    const blob = await encryptNzcb(plaintext, pass, { iterations: NZCB_MIN_ITERATIONS });

    for (let offset = 0; offset < NZCB_HEADER_BYTES; offset++) {
      const tampered = new Uint8Array(blob);
      tampered[offset] = (tampered[offset] ?? 0) ^ 0x01;
      let rejected = false;
      try {
        await decryptNzcb(tampered, pass);
      } catch (err) {
        rejected = err instanceof NzcbError;
        // Salt (10..25), IV (26..37), and in-bounds iteration flip (offset 9: 100000 ^ 1 = 100001)
        // MUST pass header parsing and fail GCM authentication via AAD/key mismatch.
        if (offset >= 9) {
          expect((err as NzcbError).code, `offset ${offset}`).toBe('wrong_passphrase_or_tampered');
        }
      }
      expect(rejected, `expected header offset ${offset} flip to fail`).toBe(true);
    }

    // Ciphertext bit-flip.
    const ctTampered = new Uint8Array(blob);
    ctTampered[NZCB_HEADER_BYTES + 2] = (ctTampered[NZCB_HEADER_BYTES + 2] ?? 0) ^ 0x80;
    await expectNzcbErrorCode(() => decryptNzcb(ctTampered, pass), 'wrong_passphrase_or_tampered');

    // 16B tag bit-flip.
    const tagTampered = new Uint8Array(blob);
    tagTampered[tagTampered.byteLength - 1] = (tagTampered[tagTampered.byteLength - 1] ?? 0) ^ 0x01;
    await expectNzcbErrorCode(() => decryptNzcb(tagTampered, pass), 'wrong_passphrase_or_tampered');

    // Wrong passphrase.
    await expectNzcbErrorCode(() => decryptNzcb(blob, 'wrong-pass'), 'wrong_passphrase_or_tampered');
  });
});

describe('NZCB v2 pre-KDF bounds, DoS guards, and error codes', () => {
  it('rejects truncated files, legacy .enc, invalid versions, kdfId=0x02, unknown KDF, bad iterations, >25MiB, and empty passphrase', async () => {
    for (const size of [0, 3, 27]) {
      await expectNzcbErrorCode(() => parseNzcbHeader(new Uint8Array(size)), 'file_too_small');
    }
    for (const size of [37, 38, 53]) {
      const buf = new Uint8Array(size);
      buf.set([0x4e, 0x5a, 0x43, 0x42], 0);
      await expectNzcbErrorCode(() => parseNzcbHeader(buf), 'file_too_small');
    }

    await expectNzcbErrorCode(() => parseNzcbHeader(new Uint8Array(28).fill(0xaa)), 'legacy_enc_unsupported');
    await expectNzcbErrorCode(() => parseNzcbHeader(new Uint8Array(80).fill(0xaa)), 'legacy_enc_unsupported');

    const baseHeader = new Uint8Array(NZCB_MIN_BYTES);
    baseHeader.set([0x4e, 0x5a, 0x43, 0x42, NZCB_VERSION, NZCB_KDF_PBKDF2_SHA256], 0);
    new DataView(baseHeader.buffer).setUint32(6, NZCB_MIN_ITERATIONS, false);

    // Unsupported version.
    for (const badVer of [0x01, 0x03]) {
      const buf = new Uint8Array(baseHeader);
      buf[4] = badVer;
      await expectNzcbErrorCode(() => parseNzcbHeader(buf), 'unsupported_version');
    }

    // Keystore kdfId=0x02 and unknown kdfId=0x99.
    const ks = new Uint8Array(baseHeader);
    ks[5] = NZCB_KDF_KEYSTORE;
    await expectNzcbErrorCode(() => parseNzcbHeader(ks), 'keystore_backup_unsupported');

    const unk = new Uint8Array(baseHeader);
    unk[5] = 0x99;
    await expectNzcbErrorCode(() => parseNzcbHeader(unk), 'unsupported_kdf');

    // Unsigned 32-bit BE iteration DoS bounds.
    for (const badIter of [0, NZCB_MIN_ITERATIONS - 1, NZCB_MAX_ITERATIONS + 1, 0xffffffff]) {
      const buf = new Uint8Array(baseHeader);
      new DataView(buf.buffer).setUint32(6, badIter, false);
      await expectNzcbErrorCode(() => decryptNzcb(buf, 'pass'), 'invalid_iterations');
    }

    // >25 MiB guard (checked without running KDF).
    const oversized = new Uint8Array(NZCB_MAX_BYTES + 1);
    await expectNzcbErrorCode(() => parseNzcbHeader(oversized), 'file_too_large');

    // Empty passphrase rejected on both encrypt and decrypt.
    await expectNzcbErrorCode(() => encryptNzcb(new Uint8Array(1), ''), 'empty_passphrase');
    await expectNzcbErrorCode(() => decryptNzcb(baseHeader, ''), 'empty_passphrase');

    // Out-of-bounds encrypt iterations.
    await expectNzcbErrorCode(
      () => encryptNzcb(new Uint8Array(1), 'pass', { iterations: NZCB_MIN_ITERATIONS - 1 }),
      'invalid_iterations',
    );
    await expectNzcbErrorCode(
      () => encryptNzcb(new Uint8Array(1), 'pass', { iterations: NZCB_MAX_ITERATIONS + 1 }),
      'invalid_iterations',
    );

    // Pre-aborted AbortSignal.
    const ac = new AbortController();
    ac.abort();
    await expectNzcbErrorCode(
      () => encryptNzcb(new Uint8Array(1), 'pass', { signal: ac.signal }),
      'cancelled',
    );
    await expectNzcbErrorCode(() => decryptNzcb(baseHeader, 'pass', { signal: ac.signal }), 'cancelled');

    // Missing crypto.subtle -> insecure_context.
    vi.stubGlobal('crypto', { getRandomValues: globalThis.crypto.getRandomValues.bind(globalThis.crypto) });
    await expectNzcbErrorCode(() => encryptNzcb(new Uint8Array(1), 'pass'), 'insecure_context');
  });
});

describe('NZCB v2 deterministic cross-platform vectors', () => {
  it('matches vector1_full_v2_ascii_600k byte-for-byte and verifies decrypted v2 JSON payload', async () => {
    const v1 = vectorsDoc.vectors.vector1_full_v2_ascii_600k;
    const pt = new TextEncoder().encode(v1.plaintextJson);
    const enc = await encryptNzcb(pt, v1.passphrase, {
      iterations: v1.iterations,
      salt: hexToBytes(v1.saltHex),
      iv: hexToBytes(v1.ivHex),
    });
    expect(enc.byteLength).toBe(v1.byteLength);
    expect(bytesToHex(enc)).toBe(v1.nzcbHex);

    const dec = await decryptNzcb(hexToBytes(v1.nzcbHex), v1.passphrase);
    const jsonText = new TextDecoder().decode(dec);
    expect(jsonText).toBe(v1.plaintextJson);
    const check = await verifyBackupPayload(JSON.parse(jsonText));
    expect(check.valid).toBe(true);
    expect(check.payload?.checksum).toBe(v1.checksum);
  });

  it('matches vector2 NFC/NFD Bengali passphrase parity and vector2b 82B Java21 vector', async () => {
    const v2 = vectorsDoc.vectors.vector2_bengali_passphrase_nfc_nfd_600k;
    expect(v2.passphraseNfc).not.toBe(v2.passphraseNfd);
    const pt2 = new TextEncoder().encode(v2.plaintextJson);

    const encNfc = await encryptNzcb(pt2, v2.passphraseNfc, {
      iterations: v2.iterations,
      salt: hexToBytes(v2.saltHex),
      iv: hexToBytes(v2.ivHex),
    });
    const encNfd = await encryptNzcb(pt2, v2.passphraseNfd, {
      iterations: v2.iterations,
      salt: hexToBytes(v2.saltHex),
      iv: hexToBytes(v2.ivHex),
    });
    expect(bytesToHex(encNfc)).toBe(v2.nzcbHex);
    expect(bytesToHex(encNfd)).toBe(v2.nzcbHex);
    expect(new TextDecoder().decode(await decryptNzcb(encNfc, v2.passphraseNfd))).toBe(v2.plaintextJson);

    // Cross-runtime 82B ciphertext+tag vector ("বাংলা-Passphrase-2026!@#").
    const v2b = vectorsDoc.vectors.vector2b_java21_bengali_passphrase_600k;
    const enc2b = await encryptNzcb(new TextEncoder().encode(v2b.plaintextJson), v2b.passphrase, {
      iterations: v2b.iterations,
      salt: hexToBytes(v2b.saltHex),
      iv: hexToBytes(v2b.ivHex),
    });
    expect(enc2b.byteLength).toBe(v2b.byteLength);
    expect(enc2b.byteLength - NZCB_HEADER_BYTES).toBe(v2b.ciphertextAndTagByteLength);
    expect(bytesToHex(enc2b.subarray(NZCB_HEADER_BYTES))).toBe(v2b.ciphertextAndTagHex);
    expect(bytesToHex(enc2b)).toBe(v2b.nzcbHex);
    expect(new TextDecoder().decode(await decryptNzcb(enc2b, v2b.passphrase))).toBe(v2b.plaintextJson);
  });

  it('matches vector3_empty_vault_v2_and_legacy_ref byte-for-byte', async () => {
    const v3 = vectorsDoc.vectors.vector3_empty_vault_v2_and_legacy_ref;
    const enc = await encryptNzcb(new TextEncoder().encode(v3.plaintextJson), v3.passphrase, {
      iterations: v3.iterations,
      salt: hexToBytes(v3.saltHex),
      iv: hexToBytes(v3.ivHex),
    });
    expect(enc.byteLength).toBe(v3.byteLength);
    expect(bytesToHex(enc)).toBe(v3.nzcbHex);

    const decText = new TextDecoder().decode(await decryptNzcb(enc, v3.passphrase));
    expect((await verifyBackupPayload(JSON.parse(decText))).valid).toBe(true);
  });
});

describe('cryptoClient worker fallback & cancellation contract', () => {
  it('falls back cleanly to main thread when Worker is undefined', async () => {
    expect(typeof Worker).toBe('undefined');
    const pt = new TextEncoder().encode('worker-fallback-বাংলা');
    const enc = await encryptNzcbAsync(pt, 'FallbackPass-2026', {
      iterations: NZCB_MIN_ITERATIONS,
    });
    const dec = await decryptNzcbAsync(enc, 'FallbackPass-2026');
    expect(new TextDecoder().decode(dec)).toBe('worker-fallback-বাংলা');
  });

  it('transfers buffers, resolves responses, propagates NzcbError, and terminates on AbortSignal', async () => {
    const terminated: number[] = [];
    const transfers: Array<Transferable[] | undefined> = [];
    let mode: 'ok' | 'err' | 'hang' | 'onerror' = 'ok';

    class MockWorker {
      onmessage: ((e: MessageEvent) => void) | null = null;
      onerror: ((e: ErrorEvent) => void) | null = null;
      onmessageerror: (() => void) | null = null;

      postMessage(msg: { id: number; op: string }, transfer?: Transferable[]): void {
        transfers.push(transfer);
        if (mode === 'hang') return;
        queueMicrotask(() => {
          if (mode === 'ok') {
            const out = new Uint8Array([1, 2, 3, 4]).buffer;
            this.onmessage?.({ data: { id: msg.id, ok: true, data: out } } as MessageEvent);
          } else if (mode === 'err') {
            this.onmessage?.({
              data: { id: msg.id, ok: false, code: 'wrong_passphrase_or_tampered', message: 'bad pass' },
            } as MessageEvent);
          } else if (mode === 'onerror') {
            this.onerror?.({ message: 'worker crashed' } as ErrorEvent);
          }
        });
      }

      terminate(): void {
        terminated.push(1);
      }
    }

    vi.stubGlobal('Worker', MockWorker);

    // Success path transfers plaintext + salt + iv.
    const okRes = await encryptNzcbAsync(new Uint8Array([9]), 'pass', {
      iterations: NZCB_MIN_ITERATIONS,
      salt: new Uint8Array(16),
      iv: new Uint8Array(12),
    });
    expect(bytesToHex(okRes)).toBe('01020304');
    expect(transfers[0]?.length).toBe(3);

    // Error propagation.
    mode = 'err';
    await expectNzcbErrorCode(
      () => decryptNzcbAsync(new Uint8Array(60), 'wrong'),
      'wrong_passphrase_or_tampered',
    );

    // Worker crash event.
    mode = 'onerror';
    await expectNzcbErrorCode(
      () => decryptNzcbAsync(new Uint8Array(60), 'pass'),
      'wrong_passphrase_or_tampered',
    );

    // Mid-flight cancel terminates worker immediately.
    mode = 'hang';
    const controller = new AbortController();
    const pending = decryptNzcbAsync(new Uint8Array(60), 'pass', { signal: controller.signal });
    controller.abort();
    await expectNzcbErrorCode(() => pending, 'cancelled');
    expect(terminated.length).toBe(4);
  });

  it('falls back cleanly to main thread when new Worker() throws synchronously', async () => {
    class ThrowingWorker {
      constructor() {
        throw new Error('CSP blocked module worker');
      }
    }
    vi.stubGlobal('Worker', ThrowingWorker);

    const pt = new TextEncoder().encode('sync-throw-fallback-বাংলা');
    const enc = await encryptNzcbAsync(pt, 'FallbackPass-2026', {
      iterations: NZCB_MIN_ITERATIONS,
    });
    const dec = await decryptNzcbAsync(enc, 'FallbackPass-2026');
    expect(new TextDecoder().decode(dec)).toBe('sync-throw-fallback-বাংলা');

    const ac = new AbortController();
    ac.abort();
    await expectNzcbErrorCode(
      () => encryptNzcbAsync(pt, 'FallbackPass-2026', { signal: ac.signal }),
      'cancelled',
    );
  });

  it('uses insecure_context instead of wrong_passphrase_or_tampered on encrypt worker error events', async () => {
    let terminated = 0;
    let errorMode: 'onerror' | 'onmessageerror' = 'onerror';

    class FailingWorker {
      onmessage: ((e: MessageEvent) => void) | null = null;
      onerror: ((e: ErrorEvent) => void) | null = null;
      onmessageerror: (() => void) | null = null;

      postMessage(): void {
        queueMicrotask(() => {
          if (errorMode === 'onerror') {
            this.onerror?.({ message: '404 worker load failed' } as ErrorEvent);
          } else {
            this.onmessageerror?.();
          }
        });
      }

      terminate(): void {
        terminated++;
      }
    }

    vi.stubGlobal('Worker', FailingWorker);

    await expect(encryptNzcbAsync(new Uint8Array([1, 2]), 'pass')).rejects.toMatchObject({
      name: 'NzcbError',
      code: 'insecure_context',
      message: '404 worker load failed',
    });

    errorMode = 'onmessageerror';
    await expect(encryptNzcbAsync(new Uint8Array([1, 2]), 'pass')).rejects.toMatchObject({
      name: 'NzcbError',
      code: 'insecure_context',
    });
    expect(terminated).toBe(2);
  });

  it('rejects malformed worker responses with typed NzcbError and terminates the worker', async () => {
    const cases: Array<{ name: string; buildEvent: (id: number) => MessageEvent }> = [
      { name: 'string data', buildEvent: (id) => ({ data: { id, ok: true, data: 'bad' } }) as MessageEvent },
      { name: 'undefined data', buildEvent: (id) => ({ data: { id, ok: true, data: undefined } }) as MessageEvent },
      { name: 'numeric data', buildEvent: (id) => ({ data: { id, ok: true, data: 123 } }) as MessageEvent },
      { name: 'null data', buildEvent: (id) => ({ data: { id, ok: true, data: null } }) as MessageEvent },
      { name: 'object data', buildEvent: (id) => ({ data: { id, ok: true, data: {} } }) as MessageEvent },
      { name: 'empty object', buildEvent: () => ({ data: {} }) as MessageEvent },
      { name: 'wrong id', buildEvent: () => ({ data: { id: 999_999, ok: true, data: new ArrayBuffer(4) } }) as MessageEvent },
      { name: 'event data null', buildEvent: () => ({ data: null }) as MessageEvent },
      { name: 'ok false missing code/msg', buildEvent: (id) => ({ data: { id, ok: false } }) as MessageEvent },
      { name: 'ok false bogus code', buildEvent: (id) => ({ data: { id, ok: false, code: 'bogus', message: 123 } }) as MessageEvent },
    ];

    for (const tc of cases) {
      let terminated = 0;
      class MalformedWorker {
        onmessage: ((e: MessageEvent) => void) | null = null;
        onerror: ((e: ErrorEvent) => void) | null = null;
        onmessageerror: (() => void) | null = null;

        postMessage(msg: { id: number }): void {
          queueMicrotask(() => {
            this.onmessage?.(tc.buildEvent(msg.id));
          });
        }

        terminate(): void {
          terminated++;
        }
      }

      vi.stubGlobal('Worker', MalformedWorker);

      let caught: unknown;
      try {
        await decryptNzcbAsync(new Uint8Array(60), 'pass');
      } catch (err) {
        caught = err;
      }
      expect(caught, tc.name).toBeInstanceOf(NzcbError);
      expect((caught as NzcbError).code, tc.name).toBe('wrong_passphrase_or_tampered');
      expect(typeof (caught as NzcbError).message, tc.name).toBe('string');
      expect((caught as NzcbError).message.length, tc.name).toBeGreaterThan(0);
      expect(terminated, tc.name).toBe(1);
    }
  });

  it('rejects detached ArrayBuffer worker responses with typed NzcbError and terminates the worker', async () => {
    const makeDetached = (): ArrayBuffer => {
      const buf = new ArrayBuffer(8);
      structuredClone(buf, { transfer: [buf] });
      return buf;
    };

    for (const tc of [
      {
        name: 'encrypt detached ArrayBuffer',
        run: () => encryptNzcbAsync(new Uint8Array([1, 2]), 'pass'),
        expectedCode: 'insecure_context',
      },
      {
        name: 'decrypt detached ArrayBuffer',
        run: () => decryptNzcbAsync(new Uint8Array(60), 'pass'),
        expectedCode: 'wrong_passphrase_or_tampered',
      },
    ]) {
      let terminated = 0;
      class DetachedWorker {
        onmessage: ((e: MessageEvent) => void) | null = null;
        onerror: ((e: ErrorEvent) => void) | null = null;
        onmessageerror: (() => void) | null = null;

        postMessage(msg: { id: number }): void {
          queueMicrotask(() => {
            this.onmessage?.({
              data: { id: msg.id, ok: true, data: makeDetached() },
            } as MessageEvent);
          });
        }

        terminate(): void {
          terminated++;
        }
      }

      vi.stubGlobal('Worker', DetachedWorker);

      let caught: unknown;
      try {
        await tc.run();
      } catch (err) {
        caught = err;
      }
      expect(caught, tc.name).toBeInstanceOf(NzcbError);
      expect((caught as NzcbError).code, tc.name).toBe(tc.expectedCode);
      expect((caught as NzcbError).message, tc.name).toBe('Malformed crypto worker response buffer.');
      expect(terminated, tc.name).toBe(1);
    }
  });

  it('guards crypto.worker.ts against null event.data, NaN id, invalid op, and non-ArrayBuffer data', async () => {
    const scope = globalThis as unknown as {
      onmessage?: ((e: MessageEvent) => Promise<void> | void) | null;
      postMessage?: (msg: unknown) => void;
    };
    const prevOnMessage = scope.onmessage;
    const prevPostMessage = scope.postMessage;
    const posted: unknown[] = [];
    scope.postMessage = (msg: unknown) => {
      posted.push(msg);
    };
    try {
      await import('../src/crypto/crypto.worker');
      await scope.onmessage?.({ data: null } as MessageEvent);
      await scope.onmessage?.({
        data: { id: Number.NaN, op: 'encrypt', data: new ArrayBuffer(4), passphrase: 'pw' },
      } as MessageEvent);
      await scope.onmessage?.({
        data: { id: 7, op: 'bogus', data: new ArrayBuffer(4), passphrase: 'pw' },
      } as MessageEvent);
      await scope.onmessage?.({
        data: { id: 8, op: 'encrypt', data: 123, passphrase: 'pw' },
      } as MessageEvent);
      expect(posted).toHaveLength(4);
      expect(posted[0]).toMatchObject({ id: -1, ok: false, code: 'insecure_context', message: 'Malformed crypto worker request.' });
      expect(posted[1]).toMatchObject({ id: -1, ok: false, code: 'insecure_context', message: 'Malformed crypto worker request.' });
      expect(posted[2]).toMatchObject({ id: 7, ok: false, code: 'insecure_context', message: 'Malformed crypto worker request.' });
      expect(posted[3]).toMatchObject({ id: 8, ok: false, code: 'insecure_context', message: 'Malformed crypto worker request.' });
    } finally {
      scope.onmessage = prevOnMessage;
      scope.postMessage = prevPostMessage;
    }
  });
});
