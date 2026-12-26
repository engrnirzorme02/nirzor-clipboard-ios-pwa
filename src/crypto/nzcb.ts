/**
 * Pure Web Crypto `NZCB` v2 binary envelope encryption & decryption.
 *
 * Binary layout (38-byte header passed verbatim as AES-256-GCM AAD):
 *   [0..3]   4B  magic       "NZCB" (0x4E 0x5A 0x43 0x42)
 *   [4]      1B  version     0x02
 *   [5]      1B  kdfId       0x01 (PBKDF2-HMAC-SHA256; 0x02 = Android Keystore, rejected here)
 *   [6..9]   4B  iterations  uint32 big-endian (default write: 600_000 = 0x000927C0)
 *   [10..25] 16B salt        CSPRNG per export
 *   [26..37] 12B iv          CSPRNG 96-bit GCM nonce per export
 *   [38..N-17]   ciphertext  AES-256-GCM ciphertext (length == plaintext length)
 *   [N-16..N-1]  tag         128-bit GCM authentication tag appended immediately
 *
 * Zero Node.js imports; strictly compatible with TypeScript 7 `Uint8Array<ArrayBuffer>`.
 */

import { NzcbError, type NzcbDecryptOptions, type NzcbEncryptOptions } from '../types';

export const NZCB_MAGIC = 'NZCB';
export const NZCB_VERSION = 0x02;
export const NZCB_KDF_PBKDF2_SHA256 = 0x01;
export const NZCB_KDF_KEYSTORE = 0x02;
export const NZCB_DEFAULT_ITERATIONS = 600_000;
export const NZCB_HEADER_BYTES = 38;
export const NZCB_SALT_BYTES = 16;
export const NZCB_IV_BYTES = 12;
export const NZCB_TAG_BYTES = 16;
export const NZCB_MIN_BYTES = 54;
export const NZCB_MAX_BYTES = 25 * 1024 * 1024;
export const NZCB_MIN_ITERATIONS = 100_000;
export const NZCB_MAX_ITERATIONS = 2_000_000;

const LEGACY_ENC_MIN_BYTES = 28; // 12B IV + 16B GCM tag

const MAGIC_0 = 0x4e; // 'N'
const MAGIC_1 = 0x5a; // 'Z'
const MAGIC_2 = 0x43; // 'C'
const MAGIC_3 = 0x42; // 'B'

/** Parsed and validated 38-byte `NZCB` v2 binary header. */
export interface ParsedNzcbHeader {
  version: number;
  kdfId: number;
  iterations: number;
  salt: Uint8Array<ArrayBuffer>;
  iv: Uint8Array<ArrayBuffer>;
  header: Uint8Array<ArrayBuffer>;
}

/** Optional iteration bounds override for `parseNzcbHeader`. */
export interface NzcbIterationBounds {
  minIterations?: number;
  maxIterations?: number;
}

/**
 * Copies strictly `[view.byteOffset, view.byteOffset + view.byteLength)` into a
 * fresh `ArrayBuffer`-backed `Uint8Array` so subarray views never leak outer bytes.
 */
export function toArrayBufferBytes(view: Uint8Array): Uint8Array<ArrayBuffer> {
  const copy = new Uint8Array(new ArrayBuffer(view.byteLength));
  copy.set(new Uint8Array(view.buffer, view.byteOffset, view.byteLength));
  return copy;
}

function getSubtle(): SubtleCrypto {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new NzcbError(
      'insecure_context',
      'Web Crypto API requires a secure context (HTTPS or localhost).',
    );
  }
  return subtle;
}

function ensureNotAborted(signal?: AbortSignal): void {
  if (signal?.aborted) {
    throw new NzcbError('cancelled', 'Operation was cancelled.');
  }
}

function hasNzcbMagic(data: Uint8Array): boolean {
  return (
    data.byteLength >= 4 &&
    data[0] === MAGIC_0 &&
    data[1] === MAGIC_1 &&
    data[2] === MAGIC_2 &&
    data[3] === MAGIC_3
  );
}

/**
 * Parses and validates the 38-byte `NZCB` v2 header BEFORE invoking PBKDF2.
 * Rejects oversized files, legacy `.enc` payloads, Android Keystore backups (`kdfId=0x02`),
 * unsupported versions/KDFs, and out-of-bounds iteration counts.
 */
export function parseNzcbHeader(
  data: Uint8Array,
  allowUnsafeIterationsForTest: boolean = false,
  bounds?: NzcbIterationBounds,
): ParsedNzcbHeader {
  if (data.byteLength > NZCB_MAX_BYTES) {
    throw new NzcbError(
      'file_too_large',
      `Backup exceeds the ${NZCB_MAX_BYTES} byte safety limit.`,
    );
  }

  if (!hasNzcbMagic(data)) {
    if (data.byteLength >= LEGACY_ENC_MIN_BYTES) {
      throw new NzcbError(
        'legacy_enc_unsupported',
        'Legacy .enc backups are not supported in the browser. Migrate on Android to NZCB v2.',
      );
    }
    throw new NzcbError('file_too_small', 'Backup file is truncated or too small.');
  }

  if (data.byteLength < NZCB_MIN_BYTES) {
    throw new NzcbError('file_too_small', 'NZCB file is shorter than the 54-byte minimum.');
  }

  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  const version = view.getUint8(4);
  if (version !== NZCB_VERSION) {
    throw new NzcbError('unsupported_version', `Unsupported NZCB version: 0x${version.toString(16)}.`);
  }

  const kdfId = view.getUint8(5);
  if (kdfId === NZCB_KDF_KEYSTORE) {
    throw new NzcbError(
      'keystore_backup_unsupported',
      'Device-bound Android Keystore backups (kdfId=0x02) cannot be opened in a browser.',
    );
  }
  if (kdfId !== NZCB_KDF_PBKDF2_SHA256) {
    throw new NzcbError('unsupported_kdf', `Unsupported KDF identifier: 0x${kdfId.toString(16)}.`);
  }

  // Unsigned 32-bit big-endian read prevents 0xFFFFFFFF from wrapping to -1.
  const iterations = view.getUint32(6, false);
  if (!allowUnsafeIterationsForTest) {
    const minIterations = bounds?.minIterations ?? NZCB_MIN_ITERATIONS;
    const maxIterations = bounds?.maxIterations ?? NZCB_MAX_ITERATIONS;
    if (
      !Number.isSafeInteger(minIterations) ||
      !Number.isSafeInteger(maxIterations) ||
      minIterations < 1 ||
      maxIterations < minIterations
    ) {
      throw new NzcbError('invalid_iterations', 'Invalid iteration bounds configuration.');
    }
    if (iterations < minIterations || iterations > maxIterations) {
      throw new NzcbError(
        'invalid_iterations',
        `Iteration count ${iterations} is outside safe bounds [${minIterations}, ${maxIterations}].`,
      );
    }
  } else if (iterations === 0) {
    throw new NzcbError('invalid_iterations', 'Iteration count must be greater than zero.');
  }

  return {
    version,
    kdfId,
    iterations,
    header: toArrayBufferBytes(data.subarray(0, NZCB_HEADER_BYTES)),
    salt: toArrayBufferBytes(data.subarray(10, 26)),
    iv: toArrayBufferBytes(data.subarray(26, 38)),
  };
}

async function deriveAesGcmKey(
  subtle: SubtleCrypto,
  passBytes: Uint8Array<ArrayBuffer>,
  salt: Uint8Array<ArrayBuffer>,
  iterations: number,
  usage: KeyUsage,
): Promise<CryptoKey> {
  const baseKey = await subtle.importKey('raw', passBytes, 'PBKDF2', false, ['deriveKey']);
  return subtle.deriveKey(
    {
      name: 'PBKDF2',
      hash: 'SHA-256',
      salt,
      iterations,
    },
    baseKey,
    {
      name: 'AES-GCM',
      length: 256,
    },
    false,
    [usage],
  );
}

/**
 * Encrypts raw plaintext bytes into an `NZCB` v2 binary envelope using
 * `PBKDF2-HMAC-SHA256` (NFC UTF-8 passphrase) + `AES-256-GCM` with the full 38-byte header as AAD.
 */
export async function encryptNzcb(
  plaintext: Uint8Array,
  passphrase: string,
  options?: NzcbEncryptOptions,
): Promise<Uint8Array<ArrayBuffer>> {
  ensureNotAborted(options?.signal);
  const subtle = getSubtle();

  const normalizedPass = passphrase.normalize('NFC');
  if (normalizedPass.length === 0) {
    throw new NzcbError('empty_passphrase', 'Passphrase must not be empty.');
  }

  if (plaintext.byteLength + NZCB_MIN_BYTES > NZCB_MAX_BYTES) {
    throw new NzcbError(
      'file_too_large',
      `Plaintext exceeds maximum NZCB payload size (${NZCB_MAX_BYTES - NZCB_MIN_BYTES} bytes).`,
    );
  }

  const iterations = options?.iterations ?? NZCB_DEFAULT_ITERATIONS;
  if (
    !Number.isSafeInteger(iterations) ||
    iterations < NZCB_MIN_ITERATIONS ||
    iterations > NZCB_MAX_ITERATIONS
  ) {
    throw new NzcbError(
      'invalid_iterations',
      `Iteration count ${iterations} is outside safe bounds [${NZCB_MIN_ITERATIONS}, ${NZCB_MAX_ITERATIONS}].`,
    );
  }

  let salt: Uint8Array<ArrayBuffer>;
  if (options?.salt !== undefined) {
    if (options.salt.byteLength !== NZCB_SALT_BYTES) {
      throw new NzcbError('invalid_magic', `Salt must be exactly ${NZCB_SALT_BYTES} bytes.`);
    }
    salt = toArrayBufferBytes(options.salt);
  } else {
    salt = new Uint8Array(new ArrayBuffer(NZCB_SALT_BYTES));
    globalThis.crypto.getRandomValues(salt);
  }

  let iv: Uint8Array<ArrayBuffer>;
  if (options?.iv !== undefined) {
    if (options.iv.byteLength !== NZCB_IV_BYTES) {
      throw new NzcbError('invalid_magic', `IV must be exactly ${NZCB_IV_BYTES} bytes.`);
    }
    iv = toArrayBufferBytes(options.iv);
  } else {
    iv = new Uint8Array(new ArrayBuffer(NZCB_IV_BYTES));
    globalThis.crypto.getRandomValues(iv);
  }

  const header = new Uint8Array(new ArrayBuffer(NZCB_HEADER_BYTES));
  const headerView = new DataView(header.buffer);
  header[0] = MAGIC_0;
  header[1] = MAGIC_1;
  header[2] = MAGIC_2;
  header[3] = MAGIC_3;
  headerView.setUint8(4, NZCB_VERSION);
  headerView.setUint8(5, NZCB_KDF_PBKDF2_SHA256);
  headerView.setUint32(6, iterations, false);
  header.set(salt, 10);
  header.set(iv, 26);

  const plaintextCopy = toArrayBufferBytes(plaintext);
  const passBytes = toArrayBufferBytes(new TextEncoder().encode(normalizedPass));

  try {
    const aesKey = await deriveAesGcmKey(subtle, passBytes, salt, iterations, 'encrypt');
    ensureNotAborted(options?.signal);

    const encryptedBuffer = await subtle.encrypt(
      {
        name: 'AES-GCM',
        iv,
        additionalData: header,
        tagLength: NZCB_TAG_BYTES * 8,
      },
      aesKey,
      plaintextCopy,
    );
    ensureNotAborted(options?.signal);

    const ciphertextAndTag = new Uint8Array(encryptedBuffer);
    const out = new Uint8Array(new ArrayBuffer(NZCB_HEADER_BYTES + ciphertextAndTag.byteLength));
    out.set(header, 0);
    out.set(ciphertextAndTag, NZCB_HEADER_BYTES);
    return out;
  } finally {
    passBytes.fill(0);
  }
}

/**
 * Decrypts and authenticates an `NZCB` v2 binary envelope.
 * Validates size, magic, version, KDF ID, and iteration bounds BEFORE invoking PBKDF2.
 * Maps any Web Crypto GCM authentication error to `NzcbError('wrong_passphrase_or_tampered')`.
 */
export async function decryptNzcb(
  data: Uint8Array,
  passphrase: string,
  options?: NzcbDecryptOptions,
): Promise<Uint8Array<ArrayBuffer>> {
  ensureNotAborted(options?.signal);
  const subtle = getSubtle();

  const parsed = parseNzcbHeader(data, false, {
    minIterations: options?.minIterations,
    maxIterations: options?.maxIterations,
  });

  const normalizedPass = passphrase.normalize('NFC');
  if (normalizedPass.length === 0) {
    throw new NzcbError('empty_passphrase', 'Passphrase must not be empty.');
  }

  const ciphertextAndTag = toArrayBufferBytes(data.subarray(NZCB_HEADER_BYTES));
  const passBytes = toArrayBufferBytes(new TextEncoder().encode(normalizedPass));

  try {
    const aesKey = await deriveAesGcmKey(subtle, passBytes, parsed.salt, parsed.iterations, 'decrypt');
    ensureNotAborted(options?.signal);

    const plaintextBuffer = await subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: parsed.iv,
        additionalData: parsed.header,
        tagLength: NZCB_TAG_BYTES * 8,
      },
      aesKey,
      ciphertextAndTag,
    );
    ensureNotAborted(options?.signal);

    return toArrayBufferBytes(new Uint8Array(plaintextBuffer));
  } catch (err) {
    if (err instanceof NzcbError) throw err;
    throw new NzcbError(
      'wrong_passphrase_or_tampered',
      'Decryption failed: wrong passphrase or tampered NZCB backup.',
    );
  } finally {
    passBytes.fill(0);
  }
}
