/**
 * Promise wrapper around `crypto.worker.ts` with `AbortSignal` cancellation,
 * automatic worker termination after each job (no dangling passphrases in memory),
 * and a clean main-thread fallback when `Worker` is unavailable (e.g. Node/Vitest).
 */

import {
  NzcbError,
  type NzcbDecryptOptions,
  type NzcbEncryptOptions,
  type NzcbErrorCode,
} from '../types';
import type { CryptoWorkerRequest } from './crypto.worker';
import { decryptNzcb, encryptNzcb, toArrayBufferBytes } from './nzcb';

const VALID_NZCB_ERROR_CODES = new Set<NzcbErrorCode>([
  'insecure_context',
  'file_too_small',
  'file_too_large',
  'legacy_enc_unsupported',
  'invalid_magic',
  'unsupported_version',
  'unsupported_kdf',
  'keystore_backup_unsupported',
  'invalid_iterations',
  'empty_passphrase',
  'wrong_passphrase_or_tampered',
  'cancelled',
]);

let nextRequestId = 1;

function tryCreateWorker(): Worker | null {
  if (typeof Worker === 'undefined') return null;
  try {
    return new Worker(new URL('./crypto.worker.ts', import.meta.url), {
      type: 'module',
    });
  } catch {
    return null;
  }
}

function runInWorker(
  worker: Worker,
  request: CryptoWorkerRequest,
  transfer: Transferable[],
  signal?: AbortSignal,
): Promise<Uint8Array<ArrayBuffer>> {
  if (signal?.aborted) {
    worker.terminate();
    return Promise.reject(new NzcbError('cancelled', 'Operation was cancelled.'));
  }

  const fallbackCode: NzcbErrorCode =
    request.op === 'decrypt' ? 'wrong_passphrase_or_tampered' : 'insecure_context';

  return new Promise<Uint8Array<ArrayBuffer>>((resolve, reject) => {
    let settled = false;

    const cleanup = (): void => {
      worker.onmessage = null;
      worker.onerror = null;
      worker.onmessageerror = null;
      if (signal) {
        signal.removeEventListener('abort', onAbort);
      }
      worker.terminate();
    };

    const settleReject = (error: NzcbError): void => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(error);
    };

    const onAbort = (): void => {
      settleReject(new NzcbError('cancelled', 'Operation was cancelled.'));
    };

    if (signal) {
      signal.addEventListener('abort', onAbort, { once: true });
    }

    worker.onmessage = (event: MessageEvent<unknown>): void => {
      if (settled) return;
      const response = event?.data;
      if (typeof response !== 'object' || response === null) {
        settleReject(new NzcbError(fallbackCode, 'Malformed crypto worker response.'));
        return;
      }
      const record = response as Record<string, unknown>;
      if (record.id !== request.id) {
        settleReject(new NzcbError(fallbackCode, 'Unexpected crypto worker response id.'));
        return;
      }
      if (typeof record.ok !== 'boolean') {
        settleReject(new NzcbError(fallbackCode, 'Malformed crypto worker response status.'));
        return;
      }
      if (record.ok) {
        if (!(record.data instanceof ArrayBuffer)) {
          settleReject(new NzcbError(fallbackCode, 'Malformed crypto worker response buffer.'));
          return;
        }
        let bytes: Uint8Array<ArrayBuffer>;
        try {
          bytes = new Uint8Array(record.data);
        } catch {
          settleReject(new NzcbError(fallbackCode, 'Malformed crypto worker response buffer.'));
          return;
        }
        settled = true;
        cleanup();
        resolve(bytes);
        return;
      }
      const code: NzcbErrorCode =
        typeof record.code === 'string' && VALID_NZCB_ERROR_CODES.has(record.code as NzcbErrorCode)
          ? (record.code as NzcbErrorCode)
          : fallbackCode;
      const message =
        typeof record.message === 'string' && record.message.length > 0
          ? record.message
          : 'Crypto worker operation failed.';
      settleReject(new NzcbError(code, message));
    };

    worker.onerror = (event: ErrorEvent): void => {
      settleReject(
        new NzcbError(fallbackCode, (event && event.message) || 'Crypto worker failed.'),
      );
    };

    worker.onmessageerror = (): void => {
      settleReject(new NzcbError(fallbackCode, 'Crypto worker message error.'));
    };

    try {
      worker.postMessage(request, transfer);
    } catch (err) {
      settleReject(
        err instanceof NzcbError
          ? err
          : new NzcbError(
              fallbackCode,
              err instanceof Error ? err.message : 'Worker postMessage failed.',
            ),
      );
    }
  });
}

/**
 * Encrypts plaintext into an `NZCB` v2 envelope off the main thread when Web Workers
 * are available, or falls back directly to `encryptNzcb` in environments without `Worker`.
 */
export async function encryptNzcbAsync(
  plaintext: Uint8Array,
  passphrase: string,
  options?: NzcbEncryptOptions,
): Promise<Uint8Array<ArrayBuffer>> {
  if (options?.signal?.aborted) {
    throw new NzcbError('cancelled', 'Operation was cancelled.');
  }

  const worker = tryCreateWorker();
  if (!worker) {
    return encryptNzcb(plaintext, passphrase, options);
  }

  const dataCopy = toArrayBufferBytes(plaintext).buffer;
  const transfer: Transferable[] = [dataCopy];

  const saltCopy = options?.salt ? toArrayBufferBytes(options.salt).buffer : undefined;
  const ivCopy = options?.iv ? toArrayBufferBytes(options.iv).buffer : undefined;
  if (saltCopy) transfer.push(saltCopy);
  if (ivCopy) transfer.push(ivCopy);

  const request: CryptoWorkerRequest = {
    id: nextRequestId++,
    op: 'encrypt',
    data: dataCopy,
    passphrase,
    options: {
      iterations: options?.iterations,
      salt: saltCopy,
      iv: ivCopy,
    },
  };

  return runInWorker(worker, request, transfer, options?.signal);
}

/**
 * Decrypts an `NZCB` v2 envelope off the main thread when Web Workers are available,
 * or falls back directly to `decryptNzcb` in environments without `Worker`.
 */
export async function decryptNzcbAsync(
  data: Uint8Array,
  passphrase: string,
  options?: NzcbDecryptOptions,
): Promise<Uint8Array<ArrayBuffer>> {
  if (options?.signal?.aborted) {
    throw new NzcbError('cancelled', 'Operation was cancelled.');
  }

  const worker = tryCreateWorker();
  if (!worker) {
    return decryptNzcb(data, passphrase, options);
  }

  const dataCopy = toArrayBufferBytes(data).buffer;
  const request: CryptoWorkerRequest = {
    id: nextRequestId++,
    op: 'decrypt',
    data: dataCopy,
    passphrase,
    options: {
      minIterations: options?.minIterations,
      maxIterations: options?.maxIterations,
    },
  };

  return runInWorker(worker, request, [dataCopy], options?.signal);
}
