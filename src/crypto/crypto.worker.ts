/**
 * Dedicated module Web Worker offloading PBKDF2-HMAC-SHA256 (600k iterations)
 * and AES-256-GCM encryption/decryption from the UI thread using transferable buffers.
 *
 * Uses a narrow local cast instead of `/// <reference lib="webworker" />` so
 * `tsconfig.json` stays untouched and DOM libs stay clean.
 */

import { NzcbError, type NzcbErrorCode } from '../types';
import { decryptNzcb, encryptNzcb } from './nzcb';

export type CryptoWorkerRequest =
  | {
      id: number;
      op: 'encrypt';
      data: ArrayBuffer;
      passphrase: string;
      options?: {
        iterations?: number;
        salt?: ArrayBuffer;
        iv?: ArrayBuffer;
      };
    }
  | {
      id: number;
      op: 'decrypt';
      data: ArrayBuffer;
      passphrase: string;
      options?: {
        minIterations?: number;
        maxIterations?: number;
      };
    };

export type CryptoWorkerResponse =
  | {
      id: number;
      ok: true;
      data: ArrayBuffer;
    }
  | {
      id: number;
      ok: false;
      code: NzcbErrorCode;
      message: string;
    };

interface MinimalWorkerScope {
  onmessage: ((event: MessageEvent<CryptoWorkerRequest>) => void) | null;
  postMessage(message: CryptoWorkerResponse, transfer?: Transferable[]): void;
}

const workerScope = globalThis as unknown as MinimalWorkerScope;

workerScope.onmessage = async (event: MessageEvent<CryptoWorkerRequest>): Promise<void> => {
  const req = event?.data;
  const rawId: unknown = req && typeof req === 'object' ? (req as { id?: unknown }).id : undefined;
  const safeId = typeof rawId === 'number' && Number.isFinite(rawId) ? rawId : -1;
  if (
    !req ||
    typeof req !== 'object' ||
    typeof rawId !== 'number' ||
    !Number.isFinite(rawId) ||
    (req.op !== 'encrypt' && req.op !== 'decrypt') ||
    !(req.data instanceof ArrayBuffer)
  ) {
    workerScope.postMessage({
      id: safeId,
      ok: false,
      code: 'insecure_context',
      message: 'Malformed crypto worker request.',
    });
    return;
  }
  try {
    if (req.op === 'encrypt') {
      const output = await encryptNzcb(new Uint8Array(req.data), req.passphrase, {
        iterations: req.options?.iterations,
        salt: req.options?.salt ? new Uint8Array(req.options.salt) : undefined,
        iv: req.options?.iv ? new Uint8Array(req.options.iv) : undefined,
      });
      workerScope.postMessage({ id: req.id, ok: true, data: output.buffer }, [output.buffer]);
      return;
    }

    const output = await decryptNzcb(new Uint8Array(req.data), req.passphrase, {
      minIterations: req.options?.minIterations,
      maxIterations: req.options?.maxIterations,
    });
    workerScope.postMessage({ id: req.id, ok: true, data: output.buffer }, [output.buffer]);
  } catch (err) {
    if (err instanceof NzcbError) {
      workerScope.postMessage({
        id: req.id,
        ok: false,
        code: err.code,
        message: err.message,
      });
      return;
    }
    workerScope.postMessage({
      id: req.id,
      ok: false,
      code: req.op === 'decrypt' ? 'wrong_passphrase_or_tampered' : 'insecure_context',
      message: err instanceof Error ? err.message : 'Crypto worker error.',
    });
  }
};
