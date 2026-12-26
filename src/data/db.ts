/**
 * Zero-dependency IndexedDB wrapper for `nirzor-clipboard-ios-pwa`.
 * Stores: `clips`, `notes`, `tags`, `categories`, `meta`.
 */

export const DEFAULT_DB_NAME = 'nirzor_clipboard_vault';
export const DB_VERSION = 1;

export type StoreName = 'clips' | 'notes' | 'tags' | 'categories' | 'meta';

export const ALL_STORES: readonly StoreName[] = [
  'clips',
  'notes',
  'tags',
  'categories',
  'meta',
];

export interface MetaRecord {
  key: string;
  value: unknown;
}

export function reqToPromise<T>(request: IDBRequest<T>): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    request.onsuccess = () => resolve(request.result);
    request.onerror = () =>
      reject(request.error ?? new Error('IndexedDB request failed.'));
  });
}

export function txDone(tx: IDBTransaction): Promise<void> {
  return new Promise<void>((resolve, reject) => {
    tx.oncomplete = () => resolve();
    tx.onerror = () =>
      reject(tx.error ?? new Error('IndexedDB transaction failed.'));
    tx.onabort = () =>
      reject(tx.error ?? new Error('IndexedDB transaction aborted.'));
  });
}

export function openVaultDatabase(dbName: string = DEFAULT_DB_NAME): Promise<IDBDatabase> {
  return new Promise<IDBDatabase>((resolve, reject) => {
    if (typeof globalThis.indexedDB === 'undefined') {
      reject(new Error('IndexedDB is unavailable in this browser context.'));
      return;
    }

    const request = globalThis.indexedDB.open(dbName, DB_VERSION);

    request.onupgradeneeded = () => {
      const db = request.result;

      if (!db.objectStoreNames.contains('clips')) {
        const clips = db.createObjectStore('clips', { keyPath: 'id' });
        clips.createIndex('by_normalizedHash', 'normalizedHash', { unique: false });
        clips.createIndex('by_shortCode', 'shortCode', { unique: true });
        clips.createIndex('by_createdAt', 'createdAt', { unique: false });
        clips.createIndex('by_updatedAt', 'updatedAt', { unique: false });
        clips.createIndex('by_categoryId', 'categoryId', { unique: false });
      }

      if (!db.objectStoreNames.contains('notes')) {
        const notes = db.createObjectStore('notes', { keyPath: 'id' });
        notes.createIndex('by_sourceClipId', 'sourceClipId', { unique: false });
        notes.createIndex('by_updatedAt', 'updatedAt', { unique: false });
      }

      if (!db.objectStoreNames.contains('tags')) {
        const tags = db.createObjectStore('tags', { keyPath: 'id' });
        tags.createIndex('by_name', 'name', { unique: true });
      }

      if (!db.objectStoreNames.contains('categories')) {
        db.createObjectStore('categories', { keyPath: 'id' });
      }

      if (!db.objectStoreNames.contains('meta')) {
        db.createObjectStore('meta', { keyPath: 'key' });
      }
    };

    request.onsuccess = () => {
      const db = request.result;
      db.onversionchange = () => {
        db.close();
      };
      resolve(db);
    };

    request.onerror = () => {
      reject(request.error ?? new Error('Failed to open IndexedDB database.'));
    };

    request.onblocked = () => {
      reject(new Error('IndexedDB upgrade was blocked by another open tab.'));
    };
  });
}

export async function getAllFromStore<T>(
  db: IDBDatabase,
  storeName: StoreName,
): Promise<T[]> {
  const tx = db.transaction(storeName, 'readonly');
  const store = tx.objectStore(storeName);
  const result = await reqToPromise(store.getAll() as IDBRequest<T[]>);
  await txDone(tx);
  return result;
}
