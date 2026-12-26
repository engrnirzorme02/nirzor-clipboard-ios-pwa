/**
 * Atomic IndexedDB VaultRepository matching Android `PHASE_04` / `schemaVersion: 2` contracts.
 */
import { detectClipMeta, generateClipTitle } from '../core/detector';
import {
  buildBackupPayload,
  computeNormalizedHash,
  DEFAULT_CATEGORIES,
  generateShortCode,
  normalizeTags,
} from '../core/schema';
import type {
  BackupPayloadV2,
  CategoryItem,
  ClipItem,
  ClipSource,
  DuplicateStrategy,
  ImportCommitResult,
  ImportPreview,
  Locale,
  RestoreMode,
  SensitivityLevel,
  TagItem,
  VaultNote,
} from '../types';
import {
  ALL_STORES,
  DEFAULT_DB_NAME,
  getAllFromStore,
  openVaultDatabase,
  reqToPromise,
  txDone,
} from './db';

const COLOR_HEX_RE = /^#[0-9a-fA-F]{6}$/;

export interface SaveClipInput {
  text: string;
  title?: string | null;
  tags?: string[];
  categoryId?: string | null;
  source?: ClipSource;
  pinned?: boolean;
  archived?: boolean;
  sensitivity?: SensitivityLevel | null;
  expiresAt?: number | null;
  allowDuplicate?: boolean;
  now?: number;
}

export interface SaveClipResult {
  clip: ClipItem;
  isDuplicate: boolean;
}

export interface UpdateClipInput {
  text?: string;
  title?: string | null;
  tags?: string[];
  categoryId?: string | null;
  pinned?: boolean;
  archived?: boolean;
  sensitivity?: SensitivityLevel;
  expiresAt?: number | null;
  now?: number;
}

export interface SaveNoteInput {
  title?: string;
  content: string;
  tags?: string[];
  sourceClipId?: string | null;
  pinned?: boolean;
  archived?: boolean;
  expiresAt?: number | null;
  now?: number;
}

export interface UpdateNoteInput {
  title?: string;
  content?: string;
  tags?: string[];
  pinned?: boolean;
  archived?: boolean;
  expiresAt?: number | null;
  now?: number;
}

export interface SweepResult {
  clipsRemoved: number;
  notesRemoved: number;
  retentionApplied: boolean;
}

export interface ExportVaultResult {
  clips: ClipItem[];
  notes: VaultNote[];
  tags: TagItem[];
  categories: CategoryItem[];
}

function makeUuid(): string {
  if (typeof globalThis.crypto?.randomUUID === 'function') {
    return globalThis.crypto.randomUUID().toLowerCase();
  }
  const bytes = new Uint8Array(16);
  globalThis.crypto.getRandomValues(bytes);
  bytes[6] = ((bytes[6] ?? 0) & 0x0f) | 0x40;
  bytes[8] = ((bytes[8] ?? 0) & 0x3f) | 0x80;
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

function normalizeColor(hex: string | undefined, fallback: string = '#0284C7'): string {
  if (hex && COLOR_HEX_RE.test(hex.trim())) {
    return hex.trim().toUpperCase();
  }
  return fallback;
}

function allocateUniqueShortCode(used: Set<string>, preferred?: string): { code: string; regenerated: boolean } {
  const cleanPreferred = preferred?.trim().toUpperCase();
  if (cleanPreferred && /^CLP-[0-9A-F]{5}$/.test(cleanPreferred) && !used.has(cleanPreferred)) {
    used.add(cleanPreferred);
    return { code: cleanPreferred, regenerated: false };
  }
  for (let attempt = 0; attempt < 64; attempt++) {
    const candidate = generateShortCode(attempt === 0 ? makeUuid() : undefined);
    if (!used.has(candidate)) {
      used.add(candidate);
      return { code: candidate, regenerated: Boolean(cleanPreferred) };
    }
  }
  throw new Error('Failed to allocate a unique clip shortCode.');
}

function sortClips(items: ClipItem[]): ClipItem[] {
  return [...items].sort((a, b) => {
    if (a.pinned !== b.pinned) return a.pinned ? -1 : 1;
    if (a.updatedAt !== b.updatedAt) return b.updatedAt - a.updatedAt;
    return b.createdAt - a.createdAt;
  });
}

function sortNotes(items: VaultNote[]): VaultNote[] {
  return [...items].sort((a, b) => {
    if (a.pinned !== b.pinned) return a.pinned ? -1 : 1;
    if (a.updatedAt !== b.updatedAt) return b.updatedAt - a.updatedAt;
    return b.createdAt - a.createdAt;
  });
}

function noteSignature(title: string, content: string): string {
  return `${title.normalize('NFC').trim().toLowerCase()}\u0000${content.normalize('NFC').trim().toLowerCase()}`;
}

export class VaultRepository {
  private readonly db: IDBDatabase;

  private constructor(db: IDBDatabase) {
    this.db = db;
  }

  static async open(dbName: string = DEFAULT_DB_NAME): Promise<VaultRepository> {
    const db = await openVaultDatabase(dbName);
    const repo = new VaultRepository(db);
    await repo.ensureDefaultCategories();
    return repo;
  }

  close(): void {
    this.db.close();
  }

  private async ensureDefaultCategories(): Promise<void> {
    const existing = await getAllFromStore<CategoryItem>(this.db, 'categories');
    const existingIds = new Set(existing.map((c) => c.id));
    const missing = DEFAULT_CATEGORIES.filter((c) => !existingIds.has(c.id));
    if (missing.length === 0) return;

    const tx = this.db.transaction('categories', 'readwrite');
    const store = tx.objectStore('categories');
    for (const cat of missing) {
      store.put({ ...cat });
    }
    await txDone(tx);
  }

  async listClips(): Promise<ClipItem[]> {
    const items = await getAllFromStore<ClipItem>(this.db, 'clips');
    return sortClips(items);
  }

  async getClip(id: string): Promise<ClipItem | null> {
    const tx = this.db.transaction('clips', 'readonly');
    const result = await reqToPromise(tx.objectStore('clips').get(id) as IDBRequest<ClipItem | undefined>);
    await txDone(tx);
    return result ?? null;
  }

  async saveClip(input: SaveClipInput): Promise<SaveClipResult> {
    const now = input.now ?? Date.now();
    const text = input.text.replace(/\r\n?/g, '\n').normalize('NFC');
    const normalizedHash = await computeNormalizedHash(text);
    const detected = detectClipMeta(text);

    const tx = this.db.transaction(['clips', 'tags'], 'readwrite');
    const clipStore = tx.objectStore('clips');
    const existingClips = await reqToPromise(clipStore.getAll() as IDBRequest<ClipItem[]>);

    const duplicate = !input.allowDuplicate
      ? existingClips.find((c) => c.normalizedHash === normalizedHash && !c.archived) ??
        existingClips.find((c) => c.normalizedHash === normalizedHash)
      : undefined;

    if (duplicate) {
      const mergedTags = normalizeTags([...duplicate.tags, ...(input.tags ?? [])]);
      const updated: ClipItem = {
        ...duplicate,
        tags: mergedTags,
        pinned: duplicate.pinned || input.pinned === true,
        updatedAt: Math.max(now, duplicate.updatedAt + 1),
        title:
          duplicate.title ??
          (input.title?.trim() ? input.title.trim().normalize('NFC') : generateClipTitle(text)),
      };
      clipStore.put(updated);
      await txDone(tx);
      return { clip: updated, isDuplicate: true };
    }

    const usedCodes = new Set(existingClips.map((c) => c.shortCode.toUpperCase()));
    const { code } = allocateUniqueShortCode(usedCodes);
    const rawTitle = input.title?.trim();
    const title = rawTitle ? rawTitle.normalize('NFC') : generateClipTitle(text);
    const categoryId = input.categoryId?.trim()
      ? input.categoryId.trim().normalize('NFC')
      : detected.categoryId;
    const tags = normalizeTags([...(input.tags ?? []), ...detected.suggestedTags]);
    const sensitivity: SensitivityLevel = input.sensitivity ?? detected.suggestedSensitivity;
    const expiresAt =
      input.expiresAt !== undefined
        ? input.expiresAt
        : detected.suggestedTtlMs !== null
          ? now + detected.suggestedTtlMs
          : null;

    const clip: ClipItem = {
      id: makeUuid(),
      shortCode: code,
      text,
      normalizedHash,
      title,
      tags,
      categoryId,
      source: input.source ?? 'KEYBOARD',
      createdAt: now,
      updatedAt: now,
      pinned: input.pinned === true,
      archived: input.archived === true,
      sensitivity,
      syncState: 'LOCAL_ONLY',
      expiresAt,
    };

    clipStore.put(clip);
    await txDone(tx);
    return { clip, isDuplicate: false };
  }

  async updateClip(id: string, patch: UpdateClipInput): Promise<ClipItem | null> {
    const now = patch.now ?? Date.now();
    const existing = await this.getClip(id);
    if (!existing) return null;

    let nextText = existing.text;
    let nextHash = existing.normalizedHash;
    let nextSensitivity = patch.sensitivity ?? existing.sensitivity;
    if (patch.text !== undefined) {
      nextText = patch.text.replace(/\r\n?/g, '\n').normalize('NFC');
      nextHash = await computeNormalizedHash(nextText);
      if (patch.sensitivity === undefined) {
        const det = detectClipMeta(nextText);
        if (det.suggestedSensitivity === 'SENSITIVE') {
          nextSensitivity = 'SENSITIVE';
        }
      }
    }

    const updated: ClipItem = {
      ...existing,
      text: nextText,
      normalizedHash: nextHash,
      title:
        patch.title !== undefined
          ? patch.title && patch.title.trim().length > 0
            ? patch.title.trim().normalize('NFC')
            : null
          : existing.title,
      tags: patch.tags !== undefined ? normalizeTags(patch.tags) : existing.tags,
      categoryId:
        patch.categoryId !== undefined
          ? patch.categoryId && patch.categoryId.trim().length > 0
            ? patch.categoryId.trim().normalize('NFC')
            : null
          : existing.categoryId,
      pinned: patch.pinned !== undefined ? patch.pinned : existing.pinned,
      archived: patch.archived !== undefined ? patch.archived : existing.archived,
      sensitivity: nextSensitivity,
      expiresAt: patch.expiresAt !== undefined ? patch.expiresAt : existing.expiresAt,
      updatedAt: now,
    };

    const tx = this.db.transaction('clips', 'readwrite');
    tx.objectStore('clips').put(updated);
    await txDone(tx);
    return updated;
  }

  async deleteClip(id: string): Promise<ClipItem | null> {
    const existing = await this.getClip(id);
    if (!existing) return null;
    const tx = this.db.transaction('clips', 'readwrite');
    tx.objectStore('clips').delete(id);
    await txDone(tx);
    return existing;
  }

  async restoreClip(clip: ClipItem): Promise<ClipItem> {
    const tx = this.db.transaction('clips', 'readwrite');
    const store = tx.objectStore('clips');
    const existing = await reqToPromise(store.getAll() as IDBRequest<ClipItem[]>);
    const usedCodes = new Set(
      existing.filter((c) => c.id !== clip.id).map((c) => c.shortCode.toUpperCase()),
    );
    const { code } = allocateUniqueShortCode(usedCodes, clip.shortCode);
    const restored: ClipItem = {
      ...clip,
      shortCode: code,
      tags: normalizeTags(clip.tags),
      syncState: 'LOCAL_ONLY',
    };
    store.put(restored);
    await txDone(tx);
    return restored;
  }

  async togglePinClip(id: string): Promise<ClipItem | null> {
    const existing = await this.getClip(id);
    if (!existing) return null;
    return this.updateClip(id, { pinned: !existing.pinned });
  }

  async toggleArchiveClip(id: string): Promise<ClipItem | null> {
    const existing = await this.getClip(id);
    if (!existing) return null;
    return this.updateClip(id, { archived: !existing.archived });
  }

  async listNotes(): Promise<VaultNote[]> {
    const items = await getAllFromStore<VaultNote>(this.db, 'notes');
    return sortNotes(items);
  }

  async getNote(id: string): Promise<VaultNote | null> {
    const tx = this.db.transaction('notes', 'readonly');
    const result = await reqToPromise(tx.objectStore('notes').get(id) as IDBRequest<VaultNote | undefined>);
    await txDone(tx);
    return result ?? null;
  }

  async saveNote(input: SaveNoteInput): Promise<VaultNote> {
    const now = input.now ?? Date.now();
    const content = input.content.replace(/\r\n?/g, '\n').normalize('NFC');
    const fallbackTitle = generateClipTitle(content) ?? 'Untitled Note';
    const title = (input.title?.trim() || fallbackTitle).normalize('NFC');
    const note: VaultNote = {
      id: makeUuid(),
      title,
      content,
      tags: normalizeTags(input.tags ?? []),
      sourceClipId: input.sourceClipId ?? null,
      createdAt: now,
      updatedAt: now,
      pinned: input.pinned === true,
      archived: input.archived === true,
      expiresAt: input.expiresAt ?? null,
    };

    const tx = this.db.transaction('notes', 'readwrite');
    tx.objectStore('notes').put(note);
    await txDone(tx);
    return note;
  }

  async updateNote(id: string, patch: UpdateNoteInput): Promise<VaultNote | null> {
    const existing = await this.getNote(id);
    if (!existing) return null;
    const now = patch.now ?? Date.now();
    const content =
      patch.content !== undefined
        ? patch.content.replace(/\r\n?/g, '\n').normalize('NFC')
        : existing.content;
    const title =
      patch.title !== undefined
        ? (patch.title.trim() || existing.title).normalize('NFC')
        : existing.title;

    const updated: VaultNote = {
      ...existing,
      title,
      content,
      tags: patch.tags !== undefined ? normalizeTags(patch.tags) : existing.tags,
      pinned: patch.pinned !== undefined ? patch.pinned : existing.pinned,
      archived: patch.archived !== undefined ? patch.archived : existing.archived,
      expiresAt: patch.expiresAt !== undefined ? patch.expiresAt : existing.expiresAt,
      updatedAt: now,
    };

    const tx = this.db.transaction('notes', 'readwrite');
    tx.objectStore('notes').put(updated);
    await txDone(tx);
    return updated;
  }

  async deleteNote(id: string): Promise<VaultNote | null> {
    const existing = await this.getNote(id);
    if (!existing) return null;
    const tx = this.db.transaction('notes', 'readwrite');
    tx.objectStore('notes').delete(id);
    await txDone(tx);
    return existing;
  }

  async restoreNote(note: VaultNote): Promise<VaultNote> {
    const tx = this.db.transaction('notes', 'readwrite');
    tx.objectStore('notes').put({ ...note, tags: normalizeTags(note.tags) });
    await txDone(tx);
    return note;
  }

  async convertClipToNote(clipId: string): Promise<VaultNote | null> {
    const clip = await this.getClip(clipId);
    if (!clip) return null;
    return this.saveNote({
      title: clip.title ?? generateClipTitle(clip.text) ?? clip.shortCode,
      content: clip.text,
      tags: clip.tags,
      sourceClipId: clip.id,
      pinned: clip.pinned,
      expiresAt: clip.expiresAt,
    });
  }

  async listTags(): Promise<TagItem[]> {
    const tags = await getAllFromStore<TagItem>(this.db, 'tags');
    return [...tags].sort((a, b) => a.name.localeCompare(b.name));
  }

  async saveTag(name: string, colorHex: string = '#0284C7'): Promise<TagItem> {
    const normalized = name.trim().toLowerCase().normalize('NFC');
    if (normalized.length === 0) {
      throw new Error('Tag name cannot be empty.');
    }
    const tx = this.db.transaction('tags', 'readwrite');
    const store = tx.objectStore('tags');
    const existing = await reqToPromise(store.getAll() as IDBRequest<TagItem[]>);
    const match = existing.find((t) => t.name === normalized);
    const item: TagItem = match
      ? { ...match, colorHex: normalizeColor(colorHex, match.colorHex) }
      : {
          id: makeUuid(),
          name: normalized,
          colorHex: normalizeColor(colorHex),
          createdAt: Date.now(),
        };
    store.put(item);
    await txDone(tx);
    return item;
  }

  async deleteTag(id: string): Promise<void> {
    const tx = this.db.transaction('tags', 'readwrite');
    tx.objectStore('tags').delete(id);
    await txDone(tx);
  }

  async listCategories(): Promise<CategoryItem[]> {
    const cats = await getAllFromStore<CategoryItem>(this.db, 'categories');
    const builtInOrder = new Map(DEFAULT_CATEGORIES.map((c, idx) => [c.id, idx]));
    return [...cats].sort((a, b) => {
      const ia = builtInOrder.get(a.id);
      const ib = builtInOrder.get(b.id);
      if (ia !== undefined && ib !== undefined) return ia - ib;
      if (ia !== undefined) return -1;
      if (ib !== undefined) return 1;
      return a.name.localeCompare(b.name);
    });
  }

  async saveCategory(name: string, colorHex: string = '#0284C7', id?: string): Promise<CategoryItem> {
    const cleanName = name.trim().normalize('NFC');
    if (cleanName.length === 0) {
      throw new Error('Category name cannot be empty.');
    }
    const existing = await this.listCategories();
    const match =
      (id ? existing.find((c) => c.id === id) : undefined) ??
      existing.find((c) => c.name.toLowerCase() === cleanName.toLowerCase());
    const item: CategoryItem = match
      ? { ...match, name: cleanName, colorHex: normalizeColor(colorHex, match.colorHex) }
      : {
          id: id ?? makeUuid(),
          name: cleanName,
          colorHex: normalizeColor(colorHex),
          createdAt: Date.now(),
        };
    const tx = this.db.transaction('categories', 'readwrite');
    tx.objectStore('categories').put(item);
    await txDone(tx);
    return item;
  }

  async deleteCategory(id: string): Promise<void> {
    const isBuiltIn = DEFAULT_CATEGORIES.some((c) => c.id === id);
    if (isBuiltIn) return;
    const tx = this.db.transaction('categories', 'readwrite');
    tx.objectStore('categories').delete(id);
    await txDone(tx);
  }

  /**
   * Deletes expired unpinned items and (only when `retentionDays > 0`) unpinned items older than
   * `retentionDays`. `retentionDays <= 0` is guaranteed to be a safe no-op for age-based retention.
   */
  async sweepExpiredAndRetention(
    retentionDays: number,
    now: number = Date.now(),
  ): Promise<SweepResult> {
    const applyRetention = Number.isFinite(retentionDays) && retentionDays > 0;
    const cutoff = applyRetention ? now - Math.trunc(retentionDays) * 86_400_000 : -Infinity;

    const tx = this.db.transaction(['clips', 'notes'], 'readwrite');
    const clipStore = tx.objectStore('clips');
    const noteStore = tx.objectStore('notes');

    const clips = await reqToPromise(clipStore.getAll() as IDBRequest<ClipItem[]>);
    const notes = await reqToPromise(noteStore.getAll() as IDBRequest<VaultNote[]>);

    let clipsRemoved = 0;
    for (const clip of clips) {
      if (clip.pinned) continue;
      const isExpired = clip.expiresAt !== null && clip.expiresAt <= now;
      const isPastRetention = applyRetention && clip.createdAt < cutoff;
      if (isExpired || isPastRetention) {
        clipStore.delete(clip.id);
        clipsRemoved++;
      }
    }

    let notesRemoved = 0;
    for (const note of notes) {
      if (note.pinned) continue;
      const isExpired = note.expiresAt !== null && note.expiresAt <= now;
      const isPastRetention = applyRetention && note.createdAt < cutoff;
      if (isExpired || isPastRetention) {
        noteStore.delete(note.id);
        notesRemoved++;
      }
    }

    await txDone(tx);
    return { clipsRemoved, notesRemoved, retentionApplied: applyRetention };
  }

  async exportVaultData(): Promise<ExportVaultResult> {
    const [clips, notes, tags, categories] = await Promise.all([
      this.listClips(),
      this.listNotes(),
      this.listTags(),
      this.listCategories(),
    ]);
    return { clips, notes, tags, categories };
  }

  async buildExportPayload(locale: Locale, appVersion: string = '1.0.0'): Promise<BackupPayloadV2> {
    const data = await this.exportVaultData();
    return buildBackupPayload({
      clips: data.clips,
      notes: data.notes,
      tags: data.tags,
      categories: data.categories,
      metadata: {
        platform: 'ios-pwa',
        appVersion,
        encryptionEnvelope: 'NZCB-v2-PBKDF2-SHA256-AES256GCM',
        locale,
      },
    });
  }

  async previewImport(
    payload: BackupPayloadV2,
    warnings: string[] = [],
    isLegacyV1: boolean = false,
  ): Promise<ImportPreview> {
    const [existingClips, existingNotes] = await Promise.all([
      this.listClips(),
      this.listNotes(),
    ]);
    const clipIds = new Set(existingClips.map((c) => c.id));
    const clipHashes = new Set(existingClips.map((c) => c.normalizedHash));
    let duplicateClipCount = 0;
    for (const clip of payload.clips) {
      if (clipIds.has(clip.id) || clipHashes.has(clip.normalizedHash)) {
        duplicateClipCount++;
      }
    }

    const noteIds = new Set(existingNotes.map((n) => n.id));
    const noteSigs = new Set(existingNotes.map((n) => noteSignature(n.title, n.content)));
    let duplicateNoteCount = 0;
    for (const note of payload.notes) {
      if (noteIds.has(note.id) || noteSigs.has(noteSignature(note.title, note.content))) {
        duplicateNoteCount++;
      }
    }

    return {
      schemaVersion: isLegacyV1 ? 1 : 2,
      isLegacyV1,
      app: payload.app,
      exportedAt: payload.exportedAt,
      platform: payload.metadata?.platform ?? null,
      clipCount: payload.clips.length,
      noteCount: payload.notes.length,
      tagCount: payload.tags.length,
      categoryCount: payload.categories.length,
      duplicateClipCount,
      duplicateNoteCount,
      warnings: [...warnings],
    };
  }

  async commitImport(
    payload: BackupPayloadV2,
    mode: RestoreMode,
    strategy: DuplicateStrategy,
  ): Promise<ImportCommitResult> {
    const warnings: string[] = [];
    const tx = this.db.transaction(['clips', 'notes', 'tags', 'categories'], 'readwrite');
    const clipStore = tx.objectStore('clips');
    const noteStore = tx.objectStore('notes');
    const tagStore = tx.objectStore('tags');
    const catStore = tx.objectStore('categories');

    let existingClips: ClipItem[] = [];
    let existingNotes: VaultNote[] = [];
    let existingTags: TagItem[] = [];
    let existingCats: CategoryItem[] = [];

    if (mode === 'REPLACE') {
      clipStore.clear();
      noteStore.clear();
      tagStore.clear();
      catStore.clear();
      for (const cat of DEFAULT_CATEGORIES) {
        catStore.put({ ...cat });
        existingCats.push({ ...cat });
      }
    } else {
      [existingClips, existingNotes, existingTags, existingCats] = await Promise.all([
        reqToPromise(clipStore.getAll() as IDBRequest<ClipItem[]>),
        reqToPromise(noteStore.getAll() as IDBRequest<VaultNote[]>),
        reqToPromise(tagStore.getAll() as IDBRequest<TagItem[]>),
        reqToPromise(catStore.getAll() as IDBRequest<CategoryItem[]>),
      ]);
    }

    const catById = new Map(existingCats.map((c) => [c.id, c]));
    let categoriesAdded = 0;
    for (const cat of payload.categories) {
      if (!catById.has(cat.id)) {
        const cleanCat: CategoryItem = {
          ...cat,
          name: cat.name.normalize('NFC'),
          colorHex: normalizeColor(cat.colorHex),
        };
        catStore.put(cleanCat);
        catById.set(cleanCat.id, cleanCat);
        categoriesAdded++;
      }
    }

    const tagByName = new Map(existingTags.map((t) => [t.name, t]));
    let tagsAdded = 0;
    for (const tag of payload.tags) {
      const cleanName = tag.name.trim().toLowerCase().normalize('NFC');
      if (!cleanName || tagByName.has(cleanName)) continue;
      const cleanTag: TagItem = {
        ...tag,
        name: cleanName,
        colorHex: normalizeColor(tag.colorHex),
      };
      tagStore.put(cleanTag);
      tagByName.set(cleanName, cleanTag);
      tagsAdded++;
    }

    const clipById = new Map(existingClips.map((c) => [c.id, c]));
    const clipByHash = new Map(existingClips.map((c) => [c.normalizedHash, c]));
    const usedShortCodes = new Set(existingClips.map((c) => c.shortCode.toUpperCase()));
    const seenBackupHashes = new Set<string>();

    let clipsAdded = 0;
    let clipsUpdated = 0;
    let clipsSkipped = 0;
    let shortCodesRegenerated = 0;

    for (const rawClip of payload.clips) {
      const cleanHash = rawClip.normalizedHash.toLowerCase();
      if (seenBackupHashes.has(cleanHash)) {
        clipsSkipped++;
        continue;
      }
      seenBackupHashes.add(cleanHash);

      const safeClip: ClipItem = {
        ...rawClip,
        text: rawClip.text.normalize('NFC'),
        title: rawClip.title !== null ? rawClip.title.normalize('NFC') : null,
        tags: normalizeTags(rawClip.tags),
        normalizedHash: cleanHash,
        syncState: 'LOCAL_ONLY',
      };

      const matchById = mode === 'MERGE' ? clipById.get(safeClip.id) : undefined;
      const matchByHash = mode === 'MERGE' ? clipByHash.get(safeClip.normalizedHash) : undefined;
      const match = matchById ?? matchByHash;

      if (match) {
        if (strategy === 'SKIP_DUPLICATES') {
          clipsSkipped++;
          continue;
        }
        if (strategy === 'OVERWRITE') {
          usedShortCodes.delete(match.shortCode.toUpperCase());
          const { code, regenerated } = allocateUniqueShortCode(usedShortCodes, safeClip.shortCode);
          if (regenerated) shortCodesRegenerated++;
          const overwritten: ClipItem = {
            ...safeClip,
            id: match.id,
            shortCode: code,
            syncState: 'LOCAL_ONLY',
          };
          clipStore.put(overwritten);
          clipById.set(overwritten.id, overwritten);
          clipByHash.set(overwritten.normalizedHash, overwritten);
          clipsUpdated++;
          continue;
        }
        // KEEP_BOTH: mint new ID + shortCode
        const newId = clipById.has(safeClip.id) ? makeUuid() : safeClip.id;
        const { code, regenerated } = allocateUniqueShortCode(usedShortCodes, safeClip.shortCode);
        if (regenerated || code !== safeClip.shortCode) shortCodesRegenerated++;
        const kept: ClipItem = {
          ...safeClip,
          id: newId,
          shortCode: code,
          syncState: 'LOCAL_ONLY',
        };
        clipStore.put(kept);
        clipById.set(kept.id, kept);
        clipByHash.set(kept.normalizedHash, kept);
        clipsAdded++;
        continue;
      }

      const finalId = clipById.has(safeClip.id) ? makeUuid() : safeClip.id;
      const { code, regenerated } = allocateUniqueShortCode(usedShortCodes, safeClip.shortCode);
      if (regenerated) shortCodesRegenerated++;
      const inserted: ClipItem = {
        ...safeClip,
        id: finalId,
        shortCode: code,
        syncState: 'LOCAL_ONLY',
      };
      clipStore.put(inserted);
      clipById.set(inserted.id, inserted);
      clipByHash.set(inserted.normalizedHash, inserted);
      clipsAdded++;
    }

    const noteById = new Map(existingNotes.map((n) => [n.id, n]));
    const noteBySig = new Map(existingNotes.map((n) => [noteSignature(n.title, n.content), n]));
    const seenBackupNoteIds = new Set<string>();

    let notesAdded = 0;
    let notesUpdated = 0;
    let notesSkipped = 0;

    for (const rawNote of payload.notes) {
      if (seenBackupNoteIds.has(rawNote.id)) {
        notesSkipped++;
        continue;
      }
      seenBackupNoteIds.add(rawNote.id);

      const safeNote: VaultNote = {
        ...rawNote,
        title: rawNote.title.normalize('NFC'),
        content: rawNote.content.normalize('NFC'),
        tags: normalizeTags(rawNote.tags),
        sourceClipId: rawNote.sourceClipId ?? null,
      };
      const sig = noteSignature(safeNote.title, safeNote.content);

      const match =
        mode === 'MERGE' ? noteById.get(safeNote.id) ?? noteBySig.get(sig) : undefined;

      if (match) {
        if (strategy === 'SKIP_DUPLICATES') {
          notesSkipped++;
          continue;
        }
        if (strategy === 'OVERWRITE') {
          const overwritten: VaultNote = {
            ...safeNote,
            id: match.id,
          };
          noteStore.put(overwritten);
          noteById.set(overwritten.id, overwritten);
          noteBySig.set(noteSignature(overwritten.title, overwritten.content), overwritten);
          notesUpdated++;
          continue;
        }
        // KEEP_BOTH: mint new ID
        const kept: VaultNote = {
          ...safeNote,
          id: noteById.has(safeNote.id) ? makeUuid() : safeNote.id,
        };
        noteStore.put(kept);
        noteById.set(kept.id, kept);
        noteBySig.set(noteSignature(kept.title, kept.content), kept);
        notesAdded++;
        continue;
      }

      const inserted: VaultNote = {
        ...safeNote,
        id: noteById.has(safeNote.id) ? makeUuid() : safeNote.id,
      };
      noteStore.put(inserted);
      noteById.set(inserted.id, inserted);
      noteBySig.set(sig, inserted);
      notesAdded++;
    }

    await txDone(tx);

    if (shortCodesRegenerated > 0) {
      warnings.push(`${shortCodesRegenerated} shortCode(s) regenerated to avoid collisions.`);
    }

    return {
      mode,
      strategy,
      clipsAdded,
      clipsUpdated,
      clipsSkipped,
      notesAdded,
      notesUpdated,
      notesSkipped,
      tagsAdded,
      categoriesAdded,
      shortCodesRegenerated,
      warnings,
    };
  }

  async clearAllVaultData(): Promise<void> {
    const tx = this.db.transaction(ALL_STORES as StoreName[], 'readwrite');
    for (const storeName of ALL_STORES) {
      if (storeName === 'categories') {
        const catStore = tx.objectStore('categories');
        catStore.clear();
        for (const cat of DEFAULT_CATEGORIES) {
          catStore.put({ ...cat });
        }
      } else {
        tx.objectStore(storeName).clear();
      }
    }
    await txDone(tx);
  }
}

type StoreName = (typeof ALL_STORES)[number];
