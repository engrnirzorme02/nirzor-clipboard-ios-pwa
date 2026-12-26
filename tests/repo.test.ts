import 'fake-indexeddb/auto';
import { afterEach, describe, expect, it } from 'vitest';
import { buildBackupPayload, verifyBackupPayload } from '../src/core/schema';
import { VaultRepository } from '../src/data/vaultRepo';
import type { ClipItem, VaultNote } from '../src/types';

let counter = 0;
function uniqueDb(): string {
  counter += 1;
  return `test_vault_db_${Date.now()}_${counter}`;
}

const openRepos: VaultRepository[] = [];
async function createRepo(): Promise<VaultRepository> {
  const repo = await VaultRepository.open(uniqueDb());
  openRepos.push(repo);
  return repo;
}

afterEach(() => {
  while (openRepos.length > 0) {
    openRepos.pop()?.close();
  }
});

describe('VaultRepository (IndexedDB)', () => {
  it('seeds default categories idempotently and supports clip CRUD + undo restore', async () => {
    const repo = await createRepo();
    const cats = await repo.listCategories();
    expect(cats.length).toBeGreaterThanOrEqual(9);
    expect(cats.some((c) => c.id === 'otp')).toBe(true);

    const saved = await repo.saveClip({
      text: 'Hello বাংলা ক্লিপবোর্ড',
      tags: ['Work', 'বাংলা', 'work'],
      source: 'CLIPBOARD',
    });
    expect(saved.isDuplicate).toBe(false);
    expect(saved.clip.shortCode).toMatch(/^CLP-[0-9A-F]{5}$/);
    expect(saved.clip.tags).toEqual(['work', 'বাংলা']);

    const dup = await repo.saveClip({
      text: '  Hello বাংলা ক্লিপবোর্ড  ',
      tags: ['urgent'],
      pinned: true,
    });
    expect(dup.isDuplicate).toBe(true);
    expect(dup.clip.id).toBe(saved.clip.id);
    expect(dup.clip.pinned).toBe(true);
    expect(dup.clip.tags).toContain('urgent');

    const updated = await repo.updateClip(saved.clip.id, {
      title: 'Updated Title',
      archived: true,
    });
    expect(updated?.title).toBe('Updated Title');
    expect(updated?.archived).toBe(true);

    const deleted = await repo.deleteClip(saved.clip.id);
    expect(deleted?.id).toBe(saved.clip.id);
    expect(await repo.listClips()).toHaveLength(0);

    await repo.restoreClip(deleted!);
    expect(await repo.listClips()).toHaveLength(1);
  });

  it('auto-detects OTP sensitivity and applies safe retention no-op + pinned exemption', async () => {
    const repo = await createRepo();
    const now = 1_760_000_000_000;

    const otp = await repo.saveClip({
      text: 'আপনার bKash OTP কোড ৪৮২৯১০',
      now,
    });
    expect(otp.clip.sensitivity).toBe('SENSITIVE');
    expect(otp.clip.categoryId).toBe('otp');

    const oldUnpinned = await repo.saveClip({
      text: 'Old unpinned note',
      now: now - 40 * 86_400_000,
    });
    const oldPinned = await repo.saveClip({
      text: 'Old pinned important item',
      pinned: true,
      expiresAt: now - 1000,
      now: now - 40 * 86_400_000,
    });
    const expiredUnpinned = await repo.saveClip({
      text: 'Already expired item',
      expiresAt: now - 100,
      now: now - 500,
    });

    // retentionDays <= 0 removes only expired unpinned, never age-deletes active items.
    const noopSweep = await repo.sweepExpiredAndRetention(0, now);
    expect(noopSweep.retentionApplied).toBe(false);
    expect(noopSweep.clipsRemoved).toBe(1);
    let remainingIds = (await repo.listClips()).map((c) => c.id);
    expect(remainingIds).not.toContain(expiredUnpinned.clip.id);
    expect(remainingIds).toContain(oldUnpinned.clip.id);
    expect(remainingIds).toContain(oldPinned.clip.id);

    const negSweep = await repo.sweepExpiredAndRetention(-5, now);
    expect(negSweep.retentionApplied).toBe(false);
    expect(negSweep.clipsRemoved).toBe(0);

    const ageSweep = await repo.sweepExpiredAndRetention(30, now);
    expect(ageSweep.retentionApplied).toBe(true);
    expect(ageSweep.clipsRemoved).toBe(1);
    remainingIds = (await repo.listClips()).map((c) => c.id);
    expect(remainingIds).not.toContain(oldUnpinned.clip.id);
    expect(remainingIds).toContain(oldPinned.clip.id);
  });

  it('supports notes CRUD, clip-to-note keeping sourceClipId after clip delete, tags & custom categories', async () => {
    const repo = await createRepo();
    const clip = (await repo.saveClip({ text: 'Linked clip body', tags: ['a|||b'] })).clip;
    const note = await repo.convertClipToNote(clip.id);
    expect(note?.sourceClipId).toBe(clip.id);
    expect(note?.tags).toContain('a|||b');

    await repo.deleteClip(clip.id);
    const notes = await repo.listNotes();
    expect(notes[0]?.sourceClipId).toBe(clip.id);

    const tag = await repo.saveTag('MyTag', '#0f766e');
    expect(tag.name).toBe('mytag');
    expect(tag.colorHex).toBe('#0F766E');

    const cat = await repo.saveCategory('Finance', '#1d4ed8');
    expect((await repo.listCategories()).some((c) => c.id === cat.id)).toBe(true);
    await repo.deleteCategory('otp'); // built-in protected
    expect((await repo.listCategories()).some((c) => c.id === 'otp')).toBe(true);
    await repo.deleteCategory(cat.id);
    expect((await repo.listCategories()).some((c) => c.id === cat.id)).toBe(false);
  });

  it('handles atomic MERGE strategies on clips & notes, shortCode collisions, intra-backup dedup, and REPLACE', async () => {
    const repo = await createRepo();
    const existingClip = (await repo.saveClip({ text: 'Shared Clip', title: 'Original Clip' })).clip;
    const existingNote = await repo.saveNote({
      title: 'Shared Note',
      content: 'Original note body',
      tags: ['local'],
    });

    const dupClip: ClipItem = {
      ...existingClip,
      title: 'Imported Clip Title',
      syncState: 'SYNCED',
      tags: ['imported', 'a|||b'],
    };
    const collisionClip: ClipItem = {
      id: '22222222-2222-4222-8222-222222222222',
      shortCode: existingClip.shortCode, // collision!
      text: 'Brand new unique text',
      normalizedHash: '',
      title: 'Collision Clip',
      tags: ['x|||y'],
      categoryId: 'general',
      source: 'SHARE_INTENT',
      createdAt: 1000,
      updatedAt: 2000,
      pinned: false,
      archived: false,
      sensitivity: 'NORMAL',
      syncState: 'SYNCED',
      expiresAt: null,
    };
    const intraDupClip: ClipItem = {
      ...collisionClip,
      id: '33333333-3333-4333-8333-333333333333',
      shortCode: 'CLP-ABCDE',
    };
    const dupNote: VaultNote = {
      ...existingNote,
      content: 'Updated note body from backup',
      tags: ['backup'],
    };

    const payload = await buildBackupPayload({
      clips: [dupClip, collisionClip, intraDupClip],
      notes: [dupNote],
      tags: [{ id: '44444444-4444-4444-8444-444444444444', name: 'x|||y', colorHex: '#7C3AED', createdAt: 1000 }],
    });

    const verified = await verifyBackupPayload(payload);
    expect(verified.valid).toBe(true);

    // 1. SKIP_DUPLICATES
    const skipRes = await repo.commitImport(verified.payload!, 'MERGE', 'SKIP_DUPLICATES');
    expect(skipRes.clipsAdded).toBe(1);
    expect(skipRes.clipsSkipped).toBe(2); // 1 existing + 1 intra-backup dup
    expect(skipRes.notesSkipped).toBe(1);
    expect(skipRes.shortCodesRegenerated).toBeGreaterThanOrEqual(1);
    expect((await repo.getClip(existingClip.id))?.title).toBe('Original Clip');
    expect((await repo.getNote(existingNote.id))?.content).toBe('Original note body');

    // 2. OVERWRITE
    const overwriteRes = await repo.commitImport(verified.payload!, 'MERGE', 'OVERWRITE');
    expect(overwriteRes.clipsUpdated).toBe(2);
    expect(overwriteRes.notesUpdated).toBe(1);
    expect((await repo.getClip(existingClip.id))?.title).toBe('Imported Clip Title');
    expect((await repo.getClip(existingClip.id))?.syncState).toBe('LOCAL_ONLY');
    expect((await repo.getNote(existingNote.id))?.content).toBe('Updated note body from backup');

    // 3. KEEP_BOTH
    const keepBothRes = await repo.commitImport(verified.payload!, 'MERGE', 'KEEP_BOTH');
    expect(keepBothRes.clipsAdded).toBe(2);
    expect(keepBothRes.notesAdded).toBe(1);

    // 4. REPLACE
    const replaceRes = await repo.commitImport(verified.payload!, 'REPLACE', 'SKIP_DUPLICATES');
    expect(replaceRes.clipsAdded).toBe(2); // intra-dup still skipped
    expect(replaceRes.notesAdded).toBe(1);
    const replacedClips = await repo.listClips();
    expect(replacedClips).toHaveLength(2);
    expect(replacedClips.some((c) => c.tags.includes('x|||y'))).toBe(true);
    expect(replacedClips.every((c) => c.syncState === 'LOCAL_ONLY')).toBe(true);
  });
});
