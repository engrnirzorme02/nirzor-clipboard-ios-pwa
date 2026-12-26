import type {
  CategoryItem,
  ClipItem,
  StorageStatus,
  TagItem,
  VaultNote,
  VaultPreferences,
} from '../types';

export type ActiveTab = 'capture' | 'vault' | 'notes' | 'guide' | 'settings';
export type VaultStatusFilter = 'all' | 'pinned' | 'sensitive' | 'archived' | 'expiring';

export interface ToastState {
  message: string;
  undoLabel?: string;
  onUndo?: () => void;
}

export interface AppState {
  tab: ActiveTab;
  clips: ClipItem[];
  notes: VaultNote[];
  tags: TagItem[];
  categories: CategoryItem[];
  prefs: VaultPreferences;
  storage: StorageStatus;
  searchQuery: string;
  noteSearchQuery: string;
  statusFilter: VaultStatusFilter;
  categoryFilter: string;
  tagFilter: string;
  revealedIds: Set<string>;
  toast: ToastState | null;
  swUpdateApply: (() => void) | null;
  isStandalone: boolean;
}

export function applyTheme(theme: 'system' | 'light' | 'dark'): void {
  if (typeof document === 'undefined' || !document.documentElement) return;
  if (theme === 'system') {
    document.documentElement.removeAttribute('data-theme');
  } else {
    document.documentElement.setAttribute('data-theme', theme);
  }
}

export function filterClips(
  clips: ClipItem[],
  query: string,
  statusFilter: VaultStatusFilter,
  categoryFilter: string,
  tagFilter: string,
): ClipItem[] {
  const q = query.trim().toLowerCase().normalize('NFC');
  return clips.filter((clip) => {
    if (statusFilter === 'archived') {
      if (!clip.archived) return false;
    } else {
      if (clip.archived) return false;
      if (statusFilter === 'pinned' && !clip.pinned) return false;
      if (statusFilter === 'sensitive' && clip.sensitivity !== 'SENSITIVE') return false;
      if (statusFilter === 'expiring' && clip.expiresAt === null) return false;
    }

    if (categoryFilter && categoryFilter !== 'all' && clip.categoryId !== categoryFilter) {
      return false;
    }

    if (tagFilter && !clip.tags.includes(tagFilter)) {
      return false;
    }

    if (q.length > 0) {
      // Respect EXCLUDED items during global search unless filtering specifically.
      if (clip.sensitivity === 'EXCLUDED' && statusFilter === 'all' && !categoryFilter) {
        return false;
      }
      const haystack = [
        clip.text,
        clip.title ?? '',
        clip.shortCode,
        clip.categoryId ?? '',
        ...clip.tags,
      ]
        .join('\n')
        .toLowerCase()
        .normalize('NFC');
      if (!haystack.includes(q)) return false;
    }

    return true;
  });
}

export function filterNotes(notes: VaultNote[], query: string): VaultNote[] {
  const q = query.trim().toLowerCase().normalize('NFC');
  if (q.length === 0) return notes;
  return notes.filter((note) => {
    const haystack = [note.title, note.content, ...note.tags]
      .join('\n')
      .toLowerCase()
      .normalize('NFC');
    return haystack.includes(q);
  });
}
