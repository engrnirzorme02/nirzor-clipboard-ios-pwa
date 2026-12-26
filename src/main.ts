import './styles/tokens.css';
import './styles/app.css';
import { parseCaptureLocation, scrubCaptureUrl } from './core/urlCapture';
import {
  getStorageStatus,
  isStandaloneMode,
  loadPreferences,
  requestPersistentStorage,
  savePreferences,
} from './data/storage';
import { VaultRepository } from './data/vaultRepo';
import { setLocale, t } from './i18n';
import { copyTextToClipboard } from './platform/clipboard';
import { registerServiceWorker } from './platform/swRegister';
import { applyTheme, type ActiveTab, type AppState, type ToastState } from './state/store';
import type { CaptureIntent, ClipItem, Locale, VaultNote } from './types';
import { closeAndRemoveModal, createModalDialog, openModal } from './ui/components/dialogs';
import { renderTabBar } from './ui/components/tabBar';
import { renderToast } from './ui/components/toast';
import { clearAndAppend, h } from './ui/dom';
import { renderCaptureView } from './ui/views/captureView';
import { renderGuideView } from './ui/views/guideView';
import { renderNotesView } from './ui/views/notesView';
import { renderSettingsView } from './ui/views/settingsView';
import { renderVaultView } from './ui/views/vaultView';

// Capture and scrub URL payload synchronously BEFORE any async boot work.
const initialIntent: CaptureIntent | null = parseCaptureLocation(
  window.location.search,
  window.location.hash,
);
if (initialIntent !== null) {
  scrubCaptureUrl();
}

const initialPrefs = loadPreferences();
setLocale(initialPrefs.locale);
applyTheme(initialPrefs.theme);

const rootEl = document.getElementById('app');
if (!rootEl) {
  throw new Error('Root #app element is missing.');
}

const state: AppState = {
  tab: 'capture',
  clips: [],
  notes: [],
  tags: [],
  categories: [],
  prefs: initialPrefs,
  storage: {
    supported: false,
    persisted: false,
    usageBytes: null,
    quotaBytes: null,
    isStandalone: isStandaloneMode(),
  },
  searchQuery: '',
  noteSearchQuery: '',
  statusFilter: 'all',
  categoryFilter: 'all',
  tagFilter: '',
  revealedIds: new Set<string>(),
  toast: null,
  swUpdateApply: null,
  isStandalone: isStandaloneMode(),
};

let repo: VaultRepository | null = null;
let toastTimer: number | null = null;

function syncToastDom(): void {
  if (!rootEl) return;
  const nextToast = renderToast(state.toast);
  const existing = rootEl.querySelector('.toast-container');
  if (existing) {
    existing.replaceWith(nextToast);
  } else {
    rootEl.appendChild(nextToast);
  }
}

function showToast(toast: ToastState, durationMs: number = 4500): void {
  if (toastTimer !== null) {
    window.clearTimeout(toastTimer);
    toastTimer = null;
  }
  state.toast = toast;
  syncToastDom();
  toastTimer = window.setTimeout(() => {
    toastTimer = null;
    state.toast = null;
    syncToastDom();
  }, durationMs);
}

function notice(message: string): void {
  showToast({ message });
}

async function refreshData(): Promise<void> {
  if (!repo) return;
  const [clips, notes, tags, categories, storage] = await Promise.all([
    repo.listClips(),
    repo.listNotes(),
    repo.listTags(),
    repo.listCategories(),
    getStorageStatus(),
  ]);
  state.clips = clips;
  state.notes = notes;
  state.tags = tags;
  state.categories = categories;
  state.storage = storage;
  state.isStandalone = storage.isStandalone;
  render();
}

function saveIntentToVault(intent: CaptureIntent): Promise<void> {
  if (!repo) return Promise.resolve();
  const sensitivity =
    intent.sensitive === true ? 'SENSITIVE' : intent.sensitive === false ? 'NORMAL' : null;
  return repo
    .saveClip({
      text: intent.text,
      title: intent.title || null,
      tags: intent.tags,
      categoryId: intent.category,
      source: 'SHARE_INTENT',
      pinned: intent.pin,
      sensitivity,
      expiresAt: intent.expiresAt,
    })
    .then(async (res) => {
      state.tab = 'vault';
      await refreshData();
      showToast({ message: res.isDuplicate ? t('toast.duplicate') : t('toast.saved') });
    });
}

function openCaptureIntentDialog(intent: CaptureIntent): void {
  const showStandaloneNote = !isStandaloneMode();
  const previewText = h(
    'textarea',
    {
      className: 'mono-box',
      testId: 'capture-dialog-text',
      rows: 4,
      readOnly: true,
      value: intent.text,
    },
  );
  const metaChips: Node[] = [
    h('span', { className: 'badge badge-accent' }, t('capture.dialogSource', { source: intent.source })),
  ];
  if (intent.category) {
    metaChips.push(h('span', { className: 'badge' }, intent.category));
  }
  if (intent.pin) {
    metaChips.push(h('span', { className: 'badge' }, '📌 PIN'));
  }
  if (intent.sensitive === true) {
    metaChips.push(h('span', { className: 'badge badge-danger' }, 'SENSITIVE'));
  }
  for (const tag of intent.tags) {
    metaChips.push(h('span', { className: 'badge' }, `#${tag}`));
  }

  const dialog = createModalDialog(
    'capture-dialog',
    'capture-dialog-title',
    t('capture.dialogTitle'),
    [
      intent.truncated
        ? h('div', { className: 'banner banner-warn', testId: 'capture-dialog-truncated-warning', role: 'alert' }, t('capture.dialogTruncated'))
        : null,
      showStandaloneNote
        ? h('div', { className: 'banner banner-info', testId: 'capture-dialog-standalone-warning', role: 'note' }, t('capture.dialogStandaloneNote'))
        : null,
      h('div', { className: 'entity-row' }, ...metaChips),
      previewText,
    ],
    [
      h(
        'button',
        {
          type: 'button',
          className: 'btn',
          testId: 'capture-dialog-cancel',
          autofocus: true,
          on: { click: () => closeAndRemoveModal(dialog) },
        },
        t('capture.dialogCancel'),
      ),
      h(
        'button',
        {
          type: 'button',
          className: 'btn btn-primary',
          testId: 'capture-dialog-save',
          on: {
            click: async () => {
              const chosenText = previewText.value;
              closeAndRemoveModal(dialog);
              if (chosenText.trim().length === 0) {
                notice(t('toast.emptyText'));
                return;
              }
              await saveIntentToVault({ ...intent, text: chosenText });
            },
          },
        },
        t('capture.dialogSave'),
      ),
    ],
  );
  openModal(dialog);
}

function toggleLocale(next?: Locale): void {
  const target: Locale = next ?? (state.prefs.locale === 'bn' ? 'en' : 'bn');
  state.prefs = { ...state.prefs, locale: target };
  savePreferences(state.prefs);
  setLocale(target);
  render();
}

function selectTab(tab: ActiveTab): void {
  state.tab = tab;
  render();
}

let shellHeader: HTMLElement | null = null;
let shellTitle: HTMLElement | null = null;
let shellSubtitle: HTMLElement | null = null;
let shellLocaleBtn: HTMLButtonElement | null = null;
let shellMain: HTMLElement | null = null;
let shellTabBar: HTMLElement | null = null;
let shellTabLocale: Locale | null = null;

function ensureShell(): void {
  if (!rootEl) return;
  if (shellMain && shellTabBar && shellHeader) return;

  shellTitle = h('h1', { className: 'brand-title' }, t('app.title'));
  shellSubtitle = h('p', { className: 'brand-subtitle' }, t('app.subtitle'));
  shellLocaleBtn = h(
    'button',
    {
      type: 'button',
      className: 'locale-pill',
      testId: 'btn-locale-toggle',
      attrs: { 'aria-label': t('locale.toggleAria') },
      on: { click: () => toggleLocale() },
    },
    t('locale.toggle'),
  );
  shellHeader = h(
    'header',
    { className: 'app-header', testId: 'app-header' },
    h(
      'div',
      { className: 'brand-group' },
      h('img', {
        className: 'brand-mark',
        src: './icons/icon.svg',
        alt: '',
        width: 34,
        height: 34,
      }),
      h('div', { className: 'brand-text' }, shellTitle, shellSubtitle),
    ),
    shellLocaleBtn,
  );
  shellMain = h('main', { className: 'app-main', testId: 'app-main' });
  shellTabBar = renderTabBar(state.tab, selectTab);
  shellTabLocale = state.prefs.locale;
  const toastEl = renderToast(state.toast);
  clearAndAppend(rootEl, shellHeader, shellMain, shellTabBar, toastEl);
}

function syncTabBar(): void {
  if (!shellTabBar) return;
  if (shellTabLocale !== state.prefs.locale) {
    const nextTabBar = renderTabBar(state.tab, selectTab);
    shellTabBar.replaceWith(nextTabBar);
    shellTabBar = nextTabBar;
    shellTabLocale = state.prefs.locale;
    return;
  }
  const tabs: ActiveTab[] = ['capture', 'vault', 'notes', 'guide', 'settings'];
  for (const tabId of tabs) {
    const btn = shellTabBar.querySelector(`[data-testid="nav-${tabId}"]`);
    if (!btn) continue;
    if (tabId === state.tab) {
      btn.setAttribute('aria-current', 'page');
    } else {
      btn.removeAttribute('aria-current');
    }
  }
}

function render(): void {
  if (!rootEl) return;
  ensureShell();
  if (!shellMain || !shellTitle || !shellSubtitle || !shellLocaleBtn) return;

  shellTitle.textContent = t('app.title');
  shellSubtitle.textContent = t('app.subtitle');
  shellLocaleBtn.textContent = t('locale.toggle');
  shellLocaleBtn.setAttribute('aria-label', t('locale.toggleAria'));
  syncTabBar();

  // Preserve active search input focus/caret across instant-search re-renders.
  const active = document.activeElement;
  let restoreTestId: string | null = null;
  let selStart: number | null = null;
  let selEnd: number | null = null;
  if (active instanceof HTMLInputElement && active.type === 'search') {
    const tid = active.getAttribute('data-testid');
    if (tid === 'search-input' || tid === 'note-search-input') {
      restoreTestId = tid;
      selStart = active.selectionStart;
      selEnd = active.selectionEnd;
    }
  }

  const banners: HTMLElement[] = [];
  if (state.swUpdateApply) {
    const apply = state.swUpdateApply;
    banners.push(
      h(
        'div',
        { className: 'banner banner-info', testId: 'sw-update-banner', role: 'status' },
        h('span', { className: 'banner-content' }, t('sw.updateReady')),
        h(
          'button',
          {
            type: 'button',
            className: 'btn btn-primary btn-compact',
            testId: 'sw-update-apply',
            on: { click: () => apply() },
          },
          t('sw.updateApply'),
        ),
      ),
    );
  }
  if (!state.prefs.dismissIosBanner) {
    banners.push(
      h(
        'aside',
        { className: 'banner banner-info', testId: 'ios-honest-banner' },
        h(
          'div',
          { className: 'banner-content' },
          h('strong', { className: 'banner-title' }, t('ios.honestTitle')),
          h('span', null, t('ios.honestBody')),
        ),
        h(
          'button',
          {
            type: 'button',
            className: 'btn btn-ghost btn-compact',
            on: {
              click: () => {
                state.prefs = { ...state.prefs, dismissIosBanner: true };
                savePreferences(state.prefs);
                render();
              },
            },
          },
          t('ios.dismiss'),
        ),
      ),
    );
  }

  let activeView: HTMLElement;
  if (state.tab === 'capture') {
    activeView = renderCaptureView(state.categories, {
      onNotice: notice,
      onSaveClip: async (payload) => {
        if (!repo) return false;
        const res = await repo.saveClip(payload);
        await refreshData();
        showToast({ message: res.isDuplicate ? t('toast.duplicate') : t('toast.saved') });
        return true;
      },
    });
  } else if (state.tab === 'vault') {
    activeView = renderVaultView(state, {
      onSearchChange: (q) => {
        state.searchQuery = q;
        render();
      },
      onStatusFilterChange: (status) => {
        state.statusFilter = status;
        render();
      },
      onCategoryFilterChange: (catId) => {
        state.categoryFilter = catId;
        render();
      },
      onTagFilterChange: (tag) => {
        state.tagFilter = tag;
        render();
      },
      onCopy: async (clip: ClipItem) => {
        const res = await copyTextToClipboard(clip.text);
        notice(res.ok ? t('toast.copied') : t('toast.copyFailed'));
      },
      onToggleReveal: (clip: ClipItem) => {
        if (state.revealedIds.has(clip.id)) {
          state.revealedIds.delete(clip.id);
        } else {
          state.revealedIds.add(clip.id);
        }
        render();
      },
      onTogglePin: async (clip: ClipItem) => {
        if (!repo) return;
        await repo.togglePinClip(clip.id);
        await refreshData();
        render();
      },
      onToggleArchive: async (clip: ClipItem) => {
        if (!repo) return;
        await repo.toggleArchiveClip(clip.id);
        await refreshData();
        render();
      },
      onToNote: async (clip: ClipItem) => {
        if (!repo) return;
        await repo.convertClipToNote(clip.id);
        await refreshData();
        notice(t('toast.noteConverted'));
      },
      onUpdateClip: async (id, patch) => {
        if (!repo) return;
        await repo.updateClip(id, patch);
        await refreshData();
        notice(t('toast.saved'));
      },
      onDelete: async (clip: ClipItem) => {
        if (!repo) return;
        const removed = await repo.deleteClip(clip.id);
        state.revealedIds.delete(clip.id);
        await refreshData();
        if (removed) {
          showToast(
            {
              message: t('toast.deleted'),
              undoLabel: t('toast.undo'),
              onUndo: async () => {
                if (!repo) return;
                await repo.restoreClip(removed);
                await refreshData();
                notice(t('toast.restored'));
              },
            },
            7000,
          );
        }
      },
    });
  } else if (state.tab === 'notes') {
    activeView = renderNotesView(state, {
      onSearchChange: (q) => {
        state.noteSearchQuery = q;
        render();
      },
      onSaveNote: async (input) => {
        if (!repo) return false;
        await repo.saveNote(input);
        await refreshData();
        notice(t('toast.noteSaved'));
        return true;
      },
      onUpdateNote: async (id, patch) => {
        if (!repo) return;
        await repo.updateNote(id, patch);
        await refreshData();
        notice(t('toast.noteSaved'));
      },
      onTogglePinNote: async (note: VaultNote) => {
        if (!repo) return;
        await repo.updateNote(note.id, { pinned: !note.pinned });
        await refreshData();
        render();
      },
      onToggleArchiveNote: async (note: VaultNote) => {
        if (!repo) return;
        await repo.updateNote(note.id, { archived: !note.archived });
        await refreshData();
        render();
      },
      onDeleteNote: async (note: VaultNote) => {
        if (!repo) return;
        const removed = await repo.deleteNote(note.id);
        await refreshData();
        if (removed) {
          showToast(
            {
              message: t('toast.deleted'),
              undoLabel: t('toast.undo'),
              onUndo: async () => {
                if (!repo) return;
                await repo.restoreNote(removed);
                await refreshData();
                notice(t('toast.restored'));
              },
            },
            7000,
          );
        }
      },
    });
  } else if (state.tab === 'guide') {
    activeView = renderGuideView({ onNotice: notice });
  } else {
    activeView = renderSettingsView(state, {
      onLocaleChange: (loc) => toggleLocale(loc),
      onThemeChange: (theme) => {
        state.prefs = { ...state.prefs, theme };
        savePreferences(state.prefs);
        applyTheme(theme);
        render();
      },
      onSaveRetention: (days) => {
        state.prefs = { ...state.prefs, retentionDays: days };
        savePreferences(state.prefs);
        notice(t('toast.saved'));
        render();
      },
      onRunSweep: async () => {
        if (!repo) return;
        const res = await repo.sweepExpiredAndRetention(state.prefs.retentionDays);
        await refreshData();
        notice(
          res.retentionApplied
            ? t('toast.sweepDone', { clips: res.clipsRemoved, notes: res.notesRemoved })
            : t('toast.sweepNoop', { clips: res.clipsRemoved, notes: res.notesRemoved }),
        );
      },
      onAddTag: async (name, color) => {
        if (!repo) return;
        await repo.saveTag(name, color);
        await refreshData();
        render();
      },
      onDeleteTag: async (id) => {
        if (!repo) return;
        await repo.deleteTag(id);
        await refreshData();
        render();
      },
      onAddCategory: async (name, color) => {
        if (!repo) return;
        await repo.saveCategory(name, color);
        await refreshData();
        render();
      },
      onDeleteCategory: async (id) => {
        if (!repo) return;
        await repo.deleteCategory(id);
        await refreshData();
        render();
      },
      onRequestPersist: async () => {
        await requestPersistentStorage();
        state.storage = await getStorageStatus();
        render();
      },
      onBuildExportPayload: async () => {
        if (!repo) throw new Error('Vault not ready.');
        return repo.buildExportPayload(state.prefs.locale);
      },
      onPreviewImport: async (payload, warnings, isLegacyV1) => {
        if (!repo) throw new Error('Vault not ready.');
        return repo.previewImport(payload, warnings, isLegacyV1);
      },
      onCommitImport: async (payload, mode, strategy) => {
        if (!repo) throw new Error('Vault not ready.');
        const res = await repo.commitImport(payload, mode, strategy);
        await refreshData();
        render();
        return res;
      },
      onClearVault: async () => {
        if (!repo) return;
        await repo.clearAllVaultData();
        state.revealedIds.clear();
        await refreshData();
        notice(t('toast.vaultCleared'));
      },
      onNotice: notice,
    });
  }

  const mainChildren: HTMLElement[] = [];
  if (banners.length > 0) {
    mainChildren.push(h('div', { className: 'view-container' }, ...banners));
  }
  mainChildren.push(activeView);

  clearAndAppend(shellMain, ...mainChildren);

  if (restoreTestId) {
    const nextInput = shellMain.querySelector(`[data-testid="${restoreTestId}"]`);
    if (nextInput instanceof HTMLInputElement) {
      nextInput.focus({ preventScroll: true });
      if (selStart !== null && selEnd !== null) {
        try {
          nextInput.setSelectionRange(selStart, selEnd);
        } catch {
          // Ignore selection errors on search inputs in older browsers.
        }
      }
    }
  }
}

async function bootstrap(): Promise<void> {
  render();

  registerServiceWorker((applyUpdate) => {
    state.swUpdateApply = applyUpdate;
    render();
  });

  try {
    repo = await VaultRepository.open();
    // Safe startup sweep (respects retentionDays <= 0 as no-op and exempts pinned items).
    await repo.sweepExpiredAndRetention(state.prefs.retentionDays);
    await refreshData();
  } catch (err) {
    notice(err instanceof Error ? err.message : t('err.generic'));
  }

  if (initialIntent !== null) {
    if (initialIntent.autoSave && initialIntent.text.trim().length > 0 && !initialIntent.truncated) {
      await saveIntentToVault(initialIntent);
    } else {
      openCaptureIntentDialog(initialIntent);
    }
  }
}

void bootstrap();
