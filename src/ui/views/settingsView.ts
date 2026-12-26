import { DEFAULT_CATEGORIES, verifyBackupPayload } from '../../core/schema';
import { decryptNzcbAsync, encryptNzcbAsync } from '../../crypto/cryptoClient';
import { t } from '../../i18n';
import { shareOrDownloadFile } from '../../platform/share';
import type { AppState } from '../../state/store';
import {
  NzcbError,
  type BackupPayloadV2,
  type DuplicateStrategy,
  type ImportCommitResult,
  type ImportPreview,
  type Locale,
  type RestoreMode,
} from '../../types';
import { closeAndRemoveModal, createModalDialog, openModal } from '../components/dialogs';
import { h, makeColorSwatch } from '../dom';

export interface SettingsViewCallbacks {
  onLocaleChange: (locale: Locale) => void;
  onThemeChange: (theme: 'system' | 'light' | 'dark') => void;
  onSaveRetention: (days: number) => void;
  onRunSweep: () => Promise<void>;
  onAddTag: (name: string, colorHex: string) => Promise<void>;
  onDeleteTag: (id: string) => Promise<void>;
  onAddCategory: (name: string, colorHex: string) => Promise<void>;
  onDeleteCategory: (id: string) => Promise<void>;
  onRequestPersist: () => Promise<void>;
  onBuildExportPayload: () => Promise<BackupPayloadV2>;
  onPreviewImport: (payload: BackupPayloadV2, warnings: string[], isLegacyV1: boolean) => Promise<ImportPreview>;
  onCommitImport: (payload: BackupPayloadV2, mode: RestoreMode, strategy: DuplicateStrategy) => Promise<ImportCommitResult>;
  onClearVault: () => Promise<void>;
  onNotice: (message: string) => void;
}

function mapNzcbError(err: unknown): string {
  if (err instanceof NzcbError) {
    const key = `err.${err.code}`;
    const msg = t(key);
    return msg !== key ? msg : err.message;
  }
  return err instanceof Error ? err.message : t('err.generic');
}

function formatBytes(bytes: number | null): string {
  if (bytes === null || !Number.isFinite(bytes)) return '—';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function renderSettingsView(state: AppState, cb: SettingsViewCallbacks): HTMLElement {
  const themeSelect = h(
    'select',
    {
      id: 'settings-theme-select',
      testId: 'settings-theme-select',
      on: {
        change: (e) => cb.onThemeChange((e.target as HTMLSelectElement).value as 'system' | 'light' | 'dark'),
      },
    },
    h('option', { value: 'system' }, t('settings.themeSystem')),
    h('option', { value: 'light' }, t('settings.themeLight')),
    h('option', { value: 'dark' }, t('settings.themeDark')),
  );
  themeSelect.value = state.prefs.theme;

  const retentionInput = h('input', {
    type: 'number',
    id: 'retention-days-input',
    testId: 'retention-days-input',
    value: String(state.prefs.retentionDays),
    min: '-365',
    max: '3650',
  });

  const tagNameInput = h('input', {
    type: 'text',
    testId: 'tag-manager-name',
    placeholder: t('settings.tagNamePlaceholder'),
  });
  const tagColorInput = h('input', {
    type: 'color',
    testId: 'tag-manager-color',
    value: '#0f766e',
  });

  const catNameInput = h('input', {
    type: 'text',
    testId: 'category-manager-name',
    placeholder: t('settings.catNamePlaceholder'),
  });
  const catColorInput = h('input', {
    type: 'color',
    testId: 'category-manager-color',
    value: '#0284c7',
  });

  const builtInIds = new Set(DEFAULT_CATEGORIES.map((c) => c.id));

  // Encrypted NZCB export/import controls
  const exportPass = h('input', {
    type: 'password',
    id: 'backup-export-pass',
    testId: 'backup-export-pass',
    autocomplete: 'new-password',
  });
  const exportPassConfirm = h('input', {
    type: 'password',
    id: 'backup-export-pass-confirm',
    testId: 'backup-export-pass-confirm',
    autocomplete: 'new-password',
  });
  const importFile = h('input', {
    type: 'file',
    id: 'backup-import-file',
    testId: 'backup-import-file',
    accept: '.nzcb,.enc,.json,application/octet-stream,application/json',
  });
  const importPass = h('input', {
    type: 'password',
    id: 'backup-import-pass',
    testId: 'backup-import-pass',
    autocomplete: 'current-password',
  });
  const progressStatus = h('div', {
    className: 'muted hidden-el',
    testId: 'backup-progress',
    role: 'status',
  });
  const backupError = h('div', {
    className: 'banner banner-danger hidden-el',
    testId: 'backup-error',
    role: 'alert',
  });
  const cancelBtn = h(
    'button',
    {
      type: 'button',
      className: 'btn btn-compact hidden-el',
      testId: 'backup-cancel-btn',
    },
    t('settings.cancelBtn'),
  );

  let activeAbort: AbortController | null = null;
  cancelBtn.addEventListener('click', () => {
    activeAbort?.abort();
  });

  const showError = (msg: string): void => {
    backupError.textContent = msg;
    backupError.classList.remove('hidden-el');
  };

  const clearError = (): void => {
    backupError.textContent = '';
    backupError.classList.add('hidden-el');
  };

  const setBusy = (busy: boolean, label: string = ''): void => {
    if (busy) {
      progressStatus.textContent = label;
      progressStatus.classList.remove('hidden-el');
      cancelBtn.classList.remove('hidden-el');
    } else {
      progressStatus.textContent = '';
      progressStatus.classList.add('hidden-el');
      cancelBtn.classList.add('hidden-el');
    }
    exportBtn.disabled = busy;
    importBtn.disabled = busy;
  };

  const openReplaceConfirmDialog = (
    payload: BackupPayloadV2,
    strategy: DuplicateStrategy,
    parentDialog: HTMLDialogElement,
  ): void => {
    const confirmDialog = createModalDialog(
      'replace-confirm-dialog',
      'replace-confirm-title',
      t('settings.replaceConfirmTitle'),
      [h('p', { className: 'muted' }, t('settings.replaceConfirmBody'))],
      [
        h(
          'button',
          {
            type: 'button',
            className: 'btn',
            testId: 'replace-cancel-btn',
            autofocus: true,
            on: { click: () => closeAndRemoveModal(confirmDialog) },
          },
          t('settings.cancelBtn'),
        ),
        h(
          'button',
          {
            type: 'button',
            className: 'btn btn-danger',
            testId: 'replace-confirm-btn',
            on: {
              click: async () => {
                const res = await cb.onCommitImport(payload, 'REPLACE', strategy);
                closeAndRemoveModal(confirmDialog);
                closeAndRemoveModal(parentDialog);
                cb.onNotice(t('settings.importDone', { clips: res.clipsAdded, notes: res.notesAdded }));
              },
            },
          },
          t('settings.replaceConfirmBtn'),
        ),
      ],
    );
    openModal(confirmDialog);
  };

  const openImportPreviewDialog = (payload: BackupPayloadV2, preview: ImportPreview): void => {
    const mergeRadio = h('input', {
      type: 'radio',
      name: 'import-mode',
      value: 'MERGE',
      testId: 'import-mode-merge',
      checked: true,
    });
    const replaceRadio = h('input', {
      type: 'radio',
      name: 'import-mode',
      value: 'REPLACE',
      testId: 'import-mode-replace',
    });
    const strategySelect = h(
      'select',
      { testId: 'import-strategy-select' },
      h('option', { value: 'SKIP_DUPLICATES' }, t('settings.strategySkip')),
      h('option', { value: 'OVERWRITE' }, t('settings.strategyOverwrite')),
      h('option', { value: 'KEEP_BOTH' }, t('settings.strategyKeepBoth')),
    );

    const dialog = createModalDialog(
      'import-preview-dialog',
      'import-preview-title',
      t('settings.importPreviewTitle'),
      [
        h(
          'div',
          { className: 'stack-sm' },
          h('div', { className: 'muted tabular', testId: 'import-preview-clips' }, `Clips: ${preview.clipCount}`),
          h('div', { className: 'muted tabular', testId: 'import-preview-notes' }, `Notes: ${preview.noteCount}`),
          h('div', { className: 'muted tabular', testId: 'import-preview-tags' }, `Tags: ${preview.tagCount}`),
          h(
            'div',
            { className: 'muted tabular', testId: 'import-preview-dups' },
            `Duplicates: ${preview.duplicateClipCount} clips / ${preview.duplicateNoteCount} notes`,
          ),
          preview.warnings.length > 0
            ? h(
                'div',
                { className: 'banner banner-warn', testId: 'import-preview-warnings' },
                preview.warnings.join(' | '),
              )
            : h('div', { className: 'hidden-el', testId: 'import-preview-warnings' }),
        ),
        h('label', { className: 'check-row' }, mergeRadio, t('settings.importModeMerge')),
        h('label', { className: 'check-row' }, replaceRadio, t('settings.importModeReplace')),
        h(
          'div',
          { className: 'field' },
          h('label', { className: 'field-label' }, t('settings.importStrategyLabel')),
          strategySelect,
        ),
      ],
      [
        h(
          'button',
          {
            type: 'button',
            className: 'btn',
            testId: 'import-cancel-btn',
            autofocus: true,
            on: { click: () => closeAndRemoveModal(dialog) },
          },
          t('settings.cancelBtn'),
        ),
        h(
          'button',
          {
            type: 'button',
            className: 'btn btn-primary',
            testId: 'import-confirm-btn',
            on: {
              click: async () => {
                const mode: RestoreMode = replaceRadio.checked ? 'REPLACE' : 'MERGE';
                const strategy = strategySelect.value as DuplicateStrategy;
                if (mode === 'REPLACE') {
                  openReplaceConfirmDialog(payload, strategy, dialog);
                  return;
                }
                const res = await cb.onCommitImport(payload, 'MERGE', strategy);
                closeAndRemoveModal(dialog);
                cb.onNotice(
                  t('settings.importDone', {
                    clips: res.clipsAdded + res.clipsUpdated,
                    notes: res.notesAdded + res.notesUpdated,
                  }),
                );
              },
            },
          },
          t('settings.importConfirmBtn'),
        ),
      ],
    );
    openModal(dialog);
  };

  const exportBtn = h(
    'button',
    {
      type: 'button',
      className: 'btn btn-primary',
      testId: 'backup-export-btn',
      on: {
        click: async () => {
          clearError();
          const pass = exportPass.value;
          const confirm = exportPassConfirm.value;
          if (pass.trim().length === 0) {
            showError(t('err.empty_passphrase'));
            return;
          }
          if (pass !== confirm) {
            showError(t('settings.exportMismatch'));
            return;
          }
          const controller = new AbortController();
          activeAbort = controller;
          setBusy(true, t('settings.encrypting'));
          try {
            const payload = await cb.onBuildExportPayload();
            const jsonBytes = new TextEncoder().encode(JSON.stringify(payload));
            const encrypted = await encryptNzcbAsync(jsonBytes, pass, {
              signal: controller.signal,
            });
            const dateTag = new Date().toISOString().slice(0, 10);
            const filename = `nirzor-clipboard-${dateTag}.nzcb`;
            const outcome = await shareOrDownloadFile(encrypted, filename, 'application/octet-stream');
            if (outcome === 'shared' || outcome === 'downloaded') {
              exportPass.value = '';
              exportPassConfirm.value = '';
              cb.onNotice(t('settings.exportSuccess', { method: outcome }));
            } else if (outcome === 'cancelled') {
              cb.onNotice(t('err.cancelled'));
            } else {
              showError(t('err.generic'));
            }
          } catch (err) {
            showError(mapNzcbError(err));
          } finally {
            activeAbort = null;
            setBusy(false);
          }
        },
      },
    },
    t('settings.exportBtn'),
  );

  const importBtn = h(
    'button',
    {
      type: 'button',
      className: 'btn',
      testId: 'backup-import-btn',
      on: {
        click: async () => {
          clearError();
          const file = importFile.files?.[0];
          if (!file) {
            showError(t('settings.importNoFile'));
            return;
          }
          const pass = importPass.value;
          const isJson = file.name.toLowerCase().endsWith('.json') && pass.trim().length === 0;
          const controller = new AbortController();
          activeAbort = controller;
          setBusy(true, t('settings.decrypting'));
          try {
            const rawBytes = new Uint8Array(await file.arrayBuffer());
            let plaintextBytes: Uint8Array;
            if (isJson) {
              plaintextBytes = rawBytes;
            } else {
              plaintextBytes = await decryptNzcbAsync(rawBytes, pass, {
                signal: controller.signal,
              });
            }
            const parsedText = new TextDecoder('utf-8', { fatal: true }).decode(plaintextBytes);
            const parsed: unknown = JSON.parse(parsedText);
            const verified = await verifyBackupPayload(parsed);
            if (!verified.valid || !verified.payload) {
              showError(verified.error ?? t('err.generic'));
              return;
            }
            const preview = await cb.onPreviewImport(
              verified.payload,
              verified.warnings,
              verified.isLegacyV1 === true,
            );
            importPass.value = '';
            openImportPreviewDialog(verified.payload, preview);
          } catch (err) {
            showError(mapNzcbError(err));
          } finally {
            activeAbort = null;
            setBusy(false);
          }
        },
      },
    },
    t('settings.importBtn'),
  );

  const openClearConfirm = (): void => {
    const dialog = createModalDialog(
      'clear-vault-dialog',
      'clear-vault-title',
      t('settings.dangerTitle'),
      [h('p', { className: 'muted' }, t('settings.replaceConfirmBody'))],
      [
        h('button', { type: 'button', className: 'btn', autofocus: true, on: { click: () => closeAndRemoveModal(dialog) } }, t('settings.cancelBtn')),
        h(
          'button',
          {
            type: 'button',
            className: 'btn btn-danger',
            testId: 'clear-vault-confirm-btn',
            on: {
              click: async () => {
                await cb.onClearVault();
                closeAndRemoveModal(dialog);
              },
            },
          },
          t('settings.clearVaultConfirm'),
        ),
      ],
    );
    openModal(dialog);
  };

  return h(
    'div',
    { className: 'view-container' },
    // Appearance & language
    h(
      'section',
      { className: 'card form-stack' },
      h('h2', { className: 'section-title' }, t('settings.appearanceTitle')),
      h(
        'div',
        { className: 'btn-row' },
        h(
          'button',
          {
            type: 'button',
            className: 'chip',
            testId: 'settings-locale-bn',
            attrs: { 'aria-pressed': String(state.prefs.locale === 'bn') },
            on: { click: () => cb.onLocaleChange('bn') },
          },
          'বাংলা',
        ),
        h(
          'button',
          {
            type: 'button',
            className: 'chip',
            testId: 'settings-locale-en',
            attrs: { 'aria-pressed': String(state.prefs.locale === 'en') },
            on: { click: () => cb.onLocaleChange('en') },
          },
          'English',
        ),
      ),
      h('div', { className: 'field' }, h('label', { className: 'field-label', attrs: { for: 'settings-theme-select' } }, t('settings.themeLabel')), themeSelect),
    ),

    // Backup & restore
    h(
      'section',
      { className: 'card form-stack' },
      h('h2', { className: 'section-title' }, t('settings.backupTitle')),
      h('p', { className: 'muted' }, t('settings.backupHint')),
      h('div', { className: 'field' }, h('label', { className: 'field-label', attrs: { for: 'backup-export-pass' } }, t('settings.exportPassLabel')), exportPass),
      h('div', { className: 'field' }, h('label', { className: 'field-label', attrs: { for: 'backup-export-pass-confirm' } }, t('settings.exportPassConfirmLabel')), exportPassConfirm),
      h('div', { className: 'btn-row' }, exportBtn, cancelBtn),
      h('hr'),
      h('div', { className: 'field' }, h('label', { className: 'field-label', attrs: { for: 'backup-import-file' } }, t('settings.importFileLabel')), importFile),
      h('div', { className: 'field' }, h('label', { className: 'field-label', attrs: { for: 'backup-import-pass' } }, t('settings.importPassLabel')), importPass),
      h('div', { className: 'btn-row' }, importBtn),
      progressStatus,
      backupError,
    ),

    // Retention
    h(
      'section',
      { className: 'card form-stack' },
      h('h2', { className: 'section-title' }, t('settings.retentionTitle')),
      h('div', { className: 'field' }, h('label', { className: 'field-label', attrs: { for: 'retention-days-input' } }, t('settings.retentionDaysLabel')), retentionInput),
      h(
        'div',
        { className: 'btn-row' },
        h(
          'button',
          {
            type: 'button',
            className: 'btn',
            testId: 'retention-save-btn',
            on: {
              click: () => {
                const days = Number(retentionInput.value);
                cb.onSaveRetention(Number.isFinite(days) ? Math.trunc(days) : 0);
              },
            },
          },
          t('settings.retentionSave'),
        ),
        h(
          'button',
          {
            type: 'button',
            className: 'btn btn-primary',
            testId: 'retention-sweep-btn',
            on: { click: () => cb.onRunSweep() },
          },
          t('settings.retentionSweep'),
        ),
      ),
    ),

    // Tags & Categories
    h(
      'section',
      { className: 'card form-stack' },
      h('h2', { className: 'section-title' }, t('settings.orgTitle')),
      h(
        'div',
        { className: 'inline-add-row' },
        tagNameInput,
        tagColorInput,
        h(
          'button',
          {
            type: 'button',
            className: 'btn btn-compact',
            testId: 'tag-manager-add',
            on: {
              click: async () => {
                if (tagNameInput.value.trim()) {
                  await cb.onAddTag(tagNameInput.value, tagColorInput.value);
                  tagNameInput.value = '';
                }
              },
            },
          },
          t('settings.addBtn'),
        ),
      ),
      h(
        'div',
        { className: 'stack-sm', testId: 'tag-manager-list' },
        ...state.tags.map((tag) =>
          h(
            'div',
            { className: 'manager-item' },
            h('span', { className: 'manager-item-label' }, makeColorSwatch(tag.colorHex), `#${tag.name}`),
            h('button', { type: 'button', className: 'btn btn-danger btn-compact', on: { click: () => cb.onDeleteTag(tag.id) } }, t('vault.delete')),
          ),
        ),
      ),
      h(
        'div',
        { className: 'inline-add-row' },
        catNameInput,
        catColorInput,
        h(
          'button',
          {
            type: 'button',
            className: 'btn btn-compact',
            testId: 'category-manager-add',
            on: {
              click: async () => {
                if (catNameInput.value.trim()) {
                  await cb.onAddCategory(catNameInput.value, catColorInput.value);
                  catNameInput.value = '';
                }
              },
            },
          },
          t('settings.addBtn'),
        ),
      ),
      h(
        'div',
        { className: 'stack-sm', testId: 'category-manager-list' },
        ...state.categories.map((cat) => {
          const isBuiltIn = builtInIds.has(cat.id);
          const key = `cat.${cat.id}`;
          const label = t(key) !== key ? t(key) : cat.name;
          return h(
            'div',
            { className: 'manager-item' },
            h('span', { className: 'manager-item-label' }, makeColorSwatch(cat.colorHex), label),
            isBuiltIn
              ? null
              : h('button', { type: 'button', className: 'btn btn-danger btn-compact', on: { click: () => cb.onDeleteCategory(cat.id) } }, t('vault.delete')),
          );
        }),
      ),
    ),

    // Storage info
    h(
      'section',
      { className: 'card form-stack' },
      h('h2', { className: 'section-title' }, t('settings.storageTitle')),
      h(
        'div',
        { className: 'stack-sm muted', testId: 'storage-status' },
        h('span', null, t('settings.storagePersisted', { state: state.storage.persisted ? t('settings.yes') : t('settings.no') })),
        h('span', null, t('settings.storageStandalone', { state: state.storage.isStandalone ? t('settings.yesStandalone') : t('settings.noStandalone') })),
        h('span', { className: 'tabular' }, t('settings.storageUsage', { usage: formatBytes(state.storage.usageBytes) })),
      ),
      h(
        'button',
        {
          type: 'button',
          className: 'btn',
          testId: 'btn-request-persist',
          on: { click: () => cb.onRequestPersist() },
        },
        t('settings.storageRequest'),
      ),
    ),

    // Danger zone
    h(
      'section',
      { className: 'card form-stack' },
      h('h2', { className: 'section-title text-danger' }, t('settings.dangerTitle')),
      h(
        'button',
        {
          type: 'button',
          className: 'btn btn-danger',
          testId: 'btn-clear-vault',
          on: { click: openClearConfirm },
        },
        t('settings.clearVaultBtn'),
      ),
    ),
  );
}
