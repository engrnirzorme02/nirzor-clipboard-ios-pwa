import { t } from '../../i18n';
import { filterNotes, type AppState } from '../../state/store';
import type { VaultNote } from '../../types';
import { closeAndRemoveModal, createModalDialog, openModal } from '../components/dialogs';
import { h } from '../dom';

export interface NotesViewCallbacks {
  onSearchChange: (q: string) => void;
  onSaveNote: (input: {
    title: string;
    content: string;
    tags: string[];
    pinned: boolean;
    expiresAt: number | null;
  }) => Promise<boolean>;
  onUpdateNote: (id: string, patch: { title: string; content: string; tags: string[] }) => Promise<void>;
  onTogglePinNote: (note: VaultNote) => Promise<void>;
  onToggleArchiveNote: (note: VaultNote) => Promise<void>;
  onDeleteNote: (note: VaultNote) => Promise<void>;
}

export function renderNotesView(state: AppState, cb: NotesViewCallbacks): HTMLElement {
  const titleInput = h('input', {
    type: 'text',
    id: 'note-title-input',
    testId: 'note-title-input',
    placeholder: t('notes.titlePlaceholder'),
  });
  const contentInput = h('textarea', {
    id: 'note-content-input',
    testId: 'note-content-input',
    rows: 3,
    placeholder: t('notes.contentPlaceholder'),
  });
  const tagsInput = h('input', {
    type: 'text',
    id: 'note-tags-input',
    testId: 'note-tags-input',
    placeholder: t('capture.tagsPlaceholder'),
  });
  const ttlSelect = h(
    'select',
    { id: 'note-ttl-select', testId: 'note-ttl-select' },
    h('option', { value: '' }, t('capture.ttlNever')),
    h('option', { value: '3600' }, t('capture.ttl1h')),
    h('option', { value: '86400' }, t('capture.ttl1d')),
    h('option', { value: '604800' }, t('capture.ttl7d')),
    h('option', { value: '2592000' }, t('capture.ttl30d')),
  );
  const pinToggle = h('input', {
    type: 'checkbox',
    id: 'note-pin-toggle',
    testId: 'note-pin-toggle',
  });

  const searchInput = h('input', {
    type: 'search',
    testId: 'note-search-input',
    value: state.noteSearchQuery,
    placeholder: t('notes.searchPlaceholder'),
    attrs: { 'aria-label': t('notes.searchPlaceholder') },
    on: {
      input: (e) => cb.onSearchChange((e.target as HTMLInputElement).value),
    },
  });

  const openEditNoteDialog = (note: VaultNote): void => {
    const eTitle = h('input', { type: 'text', value: note.title });
    const eContent = h('textarea', { rows: 4, value: note.content });
    const eTags = h('input', { type: 'text', value: note.tags.join(', ') });

    const dialog = createModalDialog(
      'note-edit-dialog',
      'note-edit-dialog-title',
      t('notes.editDialogTitle'),
      [
        h('div', { className: 'field' }, h('label', { className: 'field-label' }, t('notes.titleLabel')), eTitle),
        h('div', { className: 'field' }, h('label', { className: 'field-label' }, t('notes.contentLabel')), eContent),
        h('div', { className: 'field' }, h('label', { className: 'field-label' }, t('notes.tagsLabel')), eTags),
      ],
      [
        h('button', { type: 'button', className: 'btn', on: { click: () => closeAndRemoveModal(dialog) } }, t('vault.cancel')),
        h(
          'button',
          {
            type: 'button',
            className: 'btn btn-primary',
            on: {
              click: async () => {
                const tags = eTags.value
                  .split(',')
                  .map((s) => s.trim())
                  .filter((s) => s.length > 0);
                await cb.onUpdateNote(note.id, {
                  title: eTitle.value.trim() || note.title,
                  content: eContent.value,
                  tags,
                });
                closeAndRemoveModal(dialog);
              },
            },
          },
          t('vault.saveChanges'),
        ),
      ],
      true,
    );
    openModal(dialog);
  };

  const filtered = filterNotes(state.notes, state.noteSearchQuery);

  return h(
    'div',
    { className: 'view-container' },
    h(
      'section',
      { className: 'card form-stack' },
      h('h2', { className: 'section-title' }, t('notes.title')),
      h(
        'form',
        {
          className: 'form-stack',
          on: {
            submit: async (e) => {
              e.preventDefault();
              if (contentInput.value.trim().length === 0) return;
              const ttlSeconds = ttlSelect.value ? Number(ttlSelect.value) : 0;
              const tags = tagsInput.value
                .split(',')
                .map((s) => s.trim())
                .filter((s) => s.length > 0);
              const ok = await cb.onSaveNote({
                title: titleInput.value.trim(),
                content: contentInput.value,
                tags,
                pinned: pinToggle.checked,
                expiresAt: ttlSeconds > 0 ? Date.now() + ttlSeconds * 1000 : null,
              });
              if (ok) {
                titleInput.value = '';
                contentInput.value = '';
                tagsInput.value = '';
                ttlSelect.value = '';
                pinToggle.checked = false;
              }
            },
          },
        },
        h('div', { className: 'field' }, h('label', { className: 'field-label', attrs: { for: 'note-title-input' } }, t('notes.titleLabel')), titleInput),
        h('div', { className: 'field' }, h('label', { className: 'field-label', attrs: { for: 'note-content-input' } }, t('notes.contentLabel')), contentInput),
        h(
          'div',
          { className: 'form-grid' },
          h('div', { className: 'field' }, h('label', { className: 'field-label', attrs: { for: 'note-tags-input' } }, t('notes.tagsLabel')), tagsInput),
          h('div', { className: 'field' }, h('label', { className: 'field-label', attrs: { for: 'note-ttl-select' } }, t('capture.ttlLabel')), ttlSelect),
        ),
        h('label', { className: 'check-row', attrs: { for: 'note-pin-toggle' } }, pinToggle, t('capture.pinLabel')),
        h('button', { type: 'submit', className: 'btn btn-primary', testId: 'note-save-btn' }, t('notes.saveBtn')),
      ),
    ),
    h('section', { className: 'card' }, searchInput),
    filtered.length === 0
      ? h('div', { className: 'empty-state' }, t('notes.empty'))
      : h(
          'div',
          { className: 'item-list', testId: 'note-list' },
          ...filtered.map((note) =>
            h(
              'article',
              {
                className: 'card item-card',
                testId: 'note-card',
                dataset: {
                  'note-id': note.id,
                  'source-clip-id': note.sourceClipId ?? '',
                  pinned: String(note.pinned),
                  archived: String(note.archived),
                },
              },
              h(
                'div',
                { className: 'item-header' },
                h('h3', { className: 'item-title', testId: 'note-title' }, note.pinned ? '📌 ' : '', note.title),
                note.archived ? h('span', { className: 'badge badge-warn' }, t('vault.filterArchived')) : null,
              ),
              note.sourceClipId
                ? h(
                    'div',
                    { className: 'entity-row' },
                    h('span', { className: 'badge badge-accent', testId: 'note-source-link' }, t('notes.sourceClip', { id: note.sourceClipId.slice(0, 8) })),
                  )
                : null,
              note.tags.length > 0
                ? h(
                    'div',
                    { className: 'entity-row' },
                    ...note.tags.map((tag) => h('span', { className: 'badge' }, `#${tag}`)),
                  )
                : null,
              h('p', { className: 'item-preview', testId: 'note-content' }, note.content),
              h(
                'div',
                { className: 'btn-row' },
                h('button', { type: 'button', className: 'btn btn-compact', testId: 'note-pin-btn', on: { click: () => cb.onTogglePinNote(note) } }, note.pinned ? t('vault.unpin') : t('vault.pin')),
                h('button', { type: 'button', className: 'btn btn-compact', testId: 'note-archive-btn', on: { click: () => cb.onToggleArchiveNote(note) } }, note.archived ? t('vault.unarchive') : t('vault.archive')),
                h('button', { type: 'button', className: 'btn btn-compact', testId: 'note-edit-btn', on: { click: () => openEditNoteDialog(note) } }, t('vault.edit')),
                h('button', { type: 'button', className: 'btn btn-danger btn-compact', testId: 'note-delete-btn', on: { click: () => cb.onDeleteNote(note) } }, t('vault.delete')),
              ),
            ),
          ),
        ),
  );
}
