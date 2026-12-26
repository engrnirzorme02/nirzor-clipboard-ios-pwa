import { t } from '../../i18n';
import { filterClips, type AppState, type VaultStatusFilter } from '../../state/store';
import type { ClipItem } from '../../types';
import { renderClipCard, type ClipCardCallbacks } from '../components/clipCard';
import { closeAndRemoveModal, createModalDialog, openModal } from '../components/dialogs';
import { h } from '../dom';

export interface VaultViewCallbacks extends Omit<ClipCardCallbacks, 'onEdit' | 'onFilterTag'> {
  onSearchChange: (q: string) => void;
  onStatusFilterChange: (status: VaultStatusFilter) => void;
  onCategoryFilterChange: (catId: string) => void;
  onTagFilterChange: (tag: string) => void;
  onUpdateClip: (id: string, patch: { text: string; title: string | null; tags: string[] }) => Promise<void>;
}

const STATUS_FILTERS: readonly { id: VaultStatusFilter; labelKey: string; testId: string }[] = [
  { id: 'all', labelKey: 'vault.filterAll', testId: 'filter-chip-all' },
  { id: 'pinned', labelKey: 'vault.filterPinned', testId: 'filter-chip-pinned' },
  { id: 'sensitive', labelKey: 'vault.filterSensitive', testId: 'filter-chip-sensitive' },
  { id: 'archived', labelKey: 'vault.filterArchived', testId: 'filter-chip-archived' },
  { id: 'expiring', labelKey: 'vault.filterExpiring', testId: 'filter-chip-expiring' },
];

export function renderVaultView(state: AppState, cb: VaultViewCallbacks): HTMLElement {
  const searchInput = h('input', {
    type: 'search',
    testId: 'search-input',
    value: state.searchQuery,
    placeholder: t('vault.searchPlaceholder'),
    attrs: { 'aria-label': t('vault.searchPlaceholder') },
    on: {
      input: (e) => {
        cb.onSearchChange((e.target as HTMLInputElement).value);
      },
    },
  });

  const catSelect = h(
    'select',
    {
      testId: 'category-filter',
      attrs: { 'aria-label': t('vault.categoryFilterLabel') },
      on: {
        change: (e) => {
          cb.onCategoryFilterChange((e.target as HTMLSelectElement).value);
        },
      },
    },
    h('option', { value: 'all' }, t('vault.allCategories')),
    ...state.categories.map((cat) => {
      const key = `cat.${cat.id}`;
      const label = t(key) !== key ? t(key) : cat.name;
      return h('option', { value: cat.id }, label);
    }),
  );
  catSelect.value = state.categoryFilter || 'all';

  const usedTags = Array.from(
    new Set([
      ...state.tags.map((tag) => tag.name),
      ...state.clips.flatMap((c) => c.tags),
    ]),
  ).sort();

  const openEditDialog = (clip: ClipItem): void => {
    const textEl = h('textarea', {
      testId: 'clip-edit-text',
      rows: 4,
      value: clip.text,
    });
    const titleEl = h('input', {
      type: 'text',
      testId: 'clip-edit-title',
      value: clip.title ?? '',
    });
    const tagsEl = h('input', {
      type: 'text',
      testId: 'clip-edit-tags',
      value: clip.tags.join(', '),
    });

    const dialog = createModalDialog(
      'clip-edit-dialog',
      'clip-edit-dialog-title',
      t('vault.editDialogTitle'),
      [
        h('div', { className: 'field' }, h('label', { className: 'field-label' }, t('capture.titleLabel')), titleEl),
        h('div', { className: 'field' }, h('label', { className: 'field-label' }, t('capture.textLabel')), textEl),
        h('div', { className: 'field' }, h('label', { className: 'field-label' }, t('capture.tagsLabel')), tagsEl),
      ],
      [
        h(
          'button',
          {
            type: 'button',
            className: 'btn',
            testId: 'clip-edit-cancel',
            on: { click: () => closeAndRemoveModal(dialog) },
          },
          t('vault.cancel'),
        ),
        h(
          'button',
          {
            type: 'button',
            className: 'btn btn-primary',
            testId: 'clip-edit-save',
            on: {
              click: async () => {
                const tags = tagsEl.value
                  .split(',')
                  .map((s) => s.trim())
                  .filter((s) => s.length > 0);
                await cb.onUpdateClip(clip.id, {
                  text: textEl.value,
                  title: titleEl.value.trim() || null,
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

  const filtered = filterClips(
    state.clips,
    state.searchQuery,
    state.statusFilter,
    state.categoryFilter,
    state.tagFilter,
  );

  return h(
    'div',
    { className: 'view-container' },
    h(
      'section',
      { className: 'card form-stack' },
      searchInput,
      h(
        'div',
        { className: 'chip-row' },
        ...STATUS_FILTERS.map((sf) =>
          h(
            'button',
            {
              type: 'button',
              className: 'chip',
              testId: sf.testId,
              attrs: { 'aria-pressed': String(state.statusFilter === sf.id) },
              on: { click: () => cb.onStatusFilterChange(sf.id) },
            },
            t(sf.labelKey),
          ),
        ),
      ),
      catSelect,
      usedTags.length > 0
        ? h(
            'div',
            { className: 'chip-row', testId: 'tag-filter-bar' },
            ...usedTags.map((tagName) =>
              h(
                'button',
                {
                  type: 'button',
                  className: 'chip',
                  testId: `tag-chip-${tagName}`,
                  attrs: { 'aria-pressed': String(state.tagFilter === tagName) },
                  on: {
                    click: () => cb.onTagFilterChange(state.tagFilter === tagName ? '' : tagName),
                  },
                },
                `#${tagName}`,
              ),
            ),
          )
        : null,
    ),
    filtered.length === 0
      ? h('div', { className: 'empty-state', testId: 'vault-empty-state' }, t('vault.empty'))
      : h(
          'div',
          { className: 'item-list', testId: 'clip-list' },
          ...filtered.map((clip) =>
            renderClipCard(clip, state.categories, state.revealedIds.has(clip.id), {
              onCopy: cb.onCopy,
              onTogglePin: cb.onTogglePin,
              onToggleArchive: cb.onToggleArchive,
              onToNote: cb.onToNote,
              onEdit: openEditDialog,
              onDelete: cb.onDelete,
              onToggleReveal: cb.onToggleReveal,
              onFilterTag: (tag) => cb.onTagFilterChange(tag),
            }),
          ),
        ),
  );
}
