import { detectClipMeta } from '../../core/detector';
import { t } from '../../i18n';
import { readClipboardText } from '../../platform/clipboard';
import type { CategoryItem, ClipSource, SensitivityLevel } from '../../types';
import { clearAndAppend, h, makeColorSwatch } from '../dom';

export interface CaptureSavePayload {
  text: string;
  title?: string | null;
  tags?: string[];
  categoryId?: string | null;
  source: ClipSource;
  pinned?: boolean;
  sensitivity?: SensitivityLevel | null;
  expiresAt?: number | null;
}

export interface CaptureViewCallbacks {
  onSaveClip: (payload: CaptureSavePayload) => Promise<boolean>;
  onNotice: (message: string) => void;
}

function getCategoryLabel(cat: CategoryItem): string {
  const key = `cat.${cat.id}`;
  const val = t(key);
  return val !== key ? val : cat.name;
}

export function renderCaptureView(
  categories: CategoryItem[],
  cb: CaptureViewCallbacks,
): HTMLElement {
  const textArea = h('textarea', {
    id: 'quick-add-text',
    testId: 'quick-add-text',
    rows: 4,
    placeholder: t('capture.textPlaceholder'),
  });
  const titleInput = h('input', {
    type: 'text',
    id: 'quick-add-title',
    testId: 'quick-add-title',
    placeholder: t('capture.titlePlaceholder'),
  });
  const tagsInput = h('input', {
    type: 'text',
    id: 'quick-add-tags',
    testId: 'quick-add-tags',
    placeholder: t('capture.tagsPlaceholder'),
  });
  const categorySelect = h(
    'select',
    { id: 'quick-add-category', testId: 'quick-add-category' },
    h('option', { value: '' }, t('capture.categoryAuto')),
    ...categories.map((cat) => h('option', { value: cat.id }, getCategoryLabel(cat))),
  );
  const ttlSelect = h(
    'select',
    { id: 'quick-add-ttl', testId: 'quick-add-ttl' },
    h('option', { value: '' }, t('capture.ttlNever')),
    h('option', { value: '300' }, t('capture.ttl5m')),
    h('option', { value: '600' }, t('capture.ttl10m')),
    h('option', { value: '3600' }, t('capture.ttl1h')),
    h('option', { value: '86400' }, t('capture.ttl1d')),
    h('option', { value: '604800' }, t('capture.ttl7d')),
    h('option', { value: '2592000' }, t('capture.ttl30d')),
  );
  const sensitivitySelect = h(
    'select',
    { id: 'quick-add-sensitive', testId: 'quick-add-sensitive' },
    h('option', { value: '' }, t('capture.sensitivityAuto')),
    h('option', { value: 'NORMAL' }, t('capture.sensitivityNormal')),
    h('option', { value: 'SENSITIVE' }, t('capture.sensitivitySensitive')),
    h('option', { value: 'EXCLUDED' }, t('capture.sensitivityExcluded')),
  );
  const pinCheckbox = h('input', {
    type: 'checkbox',
    id: 'quick-add-pin',
    testId: 'quick-add-pin',
  });

  const previewBox = h('div', { className: 'entity-row', testId: 'detection-preview' });
  const fallbackBox = h('textarea', {
    id: 'paste-fallback-box',
    testId: 'paste-fallback-box',
    rows: 2,
    placeholder: t('capture.pasteFallbackPlaceholder'),
  });
  const fallbackWrap = h(
    'div',
    { className: 'form-stack hidden-el' },
    h('label', { className: 'field-label', attrs: { for: 'paste-fallback-box' } }, t('capture.pasteFallbackLabel')),
    fallbackBox,
    h(
      'button',
      {
        type: 'button',
        className: 'btn btn-compact',
        on: {
          click: () => {
            if (fallbackBox.value.trim().length > 0) {
              textArea.value = fallbackBox.value;
              lastSource = 'CLIPBOARD';
              updatePreview();
              fallbackWrap.classList.add('hidden-el');
              fallbackBox.value = '';
            }
          },
        },
      },
      t('capture.pasteFallbackApply'),
    ),
  );

  let lastSource: ClipSource = 'KEYBOARD';

  const updatePreview = (): void => {
    const val = textArea.value;
    if (val.trim().length === 0) {
      clearAndAppend(previewBox);
      return;
    }
    const det = detectClipMeta(val);
    const catKey = `cat.${det.categoryId}`;
    const catLabel = t(catKey) !== catKey ? t(catKey) : det.categoryId;
    const chips: Node[] = [
      h('span', { className: 'badge badge-accent' }, catLabel),
    ];
    if (det.suggestedSensitivity === 'SENSITIVE') {
      chips.push(h('span', { className: 'badge badge-danger' }, 'SENSITIVE'));
    }
    for (const entity of det.entities.slice(0, 6)) {
      const inner: (Node | string)[] = [];
      if (entity.type === 'color') {
        inner.push(makeColorSwatch(entity.normalized ?? entity.value));
      }
      inner.push(entity.label ? `${entity.type.toUpperCase()}: ${entity.label}` : entity.type.toUpperCase());
      chips.push(
        h('span', { className: 'entity-chip', dataset: { 'entity-type': entity.type } }, ...inner),
      );
    }
    clearAndAppend(previewBox, ...chips);
  };

  textArea.addEventListener('input', () => {
    updatePreview();
  });

  // IME-safe guard for Bengali composition (never prematurely submit while composing).
  const guardImeEnter = (e: Event): void => {
    const ke = e as KeyboardEvent;
    if (ke.isComposing || ke.keyCode === 229) return;
    if (ke.key === 'Enter' && (ke.metaKey || ke.ctrlKey)) {
      ke.preventDefault();
      form.requestSubmit();
    }
  };
  textArea.addEventListener('keydown', guardImeEnter);
  titleInput.addEventListener('keydown', (e) => {
    const ke = e as KeyboardEvent;
    if (ke.isComposing || ke.keyCode === 229) return;
    if (ke.key === 'Enter') {
      ke.preventDefault();
    }
  });
  tagsInput.addEventListener('keydown', (e) => {
    const ke = e as KeyboardEvent;
    if (ke.isComposing || ke.keyCode === 229) return;
    if (ke.key === 'Enter') {
      ke.preventDefault();
    }
  });

  const pasteBtn = h(
    'button',
    {
      type: 'button',
      className: 'btn btn-primary',
      testId: 'btn-paste',
      on: {
        click: async () => {
          const res = await readClipboardText();
          if (res.ok && res.text.trim().length > 0) {
            textArea.value = res.text;
            lastSource = 'CLIPBOARD';
            fallbackWrap.classList.add('hidden-el');
            updatePreview();
          } else if (res.needsFallback) {
            fallbackWrap.classList.remove('hidden-el');
            fallbackBox.focus();
            cb.onNotice(t('capture.readDenied'));
          } else {
            cb.onNotice(t('toast.emptyText'));
          }
        },
      },
    },
    '📋 ',
    t('capture.pasteBtn'),
  );

  const form = h(
    'form',
    {
      className: 'form-stack',
      on: {
        submit: async (e) => {
          e.preventDefault();
          const rawText = textArea.value;
          if (rawText.trim().length === 0) {
            cb.onNotice(t('toast.emptyText'));
            textArea.focus();
            return;
          }
          const ttlSeconds = ttlSelect.value ? Number(ttlSelect.value) : 0;
          const expiresAt = ttlSeconds > 0 ? Date.now() + ttlSeconds * 1000 : null;
          const rawTags = tagsInput.value
            .split(',')
            .map((part) => part.trim())
            .filter((part) => part.length > 0);
          const sensVal = sensitivitySelect.value as SensitivityLevel | '';
          const ok = await cb.onSaveClip({
            text: rawText,
            title: titleInput.value.trim() || null,
            tags: rawTags,
            categoryId: categorySelect.value || null,
            source: lastSource,
            pinned: pinCheckbox.checked,
            sensitivity: sensVal ? sensVal : null,
            expiresAt,
          });
          if (ok) {
            textArea.value = '';
            titleInput.value = '';
            tagsInput.value = '';
            categorySelect.value = '';
            ttlSelect.value = '';
            sensitivitySelect.value = '';
            pinCheckbox.checked = false;
            lastSource = 'KEYBOARD';
            updatePreview();
          }
        },
      },
    },
    h('div', { className: 'btn-row' }, pasteBtn),
    fallbackWrap,
    h(
      'div',
      { className: 'field' },
      h('label', { className: 'field-label', attrs: { for: 'quick-add-text' } }, t('capture.textLabel')),
      textArea,
    ),
    previewBox,
    h(
      'div',
      { className: 'form-grid' },
      h(
        'div',
        { className: 'field' },
        h('label', { className: 'field-label', attrs: { for: 'quick-add-title' } }, t('capture.titleLabel')),
        titleInput,
      ),
      h(
        'div',
        { className: 'field' },
        h('label', { className: 'field-label', attrs: { for: 'quick-add-tags' } }, t('capture.tagsLabel')),
        tagsInput,
      ),
      h(
        'div',
        { className: 'field' },
        h('label', { className: 'field-label', attrs: { for: 'quick-add-category' } }, t('capture.categoryLabel')),
        categorySelect,
      ),
      h(
        'div',
        { className: 'field' },
        h('label', { className: 'field-label', attrs: { for: 'quick-add-ttl' } }, t('capture.ttlLabel')),
        ttlSelect,
      ),
      h(
        'div',
        { className: 'field' },
        h('label', { className: 'field-label', attrs: { for: 'quick-add-sensitive' } }, t('capture.sensitiveLabel')),
        sensitivitySelect,
      ),
      h(
        'label',
        { className: 'check-row', attrs: { for: 'quick-add-pin' } },
        pinCheckbox,
        t('capture.pinLabel'),
      ),
    ),
    h(
      'button',
      {
        type: 'submit',
        className: 'btn btn-primary',
        testId: 'quick-add-save',
      },
      t('capture.saveBtn'),
    ),
  );

  return h(
    'div',
    { className: 'view-container' },
    h(
      'section',
      { className: 'card' },
      h('h2', { className: 'section-title' }, t('capture.title')),
      form,
    ),
  );
}
