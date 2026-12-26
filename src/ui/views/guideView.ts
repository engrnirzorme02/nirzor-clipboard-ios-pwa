import { buildShortcutUrl } from '../../core/urlCapture';
import { t } from '../../i18n';
import { copyTextToClipboard } from '../../platform/clipboard';
import { h } from '../dom';

export interface GuideViewCallbacks {
  onNotice: (message: string) => void;
}

export function renderGuideView(cb: GuideViewCallbacks): HTMLElement {
  const baseUrl =
    typeof window !== 'undefined'
      ? `${window.location.origin}${window.location.pathname}`
      : 'https://engrnirzorme02.github.io/nirzor-clipboard-ios-pwa/';

  const textInput = h('textarea', {
    id: 'shortcut-builder-text',
    testId: 'shortcut-builder-text',
    rows: 2,
    value: '[TEXT]',
  });
  const tagsInput = h('input', {
    type: 'text',
    id: 'shortcut-builder-tags',
    testId: 'shortcut-builder-tags',
    placeholder: t('capture.tagsPlaceholder'),
  });
  const ttlSelect = h(
    'select',
    { id: 'shortcut-builder-ttl', testId: 'shortcut-builder-ttl' },
    h('option', { value: '' }, t('capture.ttlNever')),
    h('option', { value: '300' }, t('capture.ttl5m')),
    h('option', { value: '600' }, t('capture.ttl10m')),
    h('option', { value: '3600' }, t('capture.ttl1h')),
    h('option', { value: '86400' }, t('capture.ttl1d')),
    h('option', { value: '604800' }, t('capture.ttl7d')),
  );
  const pinCheck = h('input', { type: 'checkbox', id: 'shortcut-builder-pin', testId: 'shortcut-builder-pin' });
  const sensitiveCheck = h('input', { type: 'checkbox', id: 'shortcut-builder-sensitive', testId: 'shortcut-builder-sensitive' });
  const autoSaveCheck = h('input', { type: 'checkbox', id: 'shortcut-builder-autosave', testId: 'shortcut-builder-autosave' });

  const outputArea = h('textarea', {
    id: 'shortcut-builder-output',
    testId: 'shortcut-builder-output',
    className: 'mono-box',
    rows: 3,
    readOnly: true,
  });

  const rebuild = (): void => {
    const tags = tagsInput.value
      .split(',')
      .map((s) => s.trim())
      .filter((s) => s.length > 0);
    outputArea.value = buildShortcutUrl(baseUrl, {
      action: 'save',
      textPlaceholder: textInput.value || '[TEXT]',
      tags,
      source: 'shortcut',
      pin: pinCheck.checked,
      sensitive: sensitiveCheck.checked ? true : undefined,
      expiresIn: ttlSelect.value || undefined,
      autoSave: autoSaveCheck.checked,
      useFragment: true,
    });
  };

  textInput.addEventListener('input', rebuild);
  tagsInput.addEventListener('input', rebuild);
  ttlSelect.addEventListener('change', rebuild);
  pinCheck.addEventListener('change', rebuild);
  sensitiveCheck.addEventListener('change', rebuild);
  autoSaveCheck.addEventListener('change', rebuild);
  rebuild();

  return h(
    'div',
    { className: 'view-container' },
    h(
      'section',
      { className: 'card', testId: 'guide-a2hs-section' },
      h('h2', { className: 'section-title' }, t('guide.a2hsTitle')),
      h(
        'ol',
        { className: 'guide-list' },
        h('li', null, t('guide.a2hsStep1')),
        h('li', null, t('guide.a2hsStep2')),
        h('li', null, t('guide.a2hsStep3')),
        h('li', null, t('guide.a2hsStep4')),
      ),
    ),
    h(
      'section',
      { className: 'card', testId: 'guide-shortcut-section' },
      h('h2', { className: 'section-title' }, t('guide.shortcutTitle')),
      h(
        'ol',
        { className: 'guide-list' },
        h('li', null, t('guide.shortcutStep1')),
        h('li', null, t('guide.shortcutStep2')),
        h('li', null, t('guide.shortcutStep3')),
        h('li', null, t('guide.shortcutStep4')),
        h('li', null, t('guide.shortcutStep5')),
      ),
    ),
    h(
      'section',
      { className: 'card form-stack' },
      h('h2', { className: 'section-title' }, t('guide.builderTitle')),
      h('div', { className: 'field' }, h('label', { className: 'field-label', attrs: { for: 'shortcut-builder-text' } }, t('guide.builderTextLabel')), textInput),
      h(
        'div',
        { className: 'form-grid' },
        h('div', { className: 'field' }, h('label', { className: 'field-label', attrs: { for: 'shortcut-builder-tags' } }, t('guide.builderTagsLabel')), tagsInput),
        h('div', { className: 'field' }, h('label', { className: 'field-label', attrs: { for: 'shortcut-builder-ttl' } }, t('capture.ttlLabel')), ttlSelect),
      ),
      h('label', { className: 'check-row', attrs: { for: 'shortcut-builder-pin' } }, pinCheck, t('guide.builderPin')),
      h('label', { className: 'check-row', attrs: { for: 'shortcut-builder-sensitive' } }, sensitiveCheck, t('guide.builderSensitive')),
      h('label', { className: 'check-row', attrs: { for: 'shortcut-builder-autosave' } }, autoSaveCheck, t('guide.builderAutoSave')),
      outputArea,
      h(
        'button',
        {
          type: 'button',
          className: 'btn btn-primary',
          testId: 'shortcut-builder-copy',
          on: {
            click: async () => {
              const res = await copyTextToClipboard(outputArea.value);
              cb.onNotice(res.ok ? t('toast.shortcutCopied') : t('toast.copyFailed'));
            },
          },
        },
        t('guide.builderCopyBtn'),
      ),
    ),
    h(
      'section',
      { className: 'card banner banner-info', testId: 'guide-honest-note' },
      h(
        'div',
        { className: 'banner-content stack-sm' },
        h('strong', { className: 'banner-title' }, t('guide.honestTitle')),
        h('p', { className: 'muted' }, t('guide.honestBody1')),
        h('p', { className: 'muted' }, t('guide.honestBody2')),
      ),
    ),
  );
}
