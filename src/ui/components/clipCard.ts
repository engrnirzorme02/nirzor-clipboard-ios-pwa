import { detectClipMeta, isSafeExternalUrl } from '../../core/detector';
import { t } from '../../i18n';
import type { CategoryItem, ClipItem, DetectedEntity } from '../../types';
import { h, makeColorSwatch } from '../dom';

export interface ClipCardCallbacks {
  onCopy: (clip: ClipItem) => void;
  onTogglePin: (clip: ClipItem) => void;
  onToggleArchive: (clip: ClipItem) => void;
  onToNote: (clip: ClipItem) => void;
  onEdit: (clip: ClipItem) => void;
  onDelete: (clip: ClipItem) => void;
  onToggleReveal: (clip: ClipItem) => void;
  onFilterTag: (tag: string) => void;
}

function getCategoryLabel(categoryId: string | null, categories: CategoryItem[]): string {
  if (!categoryId) return t('cat.general');
  const builtInKey = `cat.${categoryId}`;
  const translated = t(builtInKey);
  if (translated !== builtInKey) return translated;
  return categories.find((c) => c.id === categoryId)?.name ?? categoryId;
}

function getSafeEntityHref(entity: DetectedEntity): string | null {
  if (!entity.safeHref) return null;
  const href = entity.safeHref.trim();
  if (href.startsWith('mailto:') || href.startsWith('tel:')) {
    return href;
  }
  return isSafeExternalUrl(href);
}

function formatExpiry(ts: number): string {
  try {
    return new Intl.DateTimeFormat(undefined, {
      month: 'short',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
    }).format(new Date(ts));
  } catch {
    return new Date(ts).toISOString().slice(0, 16);
  }
}

export function renderClipCard(
  clip: ClipItem,
  categories: CategoryItem[],
  revealed: boolean,
  cb: ClipCardCallbacks,
): HTMLElement {
  const isSensitive = clip.sensitivity === 'SENSITIVE';
  const showMasked = isSensitive && !revealed;
  const det = detectClipMeta(clip.text);
  const catLabel = getCategoryLabel(clip.categoryId, categories);

  const entityChips: HTMLElement[] = [];
  const actionLinks: HTMLElement[] = [];

  for (const entity of det.entities) {
    const chipChildren: (Node | string)[] = [];
    if (entity.type === 'color') {
      chipChildren.push(makeColorSwatch(entity.normalized ?? entity.value));
    }
    const displayLabel = entity.label ? `${entity.type.toUpperCase()}: ${entity.label}` : `${entity.type.toUpperCase()}: ${entity.value.slice(0, 32)}`;
    chipChildren.push(displayLabel);

    entityChips.push(
      h(
        'span',
        {
          className: 'entity-chip',
          testId: 'clip-entity-chip',
          dataset: { 'entity-type': entity.type },
        },
        ...chipChildren,
      ),
    );

    if (!showMasked) {
      const safeHref = getSafeEntityHref(entity);
      if (safeHref) {
        const isExternal = safeHref.startsWith('http://') || safeHref.startsWith('https://') || safeHref.startsWith('ftp://');
        const linkLabel =
          entity.type === 'phone'
            ? t('vault.callAction')
            : entity.type === 'email'
              ? t('vault.emailAction')
              : t('vault.openAction');
        actionLinks.push(
          h(
            'a',
            {
              className: 'entity-link',
              testId: 'clip-entity-link',
              href: safeHref,
              rel: 'noopener noreferrer',
              target: isExternal ? '_blank' : undefined,
            },
            `${linkLabel} (${entity.type})`,
          ),
        );
      }
    }
  }

  return h(
    'article',
    {
      className: 'card item-card',
      testId: 'clip-card',
      dataset: {
        'clip-id': clip.id,
        'short-code': clip.shortCode,
        category: clip.categoryId ?? 'general',
        sensitivity: clip.sensitivity,
        pinned: String(clip.pinned),
        archived: String(clip.archived),
      },
    },
    h(
      'div',
      { className: 'item-header' },
      h(
        'h3',
        { className: 'item-title', testId: 'clip-title' },
        clip.pinned ? '📌 ' : '',
        clip.title ?? clip.shortCode,
      ),
      h('code', { className: 'badge badge-code', testId: 'clip-shortcode' }, clip.shortCode),
    ),
    h(
      'div',
      { className: 'entity-row' },
      h('span', { className: 'badge badge-accent' }, catLabel),
      h('span', { className: 'badge', testId: 'clip-source' }, clip.source),
      isSensitive
        ? h('span', { className: 'badge badge-danger' }, clip.sensitivity)
        : clip.sensitivity === 'EXCLUDED'
          ? h('span', { className: 'badge badge-warn' }, clip.sensitivity)
          : null,
      clip.expiresAt !== null
        ? h(
            'span',
            { className: 'badge badge-warn tabular', testId: 'clip-expiry-badge' },
            t('vault.expiresAt', { time: formatExpiry(clip.expiresAt) }),
          )
        : null,
      ...clip.tags.map((tag) =>
        h(
          'button',
          {
            type: 'button',
            className: 'badge',
            attrs: { 'aria-label': `Filter tag ${tag}` },
            on: { click: () => cb.onFilterTag(tag) },
          },
          `#${tag}`,
        ),
      ),
    ),
    h(
      'p',
      {
        className: showMasked ? 'item-preview item-preview-masked' : 'item-preview',
        testId: 'clip-preview',
      },
      showMasked ? t('vault.masked') : clip.text,
    ),
    entityChips.length > 0 ? h('div', { className: 'entity-row' }, ...entityChips) : null,
    actionLinks.length > 0 ? h('div', { className: 'entity-row' }, ...actionLinks) : null,
    h(
      'div',
      { className: 'btn-row' },
      h(
        'button',
        {
          type: 'button',
          className: 'btn btn-primary btn-compact',
          testId: 'clip-copy-btn',
          on: { click: () => cb.onCopy(clip) },
        },
        t('vault.copy'),
      ),
      isSensitive
        ? h(
            'button',
            {
              type: 'button',
              className: 'btn btn-compact',
              testId: 'clip-reveal-btn',
              attrs: { 'aria-pressed': String(revealed) },
              on: { click: () => cb.onToggleReveal(clip) },
            },
            revealed ? t('vault.hide') : t('vault.show'),
          )
        : null,
      h(
        'button',
        {
          type: 'button',
          className: 'btn btn-compact',
          testId: 'clip-pin-btn',
          attrs: { 'aria-pressed': String(clip.pinned) },
          on: { click: () => cb.onTogglePin(clip) },
        },
        clip.pinned ? t('vault.unpin') : t('vault.pin'),
      ),
      h(
        'button',
        {
          type: 'button',
          className: 'btn btn-compact',
          testId: 'clip-archive-btn',
          attrs: { 'aria-pressed': String(clip.archived) },
          on: { click: () => cb.onToggleArchive(clip) },
        },
        clip.archived ? t('vault.unarchive') : t('vault.archive'),
      ),
      h(
        'button',
        {
          type: 'button',
          className: 'btn btn-compact',
          testId: 'clip-to-note-btn',
          on: { click: () => cb.onToNote(clip) },
        },
        t('vault.toNote'),
      ),
      h(
        'button',
        {
          type: 'button',
          className: 'btn btn-compact',
          testId: 'clip-edit-btn',
          on: { click: () => cb.onEdit(clip) },
        },
        t('vault.edit'),
      ),
      h(
        'button',
        {
          type: 'button',
          className: 'btn btn-danger btn-compact',
          testId: 'clip-delete-btn',
          on: { click: () => cb.onDelete(clip) },
        },
        t('vault.delete'),
      ),
    ),
  );
}
