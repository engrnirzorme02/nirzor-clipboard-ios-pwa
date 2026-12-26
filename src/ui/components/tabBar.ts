import { t } from '../../i18n';
import type { ActiveTab } from '../../state/store';
import { h } from '../dom';

interface TabSpec {
  id: ActiveTab;
  icon: string;
  labelKey: string;
  testId: string;
}

const TABS: readonly TabSpec[] = [
  { id: 'capture', icon: '＋', labelKey: 'nav.capture', testId: 'nav-capture' },
  { id: 'vault', icon: '▤', labelKey: 'nav.vault', testId: 'nav-vault' },
  { id: 'notes', icon: '✎', labelKey: 'nav.notes', testId: 'nav-notes' },
  { id: 'guide', icon: 'ℹ', labelKey: 'nav.guide', testId: 'nav-guide' },
  { id: 'settings', icon: '⚙', labelKey: 'nav.settings', testId: 'nav-settings' },
];

export function renderTabBar(
  activeTab: ActiveTab,
  onSelect: (tab: ActiveTab) => void,
): HTMLElement {
  return h(
    'nav',
    {
      className: 'app-tabbar',
      testId: 'app-tabbar',
      attrs: { 'aria-label': t('nav.ariaLabel') },
    },
    ...TABS.map((spec) => {
      const active = spec.id === activeTab;
      return h(
        'button',
        {
          type: 'button',
          className: 'tab-btn',
          testId: spec.testId,
          attrs: active ? { 'aria-current': 'page' } : {},
          on: { click: () => onSelect(spec.id) },
        },
        h('span', { className: 'tab-icon', attrs: { 'aria-hidden': 'true' } }, spec.icon),
        h('span', { className: 'tab-label' }, t(spec.labelKey)),
      );
    }),
  );
}
