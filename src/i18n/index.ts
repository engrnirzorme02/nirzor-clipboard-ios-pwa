import type { Locale } from '../types';
import { BN_MESSAGES } from './bn';
import { EN_MESSAGES } from './en';

const DICTS: Record<Locale, Record<string, string>> = {
  bn: BN_MESSAGES,
  en: EN_MESSAGES,
};

let currentLocale: Locale = 'bn';
const listeners = new Set<(locale: Locale) => void>();

export function getLocale(): Locale {
  return currentLocale;
}

export function setLocale(locale: Locale): void {
  const next: Locale = locale === 'en' ? 'en' : 'bn';
  currentLocale = next;
  if (typeof document !== 'undefined' && document.documentElement) {
    document.documentElement.lang = next;
  }
  for (const listener of listeners) {
    listener(next);
  }
}

export function onLocaleChange(cb: (locale: Locale) => void): () => void {
  listeners.add(cb);
  return () => {
    listeners.delete(cb);
  };
}

export function t(key: string, vars?: Record<string, string | number>): string {
  const template = DICTS[currentLocale][key] ?? DICTS.en[key] ?? key;
  if (!vars) return template;
  return template.replace(/\{([a-zA-Z0-9_]+)\}/g, (_, name: string) =>
    vars[name] !== undefined ? String(vars[name]) : `{${name}}`,
  );
}
