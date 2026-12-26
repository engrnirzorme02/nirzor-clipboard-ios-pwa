/**
 * Storage persistence, standalone-mode detection, and local UI preferences.
 */
import type { Locale, StorageStatus, VaultPreferences } from '../types';

const PREFS_STORAGE_KEY = 'nzcb.vault.preferences.v1';

export const DEFAULT_PREFERENCES: VaultPreferences = {
  locale: 'bn',
  theme: 'system',
  retentionDays: 30,
  dismissIosBanner: false,
};

export function isStandaloneMode(): boolean {
  if (typeof window === 'undefined') return false;
  const nav = window.navigator as Navigator & { standalone?: boolean };
  if (nav.standalone === true) return true;
  if (typeof window.matchMedia === 'function') {
    try {
      return window.matchMedia('(display-mode: standalone)').matches;
    } catch {
      return false;
    }
  }
  return false;
}

export async function requestPersistentStorage(): Promise<boolean> {
  if (typeof navigator === 'undefined' || !navigator.storage?.persist) {
    return false;
  }
  try {
    return await navigator.storage.persist();
  } catch {
    return false;
  }
}

export async function getStorageStatus(): Promise<StorageStatus> {
  const standalone = isStandaloneMode();
  if (typeof navigator === 'undefined' || !navigator.storage) {
    return {
      supported: false,
      persisted: false,
      usageBytes: null,
      quotaBytes: null,
      isStandalone: standalone,
    };
  }

  let persisted = false;
  let usageBytes: number | null = null;
  let quotaBytes: number | null = null;

  try {
    if (typeof navigator.storage.persisted === 'function') {
      persisted = await navigator.storage.persisted();
    }
  } catch {
    persisted = false;
  }

  try {
    if (typeof navigator.storage.estimate === 'function') {
      const est = await navigator.storage.estimate();
      usageBytes = typeof est.usage === 'number' ? est.usage : null;
      quotaBytes = typeof est.quota === 'number' ? est.quota : null;
    }
  } catch {
    usageBytes = null;
    quotaBytes = null;
  }

  return {
    supported: true,
    persisted,
    usageBytes,
    quotaBytes,
    isStandalone: standalone,
  };
}

function sanitizeLocale(value: unknown): Locale {
  return value === 'en' ? 'en' : 'bn';
}

function sanitizeTheme(value: unknown): 'system' | 'light' | 'dark' {
  if (value === 'light' || value === 'dark' || value === 'system') return value;
  return 'system';
}

function sanitizeRetentionDays(value: unknown): number {
  if (typeof value === 'number' && Number.isFinite(value)) {
    return Math.trunc(Math.min(3650, Math.max(-365, value)));
  }
  return DEFAULT_PREFERENCES.retentionDays;
}

export function loadPreferences(): VaultPreferences {
  if (typeof localStorage === 'undefined') {
    return { ...DEFAULT_PREFERENCES };
  }
  try {
    const raw = localStorage.getItem(PREFS_STORAGE_KEY);
    if (!raw) return { ...DEFAULT_PREFERENCES };
    const parsed: unknown = JSON.parse(raw);
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
      return { ...DEFAULT_PREFERENCES };
    }
    const rec = parsed as Record<string, unknown>;
    return {
      locale: sanitizeLocale(rec.locale),
      theme: sanitizeTheme(rec.theme),
      retentionDays: sanitizeRetentionDays(rec.retentionDays),
      dismissIosBanner: rec.dismissIosBanner === true,
    };
  } catch {
    return { ...DEFAULT_PREFERENCES };
  }
}

export function savePreferences(prefs: VaultPreferences): void {
  if (typeof localStorage === 'undefined') return;
  try {
    const safe: VaultPreferences = {
      locale: sanitizeLocale(prefs.locale),
      theme: sanitizeTheme(prefs.theme),
      retentionDays: sanitizeRetentionDays(prefs.retentionDays),
      dismissIosBanner: prefs.dismissIosBanner === true,
    };
    localStorage.setItem(PREFS_STORAGE_KEY, JSON.stringify(safe));
  } catch {
    // Ignore storage quota or private-mode write failures for non-critical UI prefs.
  }
}
