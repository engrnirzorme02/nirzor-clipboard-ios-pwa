/**
 * Clipboard read/write helpers tuned for iOS 26 Safari / Standalone PWA limitations.
 */

export interface ClipboardReadResult {
  ok: boolean;
  text: string;
  needsFallback: boolean;
  error?: string;
}

export interface ClipboardWriteResult {
  ok: boolean;
  method: 'clipboard-api' | 'execCommand' | 'none';
}

export async function readClipboardText(): Promise<ClipboardReadResult> {
  if (
    typeof navigator !== 'undefined' &&
    navigator.clipboard &&
    typeof navigator.clipboard.readText === 'function'
  ) {
    try {
      const raw = await navigator.clipboard.readText();
      return {
        ok: true,
        text: raw.replace(/\r\n?/g, '\n').normalize('NFC'),
        needsFallback: false,
      };
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Clipboard read denied';
      return {
        ok: false,
        text: '',
        needsFallback: true,
        error: message,
      };
    }
  }

  return {
    ok: false,
    text: '',
    needsFallback: true,
    error: 'Clipboard readText API unavailable',
  };
}

function legacyCopyText(text: string): boolean {
  if (typeof document === 'undefined' || !document.body) return false;
  const textarea = document.createElement('textarea');
  textarea.value = text;
  textarea.setAttribute('readonly', '');
  textarea.className = 'sr-copy-buffer';
  document.body.appendChild(textarea);

  let copied = false;
  try {
    textarea.focus({ preventScroll: true });
    textarea.select();
    textarea.setSelectionRange(0, textarea.value.length);
    if (typeof document.execCommand === 'function') {
      copied = document.execCommand('copy');
    }
  } catch {
    copied = false;
  } finally {
    textarea.remove();
  }
  return copied;
}

export async function copyTextToClipboard(text: string): Promise<ClipboardWriteResult> {
  if (
    typeof navigator !== 'undefined' &&
    navigator.clipboard &&
    typeof navigator.clipboard.writeText === 'function'
  ) {
    try {
      await navigator.clipboard.writeText(text);
      return { ok: true, method: 'clipboard-api' };
    } catch {
      // Fall through to execCommand fallback for older or restricted Safari contexts.
    }
  }

  if (legacyCopyText(text)) {
    return { ok: true, method: 'execCommand' };
  }

  return { ok: false, method: 'none' };
}
