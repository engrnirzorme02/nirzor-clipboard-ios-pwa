/**
 * File export (Web Share API Level 2 with `<a download>` fallback) and text share helpers.
 */
import { toArrayBufferBytes } from '../crypto/nzcb';

export type ShareOutcome = 'shared' | 'downloaded' | 'cancelled' | 'failed';

export async function shareOrDownloadFile(
  bytes: Uint8Array,
  filename: string,
  mimeType: string = 'application/octet-stream',
): Promise<ShareOutcome> {
  const safeBytes = toArrayBufferBytes(bytes);

  if (
    typeof navigator !== 'undefined' &&
    typeof navigator.share === 'function' &&
    typeof File !== 'undefined'
  ) {
    try {
      const file = new File([safeBytes], filename, { type: mimeType });
      const canShareFiles =
        typeof navigator.canShare === 'function' &&
        navigator.canShare({ files: [file] });
      if (canShareFiles) {
        await navigator.share({
          files: [file],
          title: filename,
        });
        return 'shared';
      }
    } catch (err) {
      if (err instanceof DOMException && err.name === 'AbortError') {
        return 'cancelled';
      }
      // Fall through to anchor download.
    }
  }

  if (typeof document === 'undefined' || typeof URL === 'undefined' || !URL.createObjectURL) {
    return 'failed';
  }

  try {
    const blob = new Blob([safeBytes], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    link.rel = 'noopener';
    document.body.appendChild(link);
    link.click();
    link.remove();
    window.setTimeout(() => {
      URL.revokeObjectURL(url);
    }, 10_000);
    return 'downloaded';
  } catch {
    return 'failed';
  }
}

export async function shareText(title: string, text: string): Promise<ShareOutcome> {
  if (typeof navigator !== 'undefined' && typeof navigator.share === 'function') {
    try {
      await navigator.share({ title, text });
      return 'shared';
    } catch (err) {
      if (err instanceof DOMException && err.name === 'AbortError') {
        return 'cancelled';
      }
    }
  }
  return 'failed';
}
