/**
 * Native modal `<dialog>` utilities following modern-web-guidance:
 * - Uses `showModal()` (no redundant `role="dialog"` or `aria-modal`)
 * - Resets `returnValue` in `close` handler
 * - Supports `closedby` progressive fallback (pointerdown/pointerup outside bounds)
 */
import { h } from '../dom';

export function attachLightDismissFallback(dialog: HTMLDialogElement): void {
  if ('closedBy' in HTMLDialogElement.prototype) return;
  if (dialog.getAttribute('closedby') !== 'any') return;

  const isOutside = (e: PointerEvent): boolean => {
    const r = dialog.getBoundingClientRect();
    return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
  };
  let pressedOutside = false;
  dialog.addEventListener('pointerdown', (e) => {
    pressedOutside = isOutside(e);
  });
  dialog.addEventListener('pointerup', (e) => {
    if (pressedOutside && isOutside(e) && dialog.open) {
      dialog.close('');
    }
    pressedOutside = false;
  });
}

export function createModalDialog(
  testId: string,
  titleId: string,
  titleText: string,
  bodyNodes: (Node | string | null | undefined | false)[],
  actionNodes: (Node | string | null | undefined | false)[],
  allowLightDismiss: boolean = false,
): HTMLDialogElement {
  const heading = h('h1', { className: 'dialog-title', id: titleId }, titleText);
  const body = h('div', { className: 'dialog-body' }, heading, ...bodyNodes);
  const actions = h('div', { className: 'dialog-actions' }, ...actionNodes);
  const dialog = h(
    'dialog',
    {
      testId,
      attrs: {
        'aria-labelledby': titleId,
        ...(allowLightDismiss ? { closedby: 'any' } : {}),
      },
    },
    body,
    actions,
  );

  dialog.addEventListener('close', () => {
    dialog.returnValue = '';
  });

  if (allowLightDismiss) {
    attachLightDismissFallback(dialog);
  }

  return dialog;
}

export function openModal(dialog: HTMLDialogElement): void {
  if (!dialog.isConnected) {
    document.body.appendChild(dialog);
  }
  if (!dialog.open) {
    dialog.showModal();
  }
}

export function closeAndRemoveModal(dialog: HTMLDialogElement): void {
  if (dialog.open) {
    dialog.close();
  }
  dialog.remove();
}
