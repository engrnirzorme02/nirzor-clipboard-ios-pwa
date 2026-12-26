import type { ToastState } from '../../state/store';
import { h } from '../dom';

export function renderToast(toast: ToastState | null): HTMLElement {
  const container = h('div', { className: 'toast-container' });
  const box = h(
    'div',
    {
      className: 'toast',
      testId: 'toast-status',
      role: 'status',
      attrs: { 'aria-live': 'polite' },
    },
    h('span', null, toast?.message ?? ''),
    toast?.undoLabel && toast.onUndo
      ? h(
          'button',
          {
            type: 'button',
            className: 'toast-undo-btn',
            testId: 'toast-undo',
            on: { click: toast.onUndo },
          },
          toast.undoLabel,
        )
      : null,
  );
  if (!toast) {
    box.hidden = true;
  }
  container.appendChild(box);
  return container;
}
