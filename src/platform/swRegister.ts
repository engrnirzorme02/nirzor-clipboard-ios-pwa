/**
 * Service Worker registration and update prompt lifecycle (`SKIP_WAITING` + single reload).
 */

export interface SwRegistrationHandle {
  update: () => Promise<void>;
}

export function registerServiceWorker(
  onUpdateReady: (applyUpdate: () => void) => void,
): SwRegistrationHandle | null {
  if (typeof navigator === 'undefined' || !('serviceWorker' in navigator)) {
    return null;
  }
  if (typeof window === 'undefined') {
    return null;
  }

  let reloaded = false;
  let updateRequested = false;
  const hadController = Boolean(navigator.serviceWorker.controller);
  let registrationRef: ServiceWorkerRegistration | null = null;

  navigator.serviceWorker.addEventListener('controllerchange', () => {
    if (!hadController || !updateRequested || reloaded) return;
    reloaded = true;
    window.location.reload();
  });

  const notifyIfWaiting = (reg: ServiceWorkerRegistration): void => {
    if (reg.waiting && navigator.serviceWorker.controller) {
      const waitingWorker = reg.waiting;
      onUpdateReady(() => {
        updateRequested = true;
        waitingWorker.postMessage({ type: 'SKIP_WAITING' });
      });
    }
  };

  navigator.serviceWorker
    .register('./sw.js', { scope: './' })
    .then((reg) => {
      registrationRef = reg;
      notifyIfWaiting(reg);

      reg.addEventListener('updatefound', () => {
        const installing = reg.installing;
        if (!installing) return;
        installing.addEventListener('statechange', () => {
          if (installing.state === 'installed' && navigator.serviceWorker.controller) {
            notifyIfWaiting(reg);
          }
        });
      });
    })
    .catch(() => {
      // SW registration may fail in unsupported private browsing contexts; app still works online.
    });

  return {
    update: async () => {
      try {
        await registrationRef?.update();
      } catch {
        // Ignore transient offline update check errors.
      }
    },
  };
}
