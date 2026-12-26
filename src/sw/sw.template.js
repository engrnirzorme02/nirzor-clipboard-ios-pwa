/* Build-injected offline-first Service Worker for nirzor-clipboard-ios-pwa */
const CACHE_PREFIX = 'nzcb-pwa-';
const CACHE_VERSION = '__CACHE_VERSION__';
const PRECACHE_URLS = /*__PRECACHE_URLS__*/ [];

function offlineResponse() {
  return new Response('Offline', {
    status: 503,
    statusText: 'Offline',
    headers: { 'Content-Type': 'text/plain; charset=utf-8' },
  });
}

function matchInCurrentCache(target, options) {
  return caches.open(CACHE_VERSION).then((cache) => cache.match(target, options));
}

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches
      .open(CACHE_VERSION)
      .then((cache) =>
        cache.addAll(PRECACHE_URLS.map((url) => new Request(url, { cache: 'reload' }))),
      ),
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) =>
        Promise.all(
          keys
            .filter((key) => key.startsWith(CACHE_PREFIX) && key !== CACHE_VERSION)
            .map((key) => caches.delete(key)),
        ),
      )
      .then(() => self.clients.claim()),
  );
});

self.addEventListener('message', (event) => {
  if (event.data && event.data.type === 'SKIP_WAITING' && event.source) {
    self.skipWaiting();
  }
});

self.addEventListener('fetch', (event) => {
  const { request } = event;
  if (request.method !== 'GET') return;

  const url = new URL(request.url);
  if (url.origin !== self.location.origin) return;

  const scopeUrl = new URL(self.registration.scope);
  const scopePath = scopeUrl.pathname.endsWith('/') ? scopeUrl.pathname : `${scopeUrl.pathname}/`;
  if (!url.pathname.startsWith(scopePath)) return;

  if (request.mode === 'navigate') {
    event.respondWith(
      fetch(request)
        .then((response) => {
          if (response.status >= 500) {
            return matchInCurrentCache('./index.html', { ignoreSearch: true })
              .then((cached) => cached || response)
              .catch(() => response);
          }
          return response;
        })
        .catch(() =>
          matchInCurrentCache('./index.html', { ignoreSearch: true })
            .then((cached) => cached || offlineResponse())
            .catch(() => offlineResponse()),
        ),
    );
    return;
  }

  if (url.pathname === `${scopePath}manifest.webmanifest`) {
    const cachedPromise = matchInCurrentCache(request).catch(() => undefined);
    const networkFetch = fetch(request).then((response) => {
      if (response.status === 200 && response.type === 'basic') {
        const clone = response.clone();
        return caches
          .open(CACHE_VERSION)
          .then((cache) => cache.put(request, clone))
          .catch(() => undefined)
          .then(() => response);
      }
      return response;
    });
    event.waitUntil(networkFetch.catch(() => undefined));
    event.respondWith(
      cachedPromise.then((cached) => {
        if (cached) return cached;
        return networkFetch.catch(() => offlineResponse());
      }),
    );
    return;
  }

  event.respondWith(
    matchInCurrentCache(request)
      .catch(() => undefined)
      .then((cached) => {
        if (cached) return cached;
        return fetch(request).then((response) => {
          if (response.status === 200 && response.type === 'basic') {
            const clone = response.clone();
            event.waitUntil(
              caches
                .open(CACHE_VERSION)
                .then((cache) => cache.put(request, clone))
                .catch(() => undefined),
            );
          }
          return response;
        });
      }),
  );
});
