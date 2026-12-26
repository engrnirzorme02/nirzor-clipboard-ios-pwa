import { createHash } from 'node:crypto';
import { readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { join, posix, relative, resolve, sep } from 'node:path';
import { defineConfig, type Plugin, type ResolvedConfig } from 'vite';

const CACHE_PREFIX = 'nzcb-pwa-';

function collectDistFiles(dir: string, rootDir: string = dir): string[] {
  const results: string[] = [];
  for (const entry of readdirSync(dir)) {
    if (entry === '.DS_Store' || entry.endsWith('.map')) continue;
    const fullPath = join(dir, entry);
    const stat = statSync(fullPath);
    if (stat.isDirectory()) {
      results.push(...collectDistFiles(fullPath, rootDir));
    } else if (stat.isFile()) {
      const rel = relative(rootDir, fullPath).split(sep).join(posix.sep);
      if (rel === 'sw.js') continue;
      results.push(rel);
    }
  }
  return results.sort();
}

function swPrecachePlugin(): Plugin {
  let resolvedConfig: ResolvedConfig;

  return {
    name: 'nzcb-sw-precache',
    configResolved(config) {
      resolvedConfig = config;
    },
    configureServer(server) {
      const base = resolvedConfig.base || '/';
      const swRoute = base.endsWith('/') ? `${base}sw.js` : `${base}/sw.js`;
      server.middlewares.use((req, res, next) => {
        const reqPath = req.url?.split('?')[0];
        if (reqPath === swRoute || reqPath === '/sw.js') {
          res.setHeader('Content-Type', 'application/javascript; charset=utf-8');
          res.end(
            "// Dev-mode no-op Service Worker\nself.addEventListener('install', () => { self.skipWaiting(); });\nself.addEventListener('activate', (event) => { event.waitUntil(self.clients.claim()); });\n",
          );
          return;
        }
        next();
      });
    },
    closeBundle(error?: Error) {
      if (error || resolvedConfig.command !== 'build') return;

      const outDir = resolve(resolvedConfig.root, resolvedConfig.build.outDir);
      const templatePath = resolve(resolvedConfig.root, 'src/sw/sw.template.js');
      const template = readFileSync(templatePath, 'utf8');

      const relFiles = collectDistFiles(outDir);
      const hash = createHash('sha256');
      for (const rel of relFiles) {
        hash.update(rel, 'utf8');
        hash.update('\0', 'utf8');
        hash.update(readFileSync(join(outDir, rel)));
        hash.update('\n', 'utf8');
      }

      const cacheVersion = `${CACHE_PREFIX}${hash.digest('hex').slice(0, 12)}`;
      const precacheUrls = relFiles.map((rel) => `./${rel}`);

      if (
        !template.includes("'__CACHE_VERSION__'") ||
        !template.includes('/*__PRECACHE_URLS__*/ []')
      ) {
        throw new Error('src/sw/sw.template.js is missing required precache placeholders.');
      }

      const rendered = template
        .replace("'__CACHE_VERSION__'", () => JSON.stringify(cacheVersion))
        .replace('/*__PRECACHE_URLS__*/ []', () => JSON.stringify(precacheUrls, null, 2));

      writeFileSync(join(outDir, 'sw.js'), rendered, 'utf8');
    },
  };
}

export default defineConfig({
  base: process.env.VITE_BASE ?? '/nirzor-clipboard-ios-pwa/',
  build: {
    target: 'es2022',
    sourcemap: false,
  },
  worker: {
    format: 'es',
  },
  plugins: [swPrecachePlugin()],
});
