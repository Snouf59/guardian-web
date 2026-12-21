// Service worker GUARDIAN : l'application s'ouvre même sans connexion.
// Les données ne passent jamais par ici : elles restent dans le stockage local du navigateur.
const VERSION = '2fdb5a29ad';
const CACHE = 'guardian-' + VERSION;
const SHELL = ['./', './index.html', './manifest.webmanifest', './icon-192.png', './icon-512.png', './icon-maskable-512.png', './apple-touch-icon.png'];

self.addEventListener('install', e => {
  e.waitUntil(caches.open(CACHE).then(c => c.addAll(SHELL)).then(() => self.skipWaiting()));
});

self.addEventListener('activate', e => {
  e.waitUntil(caches.keys().then(ks => Promise.all(ks.filter(k => k.startsWith('guardian-') && k !== CACHE).map(k => caches.delete(k)))).then(() => self.clients.claim()));
});

self.addEventListener('fetch', e => {
  const u = new URL(e.request.url);
  if (e.request.method !== 'GET') return;
  // Annuaires publics : toujours en direct, jamais mis en cache.
  if (u.hostname.endsWith('api.gouv.fr')) return;
  // Polices : cache au fil de l'eau.
  if (u.hostname === 'fonts.googleapis.com' || u.hostname === 'fonts.gstatic.com') {
    e.respondWith(caches.open(CACHE).then(c => c.match(e.request).then(r => r || fetch(e.request).then(n => { c.put(e.request, n.clone()); return n; }))));
    return;
  }
  if (u.origin !== location.origin) return;
  if (u.pathname.endsWith('/version.json')) return;
  // Application : réseau d'abord (pour recevoir les mises à jour), cache si hors connexion.
  // Ouverture de page : la requête d'origine est transmise telle quelle, pour que la redirection vers l'écran de
  // connexion du contrôle d'accès (Cloudflare Access) s'affiche quand la session a expiré.
  const nav = e.request.mode === 'navigate';
  const req = nav ? e.request : new Request(e.request.url, { cache: 'no-cache', credentials: 'same-origin' });
  e.respondWith(fetch(req).then(n => { if (n.ok && n.type === 'basic') { const copy = n.clone(); caches.open(CACHE).then(c => c.put(e.request, copy)); } return n; })
    .catch(() => caches.match(e.request).then(r => r || caches.match('./index.html'))));
});
