/* ════════════════════════════════════════════════════════════
   SecureNet PWA Service Worker
   Stratégie : Network-first avec fallback cache
   ════════════════════════════════════════════════════════════ */

const CACHE_VERSION = 'securenet-v1';
const STATIC_CACHE = [
    '/mobile',
    '/static/css/cyber.css',
    '/static/pwa/manifest.json',
    '/static/pwa/icons/icon-192.png',
    '/static/pwa/icons/icon-512.png',
];

// ── Installation : pré-cache des assets statiques ──
self.addEventListener('install', event => {
    event.waitUntil(
        caches.open(CACHE_VERSION)
            .then(cache => cache.addAll(STATIC_CACHE))
            .then(() => self.skipWaiting())
    );
});

// ── Activation : nettoie les vieux caches ──
self.addEventListener('activate', event => {
    event.waitUntil(
        caches.keys().then(keys => Promise.all(
            keys.filter(k => k !== CACHE_VERSION).map(k => caches.delete(k))
        )).then(() => self.clients.claim())
    );
});

// ── Fetch : Network-first, fallback cache ──
self.addEventListener('fetch', event => {
    const { request } = event;

    // Skip POST et autres méthodes
    if (request.method !== 'GET') return;

    // Skip les routes API (toujours fraîches)
    if (request.url.includes('/api/')) {
        event.respondWith(
            fetch(request).catch(() => new Response(
                JSON.stringify({ error: 'offline', message: 'Mode hors-ligne' }),
                { headers: { 'Content-Type': 'application/json' } }
            ))
        );
        return;
    }

    // Pour les pages : network-first
    event.respondWith(
        fetch(request)
            .then(response => {
                // Met en cache la réponse
                if (response.ok) {
                    const clone = response.clone();
                    caches.open(CACHE_VERSION).then(c => c.put(request, clone));
                }
                return response;
            })
            .catch(() => caches.match(request).then(cached => {
                return cached || caches.match('/mobile');
            }))
    );
});

// ── Notifications push ──
self.addEventListener('push', event => {
    if (!event.data) return;
    const data = event.data.json();
    event.waitUntil(
        self.registration.showNotification(data.title || 'SecureNet', {
            body:  data.body  || '',
            icon:  '/static/pwa/icons/icon-192.png',
            badge: '/static/pwa/icons/icon-72.png',
            vibrate: [200, 100, 200],
            data: data,
            actions: [
                { action: 'view', title: 'Voir' },
                { action: 'dismiss', title: 'Ignorer' },
            ],
        })
    );
});

self.addEventListener('notificationclick', event => {
    event.notification.close();
    if (event.action === 'dismiss') return;
    event.waitUntil(
        clients.openWindow(event.notification.data?.url || '/mobile/dashboard')
    );
});
