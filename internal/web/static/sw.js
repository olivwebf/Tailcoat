'use strict';
// The page's service worker. It exists for one thing: to show a
// notification when the server sends one, which a browser allows only from
// a worker like this, since the page itself is usually closed by then.
//
// It handles no requests and keeps no copy of anything: the page is always
// loaded from the server. A browser runs it only after someone has turned
// notifications on in Settings.
//
// What arrives was encrypted by the server for this browser alone. It is
// still treated as text and nothing else: a title and a body of bounded
// length, shown by the browser, and a tag from a fixed alphabet. Tapping a
// notification opens the page's own alerts view, never an address from the
// message.

const ALERTS = '/#/alerts';

function text(v, max) {
  return typeof v === 'string' ? v.slice(0, max) : '';
}

self.addEventListener('install', () => { self.skipWaiting(); });
self.addEventListener('activate', (event) => { event.waitUntil(self.clients.claim()); });

self.addEventListener('push', (event) => {
  let m = null;
  try { m = event.data ? event.data.json() : null; } catch (e) { m = null; }
  if (!m || typeof m !== 'object') m = {};
  const tag = /^[a-z0-9-]{1,80}$/.test(m.tag) ? m.tag : undefined;
  // A browser requires that every message is shown, so one that cannot be
  // read is still announced.
  event.waitUntil(self.registration.showNotification(text(m.title, 120) || 'Tailcoat', {
    body: text(m.body, 300),
    tag,
    renotify: tag !== undefined,
    icon: '/static/icon-192.png',
    badge: '/static/badge.png',
  }));
});

self.addEventListener('notificationclick', (event) => {
  event.notification.close();
  event.waitUntil((async () => {
    const open = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
    for (const client of open) {
      if (new URL(client.url).origin !== self.location.origin) continue;
      try {
        await client.focus();
        if (client.navigate) await client.navigate(ALERTS);
        return;
      } catch (e) { /* try the next, or open a new one */ }
    }
    await self.clients.openWindow(ALERTS);
  })());
});
