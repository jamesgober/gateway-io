// The messenger's service worker: shows a notification when a push comes.
// A push carries nothing; what to say comes from the site, asked with the
// reader's own cookie, so the push service never learns who wrote or where.
// No fetch handler: nothing is cached, nothing works offline.
'use strict';

self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', (e) => e.waitUntil(self.clients.claim()));

self.addEventListener('push', (e) => {
  e.waitUntil((async () => {
    let title = 'New messages';
    let body = 'Open the chat to see them.';
    let url = new URL('chat', self.registration.scope).href;
    try {
      const r = await fetch(new URL('chat/push', self.registration.scope), {
        credentials: 'same-origin',
        cache: 'no-store',
      });
      if (r.ok) {
        const j = await r.json();
        if (typeof j.title === 'string' && j.title) title = j.title;
        if (typeof j.body === 'string' && j.body) body = j.body;
        if (typeof j.url === 'string' && j.url) url = new URL(j.url, self.location.origin).href;
      }
    } catch (_) {
      // Offline, or signed out: the plain words above.
    }
    // A browser shows one notification per push whatever happens, so one
    // tag: a newer push replaces the one before it.
    await self.registration.showNotification(title, {
      body,
      tag: 'wasp-chat',
      renotify: true,
      data: { url },
    });
  })());
});

// The browser dropped or renewed the subscription. Subscribe again the same
// way so pushes keep coming; the chat page tells the site the new endpoint
// when it is next open. When the site's key changed, the page sees that on
// load and subscribes again under the new one.
self.addEventListener('pushsubscriptionchange', (e) => {
  const options = e.oldSubscription && e.oldSubscription.options;
  if (e.newSubscription || !options || !options.applicationServerKey) return;
  e.waitUntil(
    self.registration.pushManager
      .subscribe({ userVisibleOnly: true, applicationServerKey: options.applicationServerKey })
      .catch(() => {}),
  );
});

self.addEventListener('notificationclick', (e) => {
  e.notification.close();
  const url = (e.notification.data && e.notification.data.url) || new URL('chat', self.registration.scope).href;
  e.waitUntil((async () => {
    const open = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
    for (const c of open) {
      if (c.url.split('#')[0] === url && 'focus' in c) return c.focus();
    }
    return self.clients.openWindow(url);
  })());
});
