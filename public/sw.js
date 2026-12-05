// outthegc service worker: makes it installable, opens offline to the last copy, shows push notifications.
const SHELL = "outthegc-shell-v16";

self.addEventListener("install", (e) => {
  e.waitUntil(caches.open(SHELL).then((c) => c.addAll(["/index.html", "/icon-192.png"])).then(() => self.skipWaiting()));
});
self.addEventListener("activate", (e) => {
  e.waitUntil(caches.keys().then((ks) => Promise.all(ks.filter((k) => k !== SHELL).map((k) => caches.delete(k)))).then(() => self.clients.claim()));
});

// pages: network first, fall back to the cached shell when offline. API calls are never cached.
self.addEventListener("fetch", (e) => {
  const req = e.request;
  if (req.method !== "GET" || new URL(req.url).pathname.startsWith("/api/")) return;
  if (req.mode === "navigate") {
    e.respondWith(fetch(req).then((r) => { const copy = r.clone(); caches.open(SHELL).then((c) => c.put("/index.html", copy)); return r; }).catch(() => caches.match("/index.html")));
  }
});

self.addEventListener("push", (e) => {
  let d = {};
  try { d = e.data ? e.data.json() : {}; } catch { d = { title: "outthegc", body: e.data && e.data.text() }; }
  e.waitUntil(self.registration.showNotification(d.title || "outthegc", {
    body: d.body || "", icon: "/icon-192.png", badge: "/icon-192.png", tag: (d.tag || "outthegc") + ":" + Date.now(), data: { url: d.url || "/" },
  }));
});

self.addEventListener("notificationclick", (e) => {
  e.notification.close();
  const url = (e.notification.data && e.notification.data.url) || "/";
  e.waitUntil(self.clients.matchAll({ type: "window", includeUncontrolled: true }).then((wins) => {
    for (const w of wins) if (new URL(w.url).pathname === url && "focus" in w) return w.focus();
    return self.clients.openWindow(url);
  }));
});
