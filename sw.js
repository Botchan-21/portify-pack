const CACHE = "portify-pack-v1";
const ASSETS = [
  "./",
  "./index.html",
  "./manifest.webmanifest",
  "./src/styles.css",
  "./src/app.js",
  "./src/core/probes.mjs",
  "./src/core/zip-codec.mjs",
  "./src/core/rar-loader.mjs",
  "./src/core/matcher.mjs",
  "./recipes/rpgmv-android.json",
  "./recipes/gamemaker-android.json",
  "./recipes/godot4-android.json",
  "./recipes/mkxpz-rgss3.json",
  "./recipes/n64-z64.json",
];

self.addEventListener("install", (e) => {
  e.waitUntil(caches.open(CACHE).then((c) => c.addAll(ASSETS)).then(() => self.skipWaiting()));
});

self.addEventListener("activate", (e) => {
  e.waitUntil(
    caches.keys().then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k)))).then(() => self.clients.claim())
  );
});

self.addEventListener("fetch", (e) => {
  if (e.request.method !== "GET") return;
  e.respondWith(
    caches.match(e.request).then((hit) => hit || fetch(e.request))
  );
});
