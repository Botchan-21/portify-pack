const CACHE = "portify-pack-v2-dev";
const ASSETS = [
  "./",
  "./index.html",
  "./manifest.webmanifest",
  "./assets/icons/icon.svg",
  "./assets/icons/icon-192.png",
  "./assets/icons/icon-512.png",
  "./assets/icons/icon-maskable-512.png",
  "./src/styles.css",
  "./src/app.js",
  "./src/worker/pack.worker.mjs",
  "./src/core/probes.mjs",
  "./src/core/zip-codec.mjs",
  "./src/core/rar-loader.mjs",
  "./src/core/recipe-validator.mjs",
  "./src/core/matcher.mjs",
  "./vendor/unrar/index.esm.js",
  "./vendor/unrar/js/Extractor.js",
  "./vendor/unrar/js/ExtractorData.js",
  "./vendor/unrar/js/ExtractorData.helper.js",
  "./vendor/unrar/js/unrar.js",
  "./vendor/unrar/js/unrar.singleton.js",
  "./vendor/unrar/js/unrar.wasm",
];

self.addEventListener("install", (e) => {
  e.waitUntil(
    caches.open(CACHE).then((c) => c.addAll(ASSETS)).then(() => self.skipWaiting())
  );
});

self.addEventListener("activate", (e) => {
  e.waitUntil(
    caches
      .keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

// Stale-while-revalidate for same-origin app shell & recipes; network-only for external ?recipe= URLs
self.addEventListener("fetch", (e) => {
  if (e.request.method !== "GET") return;
  const reqUrl = new URL(e.request.url);
  if (reqUrl.origin !== self.location.origin) return;

  e.respondWith(
    caches.open(CACHE).then(async (cache) => {
      const cached = await cache.match(e.request);
      const netPromise = fetch(e.request)
        .then((resp) => {
          if (resp && resp.ok && resp.type === "basic") {
            cache.put(e.request, resp.clone()).catch(() => {});
          }
          return resp;
        })
        .catch(() => cached);
      return cached || netPromise;
    })
  );
});
