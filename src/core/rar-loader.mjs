/**
 * portify-pack 100% Offline Vendored RAR (RAR4 & RAR5) Extractor Adapter (v2.0.0)
 *
 * Uses locally vendored `vendor/unrar/index.esm.js` + `vendor/unrar/js/unrar.wasm`
 * (zero third-party CDN runtime dependency, precached by Service Worker for 100% offline use).
 */

import { sanitizeArchivePath } from "./zip-codec.mjs";

let cachedWasmBinary = null;
let cachedModule = null;

export function isRarMagic(u8) {
  if (!u8 || u8.length < 7) return false;
  // RAR4: 52 61 72 21 1A 07 00 | RAR5: 52 61 72 21 1A 07 01 00
  return u8[0] === 0x52 && u8[1] === 0x61 && u8[2] === 0x72 && u8[3] === 0x21 && u8[4] === 0x1a && u8[5] === 0x07;
}

async function loadLocalWasm() {
  const wasmUrl = new URL("../../vendor/unrar/js/unrar.wasm", import.meta.url);
  if (wasmUrl.protocol === "file:") {
    const fs = await import("node:fs");
    const buf = fs.readFileSync(wasmUrl);
    return buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength);
  }
  const resp = await fetch(wasmUrl);
  if (!resp.ok) throw new Error(`HTTP ${resp.status} loading local unrar.wasm`);
  return await resp.arrayBuffer();
}

export async function readRarEntries(rarArrayBuffer, onProgress = () => {}, opts = {}) {
  onProgress(10, "Loading offline vendored RAR (WASM) engine...");
  if (!cachedModule) {
    try {
      cachedModule = await import("../../vendor/unrar/index.esm.js");
      cachedWasmBinary = await loadLocalWasm();
    } catch (err) {
      throw new Error(
        `Could not initialize local RAR WASM engine (${err.message}). Re-zip as .zip or select the extracted game folder.`
      );
    }
  }

  onProgress(20, "Extracting RAR archive locally in browser...");
  const extractor = await cachedModule.createExtractorFromData({
    wasmBinary: cachedWasmBinary,
    data: rarArrayBuffer,
    password: opts.password || "",
  });

  const extracted = extractor.extract();
  const entries = [];
  for (const file of extracted.files) {
    if (file.fileHeader.flags.directory) continue;
    if (file.fileHeader.flags.encrypted && !opts.password) {
      throw new Error(`Password-encrypted RAR entry rejected: '${file.fileHeader.name}'. Extract with your password first.`);
    }
    const safePath = sanitizeArchivePath(file.fileHeader.name);
    if (!safePath || !file.extraction) continue;
    const data = new Uint8Array(file.extraction);
    entries.push({
      path: safePath,
      size: data.byteLength,
      bytes: data,
      async readHead(n = 65536) {
        return data.subarray(0, Math.min(data.byteLength, n));
      },
      async readBytes() {
        return data;
      },
    });
  }
  return entries;
}
