/**
 * portify-pack Client-Side RAR (RAR4 & RAR5) Extractor Adapter (v1.0.0)
 *
 * Uses `node-unrar-js` WASM directly in the browser (100% client-side, zero uploads).
 * Loaded lazily ONLY when the user drops a `.rar` file so `.zip`/folder/single-file users
 * incur zero extra download overhead and work 100% offline.
 */

import { sanitizeArchivePath } from "./zip-codec.mjs";

const UNRAR_CDN_ESM = "https://cdn.jsdelivr.net/npm/node-unrar-js@2.0.2/esm/index.js";
const UNRAR_CDN_WASM = "https://cdn.jsdelivr.net/npm/node-unrar-js@2.0.2/esm/js/unrar.wasm";

let cachedWasmBinary = null;
let cachedModule = null;

export function isRarMagic(u8) {
  if (!u8 || u8.length < 7) return false;
  // RAR4: 52 61 72 21 1A 07 00 | RAR5: 52 61 72 21 1A 07 01 00
  return u8[0] === 0x52 && u8[1] === 0x61 && u8[2] === 0x72 && u8[3] === 0x21 && u8[4] === 0x1a && u8[5] === 0x07;
}

export async function readRarEntries(rarArrayBuffer, onProgress = () => {}) {
  onProgress(10, "Loading client-side RAR (WASM) engine...");
  if (!cachedModule) {
    try {
      cachedModule = await import(/* @vite-ignore */ UNRAR_CDN_ESM);
      const wasmResp = await fetch(UNRAR_CDN_WASM);
      if (!wasmResp.ok) throw new Error(`HTTP ${wasmResp.status}`);
      cachedWasmBinary = await wasmResp.arrayBuffer();
    } catch (err) {
      throw new Error(
        `Could not load client-side RAR WASM module (${err.message}). If you are offline, extract the .rar first or re-zip as .zip.`
      );
    }
  }

  onProgress(20, "Extracting RAR archive locally in browser...");
  const extractor = await cachedModule.createExtractorFromData({
    wasmBinary: cachedWasmBinary,
    data: rarArrayBuffer,
  });

  const extracted = extractor.extract();
  const entries = [];
  for (const file of extracted.files) {
    if (file.fileHeader.flags.directory) continue;
    const safePath = sanitizeArchivePath(file.fileHeader.name);
    if (!safePath || !file.extraction) continue;
    entries.push({ path: safePath, bytes: new Uint8Array(file.extraction) });
  }
  return entries;
}
