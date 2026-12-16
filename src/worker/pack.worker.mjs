/**
 * portify-pack Dedicated Web Worker (v2.0.0)
 *
 * Offloads ZIP/RAR Central Directory parsing, DRM preflight slicing, lossless CRLF normalization,
 * N64 byte-swapping, PNG downscaling (OffscreenCanvas), SHA-256 hashing, and streaming ZIP64
 * output completely off the main UI thread so mobile browsers stay 60fps responsive.
 */

import { openZipReader } from "../core/zip-codec.mjs";
import { isRarMagic, readRarEntries } from "../core/rar-loader.mjs";
import { matchAndConvert } from "../core/matcher.mjs";

let activeAbort = null;

async function workerDownscalePng(bytes, width, height, maxDim) {
  if (typeof createImageBitmap === "undefined" || typeof OffscreenCanvas === "undefined") {
    return bytes;
  }
  const scale = maxDim / Math.max(width, height);
  const nw = Math.max(1, Math.round(width * scale));
  const nh = Math.max(1, Math.round(height * scale));
  const bmp = await createImageBitmap(new Blob([bytes], { type: "image/png" }));
  const canvas = new OffscreenCanvas(nw, nh);
  const ctx = canvas.getContext("2d");
  ctx.drawImage(bmp, 0, 0, nw, nh);
  bmp.close();
  const outBlob = await canvas.convertToBlob({ type: "image/png" });
  return new Uint8Array(await outBlob.arrayBuffer());
}

async function ingestLazyEntries(files, filenameEncoding, onProgress) {
  if (files.length === 1) {
    const f = files[0];
    const head = new Uint8Array(await f.slice(0, 16).arrayBuffer());
    const isZip = head.length >= 4 && head[0] === 0x50 && head[1] === 0x4b && (head[2] === 0x03 || head[2] === 0x05);
    if (isZip || f.name.toLowerCase().endsWith(".zip")) {
      onProgress(6, `Indexing ZIP Central Directory '${f.name}' (streaming, zero full-file RAM load)...`);
      const { entries } = await openZipReader(f, { filenameEncoding });
      return entries;
    }
    if (isRarMagic(head) || f.name.toLowerCase().endsWith(".rar")) {
      const ab = await f.arrayBuffer();
      return await readRarEntries(ab, onProgress);
    }
  }

  // Lazy File handles for folder or single/multi raw files — reads bytes on demand only!
  return files.map((f) => ({
    path: f.webkitRelativePath || f.name,
    size: f.size,
    async readHead(maxBytes = 65536) {
      return new Uint8Array(await f.slice(0, Math.min(f.size, maxBytes)).arrayBuffer());
    },
    async readBytes() {
      return new Uint8Array(await f.arrayBuffer());
    },
  }));
}

self.onmessage = async (event) => {
  const msg = event.data || {};
  if (msg.type === "cancel") {
    if (activeAbort) activeAbort.abort();
    return;
  }
  if (msg.type !== "convert") return;

  activeAbort = new AbortController();
  const onProgress = (pct, text) => self.postMessage({ type: "progress", pct, text });

  try {
    const entries = await ingestLazyEntries(msg.files || [], msg.filenameEncoding || "auto", onProgress);
    let patchObj = null;
    if (msg.patchFile) {
      patchObj = {
        name: msg.patchFile.name,
        bytes: new Uint8Array(await msg.patchFile.arrayBuffer()),
      };
    }

    const res = await matchAndConvert({
      recipe: msg.recipe,
      entries,
      patchFile: patchObj,
      injectRpgmvShim: msg.injectRpgmvShim,
      onProgress,
      downscalePngFn: workerDownscalePng,
      collectBlobParts: true,
      signal: activeAbort.signal,
    });

    if (!res.ok) {
      self.postMessage({ type: "done", result: res });
      return;
    }

    const blob = new Blob(res.blobParts, { type: "application/zip" });
    self.postMessage({
      type: "done",
      result: {
        ok: true,
        packFilename: res.packFilename,
        totalBytes: res.totalBytes,
        zip64: res.zip64,
        manifest: res.manifest,
        warnings: res.warnings,
        errors: res.errors,
        logs: res.logs,
        blob,
      },
    });
  } catch (err) {
    self.postMessage({
      type: "done",
      result: {
        ok: false,
        errors: [err.message || String(err)],
        warnings: [],
        logs: [],
      },
    });
  } finally {
    activeAbort = null;
  }
};
