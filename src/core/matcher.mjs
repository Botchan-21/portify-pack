/**
 * portify-pack Streaming Recipe Matcher & Multi-Era Game Pack Converter Engine (v2.0.0)
 *
 * Drives 100% client-side conversion from `recipegame.json` (`portify v2.1.0–v2.2.0+`):
 * - Supports lazy random-access entry handles (`readHead` / `readBytes`) so multi-GB packs stay bounded in RAM
 * - Streams output through `StreamingZipWriter` (true ZIP64 + chunked BlobParts / FileSystemWritableFileStream)
 * - Fixes RPG Maker MV `www/` flattening + `portify-rpgmv-shim.js` auto-injection + NW.js bloat stripping
 * - Supports self-contained Godot `.exe` embedded `GDPC` carving, GameMaker `gmloader-next` layout remapping,
 *   console optical disc verification, clean-room `.bps`/`.ips` patching, and lossless Shift-JIS-safe CRLF normalization
 */

import {
  detectPeDrm,
  detectGodotPck,
  carveEmbeddedGodotPck,
  detectGameMakerMode,
  detectUnityEncryptedMetadata,
  byteswapN64ToZ64,
  detectDiscGeometry,
  inspectPngHeader,
  normalizeCrlfBytes,
  applyIpsPatch,
  applyBpsPatch,
} from "./probes.mjs";
import { StreamingZipWriter, sanitizeArchivePath } from "./zip-codec.mjs";
import { validateRecipeContract, sanitizeOutputFilename, matchGlob } from "./recipe-validator.mjs";

const COOKER_VERSION = "2.2.0";
const utf8Enc = new TextEncoder();
const utf8Dec = new TextDecoder("utf-8");

// Canonical RPG Maker MV/MZ Pre-Plugin Compatibility Shim (synced with portify/templates/shells/rpgmv-webview/portify-rpgmv-shim.js)
export const RPGMV_SHIM_FILENAME = "js/portify-rpgmv-shim.js";
export const RPGMV_SHIM_SOURCE = `/**
 * portify RPG Maker MV / MZ Pre-Plugin Compatibility Shim (v2.2.0)
 * Auto-injected by portify-pack BEFORE js/plugins.js.
 */
(function () {
  "use strict";
  if (typeof window.process === "undefined") {
    window.process = { versions: { "node-webkit": "0.0.0" } };
  }
  const RUN_ID = "rpgmv_" + Math.random().toString(16).slice(2, 10);
  let traceSeq = 0;
  const SCENE_STATE_MAP = {
    Scene_Title: "title", Scene_Map: "gameplay", Scene_Battle: "battle",
    Scene_Menu: "menu", Scene_Item: "menu", Scene_Skill: "menu",
    Scene_Equip: "menu", Scene_Status: "menu", Scene_Options: "menu",
    Scene_Save: "menu", Scene_Load: "menu", Scene_Shop: "menu",
    Scene_Name: "menu", Scene_GameEnd: "menu", Scene_Gameover: "menu"
  };
  function emitStructuredTrace(op, sceneClass) {
    const rawSymbol = sceneClass && sceneClass.name ? String(sceneClass.name).replace(/\\s+/g, "_") : "UnknownScene";
    const mappedState = SCENE_STATE_MAP[rawSymbol] || rawSymbol;
    traceSeq += 1;
    const payload = "v=1 src=game run=" + RUN_ID + " seq=" + traceSeq + " op=" + op + " state=" + mappedState + " symbol=" + rawSymbol;
    if (window.PortifyBridge && typeof window.PortifyBridge.trace === "function") {
      try { window.PortifyBridge.trace(payload); } catch (_e) {}
    }
    console.log("PortifyTrace: " + payload);
  }
  function installPatches() {
    if (typeof window.AudioManager !== "undefined" && !window.AudioManager.__portifyPatched) {
      window.AudioManager.__portifyPatched = true;
      window.AudioManager.audioFileExt = function () { return ".ogg"; };
    }
    if (typeof window.SceneManager !== "undefined" && !window.SceneManager.__portifyTrace) {
      window.SceneManager.__portifyTrace = true;
      let currentSymbol = "";
      const origGoto = window.SceneManager.goto;
      if (typeof origGoto === "function") {
        window.SceneManager.goto = function (sceneClass) {
          const nextSym = sceneClass && sceneClass.name ? sceneClass.name : "";
          if (nextSym && nextSym !== currentSymbol) {
            currentSymbol = nextSym;
            emitStructuredTrace("push", sceneClass);
          }
          return origGoto.apply(this, arguments);
        };
      }
      const origPush = window.SceneManager.push;
      if (typeof origPush === "function") {
        window.SceneManager.push = function (sceneClass) {
          const nextSym = sceneClass && sceneClass.name ? sceneClass.name : "";
          if (nextSym) {
            currentSymbol = nextSym;
            emitStructuredTrace("push", sceneClass);
          }
          return origPush.apply(this, arguments);
        };
      }
    }
  }
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", installPatches);
  } else {
    installPatches();
  }
})();
`;

const NWJS_BLOAT_GLOBS = [
  "*.exe",
  "*.dll",
  "*.pak",
  "*.bin",
  "icudtl.dat",
  "credits.html",
  "debug.log",
  "locales/**",
  "swiftshader/**",
  "pnacl/**",
  "package.nw",
  "d3dcompiler_*.dll",
  "ffmpeg.dll",
  "libegl.dll",
  "libglesv2.dll",
  "node.dll",
  "nw.dll",
];

export async function sha256Hex(bytes) {
  const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const digest = await globalThis.crypto.subtle.digest("SHA-256", u8);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function normalizeEntryHandle(rawEntry) {
  const clean = sanitizeArchivePath(rawEntry.path);
  if (!clean) return null;
  if (typeof rawEntry.readBytes === "function") {
    return {
      path: clean,
      size: rawEntry.size ?? 0,
      bytes: rawEntry.bytes || null,
      readHead:
        typeof rawEntry.readHead === "function"
          ? rawEntry.readHead.bind(rawEntry)
          : async (n = 65536) => {
              const b = await rawEntry.readBytes();
              return b.subarray(0, Math.min(b.length, n));
            },
      readBytes: rawEntry.readBytes.bind(rawEntry),
    };
  }
  const u8 = rawEntry.bytes instanceof Uint8Array ? rawEntry.bytes : new Uint8Array(rawEntry.bytes || 0);
  return {
    path: clean,
    size: u8.byteLength,
    bytes: u8,
    async readHead(n = 65536) {
      return u8.subarray(0, Math.min(u8.byteLength, n));
    },
    async readBytes() {
      return u8;
    },
  };
}

function makeMemoryEntry(entryPath, bytes) {
  const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  return {
    path: entryPath,
    size: u8.byteLength,
    bytes: u8,
    async readHead(n = 65536) {
      return u8.subarray(0, Math.min(u8.byteLength, n));
    },
    async readBytes() {
      return u8;
    },
  };
}

export function stripSingleRootFolder(entries) {
  if (!entries || entries.length === 0) return { strippedPrefix: null, entries };
  const firstSegs = new Set();
  for (const e of entries) {
    const parts = e.path.split("/");
    if (parts.length < 2) return { strippedPrefix: null, entries };
    firstSegs.add(parts[0]);
    if (firstSegs.size > 1) return { strippedPrefix: null, entries };
  }
  const prefix = [...firstSegs][0] + "/";
  return {
    strippedPrefix: prefix,
    entries: entries.map((e) => ({ ...e, path: e.path.slice(prefix.length) })),
  };
}

function injectShimIntoIndexHtml(htmlText) {
  if (htmlText.includes("portify-rpgmv-shim.js")) return { changed: false, html: htmlText };
  const tag = `<script type="text/javascript" src="${RPGMV_SHIM_FILENAME}"></script>\n        `;
  const pluginRe = /<script[^>]+src=["'][^"']*js\/plugins\.js["'][^>]*><\/script>/i;
  if (pluginRe.test(htmlText)) {
    return { changed: true, html: htmlText.replace(pluginRe, (m) => `${tag}${m}`) };
  }
  if (/<\/head>/i.test(htmlText)) {
    return { changed: true, html: htmlText.replace(/<\/head>/i, `  ${tag}</head>`) };
  }
  return { changed: true, html: `${tag}\n${htmlText}` };
}

/**
 * Main streaming conversion pipeline driven strictly by `recipegame.json`.
 *
 * Options:
 *  - `recipe`: validated `recipegame.json` object
 *  - `entries`: array of `{ path, bytes }` OR lazy `{ path, size, readHead(n), readBytes() }`
 *  - `patchFile`: optional `{ name, bytes }` (`.bps` or `.ips` clean-room patch)
 *  - `injectRpgmvShim`: optional boolean override (default `true` when `flatten_rpgmv_www` runs)
 *  - `writeChunk`: optional async `(Uint8Array) => void` streaming sink (OPFS / FileSystemWritableFileStream)
 *  - `collectBlobParts`: if true (and no `writeChunk`), returns chunked `blobParts[]` instead of monolithic `zipBytes`
 *  - `forceZip64`: force ZIP64 headers (for testing)
 *  - `signal`: optional `AbortSignal` for user cancellation
 */
export async function matchAndConvert({
  recipe,
  entries,
  patchFile = null,
  injectRpgmvShim = undefined,
  onProgress = () => {},
  downscalePngFn = null,
  writeChunk = null,
  collectBlobParts = false,
  forceZip64 = false,
  signal = null,
}) {
  const errors = [];
  const warnings = [];
  const logs = [];

  const checkAbort = () => {
    if (signal?.aborted) throw new Error("Conversion cancelled by user.");
  };

  const contract = validateRecipeContract(recipe);
  if (!contract.ok) {
    return { ok: false, errors: contract.errors.map((e) => `Invalid recipegame.json: ${e}`), warnings, logs };
  }

  onProgress(5, "Sanitizing archive paths...");
  let working = [];
  for (const raw of entries || []) {
    try {
      const h = normalizeEntryHandle(raw);
      if (h) working.push(h);
    } catch (err) {
      errors.push(err.message);
    }
  }
  if (errors.length > 0) return { ok: false, errors, warnings, logs };
  if (working.length === 0) {
    return { ok: false, errors: ["No files found in the selected original copy."], warnings, logs };
  }

  if (recipe.input?.auto_strip_root_folder !== false) {
    const stripped = stripSingleRootFolder(working);
    if (stripped.strippedPrefix) {
      working = stripped.entries;
      logs.push(`Auto-stripped outer wrapper folder '${stripped.strippedPrefix}'`);
    }
  }

  const ci = recipe.input?.case_insensitive_match !== false;
  let crlfNormalized = 0;
  let n64Swapped = 0;
  let pngDownscaled = 0;
  let excludedCount = 0;
  let carvedPcks = 0;
  let wwwFlattened = false;
  let shimInjected = false;
  let patchApplied = false;
  let packFilename = sanitizeOutputFilename(recipe.output?.pack_filename, recipe.game_id);
  let targetProfile = recipe.output?.target_profile || "tier-4gb-mid";

  if (recipe.shell?.requires_native_recomp_so) {
    warnings.push(
      recipe.shell.native_recomp_note ||
        "Static-recomp port: game assets are converted here, while native recompiled code (lib<game>_code.so) must be built with the port's PC/NDK recompiler."
    );
  }

  // Transform plan collected across recipe steps, executed in a bounded per-entry streaming pass at pack time
  let doNormalizeCrlf = false;
  let crlfExts = [".tsv", ".csv", ".ini", ".cfg"];
  let doLowercasePaths = false;
  let doByteswapN64 = false;
  let downscaleMaxDim = 0;

  // Auto-enable RPG Maker MV `www/` flattening for legacy v1.0 `rpgmv-webview` recipes that didn't declare the explicit step
  const steps = [...recipe.steps];
  const isRpgmvShell = recipe.shell?.shell_type === "rpgmv-webview";
  if (isRpgmvShell && !steps.some((s) => s.op === "flatten_rpgmv_www")) {
    const valIdx = steps.findIndex((s) => s.op === "validate_files");
    steps.splice(valIdx >= 0 ? valIdx : 0, 0, { op: "flatten_rpgmv_www", inject_shim: true });
  }

  for (const step of steps) {
    checkAbort();

    if (step.op === "reject_drm") {
      onProgress(12, "Scanning header slices for DRM, encryption & YYC blockers...");
      for (const e of working) {
        checkAbort();
        const low = e.path.toLowerCase();
        if (low.endsWith(".exe")) {
          const head = await e.readHead(16384);
          const drm = detectPeDrm(head);
          if (drm && drm.length > 0) {
            errors.push(`DRM detected in '${e.path}': ${drm.join(", ")}. Use a DRM-free copy (e.g. GOG/itch.io).`);
          }
        } else if (low.endsWith(".pck")) {
          const head = await e.readHead(64);
          const pck = detectGodotPck(head);
          if (pck?.encrypted) {
            errors.push(`Encrypted Godot PCK detected ('${e.path}') — cannot convert encrypted commercial packs.`);
          } else if (pck) {
            logs.push(`Verified Godot ${pck.engineVersion} PCK (${e.path}, format v${pck.packFormat})`);
          }
        } else if (low.endsWith("global-metadata.dat")) {
          const head = await e.readHead(16);
          if (detectUnityEncryptedMetadata(head)) {
            errors.push(`Encrypted Unity global-metadata.dat detected ('${e.path}').`);
          }
        } else if (/(^|\/)(data\.win|game\.unx|game\.ios|game\.droid)$/.test(low)) {
          // GameMaker GEN8/CODE chunks can sit past 64 KB if TXTR precedes CODE; read bytes for accurate check
          const gmBytes = await e.readBytes();
          const gm = detectGameMakerMode(gmBytes);
          if (gm?.mode === "yyc" && recipe.shell?.shell_type === "gamemaker-runner") {
            errors.push(`GameMaker archive '${e.path}' is YYC native AOT (empty CODE chunk) — incompatible with VM runner shells.`);
          } else if (gm?.mode === "vm") {
            logs.push(`Verified GameMaker VM bytecode (${e.path}, BC${gm.bytecodeVersion}, ${gm.codeEntryCount} scripts)`);
          }
        }
      }
      if (errors.length > 0) return { ok: false, errors, warnings, logs };
    }

    if (step.op === "carve_embedded_pck") {
      const hasStandalonePck = working.some((e) => e.path.toLowerCase().endsWith(".pck"));
      if (!hasStandalonePck) {
        onProgress(18, "Checking self-contained Godot executables for embedded GDPC...");
        const carved = [];
        for (const e of working) {
          const low = e.path.toLowerCase();
          if (!low.endsWith(".exe") && !low.endsWith(".x86_64")) continue;
          const full = await e.readBytes();
          const res = carveEmbeddedGodotPck(full);
          if (res) {
            if (res.info.encrypted) {
              errors.push(`Encrypted embedded Godot PCK in '${e.path}' — cannot convert.`);
            } else {
              const pckName = e.path.replace(/\.(exe|x86_64)$/i, ".pck");
              carved.push(makeMemoryEntry(pckName, res.bytes));
              carvedPcks++;
              logs.push(`Carved embedded Godot ${res.info.engineVersion} PCK from '${e.path}' -> '${pckName}'`);
            }
          }
        }
        if (errors.length > 0) return { ok: false, errors, warnings, logs };
        if (carved.length > 0) working.push(...carved);
      }
    }

    if (step.op === "flatten_rpgmv_www") {
      onProgress(22, "Normalizing RPG Maker MV/MZ web root & stripping NW.js bloat...");
      const hasWwwIndex = working.some((e) => e.path.toLowerCase() === "www/index.html");
      const hasRootIndex = working.some((e) => e.path.toLowerCase() === "index.html");
      if (hasWwwIndex && !hasRootIndex) {
        const before = working.length;
        working = working
          .filter((e) => e.path.toLowerCase().startsWith("www/"))
          .map((e) => ({ ...e, path: e.path.slice(4) }));
        excludedCount += before - working.length;
        wwwFlattened = true;
        logs.push(`Flattened RPG Maker MV 'www/' web root -> pack root (stripped ${before - working.length} desktop wrapper file(s))`);
      } else {
        const before = working.length;
        working = working.filter(
          (e) => !NWJS_BLOAT_GLOBS.some((g) => matchGlob(e.path, g, { caseInsensitive: true, allowBasenameFallback: true }))
        );
        const strippedBloat = before - working.length;
        if (strippedBloat > 0) {
          excludedCount += strippedBloat;
          logs.push(`Stripped ${strippedBloat} NW.js / desktop runtime bloat file(s)`);
        }
      }

      const shouldInjectShim = injectRpgmvShim !== undefined ? Boolean(injectRpgmvShim) : step.inject_shim !== false;
      if (shouldInjectShim) {
        const idxPos = working.findIndex((e) => e.path.toLowerCase() === "index.html");
        if (idxPos !== -1) {
          const rawHtml = utf8Dec.decode(await working[idxPos].readBytes());
          const patched = injectShimIntoIndexHtml(rawHtml);
          if (patched.changed) {
            working[idxPos] = makeMemoryEntry(working[idxPos].path, utf8Enc.encode(patched.html));
            if (!working.some((e) => e.path.toLowerCase() === RPGMV_SHIM_FILENAME)) {
              working.push(makeMemoryEntry(RPGMV_SHIM_FILENAME, utf8Enc.encode(RPGMV_SHIM_SOURCE)));
            }
            shimInjected = true;
            logs.push(`Injected '${RPGMV_SHIM_FILENAME}' into index.html (fixes .ogg audio, NW.js window.process & PortifyTrace)`);
          }
        }
      }
    }

    if (step.op === "validate_files") {
      onProgress(28, "Matching original copy against recipegame.json...");
      const paths = working.map((e) => e.path);
      for (const req of recipe.input?.must_exist || []) {
        // Strict root/path match (no accidental `credits/index.html` basename false positive!)
        const hit = paths.some((p) => matchGlob(p, req, { caseInsensitive: ci, allowBasenameFallback: false }));
        if (!hit) errors.push(`Missing required file matching '${req}'`);
      }
      const anyOf = recipe.input?.any_of || [];
      if (anyOf.length > 0) {
        const hitAny = anyOf.some((pat) =>
          paths.some((p) => matchGlob(p, pat, { caseInsensitive: ci, allowBasenameFallback: !pat.includes("/") }))
        );
        if (!hitAny) {
          errors.push(`Original copy does not match any expected file in recipe: [${anyOf.join(", ")}]`);
        }
      }
      if (errors.length > 0) return { ok: false, errors, warnings, logs };

      const excludes = recipe.input?.exclude_globs || [];
      if (excludes.length > 0) {
        const before = working.length;
        working = working.filter(
          (e) => !excludes.some((g) => matchGlob(e.path, g, { caseInsensitive: true, allowBasenameFallback: !g.includes("/") }))
        );
        const removed = before - working.length;
        excludedCount += removed;
        if (removed > 0) logs.push(`Stripped ${removed} PC-only excluded file(s)`);
      }
    }

    if (step.op === "remap_gmloader") {
      onProgress(34, "Remapping GameMaker files to gmloader-next / YoYo assets/game.droid layout...");
      const prefix = (step.assets_prefix || "assets").replace(/^\/+|\/+$/g, "") + "/";
      for (const e of working) {
        const low = e.path.toLowerCase();
        if (/^(data\.win|game\.unx|game\.ios|game\.droid)$/.test(low)) {
          const old = e.path;
          e.path = `${prefix}game.droid`;
          logs.push(`Remapped '${old}' -> '${e.path}' for gmloader-next / Android YoYo Runner`);
        } else if (!low.startsWith(prefix)) {
          e.path = `${prefix}${e.path}`;
        }
      }
    }

    if (step.op === "verify_disc_geometry") {
      onProgress(38, "Verifying console optical disc sector geometry & CUE tracks...");
      const pathSet = new Set(working.map((e) => e.path.toLowerCase()));
      for (const e of working) {
        const low = e.path.toLowerCase();
        if (/\.(iso|bin|cso|chd|gcm)$/i.test(low)) {
          const head = await e.readHead(0x9800);
          const geo = detectDiscGeometry(head);
          if (geo) {
            logs.push(`Verified ${geo.platform} disc '${e.path}' (${geo.geometry})`);
          } else {
            warnings.push(`Could not recognize standard ISO9660/Raw-2352 disc header in '${e.path}'`);
          }
        } else if (low.endsWith(".cue")) {
          const cueText = utf8Dec.decode(await e.readBytes());
          const fileRefs = [...cueText.matchAll(/FILE\s+"([^"]+)"/gi)].map((m) => m[1]);
          for (const ref of fileRefs) {
            const refLow = ref.replace(/\\/g, "/").split("/").pop().toLowerCase();
            if (![...pathSet].some((p) => p.endsWith(refLow))) {
              errors.push(`CUE sheet '${e.path}' references missing track file '${ref}'`);
            }
          }
        }
      }
      if (errors.length > 0) return { ok: false, errors, warnings, logs };
    }

    if (step.op === "normalize_paths") {
      onProgress(42, "Auditing path case-collisions & scheduling lossless CRLF normalization...");
      doNormalizeCrlf = true;
      crlfExts = (step.strip_crlf_ext || [".tsv", ".csv", ".ini", ".cfg"]).map((x) => x.toLowerCase());
      doLowercasePaths = Boolean(step.lowercase_paths);

      // CRITICAL: Detect case collisions BEFORE lowercasing so collisions are NEVER masked!
      const seenLower = new Map();
      const deduped = [];
      for (const e of working) {
        const low = e.path.toLowerCase();
        if (seenLower.has(low) && seenLower.get(low) !== e.path) {
          const msg = `Case collision detected: '${seenLower.get(low)}' vs '${e.path}'`;
          if (doLowercasePaths) {
            errors.push(`${msg} (cannot safely lowercase both into the same path)`);
          } else {
            warnings.push(msg);
          }
        } else {
          seenLower.set(low, e.path);
          if (doLowercasePaths) e.path = low;
          deduped.push(e);
        }
      }
      if (errors.length > 0) return { ok: false, errors, warnings, logs };
      working = deduped;
    }

    if (step.op === "byteswap_n64") {
      doByteswapN64 = true;
    }

    if (step.op === "apply_clean_patch" && patchFile && patchFile.bytes) {
      onProgress(48, `Applying clean-room patch '${patchFile.name}'...`);
      const targetIdx = working.findIndex((e) => /\.(z64|v64|n64|sfc|smc|gba|nds|nes|md|gen|iso|bin|pck|win)$/i.test(e.path));
      if (targetIdx === -1) {
        errors.push(`Patch '${patchFile.name}' supplied, but no patchable ROM/data file found in source.`);
        return { ok: false, errors, warnings, logs };
      }
      let srcBytes = await working[targetIdx].readBytes();
      // Normalize N64 endianness before patching if requested
      if (doByteswapN64) {
        const sw = byteswapN64ToZ64(srcBytes);
        if (sw.converted) {
          srcBytes = sw.bytes;
          working[targetIdx].path = working[targetIdx].path.replace(/\.(v64|n64)$/i, ".z64");
          n64Swapped++;
        }
      }
      const pBytes = patchFile.bytes instanceof Uint8Array ? patchFile.bytes : new Uint8Array(patchFile.bytes);
      const isBps = pBytes.length >= 4 && pBytes[0] === 0x42 && pBytes[1] === 0x50 && pBytes[2] === 0x53 && pBytes[3] === 0x31;
      const isIps = pBytes.length >= 5 && pBytes[0] === 0x50 && pBytes[1] === 0x41 && pBytes[2] === 0x54 && pBytes[3] === 0x43 && pBytes[4] === 0x48;
      if (!isBps && !isIps) {
        errors.push(`Unsupported patch format '${patchFile.name}' (supported: .bps, .ips)`);
        return { ok: false, errors, warnings, logs };
      }
      const patchedBytes = isBps ? applyBpsPatch(srcBytes, pBytes) : applyIpsPatch(srcBytes, pBytes);
      working[targetIdx] = makeMemoryEntry(working[targetIdx].path, patchedBytes);
      patchApplied = true;
      logs.push(`Applied ${isBps ? "BPS (CRC32-verified)" : "IPS"} clean-room patch '${patchFile.name}' to '${working[targetIdx].path}'`);
    }

    if (step.op === "downscale_png" && step.max_texture_dim) {
      downscaleMaxDim = Number(step.max_texture_dim);
    }

    if (step.op === "remap_paths") {
      const renameMap = step.rename_map || {};
      const prefix = step.prefix ? step.prefix.replace(/^\/+|\/+$/g, "") + "/" : "";
      for (const e of working) {
        if (renameMap[e.path]) e.path = renameMap[e.path];
        if (prefix && !e.path.startsWith(prefix)) e.path = prefix + e.path;
      }
    }

    if (step.op === "emit_manifest") {
      targetProfile = step.target_profile || targetProfile;
    }

    if (step.op === "pack_zip" && step.output_name) {
      packFilename = sanitizeOutputFilename(step.output_name, recipe.game_id);
    }
  }

  // Single bounded streaming pass: read -> transform -> SHA-256 -> write to StreamingZipWriter -> release reference!
  const blobParts = [];
  const sink =
    typeof writeChunk === "function"
      ? writeChunk
      : (chunk) => {
          blobParts.push(chunk);
        };
  const zipWriter = new StreamingZipWriter(sink, { forceZip64 });
  const manifestEntries = {};

  for (let i = 0; i < working.length; i++) {
    checkAbort();
    const e = working[i];
    let bytes = await e.readBytes();
    let outPath = e.path;
    const low = outPath.toLowerCase();

    if (doNormalizeCrlf && crlfExts.some((ext) => low.endsWith(ext))) {
      const norm = normalizeCrlfBytes(bytes);
      if (norm.changed) {
        bytes = norm.bytes;
        crlfNormalized++;
      }
    }

    if (doByteswapN64) {
      const sw = byteswapN64ToZ64(bytes);
      if (sw.converted) {
        bytes = sw.bytes;
        outPath = outPath.replace(/\.(v64|n64)$/i, ".z64");
        n64Swapped++;
        logs.push(`Byte-swapped N64 ${sw.format.toUpperCase()} ROM -> big-endian .z64 (${outPath})`);
      }
    }

    if (downscaleMaxDim > 0 && low.endsWith(".png")) {
      const hdr = inspectPngHeader(bytes);
      if (hdr && Math.max(hdr.width, hdr.height) > downscaleMaxDim) {
        if (downscalePngFn) {
          bytes = await downscalePngFn(bytes, hdr.width, hdr.height, downscaleMaxDim);
          pngDownscaled++;
        } else {
          warnings.push(`PNG '${outPath}' (${hdr.width}x${hdr.height}) exceeds ${downscaleMaxDim}px tier limit`);
        }
      }
    }

    const hash = await sha256Hex(bytes);
    manifestEntries[outPath] = {
      source_hash: hash,
      cooker_version: COOKER_VERSION,
      target_profile: targetProfile,
      bytes: bytes.byteLength,
    };

    await zipWriter.addEntry(outPath, bytes);
    // Drop eager reference immediately so GC can reclaim entry bytes on large packs
    working[i] = null;

    if (i % 10 === 0 || i === working.length - 1) {
      const pct = 50 + Math.round(((i + 1) / working.length) * 42);
      onProgress(pct, `Processing & streaming (${i + 1}/${working.length}): ${outPath}`);
    }
  }

  if (crlfNormalized > 0) logs.push(`Losslessly normalized CRLF -> LF in ${crlfNormalized} data table(s)`);
  if (pngDownscaled > 0) logs.push(`Downscaled ${pngDownscaled} oversized PNG texture(s) <= ${downscaleMaxDim}px`);

  const manifest = {
    schema_version: "1.0",
    cooker_version: COOKER_VERSION,
    recipe_game_id: recipe.game_id,
    shell_type: recipe.shell?.shell_type || "custom",
    game_abi_version: recipe.shell?.game_abi_version ?? null,
    target_profile: targetProfile,
    generated_at: new Date().toISOString(),
    stats: {
      total_files: Object.keys(manifestEntries).length,
      excluded_pc_files: excludedCount,
      crlf_normalized: crlfNormalized,
      n64_byteswapped: n64Swapped,
      png_downscaled: pngDownscaled,
      carved_godot_pcks: carvedPcks,
      rpgmv_www_flattened: wwwFlattened,
      rpgmv_shim_injected: shimInjected,
      clean_patch_applied: patchApplied,
    },
    entries: manifestEntries,
  };

  onProgress(95, `Finalizing ${packFilename} & cooked-manifest.json...`);
  const manifestBytes = utf8Enc.encode(JSON.stringify(manifest, null, 2) + "\n");
  await zipWriter.addEntry("cooked-manifest.json", manifestBytes);
  const zipMeta = await zipWriter.finalize();
  if (zipMeta.zip64) logs.push("Enabled ZIP64 extended headers for archive safety");
  onProgress(100, "Done! Ready to download and import into your shell.");

  if (typeof writeChunk === "function") {
    return {
      ok: true,
      streamed: true,
      totalBytes: zipMeta.totalBytes,
      zip64: zipMeta.zip64,
      packFilename,
      manifest,
      warnings,
      errors,
      logs,
    };
  }

  if (collectBlobParts) {
    return {
      ok: true,
      blobParts,
      totalBytes: zipMeta.totalBytes,
      zip64: zipMeta.zip64,
      packFilename,
      manifest,
      warnings,
      errors,
      logs,
    };
  }

  // Concatenate into Uint8Array for Node tests / callers expecting `res.zipBytes`
  const zipBytes = new Uint8Array(zipMeta.totalBytes);
  let cursor = 0;
  for (const p of blobParts) {
    zipBytes.set(p, cursor);
    cursor += p.byteLength;
  }
  return {
    ok: true,
    zipBytes,
    totalBytes: zipMeta.totalBytes,
    zip64: zipMeta.zip64,
    packFilename,
    manifest,
    warnings,
    errors,
    logs,
  };
}
