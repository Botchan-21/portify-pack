/**
 * portify-pack Recipe Matcher & Client-Side Game Pack Converter Engine (v1.0.0)
 *
 * Matches user-supplied original game files (.zip, .rar, folder, or single file) against
 * a `recipegame.json` produced by `portify v2.1.0+`, runs all preflight/DRM/normalization/
 * byte-swap/downscale steps, emits `cooked-manifest.json` (SHA-256), and packs the final
 * shell-ready ZIP archive 100% locally.
 */

import {
  detectPeDrm,
  detectGodotPck,
  detectGameMakerMode,
  detectUnityEncryptedMetadata,
  byteswapN64ToZ64,
  inspectPngHeader,
} from "./probes.mjs";
import { createZip, sanitizeArchivePath } from "./zip-codec.mjs";

const COOKER_VERSION = "2.1.0";
const utf8Enc = new TextEncoder();
const utf8Dec = new TextDecoder("utf-8");

export async function sha256Hex(bytes) {
  const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const digest = await globalThis.crypto.subtle.digest("SHA-256", u8);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function globToRegex(glob, caseInsensitive = true) {
  const escaped = String(glob)
    .replace(/\\/g, "/")
    .replace(/[.+^${}()|[\]\\]/g, "\\$&")
    .replace(/\*/g, ".*")
    .replace(/\?/g, ".");
  return new RegExp(`^${escaped}$`, caseInsensitive ? "i" : "");
}

function matchesPattern(filePath, pattern, caseInsensitive = true) {
  const re = globToRegex(pattern, caseInsensitive);
  if (re.test(filePath)) return true;
  // Also allow basename match when pattern has no slash (e.g. "*.pck" or "data.win")
  if (!pattern.includes("/")) {
    const base = filePath.split("/").pop() || filePath;
    if (re.test(base)) return true;
  }
  return false;
}

/**
 * Strip redundant single top-level wrapper folder (e.g. `MyGame_v1.2/www/index.html` -> `www/index.html`)
 * so archives packaged inside an outer folder still match `recipegame.json` cleanly.
 */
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

/**
 * Main conversion pipeline driven strictly by `recipegame.json`.
 */
export async function matchAndConvert({
  recipe,
  entries,
  onProgress = () => {},
  downscalePngFn = null,
}) {
  const errors = [];
  const warnings = [];
  const logs = [];

  if (!recipe || !recipe.game_id || !Array.isArray(recipe.steps)) {
    return { ok: false, errors: ["Invalid recipegame.json: missing game_id or steps[]"], warnings, logs };
  }

  onProgress(5, "Sanitizing archive paths...");
  let working = [];
  for (const e of entries || []) {
    try {
      const clean = sanitizeArchivePath(e.path);
      if (clean) working.push({ path: clean, bytes: e.bytes });
    } catch (err) {
      errors.push(err.message);
    }
  }
  if (errors.length > 0) return { ok: false, errors, warnings, logs };
  if (working.length === 0) {
    return { ok: false, errors: ["No files found in the selected original copy."], warnings, logs };
  }

  // Strip redundant single root folder when enabled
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
  let packFilename = recipe.output?.pack_filename || `${recipe.game_id}-portify-pack.zip`;
  let targetProfile = recipe.output?.target_profile || "tier-4gb-mid";

  // Static-recomp honest advisory
  if (recipe.shell?.requires_native_recomp_so) {
    warnings.push(
      recipe.shell.native_recomp_note ||
        "Static-recomp port: game assets are converted here, while native recompiled code (lib<game>_code.so) must be built with the port's PC/NDK recompiler."
    );
  }

  // Execute recipe steps sequentially
  for (const step of recipe.steps) {
    if (step.op === "reject_drm") {
      onProgress(15, "Scanning for DRM, encryption & YYC blockers...");
      for (const e of working) {
        const low = e.path.toLowerCase();
        if (low.endsWith(".exe")) {
          const drm = detectPeDrm(e.bytes);
          if (drm && drm.length > 0) {
            errors.push(`DRM detected in '${e.path}': ${drm.join(", ")}. Use a DRM-free copy (e.g. GOG/itch.io).`);
          }
        } else if (low.endsWith(".pck")) {
          const pck = detectGodotPck(e.bytes);
          if (pck?.encrypted) {
            errors.push(`Encrypted Godot PCK detected ('${e.path}') — cannot convert encrypted commercial packs.`);
          }
        } else if (low.endsWith("global-metadata.dat")) {
          if (detectUnityEncryptedMetadata(e.bytes)) {
            errors.push(`Encrypted Unity global-metadata.dat detected ('${e.path}').`);
          }
        } else if (/(^|\/)(data\.win|game\.unx|game\.ios|game\.droid)$/.test(low)) {
          const gm = detectGameMakerMode(e.bytes);
          if (gm?.mode === "yyc" && recipe.shell?.shell_type === "gamemaker-runner") {
            errors.push(`GameMaker archive '${e.path}' is YYC native AOT (empty CODE chunk) — incompatible with VM runner shells.`);
          } else if (gm?.mode === "vm") {
            logs.push(`Verified GameMaker VM bytecode (${e.path}, BC${gm.bytecodeVersion}, ${gm.codeEntryCount} scripts)`);
          }
        }
      }
      if (errors.length > 0) return { ok: false, errors, warnings, logs };
    }

    if (step.op === "validate_files") {
      onProgress(25, "Matching original copy against recipegame.json...");
      const paths = working.map((e) => e.path);
      for (const req of recipe.input?.must_exist || []) {
        const hit = paths.some((p) => matchesPattern(p, req, ci));
        if (!hit) errors.push(`Missing required file matching '${req}'`);
      }
      const anyOf = recipe.input?.any_of || [];
      if (anyOf.length > 0) {
        const hitAny = anyOf.some((pat) => paths.some((p) => matchesPattern(p, pat, ci)));
        if (!hitAny) {
          errors.push(`Original copy does not match any expected file in recipe: [${anyOf.join(", ")}]`);
        }
      }
      if (errors.length > 0) return { ok: false, errors, warnings, logs };

      // Filter excluded PC-only binaries/DLLs after DRM check
      const excludes = recipe.input?.exclude_globs || [];
      if (excludes.length > 0) {
        const before = working.length;
        working = working.filter((e) => !excludes.some((g) => matchesPattern(e.path, g, true)));
        excludedCount = before - working.length;
        if (excludedCount > 0) logs.push(`Stripped ${excludedCount} PC-only excluded file(s)`);
      }
    }

    if (step.op === "normalize_paths") {
      onProgress(40, "Normalizing paths, case collisions & CRLF tables...");
      const seenLower = new Map();
      const crlfExts = (step.strip_crlf_ext || [".tsv", ".csv", ".ini"]).map((x) => x.toLowerCase());
      for (const e of working) {
        if (step.lowercase_paths) e.path = e.path.toLowerCase();
        const low = e.path.toLowerCase();
        if (seenLower.has(low) && seenLower.get(low) !== e.path) {
          warnings.push(`Case collision detected: '${seenLower.get(low)}' vs '${e.path}'`);
        } else {
          seenLower.set(low, e.path);
        }
        if (crlfExts.some((ext) => low.endsWith(ext))) {
          const text = utf8Dec.decode(e.bytes);
          if (text.includes("\r\n")) {
            e.bytes = utf8Enc.encode(text.replace(/\r\n/g, "\n"));
            crlfNormalized++;
          }
        }
      }
      if (crlfNormalized > 0) logs.push(`Normalized CRLF -> LF in ${crlfNormalized} data table(s)`);
    }

    if (step.op === "byteswap_n64") {
      onProgress(55, "Checking N64 ROM endianness (.v64/.n64 -> .z64)...");
      for (const e of working) {
        const sw = byteswapN64ToZ64(e.bytes);
        if (sw.converted) {
          e.bytes = sw.bytes;
          e.path = e.path.replace(/\.(v64|n64)$/i, ".z64");
          n64Swapped++;
          logs.push(`Byte-swapped N64 ${sw.format.toUpperCase()} ROM -> big-endian .z64 (${e.path})`);
        }
      }
    }

    if (step.op === "downscale_png" && step.max_texture_dim) {
      onProgress(65, `Checking PNG textures against ${step.max_texture_dim}px limit...`);
      for (const e of working) {
        if (!e.path.toLowerCase().endsWith(".png")) continue;
        const hdr = inspectPngHeader(e.bytes);
        if (hdr && Math.max(hdr.width, hdr.height) > step.max_texture_dim) {
          if (downscalePngFn) {
            e.bytes = await downscalePngFn(e.bytes, hdr.width, hdr.height, step.max_texture_dim);
            pngDownscaled++;
          } else {
            warnings.push(`PNG '${e.path}' (${hdr.width}x${hdr.height}) exceeds ${step.max_texture_dim}px tier limit`);
          }
        }
      }
      if (pngDownscaled > 0) logs.push(`Downscaled ${pngDownscaled} oversized PNG texture(s) <= ${step.max_texture_dim}px`);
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
      onProgress(80, "Computing SHA-256 cooked-manifest.json...");
      targetProfile = step.target_profile || targetProfile;
    }

    if (step.op === "pack_zip" && step.output_name) {
      packFilename = step.output_name;
    }
  }

  // Always emit cooked-manifest.json compatible with portify v2.1.0 & SafPackImporter
  const manifestEntries = {};
  for (const e of working) {
    manifestEntries[e.path] = {
      source_hash: await sha256Hex(e.bytes),
      cooker_version: COOKER_VERSION,
      target_profile: targetProfile,
      bytes: e.bytes.length,
    };
  }
  const manifest = {
    schema_version: "1.0",
    cooker_version: COOKER_VERSION,
    recipe_game_id: recipe.game_id,
    shell_type: recipe.shell?.shell_type || "custom",
    target_profile: targetProfile,
    generated_at: new Date().toISOString(),
    stats: {
      total_files: working.length,
      excluded_pc_files: excludedCount,
      crlf_normalized: crlfNormalized,
      n64_byteswapped: n64Swapped,
      png_downscaled: pngDownscaled,
    },
    entries: manifestEntries,
  };
  const manifestBytes = utf8Enc.encode(JSON.stringify(manifest, null, 2) + "\n");

  onProgress(92, `Packing ${packFilename}...`);
  const zipBytes = createZip([...working, { path: "cooked-manifest.json", bytes: manifestBytes }]);
  onProgress(100, "Done! Ready to download and import into APK shell.");

  return {
    ok: true,
    packFilename,
    zipBytes,
    manifest,
    warnings,
    errors,
    logs,
  };
}
