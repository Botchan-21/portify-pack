/**
 * portify-pack Strict `recipegame.json` Contract Validator & Linear-Time Glob Matcher (v2.0.0)
 *
 * - Enforces `recipegame.schema.json` structural & allowlist rules before executing untrusted `?recipe=` URLs
 * - Sanitizes `pack_filename` strictly to safe `[a-z0-9._-]+.(zip|z64)` basenames
 * - Replaces backtracking regex globs with a linear-time segment-aware matcher (`*` within segment, `**` across `/`)
 */

export const VALID_RECIPE_OPS = new Set([
  "reject_drm",
  "validate_files",
  "carve_embedded_pck",
  "flatten_rpgmv_www",
  "remap_gmloader",
  "normalize_paths",
  "byteswap_n64",
  "verify_disc_geometry",
  "apply_clean_patch",
  "downscale_png",
  "remap_paths",
  "emit_manifest",
  "pack_zip",
]);

const VALID_TARGETS = new Set([
  "android-arm64",
  "android-armv7-legacy",
  "windows-x64",
  "linux-x64",
  "linux-arm64",
  "macos-arm64",
]);

export function sanitizeOutputFilename(rawName, fallbackGameId = "game") {
  const base = String(rawName || "").replace(/\\/g, "/").split("/").pop() || "";
  const cleaned = base.replace(/[^a-zA-Z0-9._-]/g, "-").replace(/^\.+/, "");
  if (/\.(zip|z64)$/i.test(cleaned) && cleaned.length >= 5) {
    return cleaned;
  }
  const slug = String(fallbackGameId || "game").replace(/[^a-z0-9_-]/gi, "-").toLowerCase() || "game";
  return `${slug}-portify-pack.zip`;
}

export function validateRecipeContract(recipe) {
  const errors = [];
  if (!recipe || typeof recipe !== "object" || Array.isArray(recipe)) {
    return { ok: false, errors: ["recipegame.json must be a JSON object"] };
  }
  if (recipe.schema_version !== "1.0" && recipe.schema_version !== "1.1") {
    errors.push(`Unsupported schema_version '${recipe.schema_version}' (expected '1.0' or '1.1')`);
  }
  if (typeof recipe.game_id !== "string" || recipe.game_id.trim().length === 0) {
    errors.push("Missing required non-empty string 'game_id'");
  }
  if (recipe.target_platform && !VALID_TARGETS.has(recipe.target_platform)) {
    errors.push(`Invalid target_platform '${recipe.target_platform}'`);
  }
  if (!recipe.shell || typeof recipe.shell !== "object" || !recipe.shell.shell_type) {
    errors.push("Missing required object 'shell.shell_type'");
  }
  if (!recipe.input || typeof recipe.input !== "object") {
    errors.push("Missing required object 'input'");
  } else {
    if (!Array.isArray(recipe.input.accepted_formats) || recipe.input.accepted_formats.length === 0) {
      errors.push("input.accepted_formats must be a non-empty array");
    }
    if (recipe.input.must_exist !== undefined && !Array.isArray(recipe.input.must_exist)) {
      errors.push("input.must_exist must be an array");
    }
  }
  if (!Array.isArray(recipe.steps) || recipe.steps.length === 0) {
    errors.push("steps must be a non-empty array");
  } else {
    for (let i = 0; i < recipe.steps.length; i++) {
      const s = recipe.steps[i];
      if (!s || typeof s !== "object" || typeof s.op !== "string") {
        errors.push(`steps[${i}] must be an object with string 'op'`);
      } else if (!VALID_RECIPE_OPS.has(s.op)) {
        errors.push(`steps[${i}]: unsupported op '${s.op}'`);
      }
      if (s?.op === "downscale_png" && s.max_texture_dim !== undefined) {
        const d = Number(s.max_texture_dim);
        if (!Number.isInteger(d) || d < 256 || d > 16384) {
          errors.push(`steps[${i}].max_texture_dim must be an integer between 256 and 16384`);
        }
      }
    }
  }
  if (!recipe.output || typeof recipe.output !== "object" || !recipe.output.pack_filename) {
    errors.push("Missing required 'output.pack_filename'");
  }
  return { ok: errors.length === 0, errors };
}

/**
 * Linear-time wildcard matcher for a single path segment (`*` and `?`, zero regex backtracking / ReDoS).
 */
function matchSegment(text, pat) {
  let ti = 0;
  let pi = 0;
  let starIdx = -1;
  let matchIdx = 0;

  while (ti < text.length) {
    if (pi < pat.length && (pat[pi] === "?" || pat[pi] === text[ti])) {
      ti++;
      pi++;
    } else if (pi < pat.length && pat[pi] === "*") {
      starIdx = pi++;
      matchIdx = ti;
    } else if (starIdx !== -1) {
      pi = starIdx + 1;
      ti = ++matchIdx;
    } else {
      return false;
    }
  }
  while (pi < pat.length && pat[pi] === "*") pi++;
  return pi === pat.length;
}

/**
 * Segment-aware linear-time glob matcher:
 * - `*` matches within a single path segment (never crosses `/`)
 * - `**` matches zero or more path segments
 * - Basename matching is opt-in (`allowBasenameFallback`) for exclude patterns like `*.dll` or `*.exe`.
 */
export function matchGlob(filePath, pattern, { caseInsensitive = true, allowBasenameFallback = false } = {}) {
  const normFile = String(filePath || "").replace(/\\/g, "/").replace(/^\/+/, "");
  const normPat = String(pattern || "").replace(/\\/g, "/").replace(/^\/+/, "");
  const f = caseInsensitive ? normFile.toLowerCase() : normFile;
  const p = caseInsensitive ? normPat.toLowerCase() : normPat;

  const fSegs = f.split("/");
  const pSegs = p.split("/");

  // DP / iterative segment match with `**` support
  const dp = new Array(pSegs.length + 1).fill(false);
  dp[0] = true;
  for (let j = 1; j <= pSegs.length; j++) {
    if (pSegs[j - 1] === "**") dp[j] = dp[j - 1];
  }
  for (let i = 1; i <= fSegs.length; i++) {
    const next = new Array(pSegs.length + 1).fill(false);
    for (let j = 1; j <= pSegs.length; j++) {
      if (pSegs[j - 1] === "**") {
        next[j] = next[j - 1] || dp[j];
      } else if (dp[j - 1] && matchSegment(fSegs[i - 1], pSegs[j - 1])) {
        next[j] = true;
      }
    }
    for (let j = 0; j <= pSegs.length; j++) dp[j] = next[j];
  }
  if (dp[pSegs.length]) return true;

  if (allowBasenameFallback && !p.includes("/")) {
    const base = fSegs[fSegs.length - 1] || f;
    return matchSegment(base, p);
  }
  return false;
}
