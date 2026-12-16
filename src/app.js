/**
 * portify-pack Browser PWA Application Controller (v1.0.0)
 *
 * Connects the 2-step mobile UI (`recipegame.json` + Original Copy) to the zero-upload
 * client-side ZIP/RAR/Folder readers and `matchAndConvert()` engine.
 */

import { readZipEntries } from "./core/zip-codec.mjs";
import { isRarMagic, readRarEntries } from "./core/rar-loader.mjs";
import { matchAndConvert } from "./core/matcher.mjs";

const state = {
  recipe: null,
  sourceFiles: [], // File[]
  downloadUrl: null,
};

const $ = (id) => document.getElementById(id);

function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

function setProgress(pct, msg) {
  $("progress-wrap").classList.remove("hidden");
  $("progress-fill").style.width = `${Math.max(0, Math.min(100, pct))}%`;
  $("progress-text").textContent = msg;
}

function syncConvertButton() {
  $("btn-convert").disabled = !(state.recipe && state.sourceFiles.length > 0);
}

function renderRecipe(recipe) {
  state.recipe = recipe;
  const badge = $("recipe-badge");
  badge.className = "badge ok";
  badge.textContent = "Loaded";

  const summary = $("recipe-summary");
  summary.classList.remove("hidden");
  const must = (recipe.input?.must_exist || []).join(", ") || "none";
  const anyOf = (recipe.input?.any_of || []).join(", ") || "any";
  summary.innerHTML = `
    <div><strong>${esc(recipe.game_title || recipe.game_id)}</strong> (<code>${esc(recipe.shell?.shell_type || "custom")}</code> → <code>${esc(recipe.target_platform)}</code>)</div>
    <div class="muted" style="margin-top:4px;">
      Accepted: <code>${esc((recipe.input?.accepted_formats || []).join(", "))}</code> •
      Required: <code>${esc(must)}</code> • Match any: <code>${esc(anyOf)}</code>
    </div>
    ${
      recipe.shell?.requires_native_recomp_so
        ? `<div class="muted" style="margin-top:6px;color:#f59e0b;">⚠ ${esc(recipe.shell.native_recomp_note)}</div>`
        : ""
    }
  `;
  if (recipe.input?.label) {
    $("source-hint").textContent = recipe.input.label;
  }
  syncConvertButton();
}

async function loadRecipeFromFile(file) {
  try {
    const parsed = JSON.parse(await file.text());
    if (!parsed.game_id || !Array.isArray(parsed.steps)) {
      throw new Error("Missing game_id or steps[] in recipegame.json");
    }
    renderRecipe(parsed);
  } catch (err) {
    const badge = $("recipe-badge");
    badge.className = "badge err";
    badge.textContent = "Invalid JSON";
    $("recipe-summary").classList.remove("hidden");
    $("recipe-summary").textContent = `Error reading recipegame.json: ${err.message}`;
  }
}

async function loadRecipeFromUrl(url) {
  try {
    const resp = await fetch(url);
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    const parsed = await resp.json();
    renderRecipe(parsed);
  } catch (err) {
    $("recipe-badge").className = "badge err";
    $("recipe-badge").textContent = "Fetch Error";
    $("recipe-summary").classList.remove("hidden");
    $("recipe-summary").textContent = `Could not load recipe from URL: ${err.message}`;
  }
}

function setSourceFiles(fileList) {
  const arr = Array.from(fileList || []);
  if (arr.length === 0) return;
  state.sourceFiles = arr;
  const totalMb = (arr.reduce((acc, f) => acc + f.size, 0) / (1024 * 1024)).toFixed(2);
  $("source-badge").className = "badge ok";
  $("source-badge").textContent = `${arr.length} file(s)`;
  const box = $("source-summary");
  box.classList.remove("hidden");
  box.innerHTML = `Selected <strong>${arr.length}</strong> file(s) (${totalMb} MB): <code>${esc(
    arr.slice(0, 3).map((f) => f.webkitRelativePath || f.name).join(", ")
  )}${arr.length > 3 ? ", ..." : ""}</code>`;
  syncConvertButton();
}

/**
 * Browser-native PNG texture downscaler using OffscreenCanvas / createImageBitmap.
 */
async function browserDownscalePng(bytes, width, height, maxDim) {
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

/**
 * Ingest any user input (.zip, .rar, folder, or single file) into uniform [{ path, bytes }].
 */
async function ingestSourceFiles(files) {
  // Case 1: Single archive (.zip or .rar)
  if (files.length === 1) {
    const f = files[0];
    const head = new Uint8Array(await f.slice(0, 16).arrayBuffer());
    const isZip = head.length >= 4 && head[0] === 0x50 && head[1] === 0x4b && (head[2] === 0x03 || head[2] === 0x05);
    if (isZip || f.name.toLowerCase().endsWith(".zip")) {
      setProgress(10, `Reading ZIP archive '${f.name}'...`);
      const buf = new Uint8Array(await f.arrayBuffer());
      return await readZipEntries(buf, (done, total) => setProgress(10 + Math.round((done / Math.max(1, total)) * 20), `Extracting ZIP (${done}/${total})...`));
    }
    if (isRarMagic(head) || f.name.toLowerCase().endsWith(".rar")) {
      const ab = await f.arrayBuffer();
      return await readRarEntries(ab, setProgress);
    }
  }

  // Case 2: Folder selection or single/multiple raw files (.pck, data.win, .v64, .love, .iso...)
  const entries = [];
  for (let i = 0; i < files.length; i++) {
    const f = files[i];
    const rel = f.webkitRelativePath || f.name;
    entries.push({ path: rel, bytes: new Uint8Array(await f.arrayBuffer()) });
    if (i % 20 === 0) {
      setProgress(5 + Math.round((i / files.length) * 20), `Loading files (${i + 1}/${files.length})...`);
    }
  }
  return entries;
}

async function runConversion() {
  if (!state.recipe || state.sourceFiles.length === 0) return;
  $("btn-convert").disabled = true;
  $("result-box").classList.add("hidden");
  $("log-output").classList.add("hidden");

  let wakeLock = null;
  try {
    if (navigator.wakeLock?.request) {
      wakeLock = await navigator.wakeLock.request("screen").catch(() => null);
    }
    const entries = await ingestSourceFiles(state.sourceFiles);
    const res = await matchAndConvert({
      recipe: state.recipe,
      entries,
      onProgress: setProgress,
      downscalePngFn: browserDownscalePng,
    });

    const logLines = [
      ...res.logs.map((l) => `[INFO] ${l}`),
      ...res.warnings.map((w) => `[WARN] ${w}`),
      ...res.errors.map((e) => `[FAIL] ${e}`),
    ];
    if (logLines.length > 0) {
      $("log-output").textContent = logLines.join("\n");
      $("log-output").classList.remove("hidden");
    }

    const rBox = $("result-box");
    rBox.classList.remove("hidden");
    if (!res.ok) {
      rBox.className = "result-err";
      rBox.innerHTML = `<strong>Conversion Stopped:</strong><ul>${res.errors.map((e) => `<li>${esc(e)}</li>`).join("")}</ul>`;
    } else {
      if (state.downloadUrl) URL.revokeObjectURL(state.downloadUrl);
      const blob = new Blob([res.zipBytes], { type: "application/zip" });
      state.downloadUrl = URL.createObjectURL(blob);
      const mb = (blob.size / (1024 * 1024)).toFixed(2);
      rBox.className = "result-ok";
      rBox.innerHTML = `
        <strong>Game Pack Ready!</strong> (${res.manifest.stats.total_files} files, ${mb} MB)<br/>
        <span class="muted">${esc(state.recipe.output?.import_hint || "Import this ZIP into your APK shell via SAF.")}</span><br/>
        <a class="download-btn" href="${state.downloadUrl}" download="${esc(res.packFilename)}">Download ${esc(res.packFilename)}</a>
      `;
    }
  } catch (err) {
    const rBox = $("result-box");
    rBox.classList.remove("hidden");
    rBox.className = "result-err";
    rBox.innerHTML = `<strong>Unexpected Error:</strong> ${esc(err.message)}`;
  } finally {
    if (wakeLock) wakeLock.release().catch(() => {});
    syncConvertButton();
  }
}

// Wire UI events
$("btn-theme").onclick = () => {
  const cur = document.documentElement.getAttribute("data-theme");
  document.documentElement.setAttribute("data-theme", cur === "light" ? "dark" : "light");
};
$("btn-pick-recipe").onclick = () => $("recipe-input").click();
$("recipe-input").onchange = (e) => e.target.files?.[0] && loadRecipeFromFile(e.target.files[0]);
$("preset-select").onchange = (e) => e.target.value && loadRecipeFromUrl(e.target.value);

$("btn-pick-archive").onclick = () => $("source-file-input").click();
$("btn-pick-folder").onclick = () => $("source-folder-input").click();
$("source-file-input").onchange = (e) => setSourceFiles(e.target.files);
$("source-folder-input").onchange = (e) => setSourceFiles(e.target.files);
$("btn-convert").onclick = runConversion;

// Drag & Drop support
for (const [zoneId, handler] of [
  ["recipe-drop", (files) => files[0] && loadRecipeFromFile(files[0])],
  ["source-drop", (files) => setSourceFiles(files)],
]) {
  const el = $(zoneId);
  el.addEventListener("dragover", (e) => {
    e.preventDefault();
    el.classList.add("dragover");
  });
  el.addEventListener("dragleave", () => el.classList.remove("dragover"));
  el.addEventListener("drop", (e) => {
    e.preventDefault();
    el.classList.remove("dragover");
    handler(e.dataTransfer.files);
  });
}

// Auto-load `?recipe=<url>` deep-link from APK shell or GitHub Releases
const params = new URLSearchParams(window.location.search);
if (params.get("recipe")) {
  loadRecipeFromUrl(params.get("recipe"));
}

// Register offline PWA service worker
if ("serviceWorker" in navigator) {
  navigator.serviceWorker.register("./sw.js").catch(() => {});
}
