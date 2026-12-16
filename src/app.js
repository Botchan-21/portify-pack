/**
 * portify-pack Browser PWA Application Controller (v2.0.0)
 *
 * Connects the mobile-first UI to the dedicated Web Worker streaming converter (`pack.worker.mjs`),
 * enforces `recipegame.json` schema validation & `?recipe=` HTTPS origin confirmation,
 * and manages PWA installation + offline Service Worker updates.
 */

import { validateRecipeContract } from "./core/recipe-validator.mjs";

const state = {
  recipe: null,
  sourceFiles: [],
  patchFile: null,
  downloadUrl: null,
  worker: null,
  deferredInstallPrompt: null,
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
  const busy = Boolean(state.worker);
  $("btn-convert").disabled = busy || !(state.recipe && state.sourceFiles.length > 0);
  $("btn-cancel").classList.toggle("hidden", !busy);
}

function renderRecipe(recipe, sourceNote = "") {
  const check = validateRecipeContract(recipe);
  if (!check.ok) {
    const badge = $("recipe-badge");
    badge.className = "badge err";
    badge.textContent = "Invalid Recipe";
    $("recipe-summary").classList.remove("hidden");
    $("recipe-summary").innerHTML = `<strong>Recipe schema validation failed:</strong><ul>${check.errors.map((e) => `<li>${esc(e)}</li>`).join("")}</ul>`;
    state.recipe = null;
    syncConvertButton();
    return;
  }

  state.recipe = recipe;
  const badge = $("recipe-badge");
  badge.className = "badge ok";
  badge.textContent = "Loaded";

  const summary = $("recipe-summary");
  summary.classList.remove("hidden");
  const must = (recipe.input?.must_exist || []).join(", ") || "none";
  const anyOf = (recipe.input?.any_of || []).join(", ") || "any";
  summary.innerHTML = `
    <div><strong>${esc(recipe.game_title || recipe.game_id)}</strong> (<code>${esc(recipe.shell?.shell_type || "custom")}</code> → <code>${esc(recipe.target_platform || "android-arm64")}</code>)${sourceNote ? ` <span class="badge ok">${esc(sourceNote)}</span>` : ""}</div>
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
    renderRecipe(parsed, "Local File");
  } catch (err) {
    $("recipe-badge").className = "badge err";
    $("recipe-badge").textContent = "Invalid JSON";
    $("recipe-summary").classList.remove("hidden");
    $("recipe-summary").textContent = `Error reading recipegame.json: ${err.message}`;
  }
}

async function loadRecipeFromUrl(url, label = "") {
  try {
    const resp = await fetch(url);
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    const parsed = await resp.json();
    renderRecipe(parsed, label);
  } catch (err) {
    $("recipe-badge").className = "badge err";
    $("recipe-badge").textContent = "Fetch Error";
    $("recipe-summary").classList.remove("hidden");
    $("recipe-summary").textContent = `Could not load recipe from URL: ${err.message}`;
  }
}

function handleDeepLinkRecipe(rawUrl) {
  let parsedUrl;
  try {
    parsedUrl = new URL(rawUrl, window.location.href);
  } catch {
    return;
  }
  const sameOrigin = parsedUrl.origin === window.location.origin;
  if (sameOrigin) {
    loadRecipeFromUrl(parsedUrl.href, "Built-in");
    return;
  }
  if (parsedUrl.protocol !== "https:") {
    const box = $("deeplink-confirm");
    box.classList.remove("hidden");
    box.innerHTML = `<strong>Blocked insecure recipe link:</strong> External <code>?recipe=</code> URLs must use <code>https://</code>.`;
    return;
  }
  // Require explicit user confirmation for third-party remote recipe URLs
  const box = $("deeplink-confirm");
  box.classList.remove("hidden");
  box.innerHTML = `
    <div><strong>External Recipe Deep-Link Detected</strong> from <code>${esc(parsedUrl.origin)}</code></div>
    <div class="muted" style="margin:4px 0 8px;word-break:break-all;">${esc(parsedUrl.href)}</div>
    <div class="btn-group" style="justify-content:flex-start;">
      <button id="btn-confirm-deeplink" class="btn-primary btn-sm">Load External Recipe</button>
      <button id="btn-dismiss-deeplink" class="btn-ghost btn-sm">Dismiss</button>
    </div>
  `;
  $("btn-confirm-deeplink").onclick = () => {
    box.classList.add("hidden");
    loadRecipeFromUrl(parsedUrl.href, parsedUrl.hostname);
  };
  $("btn-dismiss-deeplink").onclick = () => box.classList.add("hidden");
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

function renderResult(res) {
  const logLines = [
    ...(res.logs || []).map((l) => `[INFO] ${l}`),
    ...(res.warnings || []).map((w) => `[WARN] ${w}`),
    ...(res.errors || []).map((e) => `[FAIL] ${e}`),
  ];
  if (logLines.length > 0) {
    $("log-output").textContent = logLines.join("\n");
    $("log-output").classList.remove("hidden");
  }

  const rBox = $("result-box");
  rBox.classList.remove("hidden");
  if (!res.ok) {
    rBox.className = "result-err";
    rBox.innerHTML = `<strong>Conversion Stopped:</strong><ul>${(res.errors || ["Unknown error"]).map((e) => `<li>${esc(e)}</li>`).join("")}</ul>`;
    return;
  }

  if (state.downloadUrl) URL.revokeObjectURL(state.downloadUrl);
  const blob = res.blob || new Blob([res.zipBytes], { type: "application/zip" });
  state.downloadUrl = URL.createObjectURL(blob);
  const mb = (blob.size / (1024 * 1024)).toFixed(2);
  rBox.className = "result-ok";
  rBox.innerHTML = `
    <strong>Game Pack Ready!</strong> (${res.manifest.stats.total_files} files, ${mb} MB${res.zip64 ? ", ZIP64" : ""})<br/>
    <span class="muted">${esc(state.recipe.output?.import_hint || "Import this ZIP into your APK shell via SAF.")}</span><br/>
    <a class="download-btn" href="${state.downloadUrl}" download="${esc(res.packFilename)}">Download ${esc(res.packFilename)}</a>
  `;
}

async function runConversion() {
  if (!state.recipe || state.sourceFiles.length === 0 || state.worker) return;
  $("result-box").classList.add("hidden");
  $("log-output").classList.add("hidden");
  setProgress(2, "Starting local Web Worker...");

  let wakeLock = null;
  if (navigator.wakeLock?.request) {
    wakeLock = await navigator.wakeLock.request("screen").catch(() => null);
  }

  const worker = new Worker(new URL("./worker/pack.worker.mjs", import.meta.url), { type: "module" });
  state.worker = worker;
  syncConvertButton();

  const cleanup = () => {
    if (wakeLock) wakeLock.release().catch(() => {});
    if (state.worker === worker) {
      worker.terminate();
      state.worker = null;
    }
    syncConvertButton();
  };

  worker.onmessage = (event) => {
    const msg = event.data || {};
    if (msg.type === "progress") {
      setProgress(msg.pct, msg.text);
    } else if (msg.type === "done") {
      renderResult(msg.result);
      cleanup();
    }
  };

  worker.onerror = (err) => {
    renderResult({ ok: false, errors: [`Worker error: ${err.message || "Failed to execute Web Worker"}`] });
    cleanup();
  };

  worker.postMessage({
    type: "convert",
    recipe: state.recipe,
    files: state.sourceFiles,
    patchFile: state.patchFile,
    filenameEncoding: $("opt-encoding").value,
    injectRpgmvShim: $("opt-rpgmv-shim").checked,
  });
}

// Wire UI events
$("btn-theme").onclick = () => {
  const cur = document.documentElement.getAttribute("data-theme");
  document.documentElement.setAttribute("data-theme", cur === "light" ? "dark" : "light");
};
$("btn-pick-recipe").onclick = () => $("recipe-input").click();
$("recipe-input").onchange = (e) => e.target.files?.[0] && loadRecipeFromFile(e.target.files[0]);
$("preset-select").onchange = (e) => e.target.value && loadRecipeFromUrl(e.target.value, "Built-in Preset");

$("btn-pick-archive").onclick = () => $("source-file-input").click();
$("btn-pick-folder").onclick = () => $("source-folder-input").click();
$("source-file-input").onchange = (e) => setSourceFiles(e.target.files);
$("source-folder-input").onchange = (e) => setSourceFiles(e.target.files);

$("btn-pick-patch").onclick = () => $("patch-file-input").click();
$("patch-file-input").onchange = (e) => {
  const f = e.target.files?.[0];
  if (!f) return;
  state.patchFile = f;
  $("patch-label").textContent = `${f.name} (${(f.size / 1024).toFixed(1)} KB)`;
  $("btn-clear-patch").classList.remove("hidden");
};
$("btn-clear-patch").onclick = () => {
  state.patchFile = null;
  $("patch-file-input").value = "";
  $("patch-label").textContent = "None selected";
  $("btn-clear-patch").classList.add("hidden");
};

$("btn-convert").onclick = runConversion;
$("btn-cancel").onclick = () => {
  if (state.worker) {
    state.worker.postMessage({ type: "cancel" });
    setProgress(0, "Cancelling...");
  }
};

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

// PWA Install prompt handling
window.addEventListener("beforeinstallprompt", (e) => {
  e.preventDefault();
  state.deferredInstallPrompt = e;
  $("btn-install").classList.remove("hidden");
});
$("btn-install").onclick = async () => {
  if (!state.deferredInstallPrompt) return;
  state.deferredInstallPrompt.prompt();
  await state.deferredInstallPrompt.userChoice;
  state.deferredInstallPrompt = null;
  $("btn-install").classList.add("hidden");
};

// Deep-link `?recipe=<url>` with security gate
const params = new URLSearchParams(window.location.search);
if (params.get("recipe")) {
  handleDeepLinkRecipe(params.get("recipe"));
}

// Register offline PWA Service Worker with update notification
if ("serviceWorker" in navigator) {
  navigator.serviceWorker
    .register("./sw.js")
    .then((reg) => {
      reg.addEventListener("updatefound", () => {
        const nw = reg.installing;
        if (!nw) return;
        nw.addEventListener("statechange", () => {
          if (nw.state === "installed" && navigator.serviceWorker.controller) {
            $("sw-update-banner").classList.remove("hidden");
            $("btn-sw-reload").onclick = () => window.location.reload();
          }
        });
      });
    })
    .catch(() => {});
}
