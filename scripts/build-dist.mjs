#!/usr/bin/env node
/**
 * portify-pack Zero-Dependency Production Staging Builder (v2.0.0)
 *
 * Stages ONLY production web assets into `dist/` for GitHub Pages deployment:
 *   - Writes `dist/.nojekyll`
 *   - Injects deterministic content-hash cache version + full recipe/vendor precache list into `dist/sw.js`
 *   - Verifies zero `test/`, `scripts/`, or `package.json` leaks in `dist/`
 */

import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT = path.resolve(__dirname, "..");
const DIST = path.join(ROOT, "dist");

const COPY_FILES = ["index.html", "manifest.webmanifest", "LICENSE"];
const COPY_DIRS = ["src", "recipes", "assets", "vendor"];
const FORBIDDEN_IN_DIST = ["package.json", "package-lock.json", "test", "scripts", ".github"];

function copyRecursive(src, dest) {
  fs.mkdirSync(dest, { recursive: true });
  for (const ent of fs.readdirSync(src, { withFileTypes: true })) {
    if (ent.name === ".DS_Store") continue;
    const s = path.join(src, ent.name);
    const d = path.join(dest, ent.name);
    if (ent.isDirectory()) copyRecursive(s, d);
    else fs.copyFileSync(s, d);
  }
}

function listRelFiles(dir, base = dir, out = []) {
  for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, ent.name);
    if (ent.isDirectory()) listRelFiles(full, base, out);
    else out.push(path.relative(base, full).replace(/\\/g, "/"));
  }
  return out.sort();
}

export function buildDist() {
  fs.rmSync(DIST, { recursive: true, force: true });
  fs.mkdirSync(DIST, { recursive: true });

  for (const f of COPY_FILES) {
    const src = path.join(ROOT, f);
    if (fs.existsSync(src)) fs.copyFileSync(src, path.join(DIST, f));
  }
  for (const d of COPY_DIRS) {
    const src = path.join(ROOT, d);
    if (fs.existsSync(src)) copyRecursive(src, path.join(DIST, d));
  }

  // Write .nojekyll so GitHub Pages serves all paths verbatim
  fs.writeFileSync(path.join(DIST, ".nojekyll"), "", "utf8");

  // Compute deterministic build hash over all staged assets for Service Worker cache busting
  const stagedFiles = listRelFiles(DIST).filter((f) => f !== ".nojekyll" && f !== "sw.js");
  const hasher = crypto.createHash("sha256");
  for (const rel of stagedFiles) {
    hasher.update(rel + "\0");
    hasher.update(fs.readFileSync(path.join(DIST, rel)));
  }
  const buildHash = hasher.digest("hex").slice(0, 12);

  // Precached assets list (includes vendored unrar WASM + all recipes + icons for 100% offline PWA)
  const precacheList = ["./", ...stagedFiles.map((rel) => `./${rel}`)];
  let swSrc = fs.readFileSync(path.join(ROOT, "sw.js"), "utf8");
  swSrc = swSrc.replace(/const CACHE = ["'][^"']+["'];/, `const CACHE = "portify-pack-v2-${buildHash}";`);
  swSrc = swSrc.replace(
    /const ASSETS = \[[\s\S]*?\];/,
    `const ASSETS = ${JSON.stringify(precacheList, null, 2)};`
  );
  fs.writeFileSync(path.join(DIST, "sw.js"), swSrc, "utf8");

  // Strict hygiene assertion: zero test/ or package.json leaks
  for (const forbidden of FORBIDDEN_IN_DIST) {
    if (fs.existsSync(path.join(DIST, forbidden))) {
      throw new Error(`Build hygiene failure: forbidden path '${forbidden}' found in dist/`);
    }
  }

  return { distDir: DIST, buildHash, fileCount: stagedFiles.length + 2 };
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === __filename;
if (isMain) {
  const res = buildDist();
  console.log(`[portify-pack build] Staged ${res.fileCount} production file(s) -> ${res.distDir} (cache=portify-pack-v2-${res.buildHash})`);
}
