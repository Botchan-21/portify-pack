# portify-pack (v2.0.0)

[![Live PWA](https://img.shields.io/badge/Live_PWA-botchan--21.github.io%2Fportify--pack-22c55e?style=for-the-badge)](https://botchan-21.github.io/portify-pack/)
[![License: MIT](https://img.shields.io/badge/License-MIT-3b82f6?style=for-the-badge)](./LICENSE)

**Live Web App (Installable Offline PWA):** **https://botchan-21.github.io/portify-pack/**

**100% Client-Side Streaming Game Pack Converter for [`portify`](https://github.com/Botchan-21/portify) `recipegame.json`**.

Convert your legally owned original game copy (`.zip`, `.rar`, game folder, or single file like `.pck`, self-contained Godot `.exe`, `data.win`, `.love`, `.v64`, `.iso`, `.bin`/`.cue`, `.rgss3a`) into a shell-ready Game Pack ZIP **directly inside your phone or desktop browser — zero laptop required, zero server uploads, 100% offline-capable**.

> **Legal & Privacy Notice:** `portify-pack` contains **zero** copyrighted game assets, ROMs, ISOs, or DRM bypass tools. All scanning, patching, and ZIP64 packing runs 100% locally inside a browser Web Worker.

---

## Key Capabilities (v2.0.0)

- **Streaming ZIP / ZIP64 Engine (Mobile OOM-Proof):** Uses random-access `Blob.slice()` Central Directory parsing + `StreamingZipWriter` with automatic ZIP64 extended headers (`>=65,535` files or `>=4 GiB`) and dedicated Web Worker execution so mobile browsers stay responsive.
- **100% Offline Vendored RAR WASM:** Locally self-hosted `vendor/unrar/` (zero runtime third-party CDN calls), precached by the Service Worker for Airplane Mode operation.
- **Legacy & Japanese Encoding Fidelity:** Auto-decodes Shift-JIS (CP932) & Windows-1252 filenames when ZIP UTF-8 flag bit 11 is unset, and performs **lossless byte-level CRLF → LF normalization** (preserving Shift-JIS `Game.ini`, CP1252 `.csv`, and UTF-16LE tables with zero mojibake).
- **13 Built-In Multi-Era Engine & Console Presets:**
  - **PC / Indie Engines:** RPG Maker MV/MZ (auto-flattens `www/`, strips NW.js bloat, auto-injects `portify-rpgmv-shim.js`), RPG Maker XP/VX/VX Ace (`mkxp-z`), GameMaker VM (`gmloader-next` `assets/game.droid` remapping), Godot 4.x & 3.x (standalone `.pck` + embedded `GDPC` carving from `.exe` tails), LÖVE2D, Ren'Py, XNA/FNA/MonoGame, and PortMaster Linux ARM64.
  - **Console Eras:** N64 `.v64`/`.n64` → big-endian `.z64`, PS1/Saturn raw 2352-byte `.bin`/`.cue` disc geometry verification, PSP `.iso`/`.cso`, and clean-room **`.bps` (CRC32-verified) / `.ips`** binary patch builder.
- **Hardened Deep-Link Security:** Supports 1-click `?recipe=https://...` deep-links with mandatory HTTPS + origin confirmation banner, strict `recipegame.json` contract validation, ReDoS-proof linear-time glob matching, and strict CSP.

---

## How It Works

1. **Developer (via [`portify`](https://github.com/Botchan-21/portify) v2.1.0+):**
   - Runs `portify recipe --project ./ports/<game-id> --source <game-dir>` to generate `recipegame.json`.
   - Uploads two clean files to GitHub Releases: `<game>-shell.apk` + `recipegame.json`.
   - Shares a 1-click link: `https://botchan-21.github.io/portify-pack/?recipe=<raw-recipegame.json-url>`.
2. **Gamer (on Android Chrome or Desktop Browser):**
   - Opens **https://botchan-21.github.io/portify-pack/** (can also be installed as an offline PWA via **"Install App"**).
   - Loads `recipegame.json` (or selects one of the 13 built-in presets) and chooses their legally owned original game copy.
   - Downloads `<game-id>-portify-pack.zip` (with `cooked-manifest.json` SHA-256 integrity manifest) and imports it into the APK shell via Android SAF (or extracts into PortMaster `gamedata/`).

---

## Local Development & Verification

```bash
npm test    # Run streaming ZIP64, Shift-JIS, RPGMV, Godot, GameMaker, BPS/IPS, & dist hygiene tests
npm run build  # Stage clean production bundle into dist/ (zero test/ or package.json leaks)
```

## Deploy to GitHub Pages

Push to `main` with **Settings → Pages → Source: GitHub Actions**. `.github/workflows/deploy-pages.yml` runs `npm test`, builds clean `dist/` (`npm run build`), verifies zero `test/` or `package.json` leaks, and deploys directly to **https://botchan-21.github.io/portify-pack/**.

## License

MIT License. See [`LICENSE`](./LICENSE).
