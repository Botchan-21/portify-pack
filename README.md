# portify-pack

**100% Client-Side GitHub Pages PWA Converter for [`portify`](https://github.com/Botchan-21/portify) `recipegame.json`**.

Convert your legally owned original game copy (`.zip`, `.rar`, game folder, or single file like `.pck`, `data.win`, `.love`, `.v64`, `.rgss3a`) into a shell-ready Game Pack ZIP **directly inside your phone or desktop browser — zero laptop required, zero server uploads**.

> **Legal & Privacy Notice:** `portify-pack` contains **zero** copyrighted game assets, ROMs, ISOs, or DRM bypass tools. All scanning and conversion happens 100% locally inside your browser.

---

## How It Works

1. **Developer (via `portify` v2.1.0+):**
   - Runs `portify recipe --project ./ports/<game-id>` to generate `recipegame.json`.
   - Uploads two clean files to GitHub Releases: `<game>-shell.apk` + `recipegame.json`.
2. **Gamer (on Android Chrome or Desktop Browser):**
   - Opens **`https://botchan-21.github.io/portify-pack/`** (or clicks a 1-click deep-link `?recipe=<raw-recipegame.json-url>`).
   - Loads `recipegame.json` and selects their legally owned original game copy (`.zip`, `.rar`, folder, or single file).
   - Browser scans for DRM/encryption/YYC blockers, matches files against `recipegame.json` (auto-stripping extra wrapper folders), normalizes Windows backslashes `\` and CRLF data tables, byte-swaps N64 `.v64`/`.n64` → `.z64`, downscales oversized PNGs, generates `cooked-manifest.json` (SHA-256), and downloads `<game-id>-portify-pack.zip`.
   - Opens the APK shell, imports the downloaded ZIP via Android SAF, and plays!

## Local Testing

```bash
npm test
```

## Deploy to GitHub Pages

Push to `main` and enable **Settings → Pages → Source: GitHub Actions**. `.github/workflows/deploy-pages.yml` automatically runs `npm test` and deploys the site.

## License

MIT License. See [`LICENSE`](./LICENSE).
