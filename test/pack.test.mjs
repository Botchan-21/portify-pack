import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createZip, openZipReader, readZipEntries, crc32 } from "../src/core/zip-codec.mjs";
import { matchAndConvert, RPGMV_SHIM_FILENAME } from "../src/core/matcher.mjs";
import {
  detectN64Format,
  normalizeCrlfBytes,
  carveEmbeddedGodotPck,
  applyIpsPatch,
  applyBpsPatch,
  detectDiscGeometry,
} from "../src/core/probes.mjs";
import { validateRecipeContract, sanitizeOutputFilename, matchGlob } from "../src/core/recipe-validator.mjs";
import { buildDist } from "../scripts/build-dist.mjs";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT = path.resolve(__dirname, "..");

const enc = new TextEncoder();
const dec = new TextDecoder();

test("1. ZIP & ZIP64 round-trip preserves UTF-8 paths, handles forced ZIP64, and rejects zip-slip", async () => {
  const zip = createZip(
    [
      { path: "www/index.html", bytes: enc.encode("<html>ok</html>") },
      { path: "www/js/plugins/QM+Map.js", bytes: enc.encode("// plus") },
    ],
    { forceZip64: true }
  );
  // Verify ZIP64 EOCD Locator signature (0x07064b50) is present
  const dv = new DataView(zip.buffer, zip.byteOffset, zip.byteLength);
  assert.equal(dv.getUint32(zip.length - 42, true), 0x07064b50, "ZIP64 Locator signature must be written");

  const out = await readZipEntries(zip);
  assert.equal(out.length, 2);
  assert.equal(out[0].path, "www/index.html");
  assert.equal(out[1].path, "www/js/plugins/QM+Map.js");
  assert.equal(dec.decode(out[0].bytes), "<html>ok</html>");
  assert.throws(() => createZip([{ path: "../evil.txt", bytes: enc.encode("x") }]), /zip-slip/i);
});

test("2. Legacy Shift-JIS (CP932) ZIP filenames decode cleanly without U+FFFD corruption when GP bit 11 is unset", async () => {
  // Craft a minimal STORE ZIP with Shift-JIS filename "マップ.png" (83 7D 83 62 83 76 2E 70 6E 67) and GP flags = 0x0000
  const sjisName = new Uint8Array([0x83, 0x7d, 0x83, 0x62, 0x83, 0x76, 0x2e, 0x70, 0x6e, 0x67]);
  const payload = enc.encode("pngdata");
  const c = crc32(payload);

  const lh = new Uint8Array(30 + sjisName.length);
  const ldv = new DataView(lh.buffer);
  ldv.setUint32(0, 0x04034b50, true);
  ldv.setUint16(4, 20, true);
  ldv.setUint16(6, 0x0000, true); // Bit 11 UNSET (legacy Windows encoding)
  ldv.setUint32(14, c, true);
  ldv.setUint32(18, payload.length, true);
  ldv.setUint32(22, payload.length, true);
  ldv.setUint16(26, sjisName.length, true);
  lh.set(sjisName, 30);

  const cdOffset = lh.length + payload.length;
  const cd = new Uint8Array(46 + sjisName.length);
  const cdv = new DataView(cd.buffer);
  cdv.setUint32(0, 0x02014b50, true);
  cdv.setUint16(4, 20, true);
  cdv.setUint16(6, 20, true);
  cdv.setUint16(8, 0x0000, true);
  cdv.setUint32(16, c, true);
  cdv.setUint32(20, payload.length, true);
  cdv.setUint32(24, payload.length, true);
  cdv.setUint16(28, sjisName.length, true);
  cdv.setUint32(42, 0, true);
  cd.set(sjisName, 46);

  const eocd = new Uint8Array(22);
  const edv = new DataView(eocd.buffer);
  edv.setUint32(0, 0x06054b50, true);
  edv.setUint16(8, 1, true);
  edv.setUint16(10, 1, true);
  edv.setUint32(12, cd.length, true);
  edv.setUint32(16, cdOffset, true);

  const rawZip = new Uint8Array(lh.length + payload.length + cd.length + eocd.length);
  rawZip.set(lh, 0);
  rawZip.set(payload, lh.length);
  rawZip.set(cd, cdOffset);
  rawZip.set(eocd, cdOffset + cd.length);

  const { entries } = await openZipReader(rawZip, { filenameEncoding: "auto" });
  assert.equal(entries.length, 1);
  assert.equal(entries[0].path, "マップ.png");
});

test("3. Lossless CRLF normalizer preserves Shift-JIS Game.ini and UTF-16LE tables byte-for-byte", () => {
  // Shift-JIS "Title=冒険\r\n" -> 冒=96 60, 険=8C AF
  const sjisIni = new Uint8Array([0x54, 0x69, 0x74, 0x6c, 0x65, 0x3d, 0x96, 0x60, 0x8c, 0xaf, 0x0d, 0x0a]);
  const res = normalizeCrlfBytes(sjisIni);
  assert.equal(res.changed, true);
  assert.deepEqual([...res.bytes], [0x54, 0x69, 0x74, 0x6c, 0x65, 0x3d, 0x96, 0x60, 0x8c, 0xaf, 0x0a]);

  // UTF-16LE BOM + "A\r\nB"
  const utf16 = new Uint8Array([0xff, 0xfe, 0x41, 0x00, 0x0d, 0x00, 0x0a, 0x00, 0x42, 0x00]);
  const res16 = normalizeCrlfBytes(utf16);
  assert.equal(res16.changed, true);
  assert.deepEqual([...res16.bytes], [0xff, 0xfe, 0x41, 0x00, 0x0a, 0x00, 0x42, 0x00]);
});

test("4. Retail RPG Maker MV layout (Game.exe + www/index.html + NW.js bloat) flattens www/ to root and injects shim", async () => {
  const recipe = JSON.parse(fs.readFileSync(path.join(ROOT, "recipes/rpgmv-android.json"), "utf8"));
  const res = await matchAndConvert({
    recipe,
    entries: [
      { path: "MyMVGame/Game.exe", bytes: enc.encode("not-drm") },
      { path: "MyMVGame/package.json", bytes: enc.encode('{"main":"www/index.html"}') },
      { path: "MyMVGame/locales/en-US.pak", bytes: enc.encode("chromium-bloat") },
      { path: "MyMVGame/www/index.html", bytes: enc.encode('<html><head><script src="js/plugins.js"></script></head></html>') },
      { path: "MyMVGame/www/js/rpg_core.js", bytes: enc.encode("// core") },
      { path: "MyMVGame/www/data/items.tsv", bytes: enc.encode("id\tname\r\n1\tsword\r\n") },
    ],
  });
  assert.equal(res.ok, true, res.errors.join("; "));
  assert.equal(res.manifest.stats.rpgmv_www_flattened, true);
  assert.equal(res.manifest.stats.rpgmv_shim_injected, true);
  assert.equal(res.manifest.stats.crlf_normalized, 1);

  const packed = await readZipEntries(res.zipBytes);
  const paths = packed.map((e) => e.path);
  assert.ok(paths.includes("index.html"), "www/index.html must be flattened to root index.html");
  assert.ok(paths.includes(RPGMV_SHIM_FILENAME), "portify-rpgmv-shim.js must be bundled");
  assert.ok(!paths.some((p) => p.includes("en-US.pak") || p.includes("Game.exe")), "NW.js bloat must be stripped");

  const idxHtml = dec.decode(packed.find((e) => e.path === "index.html").bytes);
  assert.ok(idxHtml.indexOf(RPGMV_SHIM_FILENAME) < idxHtml.indexOf("js/plugins.js"), "shim must load BEFORE js/plugins.js");
});

test("5. GameMaker VM recipe remaps data.win -> assets/game.droid for gmloader-next and blocks YYC + SteamStub DRM", async () => {
  const gmRecipe = JSON.parse(fs.readFileSync(path.join(ROOT, "recipes/gamemaker-android.json"), "utf8"));

  // Valid VM data.win (codeEntryCount = 5)
  const vm = new Uint8Array(64);
  vm.set(enc.encode("FORM"), 0);
  new DataView(vm.buffer).setUint32(4, 40, true);
  vm.set(enc.encode("GEN8"), 8);
  new DataView(vm.buffer).setUint32(12, 8, true);
  vm[17] = 17;
  vm.set(enc.encode("CODE"), 24);
  new DataView(vm.buffer).setUint32(28, 4, true);
  new DataView(vm.buffer).setUint32(32, 5, true);

  const vmRes = await matchAndConvert({
    recipe: gmRecipe,
    entries: [
      { path: "data.win", bytes: vm },
      { path: "mus_theme.ogg", bytes: enc.encode("OggS") },
    ],
  });
  assert.equal(vmRes.ok, true, vmRes.errors.join("; "));
  const packed = await readZipEntries(vmRes.zipBytes);
  assert.ok(packed.some((e) => e.path === "assets/game.droid"), "data.win must remap to assets/game.droid");
  assert.ok(packed.some((e) => e.path === "assets/mus_theme.ogg"), "loose audio must move into assets/");

  // PE with .bind SteamStub section
  const pe = new Uint8Array(512);
  pe.set(enc.encode("MZ"), 0);
  new DataView(pe.buffer).setUint32(60, 0x80, true);
  pe.set(enc.encode("PE\0\0"), 0x80);
  new DataView(pe.buffer).setUint16(0x80 + 4, 0x8664, true);
  new DataView(pe.buffer).setUint16(0x80 + 6, 2, true);
  new DataView(pe.buffer).setUint16(0x80 + 20, 0, true);
  pe.set(enc.encode(".text\0\0\0"), 0x80 + 24);
  pe.set(enc.encode(".bind\0\0\0"), 0x80 + 24 + 40);

  const drmRes = await matchAndConvert({ recipe: gmRecipe, entries: [{ path: "game.exe", bytes: pe }] });
  assert.equal(drmRes.ok, false);
  assert.match(drmRes.errors[0], /SteamStub DRM/);

  // YYC (codeEntryCount = 0)
  const yyc = new Uint8Array(vm);
  new DataView(yyc.buffer).setUint32(32, 0, true);
  const yycRes = await matchAndConvert({ recipe: gmRecipe, entries: [{ path: "data.win", bytes: yyc }] });
  assert.equal(yycRes.ok, false);
  assert.match(yycRes.errors[0], /YYC native AOT/);
});

test("6. Godot 4 recipe carves embedded GDPC from self-contained .exe tail", async () => {
  const godotRecipe = JSON.parse(fs.readFileSync(path.join(ROOT, "recipes/godot4-android.json"), "utf8"));
  const exeStub = new Uint8Array(64);
  const pck = new Uint8Array(32);
  pck.set(enc.encode("GDPC"), 0);
  const pdv = new DataView(pck.buffer);
  pdv.setUint32(4, 2, true);
  pdv.setUint32(8, 4, true);
  pdv.setUint32(12, 3, true);
  pdv.setUint32(16, 0, true);
  pdv.setUint32(20, 0, true); // unencrypted

  const footer = new Uint8Array(12);
  new DataView(footer.buffer).setBigUint64(0, BigInt(pck.length), true);
  footer.set(enc.encode("GDPC"), 8);

  const combined = new Uint8Array(exeStub.length + pck.length + footer.length);
  combined.set(exeStub, 0);
  combined.set(pck, exeStub.length);
  combined.set(footer, exeStub.length + pck.length);

  assert.ok(carveEmbeddedGodotPck(combined));
  const res = await matchAndConvert({
    recipe: godotRecipe,
    entries: [{ path: "IndieGame.exe", bytes: combined }],
  });
  assert.equal(res.ok, true, res.errors.join("; "));
  assert.equal(res.manifest.stats.carved_godot_pcks, 1);
  const packed = await readZipEntries(res.zipBytes);
  assert.ok(packed.some((e) => e.path === "IndieGame.pck"));
  assert.ok(!packed.some((e) => e.path.endsWith(".exe")));
});

test("7. N64 byte-swap (.v64 -> .z64), IPS/BPS patching, and PS1 raw 2352-byte disc geometry check", async () => {
  const n64Recipe = JSON.parse(fs.readFileSync(path.join(ROOT, "recipes/n64-z64.json"), "utf8"));
  const v64 = new Uint8Array([0x37, 0x80, 0x40, 0x12, 0x22, 0x11, 0x44, 0x33]);
  // IPS patch changing byte 4..5 to 0xAA 0xBB
  const ips = new Uint8Array([0x50, 0x41, 0x54, 0x43, 0x48, 0x00, 0x00, 0x04, 0x00, 0x02, 0xaa, 0xbb, 0x45, 0x4f, 0x46]);

  const res = await matchAndConvert({
    recipe: n64Recipe,
    entries: [{ path: "mario.v64", bytes: v64 }],
    patchFile: { name: "fix.ips", bytes: ips },
  });
  assert.equal(res.ok, true, res.errors.join("; "));
  assert.equal(res.manifest.stats.n64_byteswapped, 1);
  assert.equal(res.manifest.stats.clean_patch_applied, true);
  const packed = await readZipEntries(res.zipBytes);
  const rom = packed.find((e) => e.path === "mario.z64");
  assert.ok(rom);
  assert.equal(detectN64Format(rom.bytes), "z64");
  assert.equal(rom.bytes[4], 0xaa);
  assert.equal(rom.bytes[5], 0xbb);

  // Direct IPS & BPS check
  const src = enc.encode("ABCD");
  const patched = applyIpsPatch(src, new Uint8Array([0x50, 0x41, 0x54, 0x43, 0x48, 0x00, 0x00, 0x01, 0x00, 0x02, 0x58, 0x59, 0x45, 0x4f, 0x46]));
  assert.equal(dec.decode(patched), "AXYD");

  // Minimal BPS1 patch: SourceRead(1) + TargetRead(2,"XY") + SourceRead(1)
  const tgt = enc.encode("AXYD");
  const bpsBody = [
    0x42, 0x50, 0x53, 0x31, // BPS1
    0x84, // srcSize = 4
    0x84, // tgtSize = 4
    0x80, // metaSize = 0
    0x80, // SourceRead len=1
    0x85, 0x58, 0x59, // TargetRead len=2 ("XY")
    0x80, // SourceRead len=1
  ];
  const bps = new Uint8Array(bpsBody.length + 12);
  bps.set(bpsBody, 0);
  const bdv = new DataView(bps.buffer);
  bdv.setUint32(bpsBody.length, crc32(src), true);
  bdv.setUint32(bpsBody.length + 4, crc32(tgt), true);
  bdv.setUint32(bpsBody.length + 8, crc32(bps.subarray(0, bpsBody.length + 8)), true);
  assert.equal(dec.decode(applyBpsPatch(src, bps)), "AXYD");

  // Raw 2352-byte PS1 disc header
  const ps1 = new Uint8Array(0x9400);
  ps1.set(enc.encode("CD001"), 0x9319);
  ps1.set(enc.encode("PLAYSTATION"), 0x9320);
  const geo = detectDiscGeometry(ps1);
  assert.equal(geo?.platform, "PlayStation");
});

test("8. Case collisions are caught BEFORE lowercase_paths mutation, and security validators reject bad recipes/filenames", async () => {
  const recipe = {
    schema_version: "1.0",
    game_id: "case-test",
    target_platform: "android-arm64",
    shell: { shell_type: "custom" },
    input: { accepted_formats: ["folder"], must_exist: [] },
    steps: [
      { op: "normalize_paths", lowercase_paths: true },
      { op: "pack_zip", output_name: "../../evil.apk" },
    ],
    output: { pack_filename: "../../evil.apk" },
  };
  const res = await matchAndConvert({
    recipe,
    entries: [
      { path: "Img/Hero.png", bytes: enc.encode("a") },
      { path: "img/hero.png", bytes: enc.encode("b") },
    ],
  });
  assert.equal(res.ok, false);
  assert.match(res.errors[0], /Case collision/i);

  assert.equal(sanitizeOutputFilename("../../evil.apk", "mygame"), "mygame-portify-pack.zip");
  assert.equal(validateRecipeContract({ schema_version: "1.0", game_id: "x", shell: { shell_type: "a" }, input: { accepted_formats: ["zip"] }, steps: [{ op: "eval_evil" }], output: { pack_filename: "a.zip" } }).ok, false);
  assert.equal(matchGlob("credits/index.html", "index.html", { allowBasenameFallback: false }), false);
  assert.equal(matchGlob("locales/en-US/foo.pak", "locales/**"), true);
});

test("9. All built-in recipes validate against contract & dist/ production build has zero test/package.json leaks", () => {
  const recipeDir = path.join(ROOT, "recipes");
  const files = fs.readdirSync(recipeDir).filter((f) => f.endsWith(".json"));
  assert.ok(files.length >= 13, `Expected >= 13 built-in recipes, found ${files.length}`);
  for (const f of files) {
    const parsed = JSON.parse(fs.readFileSync(path.join(recipeDir, f), "utf8"));
    const v = validateRecipeContract(parsed);
    assert.equal(v.ok, true, `${f} failed validation: ${v.errors.join("; ")}`);
  }

  const built = buildDist();
  assert.ok(fs.existsSync(path.join(built.distDir, ".nojekyll")));
  assert.ok(fs.existsSync(path.join(built.distDir, "vendor/unrar/js/unrar.wasm")));
  assert.ok(fs.existsSync(path.join(built.distDir, "assets/icons/icon-192.png")));
  assert.equal(fs.existsSync(path.join(built.distDir, "package.json")), false);
  assert.equal(fs.existsSync(path.join(built.distDir, "test")), false);
});
