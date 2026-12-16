import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createZip, readZipEntries } from "../src/core/zip-codec.mjs";
import { matchAndConvert } from "../src/core/matcher.mjs";
import { detectN64Format } from "../src/core/probes.mjs";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT = path.resolve(__dirname, "..");

const enc = new TextEncoder();
const dec = new TextDecoder();

test("1. ZIP round-trip preserves UTF-8 paths and rejects zip-slip", async () => {
  const zip = createZip([
    { path: "www/index.html", bytes: enc.encode("<html>ok</html>") },
    { path: "www/js/plugins/QM+Map.js", bytes: enc.encode("// plus") },
  ]);
  const out = await readZipEntries(zip);
  assert.equal(out.length, 2);
  assert.equal(out[0].path, "www/index.html");
  assert.equal(out[1].path, "www/js/plugins/QM+Map.js");
  assert.equal(dec.decode(out[0].bytes), "<html>ok</html>");
  assert.throws(() => createZip([{ path: "../evil.txt", bytes: enc.encode("x") }]), /zip-slip/i);
});

test("2. RPG Maker MV recipe auto-strips outer folder, excludes .exe, normalizes CRLF, and emits SHA-256 manifest", async () => {
  const recipe = JSON.parse(fs.readFileSync(path.join(ROOT, "recipes/rpgmv-android.json"), "utf8"));
  const res = await matchAndConvert({
    recipe,
    entries: [
      { path: "Felvidek_PC_v1.2/index.html", bytes: enc.encode("<html></html>") },
      { path: "Felvidek_PC_v1.2/js/rpg_core.js", bytes: enc.encode("// core") },
      { path: "Felvidek_PC_v1.2/data/items.tsv", bytes: enc.encode("id\tname\r\n1\tsword\r\n") },
      { path: "Felvidek_PC_v1.2/Game.exe", bytes: enc.encode("not-a-pe") },
    ],
  });
  assert.equal(res.ok, true, res.errors.join("; "));
  assert.equal(res.manifest.stats.excluded_pc_files, 1);
  assert.equal(res.manifest.stats.crlf_normalized, 1);

  const packed = await readZipEntries(res.zipBytes);
  const tsv = packed.find((e) => e.path === "data/items.tsv");
  assert.ok(tsv, "data/items.tsv must be present after stripping wrapper folder");
  assert.equal(dec.decode(tsv.bytes).includes("\r\n"), false);
  const mf = packed.find((e) => e.path === "cooked-manifest.json");
  assert.ok(mf, "cooked-manifest.json must be emitted");
  const mfJson = JSON.parse(dec.decode(mf.bytes));
  assert.equal(mfJson.entries["index.html"].source_hash.length, 64);
});

test("3. reject_drm blocks PE SteamStub .bind DRM and GameMaker YYC", async () => {
  const gmRecipe = JSON.parse(fs.readFileSync(path.join(ROOT, "recipes/gamemaker-android.json"), "utf8"));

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

  const drmRes = await matchAndConvert({
    recipe: gmRecipe,
    entries: [{ path: "game.exe", bytes: pe }],
  });
  assert.equal(drmRes.ok, false);
  assert.match(drmRes.errors[0], /SteamStub DRM/);

  // GameMaker YYC (empty CODE chunk)
  const yyc = new Uint8Array(64);
  yyc.set(enc.encode("FORM"), 0);
  new DataView(yyc.buffer).setUint32(4, 40, true);
  yyc.set(enc.encode("GEN8"), 8);
  new DataView(yyc.buffer).setUint32(12, 8, true);
  yyc[17] = 17;
  yyc.set(enc.encode("CODE"), 24);
  new DataView(yyc.buffer).setUint32(28, 4, true);
  new DataView(yyc.buffer).setUint32(32, 0, true);

  const yycRes = await matchAndConvert({
    recipe: gmRecipe,
    entries: [{ path: "data.win", bytes: yyc }],
  });
  assert.equal(yycRes.ok, false);
  assert.match(yycRes.errors[0], /YYC native AOT/);
});

test("4. N64 recipe byte-swaps .v64 -> big-endian .z64 automatically", async () => {
  const n64Recipe = JSON.parse(fs.readFileSync(path.join(ROOT, "recipes/n64-z64.json"), "utf8"));
  const v64 = new Uint8Array([0x37, 0x80, 0x40, 0x12, 0x22, 0x11, 0x44, 0x33]);
  const res = await matchAndConvert({
    recipe: n64Recipe,
    entries: [{ path: "mario.v64", bytes: v64 }],
  });
  assert.equal(res.ok, true, res.errors.join("; "));
  assert.equal(res.manifest.stats.n64_byteswapped, 1);
  const packed = await readZipEntries(res.zipBytes);
  const rom = packed.find((e) => e.path === "mario.z64");
  assert.ok(rom);
  assert.equal(detectN64Format(rom.bytes), "z64");
});
